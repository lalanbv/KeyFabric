#![forbid(unsafe_code)]

#[path = "support/egress.rs"]
mod egress;

use std::sync::Arc;
use std::time::Duration;

use keynexus_core::{AuthBuffer, ManualClock, SecretInput};
use keynexus_host::{
    BindingDisclosureSpec, ControlStartConfig, LocalSettingSpec, ModelSpec, NexusBuilder,
    SelectionSpec, VerifiedConnection,
};
use keynexus_types::EgressNetworkPolicy;
use keynexus_types::limits::{MAX_API_KEY_LEN, MAX_CATALOG_PAGE_BYTES, MAX_CATALOG_PAGE_ITEMS};
use keynexus_types::{
    AllowedOperations, ApplicationId, AuthGeneration, AuthMode, AuthScheme, BindingId,
    CanonicalDestination, CatalogCompleteness, CatalogModelItem, CatalogPageDraft,
    CatalogQueryScope, CatalogSourceKind, CertFingerprint, DisplayLabel, EndpointId,
    GrantCapabilities, NexusError, OfferId, OperationKind, OperationOutcome, OperationQueryResult,
    OwnerId, PairingOffer, ProbeKind, ProbeResultCode, ProfileId, ProviderBinding, ProviderId,
    ProviderModelId, SettingObjectAcl, ShutdownDeadline, SlotAccessPolicy, SlotVisibility,
    TargetAddress, TlsBoundary, UpstreamPageToken, VerifiedPeerIdentity,
};

fn test_binding(binding_id_byte: u8, url: &str) -> ProviderBinding {
    ProviderBinding {
        binding_id: BindingId::from_bytes([binding_id_byte; 16]),
        provider_id: ProviderId::new("openai").unwrap(),
        endpoint_id: EndpointId::new("primary").unwrap(),
        destination: CanonicalDestination::parse_https(url).unwrap(),
        auth_mode: AuthMode::ApiKey,
        allowed_operations: AllowedOperations::from_slice(&[
            OperationKind::OpenAiResponses,
            OperationKind::OpenAiChatCompletions,
        ]),
    }
}

fn full_settings_policy() -> SlotAccessPolicy {
    SlotAccessPolicy {
        visibility: SlotVisibility::Public,
        discover: false,
        pair: true,
        inspect: true,
        preview_config: true,
        get_key: false,
        write_credential: true,
        write_config: true,
    }
}

fn test_disclosure(audience: &str) -> BindingDisclosureSpec {
    BindingDisclosureSpec {
        audience: audience.to_owned(),
        dialect: ProviderId::new("openai").unwrap(),
        api_version: None,
        auth_scheme: AuthScheme::Bearer,
        scope: Some("responses".to_owned()),
        tls_boundary: TlsBoundary::Direct,
    }
}

fn catalog_item(id: &str) -> CatalogModelItem {
    CatalogModelItem::new(
        ProviderModelId::new(id).unwrap(),
        Some(DisplayLabel::new(id).unwrap()),
        AllowedOperations::single(OperationKind::OpenAiResponses),
    )
}

#[test]
fn catalog_two_phase_publish_per_page_admission_cyclic_token_and_8_page_truncation() {
    let mut builder = NexusBuilder::new(ApplicationId::new("catalog-app").unwrap());
    let p1 = ProfileId::new("default").unwrap();
    builder
        .register_profile(p1.clone(), DisplayLabel::new("Default").unwrap())
        .unwrap();

    // Zero-model setting can still refresh its catalog.
    let zero_reg = builder
        .register_local_setting(
            &p1,
            LocalSettingSpec {
                label: DisplayLabel::new("Zero Models").unwrap(),
                slot_label: None,
                binding: test_binding(1, "https://api.example.com/v1"),
                access_policy: SlotAccessPolicy::private(),
                initial_models: Vec::new(),
            },
        )
        .unwrap();

    // Manual-model setting keeps manual models even when absent from fetched catalog.
    let manual_reg = builder
        .register_local_setting(
            &p1,
            LocalSettingSpec {
                label: DisplayLabel::new("Manual Setting").unwrap(),
                slot_label: None,
                binding: test_binding(2, "https://api.example.com/v1"),
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("manual-only-model").unwrap(),
                    label: DisplayLabel::new("Manual Only").unwrap(),
                    operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                    enabled: true,
                }],
            },
        )
        .unwrap();

    let runtime = builder.start_local().unwrap().runtime;
    let zero_admin = runtime.local_admin(zero_reg.slot_id).unwrap();
    let rev1 = zero_admin
        .set_local(
            0,
            SecretInput::from_bytes(b"kf_synth_catalog_key_1").unwrap(),
        )
        .unwrap();
    assert_eq!(rev1, 1);

    let manual_admin = runtime.local_admin(manual_reg.slot_id).unwrap();
    manual_admin
        .set_local(
            0,
            SecretInput::from_bytes(b"kf_synth_catalog_key_2").unwrap(),
        )
        .unwrap();

    // 1. CompleteEmpty catalog on zero-model setting with per-page TLS admission.
    let mut ticket = runtime
        .begin_catalog_refresh(
            &p1,
            zero_reg.setting_id,
            CatalogQueryScope::authenticated(Some(OperationKind::OpenAiResponses)),
        )
        .unwrap();
    assert_eq!(ticket.source_kind(), CatalogSourceKind::AuthenticatedList);
    assert_eq!(
        ticket.isolation_key().auth_generation,
        AuthGeneration::NexusCredentialRev(1)
    );

    let page0_attempt = runtime.prepare_catalog_page_attempt(&ticket, None).unwrap();
    assert!(page0_attempt.requires_auth());
    let conn = VerifiedConnection::verify_catalog_page_with_egress_policy(
        &page0_attempt,
        &crate::egress::synthetic_direct(ticket.destination(), "api.example.com"),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();
    let mut buf = AuthBuffer::<MAX_API_KEY_LEN>::new();
    let adm = runtime
        .admit_catalog_page_auth_into(&page0_attempt, &conn, &mut buf)
        .unwrap();
    assert_eq!(adm.credential_rev, 1);
    assert_eq!(buf.as_bytes(), b"kf_synth_catalog_key_1");
    buf.clear();
    page0_attempt.finish();

    let empty_snap = runtime
        .commit_catalog_refresh_page(
            &mut ticket,
            CatalogPageDraft {
                page_index: 0,
                items: Vec::new(),
                decoded_bytes: 32,
                next_page_token: None,
                truncated: false,
            },
            true,
        )
        .unwrap();
    assert_eq!(empty_snap.completeness, CatalogCompleteness::CompleteEmpty);
    assert!(!empty_snap.is_stale);

    // 2. Oversized page (> 256 items or > 1 MiB) rejected without closing the round.
    let mut ticket2 = runtime
        .begin_catalog_refresh(
            &p1,
            manual_reg.setting_id,
            CatalogQueryScope::authenticated(None),
        )
        .unwrap();
    let too_many_items = (0..=MAX_CATALOG_PAGE_ITEMS)
        .map(|i| catalog_item(&format!("m-{i}")))
        .collect();
    assert_eq!(
        runtime.commit_catalog_refresh_page(
            &mut ticket2,
            CatalogPageDraft {
                page_index: 0,
                items: too_many_items,
                decoded_bytes: 1024,
                next_page_token: None,
                truncated: false,
            },
            true,
        ),
        Err(NexusError::LimitExceeded)
    );
    assert_eq!(
        runtime.commit_catalog_refresh_page(
            &mut ticket2,
            CatalogPageDraft {
                page_index: 0,
                items: vec![catalog_item("m-0")],
                decoded_bytes: MAX_CATALOG_PAGE_BYTES + 1,
                next_page_token: None,
                truncated: false,
            },
            true,
        ),
        Err(NexusError::LimitExceeded)
    );

    // 3. Multi-page fetch (8 pages) + cyclic token detection + PartialTruncated at page cap.
    let mut prev_tok: Option<UpstreamPageToken> = None;
    let mut last_snap = None;
    for page_idx in 0..8usize {
        let attempt = runtime
            .prepare_catalog_page_attempt(&ticket2, prev_tok.as_ref())
            .unwrap();
        let conn = VerifiedConnection::verify_catalog_page_with_egress_policy(
            &attempt,
            &crate::egress::synthetic_direct(ticket2.destination(), "api.example.com"),
            &EgressNetworkPolicy::public_direct(),
        )
        .unwrap();
        let mut buf = AuthBuffer::<MAX_API_KEY_LEN>::new();
        runtime
            .admit_catalog_page_auth_into(&attempt, &conn, &mut buf)
            .unwrap();
        assert_eq!(buf.as_bytes(), b"kf_synth_catalog_key_2");
        buf.clear();
        attempt.finish();

        // Duplicate token from previous page is rejected immediately.
        if let Some(ref dup_tok) = prev_tok {
            assert!(matches!(
                runtime.prepare_catalog_page_attempt(&ticket2, Some(dup_tok)),
                Err(NexusError::Conflict)
            ));
            assert_eq!(
                runtime.commit_catalog_refresh_page(
                    &mut ticket2,
                    CatalogPageDraft {
                        page_index: page_idx,
                        items: vec![catalog_item("dup")],
                        decoded_bytes: 64,
                        next_page_token: Some(dup_tok.clone()),
                        truncated: false,
                    },
                    false,
                ),
                Err(NexusError::Conflict)
            );
        }

        let next_tok = UpstreamPageToken::new(format!("page_tok_{}", page_idx + 1)).unwrap();
        let snap = runtime
            .commit_catalog_refresh_page(
                &mut ticket2,
                CatalogPageDraft {
                    page_index: page_idx,
                    items: vec![catalog_item(&format!("upstream-model-{page_idx}"))],
                    decoded_bytes: 128,
                    next_page_token: Some(next_tok.clone()),
                    truncated: false,
                },
                false,
            )
            .unwrap();
        prev_tok = Some(next_tok);
        last_snap = Some(snap);
    }

    let final_snap = last_snap.unwrap();
    assert_eq!(final_snap.pages_fetched, 8);
    assert_eq!(final_snap.items.len(), 8);
    assert_eq!(
        final_snap.completeness,
        CatalogCompleteness::PartialTruncated
    );

    // 9th page is rejected because round closed at the 8-page limit.
    assert!(matches!(
        runtime.prepare_catalog_page_attempt(&ticket2, prev_tok.as_ref()),
        Err(NexusError::Conflict)
    ));

    // Manual configured model was NOT removed even though it did not appear in the catalog.
    let setting_snap = runtime
        .setting_snapshot(&p1, manual_reg.setting_id)
        .unwrap();
    assert_eq!(setting_snap.models.len(), 1);
    assert_eq!(
        setting_snap.models[0].provider_model_id.as_str(),
        "manual-only-model"
    );

    runtime.stop(ShutdownDeadline::from_millis(1_000)).unwrap();
}

#[test]
fn catalog_isolation_key_stale_late_page_and_grant_revocation_fences() {
    let mut builder = NexusBuilder::new(ApplicationId::new("isolation-app").unwrap());
    let p1 = ProfileId::new("default").unwrap();
    builder
        .register_profile(p1.clone(), DisplayLabel::new("Default").unwrap())
        .unwrap();

    // Two settings with the EXACT SAME Base URL and model name, different slots & keys.
    let binding_a = test_binding(10, "https://shared.example.com/v1");
    let reg_a = builder
        .register_local_setting(
            &p1,
            LocalSettingSpec {
                label: DisplayLabel::new("Setting A").unwrap(),
                slot_label: None,
                binding: binding_a.clone(),
                access_policy: full_settings_policy(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("fast").unwrap(),
                    label: DisplayLabel::new("Fast").unwrap(),
                    operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                    enabled: true,
                }],
            },
        )
        .unwrap();
    let reg_b = builder
        .register_local_setting(
            &p1,
            LocalSettingSpec {
                label: DisplayLabel::new("Setting B").unwrap(),
                slot_label: None,
                binding: test_binding(11, "https://shared.example.com/v1"),
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("fast").unwrap(),
                    label: DisplayLabel::new("Fast").unwrap(),
                    operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                    enabled: true,
                }],
            },
        )
        .unwrap();

    let runtime = builder.start_local().unwrap().runtime;
    let admin_a = runtime.local_admin(reg_a.slot_id).unwrap();
    let admin_b = runtime.local_admin(reg_b.slot_id).unwrap();
    admin_a
        .set_local(0, SecretInput::from_bytes(b"kf_synth_key_a_v1").unwrap())
        .unwrap();
    admin_b
        .set_local(0, SecretInput::from_bytes(b"kf_synth_key_b_v1").unwrap())
        .unwrap();

    // Publish catalog and probe evidence on Setting A; Setting B must remain completely isolated.
    let mut t_a = runtime
        .begin_catalog_refresh(
            &p1,
            reg_a.setting_id,
            CatalogQueryScope::authenticated(None),
        )
        .unwrap();
    runtime
        .commit_catalog_refresh_page(
            &mut t_a,
            CatalogPageDraft {
                page_index: 0,
                items: vec![catalog_item("only-on-a")],
                decoded_bytes: 64,
                next_page_token: None,
                truncated: false,
            },
            true,
        )
        .unwrap();
    let probe_a = runtime
        .begin_probe(
            &p1,
            reg_a.setting_id,
            ProbeKind::TestAuthentication,
            Some(OperationKind::OpenAiResponses),
            None,
            false,
        )
        .unwrap();
    runtime
        .commit_probe_evidence(probe_a, ProbeResultCode::Verified, 15)
        .unwrap();

    assert!(
        runtime
            .catalog_snapshot(&p1, reg_b.setting_id)
            .unwrap()
            .is_none()
    );
    assert!(
        runtime
            .probe_evidences(&p1, reg_b.setting_id)
            .unwrap()
            .is_empty()
    );

    // Start another refresh on A, then rotate A's key before commit -> late page MUST be rejected
    // and earlier A catalog & probe evidence become Stale!
    let mut stale_ticket = runtime
        .begin_catalog_refresh(
            &p1,
            reg_a.setting_id,
            CatalogQueryScope::authenticated(None),
        )
        .unwrap();
    let stale_page_attempt = runtime
        .prepare_catalog_page_attempt(&stale_ticket, None)
        .unwrap();
    let stale_conn = VerifiedConnection::verify_catalog_page_with_egress_policy(
        &stale_page_attempt,
        &crate::egress::synthetic_direct(stale_ticket.destination(), "shared.example.com"),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();

    let stale_probe = runtime
        .begin_probe(
            &p1,
            reg_a.setting_id,
            ProbeKind::TestAuthentication,
            None,
            None,
            false,
        )
        .unwrap();
    let rev_after_rotate = admin_a
        .set_local(1, SecretInput::from_bytes(b"kf_synth_key_a_v2").unwrap())
        .unwrap();
    assert_eq!(rev_after_rotate, 2);
    assert_eq!(
        runtime.commit_probe_evidence(stale_probe, ProbeResultCode::Verified, 16),
        Err(NexusError::Conflict)
    );

    let mut buf = AuthBuffer::<MAX_API_KEY_LEN>::new();
    assert_eq!(
        runtime.admit_catalog_page_auth_into(&stale_page_attempt, &stale_conn, &mut buf),
        Err(NexusError::Conflict)
    );
    assert!(buf.is_empty());
    stale_page_attempt.finish();

    assert_eq!(
        runtime.commit_catalog_refresh_page(
            &mut stale_ticket,
            CatalogPageDraft {
                page_index: 0,
                items: vec![catalog_item("late-model")],
                decoded_bytes: 64,
                next_page_token: None,
                truncated: false,
            },
            true,
        ),
        Err(NexusError::Conflict)
    );
    stale_ticket.cancel();

    let old_snap_a = runtime
        .catalog_snapshot(&p1, reg_a.setting_id)
        .unwrap()
        .unwrap();
    assert!(old_snap_a.is_stale);
    assert_eq!(old_snap_a.completeness, CatalogCompleteness::Stale);
    let old_ev_a = runtime.probe_evidences(&p1, reg_a.setting_id).unwrap();
    assert_eq!(old_ev_a.len(), 1);
    assert!(old_ev_a[0].is_stale);

    // G17: Shared setting with GrantDependent `use` authority -> revoking the dependent grant
    // WITHOUT rotating the underlying key (credentialRev stays 2!) MUST reject late catalog page
    // commit and mark previously published shared evidence stale, while Setting A stays live.
    let clock = ManualClock::new(10_000);
    let ctrl = runtime
        .start_control(ControlStartConfig {
            clock: Arc::clone(&clock) as Arc<dyn keynexus_core::MonotonicClock>,
            server_ca_der: vec![0x30, 0x82, 0x01, 0x0a],
            server_leaf_sha256: CertFingerprint::from_bytes([0xaa; 32]),
            registry_label: None,
        })
        .unwrap();
    let rt_id = ctrl.control_runtime_id();
    ctrl.mark_listener_ready(rt_id).unwrap();

    let owner_a = OwnerId::from_bytes([0x21; 16]);
    let client_leaf = CertFingerprint::from_bytes([0xbb; 32]);
    let offer = PairingOffer {
        offer_id: OfferId::from_bytes([0x31; 16]),
        instance_id: rt_id.instance_id,
        epoch: rt_id.epoch,
        client_ca_der: vec![0x30, 0x82, 0x01, 0x0b],
        client_leaf_sha256: client_leaf,
    };
    let caps = GrantCapabilities {
        inspect: true,
        write: true,
        renew: false,
        get_key: false,
        preview_config: true,
        edit_own_settings: true,
    };
    let pending = ctrl
        .import_pairing_offer(
            &p1,
            reg_a.slot_id,
            offer,
            caps,
            60_000,
            Some(test_disclosure("shared.example.com")),
        )
        .unwrap();
    let (slot_rev_after_pair, approved) = ctrl
        .approve_grant_with_owner(&pending, Some(owner_a))
        .unwrap();
    let grant_id = approved.approval.grant_id;

    // Grant copy ACL on Setting A to grant_id, copy as a draft, then approve GrantDependent `use`.
    runtime
        .set_setting_object_acl(
            &p1,
            rt_id,
            grant_id,
            reg_a.setting_id,
            SettingObjectAcl {
                can_view: true,
                can_copy: true,
            },
        )
        .unwrap();
    let target = TargetAddress {
        instance_id: rt_id.instance_id,
        epoch: rt_id.epoch,
        profile_id: p1.clone(),
        slot_id: reg_a.slot_id,
    };
    let peer = VerifiedPeerIdentity {
        instance_id: rt_id.instance_id,
        epoch: rt_id.epoch,
        client_leaf_sha256: client_leaf,
    };
    let conn_id = ctrl.accept_connection().unwrap();
    ctrl.bind_target(conn_id, Some(peer), target.clone(), grant_id)
        .unwrap();
    let copy_outcome = ctrl
        .copy_setting(
            conn_id,
            &target,
            grant_id,
            1,
            slot_rev_after_pair,
            reg_a.setting_id,
            0,
            DisplayLabel::new("Shared Copy").unwrap(),
            None,
        )
        .unwrap();
    let shared_setting_id = match copy_outcome {
        OperationQueryResult::Complete {
            outcome: OperationOutcome::CopySetting { setting_id, .. },
            ..
        } => setting_id,
        other => panic!("unexpected outcome: {other:?}"),
    };
    runtime
        .approve_setting_binding_and_use(
            &p1,
            shared_setting_id,
            binding_a,
            reg_a.slot_id,
            Some((rt_id, grant_id)),
        )
        .unwrap();

    // Publish one catalog on shared_setting_id, then start a second refresh and revoke the grant.
    let mut shared_t1 = runtime
        .begin_catalog_refresh(
            &p1,
            shared_setting_id,
            CatalogQueryScope::authenticated(None),
        )
        .unwrap();
    runtime
        .commit_catalog_refresh_page(
            &mut shared_t1,
            CatalogPageDraft {
                page_index: 0,
                items: vec![catalog_item("shared-visible")],
                decoded_bytes: 64,
                next_page_token: None,
                truncated: false,
            },
            true,
        )
        .unwrap();
    assert!(
        !runtime
            .catalog_snapshot(&p1, shared_setting_id)
            .unwrap()
            .unwrap()
            .is_stale
    );

    let mut shared_t2 = runtime
        .begin_catalog_refresh(
            &p1,
            shared_setting_id,
            CatalogQueryScope::authenticated(None),
        )
        .unwrap();

    // 公开探测不需要活动凭证，但共享配置仍依赖这份授权。
    let public_probe = || {
        runtime
            .begin_probe(
                &p1,
                shared_setting_id,
                ProbeKind::TestBaseUrl,
                None,
                None,
                false,
            )
            .unwrap()
    };
    let prior = runtime
        .commit_probe_evidence(public_probe(), ProbeResultCode::Verified, 10)
        .unwrap();
    let pending_public = public_probe();

    // Remove the grant WITHOUT changing Setting A's credentialRev!
    let (_new_rev, removed) = admin_a.remove_grant(grant_id).unwrap();
    assert!(removed);
    assert_eq!(admin_a.snapshot().unwrap().credential_rev, Some(2));

    // Late commit on shared_setting_id MUST fail with Forbidden, and previous snapshot becomes Stale!
    assert_eq!(
        runtime.commit_catalog_refresh_page(
            &mut shared_t2,
            CatalogPageDraft {
                page_index: 0,
                items: vec![catalog_item("late-after-grant-revoke")],
                decoded_bytes: 64,
                next_page_token: None,
                truncated: false,
            },
            true,
        ),
        Err(NexusError::Forbidden)
    );
    shared_t2.cancel();
    assert_eq!(
        runtime.commit_probe_evidence(pending_public, ProbeResultCode::Verified, 11),
        Err(NexusError::Forbidden)
    );
    let history = runtime.probe_evidences(&p1, shared_setting_id).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].probe_task_id, prior.probe_task_id);
    assert!(history[0].is_stale);

    let shared_snap = runtime
        .catalog_snapshot(&p1, shared_setting_id)
        .unwrap()
        .unwrap();
    assert!(shared_snap.is_stale);
    assert_eq!(shared_snap.completeness, CatalogCompleteness::Stale);

    // Setting A (IndependentLocal) continues to work unaffected!
    let mut a_fresh = runtime
        .begin_catalog_refresh(
            &p1,
            reg_a.setting_id,
            CatalogQueryScope::authenticated(None),
        )
        .unwrap();
    let a_snap = runtime
        .commit_catalog_refresh_page(
            &mut a_fresh,
            CatalogPageDraft {
                page_index: 0,
                items: vec![catalog_item("a-still-live")],
                decoded_bytes: 64,
                next_page_token: None,
                truncated: false,
            },
            true,
        )
        .unwrap();
    assert!(!a_snap.is_stale);
    assert_eq!(a_snap.completeness, CatalogCompleteness::CompleteNonEmpty);

    ctrl.disconnect(conn_id);
    runtime.stop(ShutdownDeadline::from_millis(1_000)).unwrap();
}

#[test]
fn probe_keyless_base_url_billable_confirmation_401_non_revocation_budgets_and_cache_lru() {
    let mut builder = NexusBuilder::new(ApplicationId::new("probe-budget-app").unwrap());
    let p1 = ProfileId::new("p1").unwrap();
    let p2 = ProfileId::new("p2").unwrap();
    let p3 = ProfileId::new("p3").unwrap();
    for (p, name) in [(&p1, "P1"), (&p2, "P2"), (&p3, "P3")] {
        builder
            .register_profile(p.clone(), DisplayLabel::new(name).unwrap())
            .unwrap();
    }

    let s1 = builder
        .register_local_setting(
            &p1,
            LocalSettingSpec {
                label: DisplayLabel::new("S1").unwrap(),
                slot_label: None,
                binding: test_binding(21, "https://p1.example.com/v1"),
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("gpt-test").unwrap(),
                    label: DisplayLabel::new("GPT Test").unwrap(),
                    operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                    enabled: true,
                }],
            },
        )
        .unwrap();
    let s2 = builder
        .register_local_setting(
            &p1,
            LocalSettingSpec {
                label: DisplayLabel::new("S2").unwrap(),
                slot_label: None,
                binding: test_binding(22, "https://p1b.example.com/v1"),
                access_policy: SlotAccessPolicy::private(),
                initial_models: Vec::new(),
            },
        )
        .unwrap();
    let s3 = builder
        .register_local_setting(
            &p2,
            LocalSettingSpec {
                label: DisplayLabel::new("S3").unwrap(),
                slot_label: None,
                binding: test_binding(23, "https://p2.example.com/v1"),
                access_policy: SlotAccessPolicy::private(),
                initial_models: Vec::new(),
            },
        )
        .unwrap();
    let s4 = builder
        .register_local_setting(
            &p2,
            LocalSettingSpec {
                label: DisplayLabel::new("S4").unwrap(),
                slot_label: None,
                binding: test_binding(24, "https://p2b.example.com/v1"),
                access_policy: SlotAccessPolicy::private(),
                initial_models: Vec::new(),
            },
        )
        .unwrap();
    let s5 = builder
        .register_local_setting(
            &p3,
            LocalSettingSpec {
                label: DisplayLabel::new("S5").unwrap(),
                slot_label: None,
                binding: test_binding(25, "https://p3.example.com/v1"),
                access_policy: SlotAccessPolicy::private(),
                initial_models: Vec::new(),
            },
        )
        .unwrap();

    let runtime = builder.start_local().unwrap().runtime;

    // 1. Keyless TestBaseUrl and PublicReference catalog work even when slot is Blocked (no key)!
    let base_probe = runtime
        .begin_probe(
            &p1,
            s1.setting_id,
            ProbeKind::TestBaseUrl,
            None,
            None,
            false,
        )
        .unwrap();
    assert!(!base_probe.requires_auth());
    assert_eq!(
        base_probe.auth_generation(),
        AuthGeneration::Unauthenticated
    );
    // Keyless probe MUST NOT allow preparing an authenticated attempt!
    assert!(matches!(
        runtime.prepare_probe_attempt(&base_probe),
        Err(NexusError::Forbidden)
    ));
    let base_ev = runtime
        .commit_probe_evidence(base_probe, ProbeResultCode::Verified, 12)
        .unwrap();
    assert_eq!(base_ev.probe_kind, ProbeKind::TestBaseUrl);

    let mut pub_cat = runtime
        .begin_catalog_refresh(
            &p1,
            s1.setting_id,
            CatalogQueryScope::public_reference(None),
        )
        .unwrap();
    assert_eq!(pub_cat.source_kind(), CatalogSourceKind::PublicReference);
    let pub_page = runtime
        .prepare_catalog_page_attempt(&pub_cat, None)
        .unwrap();
    assert!(!pub_page.requires_auth());
    let pub_conn = VerifiedConnection::verify_catalog_page_with_egress_policy(
        &pub_page,
        &crate::egress::synthetic_direct(pub_cat.destination(), "p1.example.com"),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();
    let mut buf = AuthBuffer::<MAX_API_KEY_LEN>::new();
    // Keyless public reference refresh MUST NEVER read any credential!
    assert_eq!(
        runtime.admit_catalog_page_auth_into(&pub_page, &pub_conn, &mut buf),
        Err(NexusError::Forbidden)
    );
    pub_page.finish();
    runtime
        .commit_catalog_refresh_page(
            &mut pub_cat,
            CatalogPageDraft {
                page_index: 0,
                items: vec![catalog_item("public-ref-1")],
                decoded_bytes: 64,
                next_page_token: None,
                truncated: false,
            },
            true,
        )
        .unwrap();

    // 2. TestInference requires explicit user billable confirmation and active key.
    let admin1 = runtime.local_admin(s1.slot_id).unwrap();
    admin1
        .set_local(0, SecretInput::from_bytes(b"kf_synth_probe_key").unwrap())
        .unwrap();
    runtime
        .confirm_selection(
            0,
            SelectionSpec {
                profile_id: p1.clone(),
                setting_id: s1.setting_id,
                model_entry_id: Some(s1.model_entry_ids[0]),
                operation: OperationKind::OpenAiResponses,
            },
        )
        .unwrap();

    assert!(matches!(
        runtime.begin_probe(
            &p1,
            s1.setting_id,
            ProbeKind::TestInference,
            Some(OperationKind::OpenAiResponses),
            Some(s1.model_entry_ids[0]),
            false, // not confirmed!
        ),
        Err(NexusError::Forbidden)
    ));
    assert!(matches!(
        runtime.begin_probe(
            &p1,
            s1.setting_id,
            ProbeKind::TestInference,
            Some(OperationKind::OpenAiResponses),
            None, // no model!
            true,
        ),
        Err(NexusError::NoModelSelected)
    ));

    // 3. Confirmed TestInference + 401 does NOT revoke key or alter user selection.
    let inf_probe = runtime
        .begin_probe(
            &p1,
            s1.setting_id,
            ProbeKind::TestInference,
            Some(OperationKind::OpenAiResponses),
            Some(s1.model_entry_ids[0]),
            true,
        )
        .unwrap();
    let inf_attempt = runtime.prepare_probe_attempt(&inf_probe).unwrap();
    let inf_conn = VerifiedConnection::verify_probe_with_egress_policy(
        &inf_attempt,
        &crate::egress::synthetic_direct(inf_probe.destination(), "p1.example.com"),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();
    runtime
        .admit_probe_auth_into(&inf_attempt, &inf_conn, &mut buf)
        .unwrap();
    assert_eq!(buf.as_bytes(), b"kf_synth_probe_key");
    buf.clear();
    inf_attempt.finish();

    let ev_401 = runtime
        .commit_probe_evidence(inf_probe, ProbeResultCode::AuthRejected401, 42)
        .unwrap();
    assert_eq!(ev_401.result_code, ProbeResultCode::AuthRejected401);
    // Slot still holds active Baseline key and selection is intact!
    assert_eq!(admin1.snapshot().unwrap().credential_rev, Some(1));
    assert!(runtime.selection_snapshot(&p1).unwrap().selected.is_some());

    // 4. Concurrency budgets: 1/setting, 2/profile, 4/host.
    let r1 = runtime
        .begin_catalog_refresh(
            &p1,
            s1.setting_id,
            CatalogQueryScope::public_reference(None),
        )
        .unwrap();
    // Same setting second refresh -> Busy (1/setting)
    assert!(matches!(
        runtime.begin_catalog_refresh(
            &p1,
            s1.setting_id,
            CatalogQueryScope::public_reference(None)
        ),
        Err(NexusError::Busy)
    ));
    let r2 = runtime
        .begin_catalog_refresh(
            &p1,
            s2.setting_id,
            CatalogQueryScope::public_reference(None),
        )
        .unwrap();
    // Third op in profile p1 -> Busy (2/profile)
    assert!(matches!(
        runtime.begin_probe(
            &p1,
            s1.setting_id,
            ProbeKind::TestBaseUrl,
            None,
            None,
            false
        ),
        Err(NexusError::Busy)
    ));
    let r3 = runtime
        .begin_probe(
            &p2,
            s3.setting_id,
            ProbeKind::TestBaseUrl,
            None,
            None,
            false,
        )
        .unwrap();
    let r4 = runtime
        .begin_probe(
            &p2,
            s4.setting_id,
            ProbeKind::TestBaseUrl,
            None,
            None,
            false,
        )
        .unwrap();
    // 5th op across host (in p3) -> Busy (4/host)
    assert!(matches!(
        runtime.begin_probe(
            &p3,
            s5.setting_id,
            ProbeKind::TestBaseUrl,
            None,
            None,
            false
        ),
        Err(NexusError::Busy)
    ));
    assert_eq!(
        runtime.catalog_active_operation_counts(&p1).unwrap(),
        (4, 2)
    );
    drop(r1);
    drop(r2);
    drop(r3);
    drop(r4);
    assert_eq!(
        runtime.catalog_active_operation_counts(&p1).unwrap(),
        (0, 0)
    );

    // 5. Reference catalog cache LRU eviction respects host byte cap without evicting manual models.
    runtime.set_catalog_cache_limit_for_test(160).unwrap();
    let mut c1 = runtime
        .begin_catalog_refresh(
            &p1,
            s1.setting_id,
            CatalogQueryScope::public_reference(None),
        )
        .unwrap();
    runtime
        .commit_catalog_refresh_page(
            &mut c1,
            CatalogPageDraft {
                page_index: 0,
                items: vec![
                    catalog_item("alpha-model-00001"),
                    catalog_item("alpha-model-00002"),
                ],
                decoded_bytes: 120,
                next_page_token: None,
                truncated: false,
            },
            true,
        )
        .unwrap();
    let mut c2 = runtime
        .begin_catalog_refresh(
            &p1,
            s2.setting_id,
            CatalogQueryScope::public_reference(None),
        )
        .unwrap();
    runtime
        .commit_catalog_refresh_page(
            &mut c2,
            CatalogPageDraft {
                page_index: 0,
                items: vec![
                    catalog_item("beta-model-000001"),
                    catalog_item("beta-model-000002"),
                ],
                decoded_bytes: 120,
                next_page_token: None,
                truncated: false,
            },
            true,
        )
        .unwrap();
    // s1's reference catalog was evicted to keep total <= 160 bytes, while s1's manual model stays intact!
    assert!(runtime.catalog_cached_bytes().unwrap() <= 160);
    assert!(
        runtime
            .catalog_snapshot(&p1, s1.setting_id)
            .unwrap()
            .is_none()
    );
    assert!(
        runtime
            .catalog_snapshot(&p1, s2.setting_id)
            .unwrap()
            .is_some()
    );
    assert_eq!(
        runtime
            .setting_snapshot(&p1, s1.setting_id)
            .unwrap()
            .models
            .len(),
        1
    );

    // 6. Shutdown drains active catalog/probe tickets before reaching Stopped.
    let held_probe = runtime
        .begin_probe(
            &p1,
            s1.setting_id,
            ProbeKind::TestBaseUrl,
            None,
            None,
            false,
        )
        .unwrap();
    assert_eq!(
        runtime.stop(ShutdownDeadline::from_millis(20)),
        Err(NexusError::ShutdownTimeout)
    );
    drop(held_probe);
    std::thread::sleep(Duration::from_millis(5));
    runtime.stop(ShutdownDeadline::from_millis(1_000)).unwrap();
}

#[test]
fn catalog_cache_truncates_oversized_entry_preserves_lru_reads_and_does_not_poison_token_on_busy() {
    let mut builder = NexusBuilder::new(ApplicationId::new("catalog-reg-app").unwrap());
    let p1 = ProfileId::new("default").unwrap();
    builder
        .register_profile(p1.clone(), DisplayLabel::new("Default").unwrap())
        .unwrap();

    let mut regs = Vec::new();
    for i in 1..=3u8 {
        let r = builder
            .register_local_setting(
                &p1,
                LocalSettingSpec {
                    label: DisplayLabel::new(format!("Set {i}")).unwrap(),
                    slot_label: None,
                    binding: test_binding(80 + i, &format!("https://cat{i}.example.com/v1")),
                    access_policy: SlotAccessPolicy::private(),
                    initial_models: vec![ModelSpec {
                        provider_model_id: ProviderModelId::new(format!("m-{i}")).unwrap(),
                        label: DisplayLabel::new(format!("M {i}")).unwrap(),
                        operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                        enabled: true,
                    }],
                },
            )
            .unwrap();
        regs.push(r);
    }

    let runtime = builder.start_local().unwrap().runtime;
    runtime
        .local_admin(regs[0].slot_id)
        .unwrap()
        .set_local(0, SecretInput::from_bytes(b"kf_synth_cat_reg_key").unwrap())
        .unwrap();
    runtime
        .confirm_selection(
            0,
            SelectionSpec {
                profile_id: p1.clone(),
                setting_id: regs[0].setting_id,
                model_entry_id: Some(regs[0].model_entry_ids[0]),
                operation: OperationKind::OpenAiResponses,
            },
        )
        .unwrap();

    // 1. Single entry exceeding max_cache_bytes is truncated in-place, marked PartialTruncated,
    //    and stays consistent with catalog_snapshot & catalog_cached_bytes (even with spoofed 0 bytes).
    runtime.set_catalog_cache_limit_for_test(90).unwrap();
    let mut t_cap = runtime
        .begin_catalog_refresh(
            &p1,
            regs[0].setting_id,
            CatalogQueryScope::public_reference(None),
        )
        .unwrap();
    let mut item1 = catalog_item("fit-model-001");
    item1.estimated_bytes = 0; // spoofed 0 must still account for minimum_bytes!
    let mut item2 = catalog_item("overflow-model-002");
    item2.estimated_bytes = 0;
    let snap_cap = runtime
        .commit_catalog_refresh_page(
            &mut t_cap,
            CatalogPageDraft {
                page_index: 0,
                items: vec![item1, item2],
                decoded_bytes: 128,
                next_page_token: None,
                truncated: false,
            },
            false,
        )
        .unwrap();
    assert_eq!(snap_cap.completeness, CatalogCompleteness::PartialTruncated);
    assert_eq!(snap_cap.items.len(), 1);
    assert!(snap_cap.cached_bytes > 0 && snap_cap.cached_bytes <= 90);
    assert_eq!(
        runtime.catalog_cached_bytes().unwrap(),
        snap_cap.cached_bytes
    );
    let stored = runtime
        .catalog_snapshot(&p1, regs[0].setting_id)
        .unwrap()
        .unwrap();
    assert_eq!(stored.completeness, CatalogCompleteness::PartialTruncated);
    assert_eq!(stored.items.len(), 1);

    // 2. True LRU: reading s1 refreshes its LRU recency so publishing s3 evicts untouched s2!
    runtime.set_catalog_cache_limit_for_test(140).unwrap();
    for reg in &regs[0..2] {
        let mut t = runtime
            .begin_catalog_refresh(
                &p1,
                reg.setting_id,
                CatalogQueryScope::public_reference(None),
            )
            .unwrap();
        runtime
            .commit_catalog_refresh_page(
                &mut t,
                CatalogPageDraft {
                    page_index: 0,
                    items: vec![catalog_item("lru-item-01")],
                    decoded_bytes: 64,
                    next_page_token: None,
                    truncated: false,
                },
                true,
            )
            .unwrap();
    }
    // Touch regs[0] via catalog_snapshot so regs[1] becomes the least-recently-used entry.
    assert!(
        runtime
            .catalog_snapshot(&p1, regs[0].setting_id)
            .unwrap()
            .is_some()
    );
    let mut t3 = runtime
        .begin_catalog_refresh(
            &p1,
            regs[2].setting_id,
            CatalogQueryScope::public_reference(None),
        )
        .unwrap();
    runtime
        .commit_catalog_refresh_page(
            &mut t3,
            CatalogPageDraft {
                page_index: 0,
                items: vec![catalog_item("lru-item-03")],
                decoded_bytes: 64,
                next_page_token: None,
                truncated: false,
            },
            true,
        )
        .unwrap();
    assert!(runtime.catalog_cached_bytes().unwrap() <= 140);
    assert!(
        runtime
            .catalog_snapshot(&p1, regs[0].setting_id)
            .unwrap()
            .is_some()
    );
    assert!(
        runtime
            .catalog_snapshot(&p1, regs[1].setting_id)
            .unwrap()
            .is_none()
    );
    assert!(
        runtime
            .catalog_snapshot(&p1, regs[2].setting_id)
            .unwrap()
            .is_some()
    );

    // 3. Transiently busy attempt pool MUST NOT poison seen_tokens for next_page_token.
    runtime
        .set_catalog_cache_limit_for_test(1024 * 1024)
        .unwrap();
    let mut t_auth = runtime
        .begin_catalog_refresh(
            &p1,
            regs[0].setting_id,
            CatalogQueryScope::authenticated(None),
        )
        .unwrap();
    let p0 = runtime.prepare_catalog_page_attempt(&t_auth, None).unwrap();
    p0.finish();
    let tok1 = UpstreamPageToken::new("cursor_after_busy").unwrap();
    runtime
        .commit_catalog_refresh_page(
            &mut t_auth,
            CatalogPageDraft {
                page_index: 0,
                items: vec![catalog_item("page-0-model")],
                decoded_bytes: 64,
                next_page_token: Some(tok1.clone()),
                truncated: false,
            },
            false,
        )
        .unwrap();

    // Exhaust the 32-slot local attempt pool so prepare_catalog_page_attempt fails with Busy.
    let mut held_attempts = Vec::new();
    for _ in 0..32 {
        held_attempts.push(runtime.prepare_selected_dispatch(&p1).unwrap());
    }
    assert_eq!(
        runtime
            .prepare_catalog_page_attempt(&t_auth, Some(&tok1))
            .err(),
        Some(NexusError::CapacityExhausted)
    );
    // Release attempts and retry with the exact same tok1: MUST succeed, not return Conflict!
    drop(held_attempts);
    let p1_attempt = runtime
        .prepare_catalog_page_attempt(&t_auth, Some(&tok1))
        .unwrap();
    p1_attempt.finish();
    t_auth.cancel();

    runtime.stop(ShutdownDeadline::from_millis(1_000)).unwrap();
}
