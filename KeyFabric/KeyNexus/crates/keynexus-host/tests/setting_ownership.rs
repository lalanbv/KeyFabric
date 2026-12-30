#![forbid(unsafe_code)]

#[path = "support/egress.rs"]
mod egress;

use std::collections::BTreeSet;
use std::sync::Arc;

use keynexus_core::{AuthBuffer, ManualClock, SecretInput};
use keynexus_host::{
    BindingDisclosureSpec, ControlRuntime, ControlStartConfig, LocalNexusRuntime, LocalSettingSpec,
    ModelSpec, NexusBuilder, SelectionSpec, VerifiedConnection,
};
use keynexus_types::EgressNetworkPolicy;
use keynexus_types::limits::{MAX_API_KEY_LEN, MAX_COPY_MODELS, MAX_DRAFTS_PER_GRANT};
use keynexus_types::{
    AcquireMode, AllowedOperations, ApplicationId, AuthMode, AuthScheme, BindingId,
    CanonicalDestination, CatalogEvidence, CertFingerprint, CredentialRelation, DisplayLabel,
    EndpointId, GrantCapabilities, GrantId, NexusError, OfferId, OperationKind, OperationOutcome,
    OperationQueryResult, OwnerId, OwnerRelation, PairingOffer, ProfileId, ProviderBinding,
    ProviderId, ProviderModelId, SettingChange, SettingId, SettingObjectAcl, SettingOwner,
    ShutdownDeadline, SlotAccessPolicy, SlotId, SlotVisibility, TargetAddress, TlsBoundary,
    VerifiedPeerIdentity,
};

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

fn full_settings_caps() -> GrantCapabilities {
    GrantCapabilities {
        inspect: true,
        write: true,
        renew: true,
        get_key: false,
        preview_config: true,
        edit_own_settings: true,
    }
}

fn test_binding(seed: u8, ops: AllowedOperations) -> ProviderBinding {
    ProviderBinding {
        binding_id: BindingId::from_bytes([seed; 16]),
        provider_id: ProviderId::new("openai").unwrap(),
        endpoint_id: EndpointId::new("primary").unwrap(),
        destination: CanonicalDestination::parse_https("https://api.example.test/v1").unwrap(),
        auth_mode: AuthMode::ApiKey,
        allowed_operations: ops,
    }
}

fn test_disclosure() -> BindingDisclosureSpec {
    BindingDisclosureSpec {
        audience: "api.example.test".to_string(),
        dialect: ProviderId::new("openai").unwrap(),
        api_version: None,
        auth_scheme: AuthScheme::Bearer,
        scope: Some("responses".to_string()),
        tls_boundary: TlsBoundary::Direct,
    }
}

fn start_runtime_with_control(
    clock_ms: u64,
) -> (
    LocalNexusRuntime,
    ControlRuntime,
    Arc<ManualClock>,
    ProfileId,
    SettingId,
    SlotId,
    ProviderBinding,
) {
    let mut builder = NexusBuilder::new(ApplicationId::new("com.example.kf15").unwrap());
    let profile_id = builder
        .register_profile(
            ProfileId::new("work").unwrap(),
            DisplayLabel::new("Work").unwrap(),
        )
        .unwrap();
    let binding = test_binding(
        0x11,
        AllowedOperations::from_slice(&[
            OperationKind::OpenAiResponses,
            OperationKind::OpenAiChatCompletions,
        ]),
    );
    let reg = builder
        .register_local_setting(
            &profile_id,
            LocalSettingSpec {
                label: DisplayLabel::new("Host Base").unwrap(),
                slot_label: None,
                binding: binding.clone(),
                access_policy: full_settings_policy(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("gpt-5-mini").unwrap(),
                    label: DisplayLabel::new("Fast").unwrap(),
                    operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                    enabled: true,
                }],
            },
        )
        .unwrap();
    let runtime = builder.start_local().unwrap().runtime;
    let (control, clock) = start_settings_control(&runtime, clock_ms);
    (
        runtime,
        control,
        clock,
        profile_id,
        reg.setting_id,
        reg.slot_id,
        binding,
    )
}

/// <summary>在已登记的配置上启动可控时钟，供单槽与多槽授权复跑使用。</summary>
fn start_settings_control(
    runtime: &LocalNexusRuntime,
    clock_ms: u64,
) -> (ControlRuntime, Arc<ManualClock>) {
    let clock = ManualClock::new(clock_ms);
    let control = runtime
        .start_control(ControlStartConfig {
            clock: Arc::clone(&clock) as Arc<dyn keynexus_core::MonotonicClock>,
            server_ca_der: vec![0x30, 0x82, 0x01, 0x0a],
            server_leaf_sha256: CertFingerprint::from_bytes([0xaa; 32]),
            registry_label: None,
        })
        .unwrap();
    control
        .mark_listener_ready(control.control_runtime_id())
        .unwrap();
    (control, clock)
}

fn pair_and_bind(
    control: &ControlRuntime,
    profile_id: &ProfileId,
    slot_id: SlotId,
    seed: u8,
    owner_id: Option<OwnerId>,
    caps: GrantCapabilities,
    ttl_ms: u64,
) -> (u64, TargetAddress, GrantId) {
    let rt = control.control_runtime_id();
    let offer = PairingOffer {
        offer_id: OfferId::from_bytes([seed; 16]),
        instance_id: rt.instance_id,
        epoch: rt.epoch,
        client_ca_der: vec![0x30, 0x82, 0x01, 0x0b],
        client_leaf_sha256: CertFingerprint::from_bytes([seed; 32]),
    };
    let disclosure = caps.requires_binding_confirmation().then(test_disclosure);
    let pending = control
        .import_pairing_offer(profile_id, slot_id, offer.clone(), caps, ttl_ms, disclosure)
        .unwrap();
    let (_rev, material) = control
        .approve_grant_with_owner(&pending, owner_id)
        .unwrap();
    let grant_id = material.approval.grant_id;
    let target = TargetAddress {
        instance_id: rt.instance_id,
        epoch: rt.epoch,
        profile_id: profile_id.clone(),
        slot_id,
    };
    let peer = VerifiedPeerIdentity {
        instance_id: rt.instance_id,
        epoch: rt.epoch,
        client_leaf_sha256: offer.client_leaf_sha256,
    };
    let conn_id = control.accept_connection().unwrap();
    control
        .bind_target(conn_id, Some(peer), target.clone(), grant_id)
        .unwrap();
    (conn_id, target, grant_id)
}

#[test]
fn setting_ownership_acls_copy_without_secrets_and_owner_only_edits() {
    let (runtime, control, _clock, profile_id, host_setting_id, slot_id, _binding) =
        start_runtime_with_control(1_000);
    let ctrl_id = control.control_runtime_id();

    let owner_a = OwnerId::from_bytes([0xa1; 16]);
    let owner_b = OwnerId::from_bytes([0xb2; 16]);

    let (conn_a, target_a, grant_a) = pair_and_bind(
        &control,
        &profile_id,
        slot_id,
        0x21,
        Some(owner_a),
        full_settings_caps(),
        600_000,
    );
    let (conn_b, target_b, grant_b) = pair_and_bind(
        &control,
        &profile_id,
        slot_id,
        0x22,
        Some(owner_b),
        full_settings_caps(),
        600_000,
    );

    // Current slot rev is 2 (two grants approved).
    let slot_rev = runtime
        .local_admin(slot_id)
        .unwrap()
        .snapshot()
        .unwrap()
        .rev;
    assert_eq!(slot_rev, 2);

    // Owner A creates an independent draft setting and adds a model to it.
    let res_create = control
        .create_setting(
            conn_a,
            &target_a,
            grant_a,
            1,
            slot_rev,
            DisplayLabel::new("Scout A Draft").unwrap(),
            None,
        )
        .unwrap();
    let setting_a = match res_create {
        OperationQueryResult::Complete {
            seq: 1,
            outcome:
                OperationOutcome::CreateSetting {
                    setting_id,
                    setting_rev: 0,
                },
        } => setting_id,
        other => panic!("unexpected CreateSetting result: {other:?}"),
    };

    let res_add = control
        .update_own_setting(
            conn_a,
            &target_a,
            grant_a,
            2,
            slot_rev,
            setting_a,
            0,
            SettingChange::AddModel {
                provider_model_id: ProviderModelId::new("gpt-5-pro").unwrap(),
                label: DisplayLabel::new("Pro").unwrap(),
                operations: AllowedOperations::single(OperationKind::OpenAiResponses),
            },
            None,
        )
        .unwrap();
    let model_a = match res_add {
        OperationQueryResult::Complete {
            seq: 2,
            outcome:
                OperationOutcome::UpdateOwnSetting {
                    setting_id,
                    setting_rev: 1,
                    added_model_entry_id: Some(mid),
                },
        } if setting_id == setting_a => mid,
        other => panic!("unexpected AddModel result: {other:?}"),
    };

    // Host marks A's model with AuthenticatedCatalog evidence to prove CopySetting strips it.
    runtime
        .set_model_catalog_evidence(
            &profile_id,
            setting_a,
            model_a,
            CatalogEvidence::AuthenticatedCatalog,
        )
        .unwrap();

    // Setting writes must NOT advance slot `rev` or touch host_setting_id.
    assert_eq!(
        runtime
            .local_admin(slot_id)
            .unwrap()
            .snapshot()
            .unwrap()
            .rev,
        slot_rev
    );

    // Owner B cannot see, preview, copy, or edit A's setting or the host's setting without ACL.
    let list_b_empty = control
        .list_settings(conn_b, &target_b, grant_b, None, 16)
        .unwrap();
    assert!(list_b_empty.items.is_empty());
    assert_eq!(
        control.preview_config(conn_b, &target_b, grant_b, setting_a),
        Err(NexusError::Forbidden)
    );
    assert_eq!(
        control.preview_config(conn_b, &target_b, grant_b, host_setting_id),
        Err(NexusError::Forbidden)
    );
    assert_eq!(
        control.copy_setting(
            conn_b,
            &target_b,
            grant_b,
            1,
            slot_rev,
            setting_a,
            1,
            DisplayLabel::new("Steal").unwrap(),
            None,
        ),
        Err(NexusError::Forbidden)
    );
    assert_eq!(
        control.update_own_setting(
            conn_b,
            &target_b,
            grant_b,
            1,
            slot_rev,
            setting_a,
            1,
            SettingChange::Rename {
                label: DisplayLabel::new("Hijack").unwrap(),
            },
            None,
        ),
        Err(NexusError::Forbidden)
    );

    // Host grants B `view` only on A's setting.
    runtime
        .set_setting_object_acl(
            &profile_id,
            ctrl_id,
            grant_b,
            setting_a,
            SettingObjectAcl {
                can_view: true,
                can_copy: false,
            },
        )
        .unwrap();

    let preview_b = control
        .preview_config(conn_b, &target_b, grant_b, setting_a)
        .unwrap();
    assert_eq!(preview_b.setting_id, setting_a);
    assert_eq!(preview_b.owner_relation, OwnerRelation::Shared);
    assert_eq!(preview_b.credential_relation, CredentialRelation::None);
    assert_eq!(preview_b.binding_id, None);
    assert_eq!(preview_b.provider_id, None);
    assert_eq!(preview_b.endpoint_id, None);

    let models_b = control
        .list_setting_models(conn_b, &target_b, grant_b, setting_a, None, 16)
        .unwrap();
    assert_eq!(models_b.items.len(), 1);
    assert_eq!(
        models_b.items[0].catalog_evidence,
        CatalogEvidence::AuthenticatedCatalog
    );

    // Still cannot copy or edit with view-only ACL.
    assert_eq!(
        control.copy_setting(
            conn_b,
            &target_b,
            grant_b,
            1,
            slot_rev,
            setting_a,
            1,
            DisplayLabel::new("B Copy").unwrap(),
            None,
        ),
        Err(NexusError::Forbidden)
    );

    // Host grants B `view + copy` on A's setting.
    runtime
        .set_setting_object_acl(
            &profile_id,
            ctrl_id,
            grant_b,
            setting_a,
            SettingObjectAcl {
                can_view: true,
                can_copy: true,
            },
        )
        .unwrap();

    let res_copy = control
        .copy_setting(
            conn_b,
            &target_b,
            grant_b,
            1,
            slot_rev,
            setting_a,
            1,
            DisplayLabel::new("B Independent Copy").unwrap(),
            None,
        )
        .unwrap();
    let setting_b = match res_copy {
        OperationQueryResult::Complete {
            seq: 1,
            outcome:
                OperationOutcome::CopySetting {
                    setting_id,
                    setting_rev: 0,
                },
        } => setting_id,
        other => panic!("unexpected CopySetting result: {other:?}"),
    };
    assert_ne!(setting_b, setting_a);

    // Verify B's copy has zero key/slot/binding/use/ACL and stripped catalog evidence.
    let snap_b = runtime.setting_snapshot(&profile_id, setting_b).unwrap();
    assert_eq!(snap_b.owner, SettingOwner::Controller(owner_b));
    assert_eq!(snap_b.slot_id, None);
    assert_eq!(snap_b.binding, None);
    assert_eq!(snap_b.use_authority, None);
    assert_eq!(snap_b.models.len(), 1);
    assert_ne!(snap_b.models[0].model_entry_id, model_a);
    assert_eq!(snap_b.models[0].provider_model_id.as_str(), "gpt-5-pro");
    assert_eq!(
        snap_b.models[0].catalog_evidence,
        CatalogEvidence::Unverified
    );

    // B can edit its own copy (rename, renameModel, setModelEnabled, removeModel) while A's stays intact.
    let copied_model_id = snap_b.models[0].model_entry_id;
    let r2 = control
        .update_own_setting(
            conn_b,
            &target_b,
            grant_b,
            2,
            slot_rev,
            setting_b,
            0,
            SettingChange::RenameModel {
                model_entry_id: copied_model_id,
                label: DisplayLabel::new("B Fast").unwrap(),
            },
            None,
        )
        .unwrap();
    assert_eq!(
        r2,
        OperationQueryResult::Complete {
            seq: 2,
            outcome: OperationOutcome::UpdateOwnSetting {
                setting_id: setting_b,
                setting_rev: 1,
                added_model_entry_id: None,
            },
        }
    );
    let r3 = control
        .update_own_setting(
            conn_b,
            &target_b,
            grant_b,
            3,
            slot_rev,
            setting_b,
            1,
            SettingChange::SetModelEnabled {
                model_entry_id: copied_model_id,
                enabled: false,
            },
            None,
        )
        .unwrap();
    assert_eq!(
        r3,
        OperationQueryResult::Complete {
            seq: 3,
            outcome: OperationOutcome::UpdateOwnSetting {
                setting_id: setting_b,
                setting_rev: 2,
                added_model_entry_id: None,
            },
        }
    );
    let r4 = control
        .update_own_setting(
            conn_b,
            &target_b,
            grant_b,
            4,
            slot_rev,
            setting_b,
            2,
            SettingChange::RemoveModel {
                model_entry_id: copied_model_id,
            },
            None,
        )
        .unwrap();
    assert_eq!(
        r4,
        OperationQueryResult::Complete {
            seq: 4,
            outcome: OperationOutcome::UpdateOwnSetting {
                setting_id: setting_b,
                setting_rev: 3,
                added_model_entry_id: None,
            },
        }
    );

    // A's original setting was completely unaffected by B's edits.
    let snap_a = runtime.setting_snapshot(&profile_id, setting_a).unwrap();
    assert_eq!(snap_a.setting_rev, 1);
    assert_eq!(snap_a.models.len(), 1);
    assert!(snap_a.models[0].enabled);

    // Revoking B's ACL on A immediately blocks preview AND historical CopySetting GetOperation(1)!
    runtime
        .set_setting_object_acl(
            &profile_id,
            ctrl_id,
            grant_b,
            setting_a,
            SettingObjectAcl::default(),
        )
        .unwrap();
    assert_eq!(
        control.preview_config(conn_b, &target_b, grant_b, setting_a),
        Err(NexusError::Forbidden)
    );
    assert_eq!(
        control.get_operation(conn_b, &target_b, grant_b, 1),
        Err(NexusError::Forbidden)
    );
    // B can still query its own UpdateOwnSetting receipts (seqs 2..=4) on B's own setting!
    assert_eq!(control.get_operation(conn_b, &target_b, grant_b, 2), Ok(r2));
}

#[test]
fn mixed_credential_and_setting_writes_share_seq_pool_pause_and_quotas() {
    let (runtime, control, clock, profile_id, host_setting_id, slot_id, _binding) =
        start_runtime_with_control(1_000);
    let ctrl_id = control.control_runtime_id();
    let owner_a = OwnerId::from_bytes([0xc1; 16]);
    let (conn_a, target_a, grant_a) = pair_and_bind(
        &control,
        &profile_id,
        slot_id,
        0x31,
        Some(owner_a),
        full_settings_caps(),
        600_000,
    );

    let admin = runtime.local_admin(slot_id).unwrap();
    let slot_rev = admin.snapshot().unwrap().rev;
    assert!(!admin.snapshot().unwrap().external_writes_allowed);

    // While temporary credential write gate is CLOSED (`external_writes_allowed == false`):
    // 1. Acquire is rejected with Unavailable without consuming seq 1.
    assert_eq!(
        control.acquire(
            conn_a,
            &target_a,
            grant_a,
            1,
            slot_rev,
            AcquireMode::Unleased,
            30_000,
            SecretInput::from_bytes(b"synthetic-paused-key").unwrap(),
            None,
        ),
        Err(NexusError::Unavailable)
    );
    assert_eq!(
        control.get_operation(conn_a, &target_a, grant_a, 1),
        Ok(OperationQueryResult::NotSeen { seq: 1 })
    );

    // 2. CreateSetting STILL SUCCEEDS while credential writes are paused!
    let c1 = control
        .create_setting(
            conn_a,
            &target_a,
            grant_a,
            1,
            slot_rev,
            DisplayLabel::new("Mixed-1").unwrap(),
            None,
        )
        .unwrap();
    let s1 = match c1 {
        OperationQueryResult::Complete {
            seq: 1,
            outcome:
                OperationOutcome::CreateSetting {
                    setting_id,
                    setting_rev: 0,
                },
        } => setting_id,
        other => panic!("expected CreateSetting, got {other:?}"),
    };

    // Enable temporary external credential writes and interleave Acquire at seq 2.
    let slot_rev = admin.allow_external(slot_rev).unwrap();
    let a2 = control
        .acquire(
            conn_a,
            &target_a,
            grant_a,
            2,
            slot_rev,
            AcquireMode::Unleased,
            60_000,
            SecretInput::from_bytes(b"synthetic-mixed-lease-1").unwrap(),
            None,
        )
        .unwrap();
    let (slot_rev, _lease_id) = match a2 {
        OperationQueryResult::Complete {
            seq: 2,
            outcome: OperationOutcome::Acquire { rev, lease_id },
        } => (rev, lease_id),
        other => panic!("expected Acquire, got {other:?}"),
    };

    // UpdateOwnSetting at seq 3 (rename -> setting_rev = 1).
    let u3 = control
        .update_own_setting(
            conn_a,
            &target_a,
            grant_a,
            3,
            slot_rev,
            s1,
            0,
            SettingChange::Rename {
                label: DisplayLabel::new("Mixed-1-Renamed").unwrap(),
            },
            None,
        )
        .unwrap();
    assert_eq!(
        u3,
        OperationQueryResult::Complete {
            seq: 3,
            outcome: OperationOutcome::UpdateOwnSetting {
                setting_id: s1,
                setting_rev: 1,
                added_model_entry_id: None,
            },
        }
    );

    // Stale ifSettingRev at seq 4 -> accepted CAS Conflict consuming seq 4.
    let u4 = control
        .update_own_setting(
            conn_a,
            &target_a,
            grant_a,
            4,
            slot_rev,
            s1,
            0, // stale
            SettingChange::Rename {
                label: DisplayLabel::new("Stale").unwrap(),
            },
            None,
        )
        .unwrap();
    assert_eq!(
        u4,
        OperationQueryResult::Complete {
            seq: 4,
            outcome: OperationOutcome::Conflict,
        }
    );

    // Exact idempotent replay of seq 1 returns original CreateSetting receipt (setting_rev == 0)
    // even though setting is now at setting_rev == 1 and slot_rev moved!
    assert_eq!(
        control.create_setting(
            conn_a,
            &target_a,
            grant_a,
            1,
            slot_rev - 2, // original ifRev when seq 1 was created
            DisplayLabel::new("Mixed-1").unwrap(),
            None,
        ),
        Ok(c1)
    );
    // Modified label or cross-method reuse on seq 1 -> SeqReuse.
    assert_eq!(
        control.create_setting(
            conn_a,
            &target_a,
            grant_a,
            1,
            slot_rev - 2,
            DisplayLabel::new("Different").unwrap(),
            None,
        ),
        Err(NexusError::SeqReuse)
    );
    assert_eq!(
        control.acquire(
            conn_a,
            &target_a,
            grant_a,
            1,
            slot_rev,
            AcquireMode::Unleased,
            30_000,
            SecretInput::from_bytes(b"synthetic-cross-method").unwrap(),
            None,
        ),
        Err(NexusError::SeqReuse)
    );

    // Use a fresh grant for clean draft-quota & copy-budget verification.
    let owner_q = OwnerId::from_bytes([0xc2; 16]);
    let (conn_q, target_q, grant_q) = pair_and_bind(
        &control,
        &profile_id,
        slot_id,
        0x32,
        Some(owner_q),
        full_settings_caps(),
        600_000,
    );
    let slot_rev = admin.snapshot().unwrap().rev;
    for i in 1..=MAX_DRAFTS_PER_GRANT {
        let label = DisplayLabel::new(format!("Draft-{i}")).unwrap();
        let res = control
            .create_setting(conn_q, &target_q, grant_q, i as u64, slot_rev, label, None)
            .unwrap();
        assert!(matches!(
            res,
            OperationQueryResult::Complete {
                outcome: OperationOutcome::CreateSetting { .. },
                ..
            }
        ));
    }
    // Advance clock past 60s receipt retention so receipt pool is free, verifying draft hard quota triggers LimitExceeded (not Busy).
    clock.advance(65_000);
    let next_seq = (MAX_DRAFTS_PER_GRANT + 1) as u64;
    assert_eq!(
        control.create_setting(
            conn_q,
            &target_q,
            grant_q,
            next_seq,
            slot_rev,
            DisplayLabel::new("Draft-Overflow").unwrap(),
            None,
        ),
        Err(NexusError::LimitExceeded)
    );
    assert_eq!(
        control.get_operation(conn_q, &target_q, grant_q, next_seq),
        Ok(OperationQueryResult::NotSeen { seq: next_seq })
    );

    // Copy budget test: add MAX_COPY_MODELS + 1 models to host_setting_id, grant view+copy to a fresh grant, verify LimitExceeded leaves no half-draft.
    let mut host_rev = runtime
        .setting_snapshot(&profile_id, host_setting_id)
        .unwrap()
        .setting_rev;
    for i in 0..MAX_COPY_MODELS {
        let (_mid, rev) = runtime
            .add_model(
                &profile_id,
                host_setting_id,
                host_rev,
                ModelSpec {
                    provider_model_id: ProviderModelId::new(format!("model-extra-{i}")).unwrap(),
                    label: DisplayLabel::new(format!("M{i}")).unwrap(),
                    operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                    enabled: true,
                },
            )
            .unwrap();
        host_rev = rev;
    }
    // host_setting_id now has 1 + 128 = 129 models (> MAX_COPY_MODELS).
    let owner_c = OwnerId::from_bytes([0xc3; 16]);
    let (conn_c, target_c, grant_c) = pair_and_bind(
        &control,
        &profile_id,
        slot_id,
        0x33,
        Some(owner_c),
        full_settings_caps(),
        600_000,
    );
    runtime
        .set_setting_object_acl(
            &profile_id,
            ctrl_id,
            grant_c,
            host_setting_id,
            SettingObjectAcl {
                can_view: true,
                can_copy: true,
            },
        )
        .unwrap();
    let slot_rev = admin.snapshot().unwrap().rev;
    let before_count = runtime.list_settings(&profile_id).unwrap().len();
    assert_eq!(
        control.copy_setting(
            conn_c,
            &target_c,
            grant_c,
            1,
            slot_rev,
            host_setting_id,
            host_rev,
            DisplayLabel::new("TooManyModels").unwrap(),
            None,
        ),
        Err(NexusError::LimitExceeded)
    );
    assert_eq!(
        runtime.list_settings(&profile_id).unwrap().len(),
        before_count
    );
    assert_eq!(
        control.get_operation(conn_c, &target_c, grant_c, 1),
        Ok(OperationQueryResult::NotSeen { seq: 1 })
    );
}

#[test]
fn pagination_cursors_enforce_scope_visibility_isolation_ttl_chain_cap_and_12kib_budget() {
    let (runtime, control, clock, profile_id, _host_setting_id, slot_id, _binding) =
        start_runtime_with_control(10_000);
    let admin = runtime.local_admin(slot_id).unwrap();

    let owner_a = OwnerId::from_bytes([0xd1; 16]);
    let owner_b = OwnerId::from_bytes([0xd2; 16]);
    let (conn_a, target_a, grant_a) = pair_and_bind(
        &control,
        &profile_id,
        slot_id,
        0x41,
        Some(owner_a),
        full_settings_caps(),
        100_000,
    );
    let (conn_b, target_b, grant_b) = pair_and_bind(
        &control,
        &profile_id,
        slot_id,
        0x42,
        Some(owner_b),
        full_settings_caps(),
        100_000,
    );
    let slot_rev = admin.snapshot().unwrap().rev;

    // Owner A creates 3 settings; Owner B creates 1 invisible setting.
    let mut created_a = Vec::new();
    for i in 1..=3u64 {
        let res = control
            .create_setting(
                conn_a,
                &target_a,
                grant_a,
                i,
                slot_rev,
                DisplayLabel::new(format!("A-{i}")).unwrap(),
                None,
            )
            .unwrap();
        let OperationQueryResult::Complete {
            outcome: OperationOutcome::CreateSetting { setting_id, .. },
            ..
        } = res
        else {
            panic!("expected CreateSetting");
        };
        created_a.push(setting_id);
    }
    let res_b = control
        .create_setting(
            conn_b,
            &target_b,
            grant_b,
            1,
            slot_rev,
            DisplayLabel::new("B-Invisible").unwrap(),
            None,
        )
        .unwrap();
    let OperationQueryResult::Complete {
        outcome:
            OperationOutcome::CreateSetting {
                setting_id: setting_b,
                ..
            },
        ..
    } = res_b
    else {
        panic!("expected CreateSetting for B");
    };

    // Page through A's 3 settings with limit=1 and verify strict ascending 16-byte ID order.
    let page1 = control
        .list_settings(conn_a, &target_a, grant_a, None, 1)
        .unwrap();
    assert_eq!(page1.items.len(), 1);
    let cursor1 = page1.next_cursor.clone().unwrap();

    // Owner B edits its invisible setting -> MUST NOT invalidate A's cursor!
    let _ = control
        .update_own_setting(
            conn_b,
            &target_b,
            grant_b,
            2,
            slot_rev,
            setting_b,
            0,
            SettingChange::Rename {
                label: DisplayLabel::new("B-Still-Invisible").unwrap(),
            },
            None,
        )
        .unwrap();

    // Wrong grant using A's cursor gets Forbidden (NOT CursorStale).
    assert_eq!(
        control.list_settings(conn_b, &target_b, grant_b, Some(&cursor1), 1),
        Err(NexusError::Forbidden)
    );
    // Wrong method (ListSettingModels with ListSettings cursor) gets Forbidden.
    assert_eq!(
        control.list_setting_models(conn_a, &target_a, grant_a, created_a[0], Some(&cursor1), 1),
        Err(NexusError::Forbidden)
    );

    // Advance 20s (< 30s cursor TTL): A's continuation still works and returns a DIFFERENT cursor token!
    clock.advance(20_000);
    let page2 = control
        .list_settings(conn_a, &target_a, grant_a, Some(&cursor1), 1)
        .unwrap();
    assert_eq!(page2.items.len(), 1);
    assert!(page2.items[0].setting_id.as_bytes() > page1.items[0].setting_id.as_bytes());
    let cursor2 = page2.next_cursor.clone().unwrap();
    assert_ne!(cursor2, cursor1);

    // Advance another 10s (total 30s from first page): continuation did NOT extend initial deadline -> CursorStale!
    clock.advance(10_000);
    assert_eq!(
        control.list_settings(conn_a, &target_a, grant_a, Some(&cursor2), 1),
        Err(NexusError::CursorStale)
    );
    assert_eq!(
        control.resource_watermarks().unwrap().active_cursor_chains,
        0
    );
    assert_eq!(
        control.list_settings(conn_a, &target_a, grant_a, Some(&cursor2), 1),
        Err(NexusError::Forbidden)
    );

    // Max 2 active cursor chains per grant: opening a 3rd chain rejects the new chain with Busy
    // while keeping active chains #1 and #2 intact (`04-protocol.md` §7, `runtime-budgets.md`).
    let c_chain1 = control
        .list_settings(conn_a, &target_a, grant_a, None, 1)
        .unwrap()
        .next_cursor
        .unwrap();
    let c_chain2 = control
        .list_settings(conn_a, &target_a, grant_a, None, 1)
        .unwrap()
        .next_cursor
        .unwrap();
    assert_eq!(
        control.list_settings(conn_a, &target_a, grant_a, None, 1),
        Err(NexusError::Busy)
    );
    // Continuing chains #1 and #2 succeeds and completing them frees both chain slots.
    assert!(
        control
            .list_settings(conn_a, &target_a, grant_a, Some(&c_chain1), 16)
            .is_ok()
    );
    assert!(
        control
            .list_settings(conn_a, &target_a, grant_a, Some(&c_chain2), 16)
            .is_ok()
    );

    // Visible edit invalidates an open cursor with CursorStale.
    let c_before_edit = control
        .list_settings(conn_a, &target_a, grant_a, None, 1)
        .unwrap()
        .next_cursor
        .unwrap();
    let _ = control
        .update_own_setting(
            conn_a,
            &target_a,
            grant_a,
            4,
            slot_rev,
            created_a[0],
            0,
            SettingChange::Rename {
                label: DisplayLabel::new("A-1-Changed").unwrap(),
            },
            None,
        )
        .unwrap();
    assert_eq!(
        control.list_settings(conn_a, &target_a, grant_a, Some(&c_before_edit), 1),
        Err(NexusError::CursorStale)
    );
    assert_eq!(
        control.resource_watermarks().unwrap().active_cursor_chains,
        0
    );

    // 12 KiB wire JSON budget test: add 25 max-size models to created_a[0] via local host,
    // then request `ListSettingModels(limit=16)` and verify the page automatically splits < 16
    // items to stay within 12,288 bytes while covering all 25 models across pages!
    let mut s_rev = runtime
        .setting_snapshot(&profile_id, created_a[0])
        .unwrap()
        .setting_rev;
    let all_ops = AllowedOperations::from_slice(&[
        OperationKind::OpenAiResponses,
        OperationKind::OpenAiChatCompletions,
        OperationKind::AnthropicMessages,
        OperationKind::GeminiGenerateContent,
        OperationKind::GeminiEmbedContent,
    ]);
    for i in 0..25usize {
        // Use JSON-escaped quotes/backslashes so each model's compact UTF-8 JSON encoding
        // exceeds ~860 bytes, forcing a 16-item request to split below 16 items to stay <= 12,288 B!
        let model_id_str = format!("m-{i:02}-{}", "\"".repeat(250)); // 255 bytes -> 505 JSON bytes
        let label_str = format!("L-{i:02}-{}", "\\".repeat(58)); // 63 bytes -> 121 JSON bytes
        let (_mid, rev) = runtime
            .add_model(
                &profile_id,
                created_a[0],
                s_rev,
                ModelSpec {
                    provider_model_id: ProviderModelId::new(&model_id_str).unwrap(),
                    label: DisplayLabel::new(&label_str).unwrap(),
                    operations: all_ops,
                    enabled: true,
                },
            )
            .unwrap();
        s_rev = rev;
    }

    let mut collected = BTreeSet::new();
    let mut cur: Option<String> = None;
    let mut page_count = 0usize;
    let mut observed_budget_split = false;
    loop {
        let page = control
            .list_setting_models(conn_a, &target_a, grant_a, created_a[0], cur.as_deref(), 16)
            .unwrap();
        page_count += 1;
        if page.next_cursor.is_some() && page.items.len() < 16 {
            observed_budget_split = true;
        }
        assert!(!page.items.is_empty());
        for w in page.items.windows(2) {
            assert!(w[0].model_entry_id.as_bytes() < w[1].model_entry_id.as_bytes());
        }
        for item in &page.items {
            assert!(collected.insert(item.model_entry_id));
        }
        match page.next_cursor {
            Some(next) => {
                assert_ne!(cur.as_deref(), Some(next.as_str()));
                cur = Some(next);
            }
            None => break,
        }
    }
    assert_eq!(collected.len(), 25);
    assert!(page_count >= 2);
    assert!(
        observed_budget_split,
        "25 max-size models must split below limit=16 to satisfy 12 KiB page budget"
    );
    assert_eq!(
        control.resource_watermarks().unwrap().active_cursor_chains,
        0
    );
}

/// <summary>两种分页共用额度，未重试的失效链也不能占住新链。有效的另一条链仍能续页。</summary>
#[test]
fn stale_chains_release_shared_capacity_without_evicting_live_pages() {
    let (runtime, control, _, profile, _, slot, _) = start_runtime_with_control(1_000);
    let (conn, target, grant) = pair_and_bind(
        &control,
        &profile,
        slot,
        0x49,
        Some(OwnerId::from_bytes([0x49; 16])),
        full_settings_caps(),
        100_000,
    );
    let rev = runtime.local_admin(slot).unwrap().snapshot().unwrap().rev;
    let create = |seq| {
        let result = control
            .create_setting(
                conn,
                &target,
                grant,
                seq,
                rev,
                DisplayLabel::new(format!("page-{seq}")).unwrap(),
                None,
            )
            .unwrap();
        let OperationQueryResult::Complete {
            outcome: OperationOutcome::CreateSetting { setting_id, .. },
            ..
        } = result
        else {
            panic!("创建分页测试设置失败");
        };
        setting_id
    };
    let setting = create(1);
    create(2);
    let add_model = |version| {
        runtime
            .add_model(
                &profile,
                setting,
                version,
                ModelSpec {
                    provider_model_id: ProviderModelId::new(format!("model-{version}")).unwrap(),
                    label: DisplayLabel::new("Model").unwrap(),
                    operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                    enabled: true,
                },
            )
            .unwrap()
            .1
    };
    let version = add_model(add_model(0));
    let settings = || control.list_settings(conn, &target, grant, None, 1);
    let models = || control.list_setting_models(conn, &target, grant, setting, None, 1);
    let chains = || control.resource_watermarks().unwrap().active_cursor_chains;
    settings().unwrap().next_cursor.unwrap();
    let live = models().unwrap().next_cursor.unwrap();
    assert_eq!(settings(), Err(NexusError::Busy));

    // 仅设置目录发生变化，模型游标仍然有效。创建新链前须自行清理旧目录链。
    create(3);
    let fresh = settings().unwrap().next_cursor.unwrap();
    assert_eq!(chains(), 2);
    assert_eq!(models(), Err(NexusError::Busy));
    assert!(
        control
            .list_setting_models(conn, &target, grant, setting, Some(&live), 16)
            .unwrap()
            .next_cursor
            .is_none()
    );
    assert!(
        control
            .list_settings(conn, &target, grant, Some(&fresh), 16)
            .unwrap()
            .next_cursor
            .is_none()
    );
    assert_eq!(chains(), 0);

    // 模型更新后，一条链由续页发现失效，另一条由新建目录链时回收。
    let stale = models().unwrap().next_cursor.unwrap();
    models().unwrap().next_cursor.unwrap();
    add_model(version);
    assert_eq!(
        control.list_setting_models(conn, &target, grant, setting, Some(&stale), 1),
        Err(NexusError::CursorStale)
    );
    assert_eq!(chains(), 1);
    settings().unwrap().next_cursor.unwrap();
    assert_eq!(chains(), 1);
    control.stop(ShutdownDeadline::from_millis(500)).unwrap();
    assert_eq!(chains(), 0);
}

#[test]
fn explicit_use_authority_grant_dependency_revocation_and_deletion_isolation() {
    let (runtime, control, clock, profile_id, host_setting_id, slot_id, binding) =
        start_runtime_with_control(1_000);
    let ctrl_id = control.control_runtime_id();
    let admin = runtime.local_admin(slot_id).unwrap();

    // Set a local baseline credential on canonical slot_id.
    let _ = admin
        .set_local(
            0,
            SecretInput::from_bytes(b"synthetic-canonical-key").unwrap(),
        )
        .unwrap();

    // Pair Owner A and create a draft setting with one model.
    let owner_a = OwnerId::from_bytes([0xe1; 16]);
    let (conn_a, target_a, grant_a) = pair_and_bind(
        &control,
        &profile_id,
        slot_id,
        0x51,
        Some(owner_a),
        full_settings_caps(),
        20_000, // expires at t=21_000
    );
    let slot_rev = admin.snapshot().unwrap().rev;
    let OperationQueryResult::Complete {
        outcome:
            OperationOutcome::CreateSetting {
                setting_id: draft_id,
                ..
            },
        ..
    } = control
        .create_setting(
            conn_a,
            &target_a,
            grant_a,
            1,
            slot_rev,
            DisplayLabel::new("Shared Reuse").unwrap(),
            None,
        )
        .unwrap()
    else {
        panic!("expected CreateSetting");
    };
    let OperationQueryResult::Complete {
        outcome:
            OperationOutcome::UpdateOwnSetting {
                added_model_entry_id: Some(draft_model_id),
                ..
            },
        ..
    } = control
        .update_own_setting(
            conn_a,
            &target_a,
            grant_a,
            2,
            slot_rev,
            draft_id,
            0,
            SettingChange::AddModel {
                provider_model_id: ProviderModelId::new("gpt-5-shared").unwrap(),
                label: DisplayLabel::new("SharedModel").unwrap(),
                operations: AllowedOperations::single(OperationKind::OpenAiResponses),
            },
            None,
        )
        .unwrap()
    else {
        panic!("expected AddModel");
    };

    // Unbound draft CANNOT be selected (`Forbidden`).
    assert_eq!(
        runtime.confirm_selection(
            0,
            SelectionSpec {
                profile_id: profile_id.clone(),
                setting_id: draft_id,
                model_entry_id: Some(draft_model_id),
                operation: OperationKind::OpenAiResponses,
            },
        ),
        Err(NexusError::Forbidden)
    );

    // Mismatched bindingId rejected with WrongTarget.
    let bad_binding = test_binding(
        0x99,
        AllowedOperations::single(OperationKind::OpenAiResponses),
    );
    assert_eq!(
        runtime.approve_setting_binding_and_use(
            &profile_id,
            draft_id,
            bad_binding,
            slot_id,
            Some((ctrl_id, grant_a)),
        ),
        Err(NexusError::WrongTarget)
    );

    // Host approves draft binding + GrantDependent `use` referencing canonical slot_id & grant_a.
    let (_drev, use_auth_1) = runtime
        .approve_setting_binding_and_use(
            &profile_id,
            draft_id,
            binding.clone(),
            slot_id,
            Some((ctrl_id, grant_a)),
        )
        .unwrap();

    // PreviewConfig now reports `credentialRelation = target` and matching binding/provider/endpoint.
    let preview = control
        .preview_config(conn_a, &target_a, grant_a, draft_id)
        .unwrap();
    assert_eq!(preview.credential_relation, CredentialRelation::Target);
    assert_eq!(preview.binding_id, Some(binding.binding_id));

    // Select draft_id and verify admission succeeds EVEN THOUGH grant_a does not hold a lease
    // and EVEN AFTER turning off pair/preview/writeConfig/writeCredential switches!
    let sel = runtime
        .confirm_selection(
            0,
            SelectionSpec {
                profile_id: profile_id.clone(),
                setting_id: draft_id,
                model_entry_id: Some(draft_model_id),
                operation: OperationKind::OpenAiResponses,
            },
        )
        .unwrap();
    let restricted_policy = SlotAccessPolicy {
        visibility: SlotVisibility::Private,
        discover: false,
        pair: false,
        inspect: false,
        preview_config: false,
        get_key: false,
        write_credential: false,
        write_config: false,
    };
    let _ = admin
        .set_access_policy(admin.snapshot().unwrap().rev, restricted_policy)
        .unwrap();

    let attempt1 = runtime.prepare_selected_dispatch(&profile_id).unwrap();
    assert_eq!(attempt1.use_auth_id(), use_auth_1.use_auth_id());
    let conn1 = VerifiedConnection::verify_with_egress_policy(
        &attempt1,
        &crate::egress::synthetic_direct(&binding.destination, "api.example.test"),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();
    let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
    let admitted = runtime
        .admit_prepared_auth_into(&attempt1, &conn1, &mut auth)
        .unwrap();
    assert_eq!(admitted.setting_id, draft_id);
    assert_eq!(auth.as_bytes(), b"synthetic-canonical-key");
    auth.clear();
    attempt1.finish();

    // Prepare an attempt, then revoke & re-approve `use`: old prepared attempt MUST fail Conflict!
    let stale_attempt = runtime.prepare_selected_dispatch(&profile_id).unwrap();
    let stale_conn = VerifiedConnection::verify_with_egress_policy(
        &stale_attempt,
        &crate::egress::synthetic_direct(&binding.destination, "api.example.test"),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();
    runtime.revoke_setting_use(&profile_id, draft_id).unwrap();
    assert_eq!(
        runtime.admit_prepared_auth_into(&stale_attempt, &stale_conn, &mut auth),
        Err(NexusError::Forbidden)
    );
    let (_drev2, use_auth_2) = runtime
        .approve_setting_binding_and_use(
            &profile_id,
            draft_id,
            binding.clone(),
            slot_id,
            Some((ctrl_id, grant_a)),
        )
        .unwrap();
    assert_ne!(use_auth_2.use_auth_id(), use_auth_1.use_auth_id());
    assert_eq!(
        runtime.admit_prepared_auth_into(&stale_attempt, &stale_conn, &mut auth),
        Err(NexusError::Conflict)
    );
    stale_attempt.finish();

    // Host-level model block cannot be bypassed by UpdateOwnSetting (delete+recreate).
    let _ = admin
        .set_access_policy(admin.snapshot().unwrap().rev, full_settings_policy())
        .unwrap();
    runtime
        .set_host_model_block(
            &profile_id,
            draft_id,
            ProviderModelId::new("gpt-5-shared").unwrap(),
            OperationKind::OpenAiResponses,
            true,
        )
        .unwrap();
    assert_eq!(
        runtime.prepare_selected_dispatch(&profile_id).err(),
        Some(NexusError::ModelDisabled)
    );
    // Remove and re-add the same providerModelId via UpdateOwnSetting -> STILL blocked!
    let cur_slot_rev = admin.snapshot().unwrap().rev;
    let _ = control
        .update_own_setting(
            conn_a,
            &target_a,
            grant_a,
            3,
            cur_slot_rev,
            draft_id,
            1,
            SettingChange::RemoveModel {
                model_entry_id: draft_model_id,
            },
            None,
        )
        .unwrap();
    let OperationQueryResult::Complete {
        outcome:
            OperationOutcome::UpdateOwnSetting {
                added_model_entry_id: Some(recreated_model_id),
                ..
            },
        ..
    } = control
        .update_own_setting(
            conn_a,
            &target_a,
            grant_a,
            4,
            cur_slot_rev,
            draft_id,
            2,
            SettingChange::AddModel {
                provider_model_id: ProviderModelId::new("gpt-5-shared").unwrap(),
                label: DisplayLabel::new("Recreated").unwrap(),
                operations: AllowedOperations::single(OperationKind::OpenAiResponses),
            },
            None,
        )
        .unwrap()
    else {
        panic!("expected AddModel");
    };
    let sel2 = runtime
        .confirm_selection(
            sel.selection_rev,
            SelectionSpec {
                profile_id: profile_id.clone(),
                setting_id: draft_id,
                model_entry_id: Some(recreated_model_id),
                operation: OperationKind::OpenAiResponses,
            },
        )
        .unwrap();
    assert_eq!(
        runtime.prepare_selected_dispatch(&profile_id).err(),
        Some(NexusError::ModelDisabled)
    );
    // Clear host block so we can test grant expiry blocking admission!
    runtime
        .set_host_model_block(
            &profile_id,
            draft_id,
            ProviderModelId::new("gpt-5-shared").unwrap(),
            OperationKind::OpenAiResponses,
            false,
        )
        .unwrap();

    // Prepare attempt BEFORE grant_a expires, then advance clock past grant_a deadline (t=21_000).
    let expiring_attempt = runtime.prepare_selected_dispatch(&profile_id).unwrap();
    let expiring_conn = VerifiedConnection::verify_with_egress_policy(
        &expiring_attempt,
        &crate::egress::synthetic_direct(&binding.destination, "api.example.test"),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();
    clock.set_exact(25_000);
    assert_eq!(
        runtime.admit_prepared_auth_into(&expiring_attempt, &expiring_conn, &mut auth),
        Err(NexusError::Forbidden)
    );
    expiring_attempt.finish();

    // Unrelated IndependentLocal setting (host_setting_id) on the SAME canonical slot_id STILL works!
    let host_model_id = runtime
        .setting_snapshot(&profile_id, host_setting_id)
        .unwrap()
        .models[0]
        .model_entry_id;
    let sel3 = runtime
        .confirm_selection(
            sel2.selection_rev,
            SelectionSpec {
                profile_id: profile_id.clone(),
                setting_id: host_setting_id,
                model_entry_id: Some(host_model_id),
                operation: OperationKind::OpenAiResponses,
            },
        )
        .unwrap();
    let ok_attempt = runtime.prepare_selected_dispatch(&profile_id).unwrap();
    let ok_conn = VerifiedConnection::verify_with_egress_policy(
        &ok_attempt,
        &crate::egress::synthetic_direct(&binding.destination, "api.example.test"),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();
    assert!(
        runtime
            .admit_prepared_auth_into(&ok_attempt, &ok_conn, &mut auth)
            .is_ok()
    );
    assert_eq!(auth.as_bytes(), b"synthetic-canonical-key");
    auth.clear();
    ok_attempt.finish();

    // Canonical slot close is refused while active references exist (`Conflict`), and succeeds with force=true.
    assert_eq!(
        runtime.close_canonical_slot(&profile_id, slot_id, false),
        Err(NexusError::Conflict)
    );
    // Delete draft_id: preserves host_setting_id and canonical slot; if selected setting is deleted,
    // selection stays on the deleted ID (fails closed, never silently switches).
    runtime.delete_setting(&profile_id, draft_id).unwrap();
    assert_eq!(
        runtime.setting_snapshot(&profile_id, draft_id),
        Err(NexusError::NotFound)
    );
    assert!(
        runtime
            .setting_snapshot(&profile_id, host_setting_id)
            .is_ok()
    );

    let revoked = runtime
        .close_canonical_slot(&profile_id, slot_id, true)
        .unwrap();
    assert_eq!(revoked, 1);
    assert_eq!(
        runtime
            .selection_snapshot(&profile_id)
            .unwrap()
            .selection_rev,
        sel3.selection_rev
    );
    assert_eq!(
        runtime.prepare_selected_dispatch(&profile_id).err(),
        Some(NexusError::Forbidden)
    );
    control.stop(ShutdownDeadline::from_millis(500)).unwrap();
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>用同一授权在两个拥有相同数量草稿的所有者之间切换，目录数字相同也须重新取首页。</summary>
#[test]
fn settings_pages_follow_the_current_owner_even_at_equal_revisions() {
    let (runtime, control, _, profile, _, slot, _) = start_runtime_with_control(1_000);
    let admin = runtime.local_admin(slot).unwrap();
    let first = OwnerId::from_bytes([0x51; 16]);
    let second = OwnerId::from_bytes([0x52; 16]);
    let (conn, target, grant) = pair_and_bind(
        &control,
        &profile,
        slot,
        0x51,
        Some(first),
        full_settings_caps(),
        100_000,
    );
    let rev = admin.snapshot().unwrap().rev;
    for seq in 1..=4 {
        if seq == 3 {
            admin.set_grant_owner_id(grant, Some(second)).unwrap();
        }
        control
            .create_setting(
                conn,
                &target,
                grant,
                seq,
                rev,
                DisplayLabel::new(format!("draft-{seq}")).unwrap(),
                None,
            )
            .unwrap();
    }
    let list = |token: Option<&str>| control.list_settings(conn, &target, grant, token, 1);
    let old = list(None).unwrap().next_cursor.unwrap();
    admin.set_grant_owner_id(grant, Some(first)).unwrap();
    assert_eq!(list(Some(&old)), Err(NexusError::CursorStale));
    assert_eq!(list(Some(&old)), Err(NexusError::Forbidden));
    let current = control
        .list_settings(conn, &target, grant, None, 16)
        .unwrap();
    assert_eq!(current.items.len(), 2);
    for item in current.items {
        assert!(matches!(item.label.as_str(), "draft-1" | "draft-2"));
    }
    assert_eq!(
        control.get_operation(conn, &target, grant, 3),
        Err(NexusError::Forbidden)
    );
    assert!(control.get_operation(conn, &target, grant, 1).is_ok());
    assert_eq!(admin.snapshot().unwrap().rev, rev);
}

/// <summary>暂时解除所有者关联会终止旧目录和模型分页，原所有者恢复后也不能拼接旧页。</summary>
#[test]
fn restoring_owner_does_not_revive_old_setting_and_model_pages() {
    let (runtime, control, _, profile, _, slot, _) = start_runtime_with_control(1_000);
    let admin = runtime.local_admin(slot).unwrap();
    let owner = OwnerId::from_bytes([0x53; 16]);
    let (conn, target, grant) = pair_and_bind(
        &control,
        &profile,
        slot,
        0x53,
        Some(owner),
        full_settings_caps(),
        100_000,
    );
    let rev = admin.snapshot().unwrap().rev;
    for seq in 1..=2 {
        control
            .create_setting(
                conn,
                &target,
                grant,
                seq,
                rev,
                DisplayLabel::new(format!("owned-{seq}")).unwrap(),
                None,
            )
            .unwrap();
    }
    let setting = control
        .list_settings(conn, &target, grant, None, 1)
        .unwrap()
        .items[0]
        .setting_id;
    for version in 0..2 {
        add_page_model(&runtime, &profile, setting, version);
    }
    let settings = |token: Option<&str>| control.list_settings(conn, &target, grant, token, 1);
    let models =
        |token: Option<&str>| control.list_setting_models(conn, &target, grant, setting, token, 1);
    let directory = settings(None).unwrap().next_cursor.unwrap();
    let model = models(None).unwrap().next_cursor.unwrap();
    admin.set_grant_owner_id(grant, None).unwrap();
    assert_eq!(models(Some(&model)), Err(NexusError::Forbidden));
    admin.set_grant_owner_id(grant, Some(owner)).unwrap();
    assert_eq!(settings(Some(&directory)), Err(NexusError::CursorStale));
    assert_eq!(models(Some(&model)), Err(NexusError::CursorStale));
    assert_eq!(
        control.resource_watermarks().unwrap().active_cursor_chains,
        0
    );
    let fresh = settings(None).unwrap().next_cursor.unwrap();
    admin.set_grant_owner_id(grant, Some(owner)).unwrap();
    assert!(settings(Some(&fresh)).unwrap().next_cursor.is_none());
}

/// <summary>向指定配置添加一个可分页的合成模型。</summary>
fn add_page_model(
    runtime: &LocalNexusRuntime,
    profile: &ProfileId,
    setting: SettingId,
    version: u64,
) {
    runtime
        .add_model(
            profile,
            setting,
            version,
            ModelSpec {
                provider_model_id: ProviderModelId::new(format!("page-model-{version}")).unwrap(),
                label: DisplayLabel::new("Page model").unwrap(),
                operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                enabled: true,
            },
        )
        .unwrap();
}

/// <summary>撤销后重新授予查看只废止原授权对该对象的链，同一授权下其他模型页仍可续用。</summary>
#[test]
fn shared_view_reapproval_invalidates_only_the_affected_model_chain() {
    let (runtime, control, _, profile, shared, slot, _) = start_runtime_with_control(1_000);
    let (conn, target, grant) = pair_and_bind(
        &control,
        &profile,
        slot,
        0x54,
        Some(OwnerId::from_bytes([0x54; 16])),
        full_settings_caps(),
        100_000,
    );
    let rev = runtime.local_admin(slot).unwrap().snapshot().unwrap().rev;
    control
        .create_setting(
            conn,
            &target,
            grant,
            1,
            rev,
            DisplayLabel::new("Own").unwrap(),
            None,
        )
        .unwrap();
    let own = control
        .list_settings(conn, &target, grant, None, 1)
        .unwrap()
        .items[0]
        .setting_id;
    add_page_model(&runtime, &profile, shared, 0);
    add_page_model(&runtime, &profile, own, 0);
    add_page_model(&runtime, &profile, own, 1);
    let share = |can_view| {
        runtime
            .set_setting_object_acl(
                &profile,
                control.control_runtime_id(),
                grant,
                shared,
                SettingObjectAcl {
                    can_view,
                    can_copy: false,
                },
            )
            .unwrap()
    };
    let page =
        |id, token: Option<&str>| control.list_setting_models(conn, &target, grant, id, token, 1);
    share(true);
    let shared_token = page(shared, None).unwrap().next_cursor.unwrap();
    let own_token = page(own, None).unwrap().next_cursor.unwrap();
    share(false);
    assert_eq!(
        page(shared, Some(&shared_token)),
        Err(NexusError::Forbidden)
    );
    share(true);
    assert_eq!(
        page(shared, Some(&shared_token)),
        Err(NexusError::CursorStale)
    );
    assert!(page(own, Some(&own_token)).unwrap().next_cursor.is_none());
    assert_eq!(
        control.resource_watermarks().unwrap().active_cursor_chains,
        0
    );
    assert!(page(shared, None).unwrap().next_cursor.is_some());
}

/// <summary>仅撤销复制不影响读取。原写结果与重发仍要检查当前复制权，拒绝的新写不消耗序号。</summary>
#[test]
fn copy_permission_changes_leave_read_pages_and_other_grants_intact() {
    let (runtime, control, _, profile, shared, slot, _) = start_runtime_with_control(1_000);
    let (conn, target, grant) = pair_and_bind(
        &control,
        &profile,
        slot,
        0x55,
        Some(OwnerId::from_bytes([0x55; 16])),
        full_settings_caps(),
        100_000,
    );
    let (other, other_target, other_grant) = pair_and_bind(
        &control,
        &profile,
        slot,
        0x56,
        None,
        full_settings_caps(),
        100_000,
    );
    add_page_model(&runtime, &profile, shared, 0);
    let share = |id, can_view, can_copy| {
        runtime
            .set_setting_object_acl(
                &profile,
                control.control_runtime_id(),
                id,
                shared,
                SettingObjectAcl { can_view, can_copy },
            )
            .unwrap()
    };
    share(grant, true, true);
    share(other_grant, true, false);
    let rev = runtime.local_admin(slot).unwrap().snapshot().unwrap().rev;
    let copy = |seq| {
        control.copy_setting(
            conn,
            &target,
            grant,
            seq,
            rev,
            shared,
            1,
            DisplayLabel::new("Copy").unwrap(),
            None,
        )
    };
    let receipt = copy(1).unwrap();
    let list = |token: Option<&str>| control.list_settings(conn, &target, grant, token, 1);
    let models =
        |token: Option<&str>| control.list_setting_models(conn, &target, grant, shared, token, 1);
    let others = |token: Option<&str>| {
        control.list_setting_models(other, &other_target, other_grant, shared, token, 1)
    };
    let directory = list(None).unwrap().next_cursor.unwrap();
    let model = models(None).unwrap().next_cursor.unwrap();
    let independent = others(None).unwrap().next_cursor.unwrap();
    share(grant, true, false);
    assert_eq!(
        control.get_operation(conn, &target, grant, 1),
        Err(NexusError::Forbidden)
    );
    assert_eq!(copy(1), Err(NexusError::Forbidden));
    assert_eq!(copy(2), Err(NexusError::Forbidden));
    assert!(list(Some(&directory)).unwrap().next_cursor.is_none());
    assert!(models(Some(&model)).unwrap().next_cursor.is_none());
    share(grant, false, false);
    assert!(others(Some(&independent)).unwrap().next_cursor.is_none());
    share(grant, true, true);
    assert_eq!(copy(1), Ok(receipt));
    assert!(matches!(
        copy(2).unwrap(),
        OperationQueryResult::Complete {
            seq: 2,
            outcome: OperationOutcome::CopySetting { .. }
        }
    ));
}

/// <summary>同槽同名重建只生成新对象。显式重授不能恢复旧对象的游标和复制回执，独立副本保留。</summary>
#[test]
fn recreating_a_shared_setting_does_not_restore_old_permissions_or_receipts() {
    let (runtime, control, _, profile, _, slot, _) = start_runtime_with_control(1_000);
    let (owner_conn, owner_target, owner_grant) = pair_and_bind(
        &control,
        &profile,
        slot,
        0x71,
        Some(OwnerId::from_bytes([0x71; 16])),
        full_settings_caps(),
        100_000,
    );
    let (reader, reader_target, reader_grant) = pair_and_bind(
        &control,
        &profile,
        slot,
        0x72,
        Some(OwnerId::from_bytes([0x72; 16])),
        full_settings_caps(),
        100_000,
    );
    let admin = runtime.local_admin(slot).unwrap();
    let slot_rev = admin.snapshot().unwrap().rev;
    let create_source = |seq| {
        let result = control
            .create_setting(
                owner_conn,
                &owner_target,
                owner_grant,
                seq,
                slot_rev,
                DisplayLabel::new("Shared source").unwrap(),
                None,
            )
            .unwrap();
        let OperationQueryResult::Complete {
            seq: reported_seq,
            outcome:
                OperationOutcome::CreateSetting {
                    setting_id,
                    setting_rev: 0,
                },
        } = result
        else {
            panic!("unexpected create result: {result:?}");
        };
        assert_eq!(reported_seq, seq);
        add_page_model(&runtime, &profile, setting_id, 0);
        add_page_model(&runtime, &profile, setting_id, 1);
        setting_id
    };
    let share = |setting_id| {
        runtime
            .set_setting_object_acl(
                &profile,
                control.control_runtime_id(),
                reader_grant,
                setting_id,
                SettingObjectAcl {
                    can_view: true,
                    can_copy: true,
                },
            )
            .unwrap();
    };
    let copy = |seq, source| {
        control.copy_setting(
            reader,
            &reader_target,
            reader_grant,
            seq,
            slot_rev,
            source,
            2,
            DisplayLabel::new("Independent copy").unwrap(),
            None,
        )
    };
    let preview = |id| control.preview_config(reader, &reader_target, reader_grant, id);
    let models = |id, cursor: Option<&str>, limit| {
        control.list_setting_models(reader, &reader_target, reader_grant, id, cursor, limit)
    };

    let source = create_source(1);
    share(source);
    let receipt = copy(1, source).unwrap();
    let OperationQueryResult::Complete {
        seq: 1,
        outcome:
            OperationOutcome::CopySetting {
                setting_id: copied,
                setting_rev: 0,
            },
    } = receipt
    else {
        panic!("unexpected copy result: {receipt:?}");
    };
    assert_eq!(
        control.get_operation(reader, &reader_target, reader_grant, 1),
        Ok(receipt)
    );
    let original = preview(source).unwrap();
    let copy_projection = preview(copied).unwrap();
    assert_eq!(copy_projection.owner_relation, OwnerRelation::SelfOwned);
    assert_eq!(
        copy_projection.credential_relation,
        CredentialRelation::None
    );
    let original_token = models(source, None, 1).unwrap().next_cursor.unwrap();
    let copied_token = models(copied, None, 1).unwrap().next_cursor.unwrap();
    let copied_models = models(copied, None, 16).unwrap().items;
    assert_eq!(copied_models.len(), 2);

    runtime.delete_setting(&profile, source).unwrap();
    let replacement = create_source(2);
    assert_ne!(replacement, source);
    assert_eq!(preview(replacement), Err(NexusError::Forbidden));
    assert_eq!(copy(2, replacement), Err(NexusError::Forbidden));

    share(replacement);
    let replacement_projection = preview(replacement).unwrap();
    assert_eq!(replacement_projection.label, original.label);
    assert_eq!(replacement_projection.owner_relation, OwnerRelation::Shared);
    assert_eq!(
        models(source, Some(&original_token), 1),
        Err(NexusError::Forbidden)
    );
    assert_eq!(
        models(replacement, Some(&original_token), 1),
        Err(NexusError::Forbidden)
    );
    assert_eq!(copy(1, source), Err(NexusError::Forbidden));
    assert_eq!(
        control.get_operation(reader, &reader_target, reader_grant, 1),
        Err(NexusError::Forbidden)
    );
    assert_eq!(preview(copied).unwrap(), copy_projection);
    let copied_tail = models(copied, Some(&copied_token), 1).unwrap();
    assert_eq!(copied_tail.items, copied_models[1..]);
    assert!(copied_tail.next_cursor.is_none());
    assert!(matches!(
        copy(2, replacement).unwrap(),
        OperationQueryResult::Complete {
            seq: 2,
            outcome: OperationOutcome::CopySetting { .. }
        }
    ));
    assert_eq!(admin.snapshot().unwrap().rev, slot_rev);
}

/// <summary>共享查看重新授权后，即使未再使用旧游标，也要回收名额，不能逐出另一条有效链。</summary>
#[test]
fn reopened_shared_view_reclaims_only_old_chains_on_new_page() {
    let (runtime, control, _, profile, shared, slot, _) = start_runtime_with_control(1_000);
    let (conn, target, grant) = pair_and_bind(
        &control,
        &profile,
        slot,
        0x57,
        None,
        full_settings_caps(),
        100_000,
    );
    add_page_model(&runtime, &profile, shared, 0);
    let share = |can_view| {
        runtime
            .set_setting_object_acl(
                &profile,
                control.control_runtime_id(),
                grant,
                shared,
                SettingObjectAcl {
                    can_view,
                    can_copy: false,
                },
            )
            .unwrap()
    };
    let models =
        |token: Option<&str>| control.list_setting_models(conn, &target, grant, shared, token, 1);
    share(true);
    let old = models(None).unwrap().next_cursor.unwrap();
    let old_again = models(None).unwrap().next_cursor.unwrap();
    assert_eq!(models(None), Err(NexusError::Busy));
    share(false);
    share(true);
    let current = models(None).unwrap().next_cursor.unwrap();
    assert_eq!(
        control.resource_watermarks().unwrap().active_cursor_chains,
        1
    );
    for token in [old, old_again] {
        assert_eq!(models(Some(&token)), Err(NexusError::Forbidden));
    }
    // 共享对象的查看依据没有变化，另行关联所有者也不影响这次模型读取。
    runtime
        .local_admin(slot)
        .unwrap()
        .set_grant_owner_id(grant, Some(OwnerId::from_bytes([0x57; 16])))
        .unwrap();
    assert!(models(Some(&current)).unwrap().next_cursor.is_none());
}

/// <summary>共享只对管理槽上的本期有效授权生效。拒绝时保留其他授权的分页，失效后仍可清理。</summary>
#[test]
fn sharing_requires_a_live_grant_and_preserves_unrelated_pages() {
    let (runtime, control, clock, profile, setting, slot, binding) =
        start_runtime_with_control(1_000);
    let admin = runtime.local_admin(slot).unwrap();
    let epoch = control.control_runtime_id();
    let pair = |seed, ttl| {
        pair_and_bind(
            &control,
            &profile,
            slot,
            seed,
            None,
            full_settings_caps(),
            ttl,
        )
    };
    let (_, _, removed) = pair(0x61, 100_000);
    let (_, _, expiring) = pair(0x62, 10_000);
    let (conn, target, live) = pair(0x63, 100_000);
    let share = |id, grant, can_view| {
        runtime.set_setting_object_acl(
            &profile,
            id,
            grant,
            setting,
            SettingObjectAcl {
                can_view,
                can_copy: can_view,
            },
        )
    };
    add_page_model(&runtime, &profile, setting, 0);
    for grant in [removed, expiring, live] {
        share(epoch, grant, true).unwrap();
    }
    let page =
        |token: Option<&str>| control.list_setting_models(conn, &target, live, setting, token, 1);
    let token = page(None).unwrap().next_cursor.unwrap();
    assert!(admin.remove_grant(removed).unwrap().1);
    let original = runtime.setting_snapshot(&profile, setting).unwrap();
    let mut other_epoch = epoch;
    let mut bytes = *epoch.epoch.as_bytes();
    bytes[0] ^= 1;
    other_epoch.epoch = keynexus_types::EpochId::from_bytes(bytes);
    // 精确到达截止时间。旧共享、同槽其他授权与已有本地使用权不能代替本次授权。
    clock.set_exact(11_000);
    for (id, grant) in [
        (epoch, removed),
        (epoch, expiring),
        (epoch, GrantId::from_bytes([0x65; 16])),
        (other_epoch, live),
    ] {
        assert_eq!(share(id, grant, true), Err(NexusError::Forbidden));
        assert_eq!(
            runtime.approve_setting_binding_and_use(
                &profile,
                setting,
                binding.clone(),
                slot,
                Some((id, grant)),
            ),
            Err(NexusError::Forbidden)
        );
        share(id, grant, false).unwrap();
    }
    assert_eq!(
        runtime.setting_snapshot(&profile, setting).unwrap(),
        original
    );
    assert!(page(Some(&token)).unwrap().next_cursor.is_none());
    runtime
        .stop_control(ShutdownDeadline::from_millis(500))
        .unwrap();
    assert_eq!(share(epoch, live, true), Err(NexusError::Forbidden));
    share(epoch, live, false).unwrap();
    let (next, _) = start_settings_control(&runtime, 12_000);
    let (new_conn, new_target, new_grant) = pair_and_bind(
        &next,
        &profile,
        slot,
        0x63,
        None,
        full_settings_caps(),
        100_000,
    );
    assert_eq!(share(epoch, new_grant, true), Err(NexusError::Forbidden));
    assert_eq!(
        next.preview_config(new_conn, &new_target, new_grant, setting),
        Err(NexusError::Forbidden)
    );
    share(next.control_runtime_id(), new_grant, true).unwrap();
    next.preview_config(new_conn, &new_target, new_grant, setting)
        .unwrap();
}

/// <summary>无活动值仍可共享。组织策略拒绝时不能扩大复制权或重新批准使用，撤销不依赖控制时钟。</summary>
#[test]
fn denied_setting_approvals_preserve_binding_and_allow_local_cleanup() {
    let (runtime, control, clock, profile, setting, slot, binding) =
        start_runtime_with_control(1_000);
    let (conn, target, grant) = pair_and_bind(
        &control,
        &profile,
        slot,
        0x66,
        Some(OwnerId::from_bytes([0x66; 16])),
        full_settings_caps(),
        100_000,
    );
    let admin = runtime.local_admin(slot).unwrap();
    let epoch = control.control_runtime_id();
    let share = |can_view, can_copy| {
        runtime.set_setting_object_acl(
            &profile,
            epoch,
            grant,
            setting,
            SettingObjectAcl { can_view, can_copy },
        )
    };
    let approve = |dependency| {
        runtime.approve_setting_binding_and_use(
            &profile,
            setting,
            binding.clone(),
            slot,
            dependency,
        )
    };
    assert_eq!(share(false, true), Err(NexusError::InvalidPolicy));
    share(true, false).unwrap();
    approve(Some((epoch, grant))).unwrap();
    let before = runtime.setting_snapshot(&profile, setting).unwrap();
    admin.set_organization_allows(false).unwrap();
    assert_eq!(approve(None), Err(NexusError::Forbidden));
    assert_eq!(approve(Some((epoch, grant))), Err(NexusError::Forbidden));
    assert_eq!(share(true, true), Err(NexusError::Forbidden));
    assert_eq!(runtime.setting_snapshot(&profile, setting).unwrap(), before);
    admin.set_organization_allows(true).unwrap();
    control
        .preview_config(conn, &target, grant, setting)
        .unwrap();
    assert_eq!(
        control.copy_setting(
            conn,
            &target,
            grant,
            1,
            admin.snapshot().unwrap().rev,
            setting,
            0,
            DisplayLabel::new("Copy").unwrap(),
            None
        ),
        Err(NexusError::Forbidden)
    );
    clock.set_faulted(true);
    assert_eq!(share(true, true), Err(NexusError::ClockFault));
    share(false, false).unwrap();
    runtime.revoke_setting_use(&profile, setting).unwrap();
    approve(None).unwrap();
}

/// <summary>本地改绑只改变使用来源。共享按管理槽判断，控制器草稿不能改绑到另一个管理目标。</summary>
#[test]
fn setting_sharing_follows_management_scope_and_use_follows_source() {
    let mut builder = NexusBuilder::new(ApplicationId::new("com.example.kf15.scopes").unwrap());
    let profile = builder
        .register_profile(
            ProfileId::new("work").unwrap(),
            DisplayLabel::new("Work").unwrap(),
        )
        .unwrap();
    let binding = |seed| {
        test_binding(
            seed,
            AllowedOperations::single(OperationKind::OpenAiResponses),
        )
    };
    let mut register = |seed| {
        builder
            .register_local_setting(
                &profile,
                LocalSettingSpec {
                    label: DisplayLabel::new(format!("Setting {seed}")).unwrap(),
                    slot_label: None,
                    binding: binding(seed),
                    access_policy: full_settings_policy(),
                    initial_models: vec![],
                },
            )
            .unwrap()
    };
    let a = register(1);
    let b = register(2);
    let runtime = builder.start_local().unwrap().runtime;
    let (control, _) = start_settings_control(&runtime, 1_000);
    let epoch = control.control_runtime_id();
    let pair = |slot, seed| {
        pair_and_bind(
            &control,
            &profile,
            slot,
            seed,
            Some(OwnerId::from_bytes([seed; 16])),
            full_settings_caps(),
            100_000,
        )
    };
    let (conn, target, grant_a) = pair(a.slot_id, 0x67);
    let (conn_b, target_b, grant_b) = pair(b.slot_id, 0x68);
    let share = |grant| {
        runtime.set_setting_object_acl(
            &profile,
            epoch,
            grant,
            a.setting_id,
            SettingObjectAcl {
                can_view: true,
                can_copy: false,
            },
        )
    };
    let approve = |setting, grant| {
        runtime.approve_setting_binding_and_use(
            &profile,
            setting,
            binding(2),
            b.slot_id,
            Some((epoch, grant)),
        )
    };
    assert_eq!(approve(a.setting_id, grant_a), Err(NexusError::Forbidden));
    approve(a.setting_id, grant_b).unwrap();
    assert_eq!(share(grant_b), Err(NexusError::Forbidden));
    share(grant_a).unwrap();
    let view = control
        .preview_config(conn, &target, grant_a, a.setting_id)
        .unwrap();
    assert_eq!(view.credential_relation, CredentialRelation::None);
    let OperationQueryResult::Complete {
        outcome: OperationOutcome::CreateSetting {
            setting_id: draft, ..
        },
        ..
    } = control
        .create_setting(
            conn,
            &target,
            grant_a,
            1,
            1,
            DisplayLabel::new("Draft").unwrap(),
            None,
        )
        .unwrap()
    else {
        panic!("应创建独立草稿");
    };
    let original = runtime.setting_snapshot(&profile, draft).unwrap();
    assert_eq!(approve(draft, grant_b), Err(NexusError::WrongTarget));
    assert_eq!(
        runtime.approve_setting_binding_and_use(&profile, draft, binding(2), b.slot_id, None),
        Err(NexusError::WrongTarget)
    );
    assert_eq!(runtime.setting_snapshot(&profile, draft).unwrap(), original);
    // 关闭时只清理来源槽自己的共享和游标，另一管理槽的查看依据不变。
    add_page_model(&runtime, &profile, b.setting_id, 0);
    add_page_model(&runtime, &profile, b.setting_id, 1);
    runtime
        .set_setting_object_acl(
            &profile,
            epoch,
            grant_b,
            b.setting_id,
            SettingObjectAcl {
                can_view: true,
                can_copy: false,
            },
        )
        .unwrap();
    let page = control
        .list_setting_models(conn_b, &target_b, grant_b, b.setting_id, None, 1)
        .unwrap();
    assert!(page.next_cursor.is_some());
    assert_eq!(
        runtime.close_canonical_slot(&profile, b.slot_id, false),
        Err(NexusError::Conflict)
    );
    assert_eq!(
        control.resource_watermarks().unwrap().active_cursor_chains,
        1
    );
    assert_eq!(
        runtime.close_canonical_slot(&profile, b.slot_id, true),
        Ok(2)
    );
    assert_eq!(
        control.resource_watermarks().unwrap().active_cursor_chains,
        0
    );
    for setting in [a.setting_id, b.setting_id] {
        let closed = runtime.setting_snapshot(&profile, setting).unwrap();
        assert!(closed.local_disabled && closed.use_authority.is_none());
    }
    assert_eq!(runtime.setting_snapshot(&profile, draft).unwrap(), original);
    assert_eq!(
        control
            .preview_config(conn, &target, grant_a, a.setting_id)
            .unwrap(),
        view
    );
    assert_eq!(
        runtime.close_canonical_slot(&profile, b.slot_id, true),
        Err(NexusError::Closed)
    );
}
