#![forbid(unsafe_code)]

//! Default-feature (local-only, no `control` required) integration tests covering:
//! 1. Durable mixed-source two-phase `SourceIntent` switching and G13 startup restoration
//!    (`14-existing-app-integration.md` §4, `18-implementation-review.md` §持久化与恢复 #4).
//! 2. `NoAuthTarget::loopback_http` loopback-only HTTP local sources (`16-provider-catalog.md`).
//! 3. Authoritative `RouteInstallReceipt` queries (`MAX_ROUTE_RECEIPTS_PER_ROUTE = 8`),
//!    `RestartRequired` / `Unknown` route states, leaf `ProjectionApplyState` blocking, and
//!    `HostAuditAction::{SourceSwitch, RouteProjectionPublish}` audit emission (`11-routing.md`).
//! 4. Trusted host `SlotDependencySummary` reporting referencing settings, active profile
//!    selection, and affected route entries before destructive slot actions (`20-release-readiness.md`).

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use keynexus_core::{AuthBuffer, SecretInput};
use keynexus_host::{
    DialedConnectionEvidence, DispatchedRoute, InMemoryPersistenceBackend, LocalNexusRuntime,
    LocalPersistenceManager, LocalSettingSpec, MetadataStoreBackend, ModelSpec, NexusBuilder,
    RegisteredLocalSetting, VerifiedConnection, compile_route_projection,
};
use keynexus_types::limits::{MAX_API_KEY_LEN, MAX_ROUTE_RECEIPTS_PER_ROUTE};
use keynexus_types::{
    AllowedOperations, ApplicationId, AuthMode, BindingId, BlockedConfirmationReason,
    CanonicalDestination, DisplayLabel, DurableSourceSwitchOutcome, EgressNetworkPolicy,
    EndpointId, ExistingEntryId, ExistingTarget, HostAuditAction, IntegrationLevel, NexusError,
    NoAuthDestination, NoAuthTarget, OperationKind, ProfileId, ProviderBinding, ProviderId,
    ProviderModelId, RouteAdapterId, RouteAliasDef, RouteAliasTarget, RouteDraft, RouteEntryState,
    RouteId, RouteLeafTarget, RouteMode, SelectedSource, SettingId, ShutdownDeadline,
    SlotAccessPolicy, SourceIntentRecord, SourceIntentRestoreOutcome, SourceIntentState,
    StorageError, SwitchId, TlsBoundary, VersionLabel,
};

fn build_host_with_one_setting() -> (LocalNexusRuntime, ProfileId, RegisteredLocalSetting) {
    let mut builder = NexusBuilder::new(ApplicationId::new("com.example.m3").unwrap());
    let profile = builder
        .register_profile(
            ProfileId::new("work").unwrap(),
            DisplayLabel::new("Work").unwrap(),
        )
        .unwrap();
    let reg = builder
        .register_local_setting(
            &profile,
            LocalSettingSpec {
                label: DisplayLabel::new("Managed OpenAI").unwrap(),
                slot_label: None,
                binding: ProviderBinding {
                    binding_id: BindingId::from_bytes([0x31; 16]),
                    provider_id: ProviderId::new("openai").unwrap(),
                    endpoint_id: EndpointId::new("ep-work").unwrap(),
                    destination: CanonicalDestination::parse_https(
                        "https://api.work.example.test/v1",
                    )
                    .unwrap(),
                    auth_mode: AuthMode::ApiKey,
                    allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                },
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("gpt-work-1").unwrap(),
                    label: DisplayLabel::new("GPT Work 1").unwrap(),
                    operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                    enabled: true,
                }],
            },
        )
        .unwrap();
    let started = builder.start_local().unwrap();
    let rt = started.runtime;
    rt.local_admin(reg.slot_id)
        .unwrap()
        .set_local(0, SecretInput::from_bytes(b"sk-m3-work-secret").unwrap())
        .unwrap();
    (rt, profile, reg)
}

#[test]
fn durable_mixed_source_switch_faults_backup_and_startup_recovery() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let manager = LocalPersistenceManager::new(Arc::clone(&backend), Arc::clone(&backend));

    let (rt1, profile, reg) = build_host_with_one_setting();
    let legacy = SelectedSource::Existing(ExistingTarget {
        existing_id: ExistingEntryId::new("legacy-openai").unwrap(),
        provider_model_id: Some(ProviderModelId::new("gpt-legacy").unwrap()),
        operation: OperationKind::OpenAiResponses,
    });
    let nexus = SelectedSource::Nexus {
        setting_id: reg.setting_id,
        model_entry_id: reg.model_entry_ids[0],
        operation: OperationKind::OpenAiResponses,
    };

    // 1. NoAuth loopback HTTP rejects remote hosts and accepts loopback HTTP.
    assert_eq!(
        NoAuthTarget::loopback_http(
            "http://remote.example.test/v1",
            OperationKind::OpenAiResponses
        ),
        Err(NexusError::InvalidDestination)
    );
    let local_no_auth = SelectedSource::NoAuth(
        NoAuthTarget::loopback_http("http://127.0.0.1:11434/v1/", OperationKind::OpenAiResponses)
            .unwrap(),
    );

    // 2. Establish and durably record initial Existing source intent.
    let init_rec = rt1
        .confirm_source_selection(&profile, 0, legacy.clone())
        .unwrap();
    manager
        .record_initial_source_intent(&rt1, &profile)
        .unwrap();

    // 3. Definite pre-commit pending-write failure aborts cleanly and keeps Existing open!
    backend.configure_faults(|f| {
        f.next_source_intent_put_err = Some(StorageError::Unavailable);
    });
    let aborted = manager
        .switch_source_durably(
            &rt1,
            &profile,
            init_rec.selection_rev,
            nexus.clone(),
            ShutdownDeadline::from_millis(200),
        )
        .unwrap();
    assert!(matches!(
        aborted,
        DurableSourceSwitchOutcome::AbortedUncommitted {
            storage_error: StorageError::Unavailable,
            ..
        }
    ));
    let DispatchedRoute::Existing(still_legacy) = rt1.begin_dispatch(&profile).unwrap() else {
        panic!("expected Existing route after definite pre-commit abort");
    };
    still_legacy.finish();

    // 4. WriteOutcomeUnknown on pending write blocks profile as SwitchOutcomeUnknown (no fallback!).
    backend.configure_faults(|f| {
        f.next_source_intent_put_err = Some(StorageError::WriteOutcomeUnknown);
    });
    let unknown_pending = manager
        .switch_source_durably(
            &rt1,
            &profile,
            init_rec.selection_rev,
            nexus.clone(),
            ShutdownDeadline::from_millis(200),
        )
        .unwrap();
    assert!(matches!(
        unknown_pending,
        DurableSourceSwitchOutcome::BlockedSwitchOutcomeUnknown {
            storage_error: StorageError::WriteOutcomeUnknown,
            ..
        }
    ));
    assert_eq!(
        rt1.begin_dispatch(&profile).err(),
        Some(NexusError::Forbidden)
    );
    assert_eq!(
        manager.mark_clean_exit(&rt1, ShutdownDeadline::from_millis(500)),
        Err(NexusError::Conflict)
    );

    // User explicitly re-confirms Existing, then performs clean two-phase durable switches:
    // Existing -> Nexus -> NoAuth (loopback HTTP).
    let reconfirmed = rt1
        .confirm_source_selection(&profile, init_rec.selection_rev, legacy.clone())
        .unwrap();
    let DurableSourceSwitchOutcome::Committed(nexus_rec) = manager
        .switch_source_durably(
            &rt1,
            &profile,
            reconfirmed.selection_rev,
            nexus.clone(),
            ShutdownDeadline::from_millis(200),
        )
        .unwrap()
    else {
        panic!("expected committed switch to Nexus");
    };
    let events = rt1.drain_host_audit_events().unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.action == HostAuditAction::SourceSwitch)
    );

    // Simulate restart while Active(Nexus) is persisted: MUST boot blocked.
    // 同名设置经重新登记后标识已变，不能按原受管目标仍可核实的普通重启处理。
    rt1.stop(ShutdownDeadline::from_millis(500)).unwrap();
    let (rt2, profile2, reg2) = build_host_with_one_setting();
    assert_ne!(reg.setting_id, reg2.setting_id);
    assert!(
        !manager
            .recover_on_startup(&rt2)
            .unwrap()
            .clean_previous_exit
    );
    let restored_nexus = manager
        .restore_mixed_source_intent_on_startup(&rt2, &profile2)
        .unwrap();
    let reason = BlockedConfirmationReason::CorruptedOrIncompleteIntent;
    assert_eq!(
        restored_nexus,
        SourceIntentRestoreOutcome::BlockedPendingConfirmation {
            reason,
            record: SourceIntentRecord {
                profile_id: profile2.clone(),
                selection_rev: nexus_rec.selection_rev,
                state: SourceIntentState::BlockedPendingConfirmation {
                    reason,
                    last_intended: Some(nexus.clone()),
                },
            },
        }
    );
    assert_eq!(
        rt2.begin_dispatch(&profile2).err(),
        Some(NexusError::Forbidden)
    );

    // Switch durably to NoAuth loopback HTTP and restart: verified NoAuth resumes directly!
    let no_auth_start = rt2
        .confirm_source_selection(&profile2, nexus_rec.selection_rev, local_no_auth.clone())
        .unwrap();
    manager
        .record_initial_source_intent(&rt2, &profile2)
        .unwrap();
    manager
        .mark_clean_exit(&rt2, ShutdownDeadline::from_millis(500))
        .unwrap();

    let (rt3, profile3, _reg3) = build_host_with_one_setting();
    assert!(
        manager
            .recover_on_startup(&rt3)
            .unwrap()
            .clean_previous_exit
    );
    let restored_no_auth = manager
        .restore_mixed_source_intent_on_startup(&rt3, &profile3)
        .unwrap();
    assert!(matches!(
        restored_no_auth,
        SourceIntentRestoreOutcome::Resumed(_)
    ));
    let DispatchedRoute::NoAuth(no_auth_disp) = rt3.begin_dispatch(&profile3).unwrap() else {
        panic!("expected resumed NoAuth loopback HTTP dispatch");
    };
    assert_eq!(
        no_auth_disp.target().destination,
        NoAuthDestination::parse_loopback_http("http://127.0.0.1:11434/v1").unwrap()
    );
    no_auth_disp.finish();

    // Persist Active(Existing), then test:
    // (a) normal restart resumes Existing;
    // (b) backup-restored store forces BlockedPendingConfirmation even for Active(Existing);
    // (c) crashed PendingSwitch forces SwitchOutcomeUnknown;
    // (d) missing record / schema corruption forces CorruptedOrIncompleteIntent!
    let _ = manager
        .switch_source_durably(
            &rt3,
            &profile3,
            no_auth_start.selection_rev,
            legacy.clone(),
            ShutdownDeadline::from_millis(200),
        )
        .unwrap();
    manager
        .mark_clean_exit(&rt3, ShutdownDeadline::from_millis(500))
        .unwrap();
    rt3.stop(ShutdownDeadline::from_millis(500)).unwrap();

    // (a) Clean restart resumes Existing.
    let (rt4, profile4, _reg4) = build_host_with_one_setting();
    assert!(
        manager
            .recover_on_startup(&rt4)
            .unwrap()
            .clean_previous_exit
    );
    assert!(matches!(
        manager
            .restore_mixed_source_intent_on_startup(&rt4, &profile4)
            .unwrap(),
        SourceIntentRestoreOutcome::Resumed(_)
    ));
    let DispatchedRoute::Existing(ex_disp) = rt4.begin_dispatch(&profile4).unwrap() else {
        panic!("expected resumed Existing dispatch");
    };
    ex_disp.finish();
    rt4.stop(ShutdownDeadline::from_millis(500)).unwrap();

    // (b) Backup restore blocks even Active(Existing)!
    backend.simulate_backup_restore();
    let (rt5, profile5, _reg5) = build_host_with_one_setting();
    assert!(matches!(
        manager
            .restore_mixed_source_intent_on_startup(&rt5, &profile5)
            .unwrap(),
        SourceIntentRestoreOutcome::BlockedPendingConfirmation {
            reason: BlockedConfirmationReason::RestartRequiresConfirmation,
            ..
        }
    ));
    rt5.stop(ShutdownDeadline::from_millis(500)).unwrap();

    // (c) Persisted PendingSwitch (mid-switch crash) boots into SwitchOutcomeUnknown.
    let fresh_backend = Arc::new(InMemoryPersistenceBackend::new());
    fresh_backend
        .put_source_intent(SourceIntentRecord {
            profile_id: profile.clone(),
            selection_rev: 9,
            state: SourceIntentState::PendingSwitch {
                switch_id: SwitchId::from_bytes([0x99; 16]),
                target: nexus,
            },
        })
        .unwrap();
    let fresh_mgr =
        LocalPersistenceManager::new(Arc::clone(&fresh_backend), Arc::clone(&fresh_backend));
    let (rt6, profile6, _reg6) = build_host_with_one_setting();
    assert!(matches!(
        fresh_mgr
            .restore_mixed_source_intent_on_startup(&rt6, &profile6)
            .unwrap(),
        SourceIntentRestoreOutcome::BlockedPendingConfirmation {
            reason: BlockedConfirmationReason::SwitchOutcomeUnknown,
            ..
        }
    ));
    assert_eq!(
        fresh_mgr.mark_clean_exit(&rt6, ShutdownDeadline::from_millis(0)),
        Err(NexusError::Conflict)
    );
    rt6.stop(ShutdownDeadline::from_millis(500)).unwrap();

    // (d) Missing record OR corrupted schema boots into CorruptedOrIncompleteIntent (never "never enabled").
    let empty_backend = Arc::new(InMemoryPersistenceBackend::new());
    let empty_mgr =
        LocalPersistenceManager::new(Arc::clone(&empty_backend), Arc::clone(&empty_backend));
    let (rt7, profile7, _reg7) = build_host_with_one_setting();
    assert!(matches!(
        empty_mgr
            .restore_mixed_source_intent_on_startup(&rt7, &profile7)
            .unwrap(),
        SourceIntentRestoreOutcome::BlockedPendingConfirmation {
            reason: BlockedConfirmationReason::CorruptedOrIncompleteIntent,
            ..
        }
    ));
    assert_eq!(
        empty_mgr.mark_clean_exit(&rt7, ShutdownDeadline::from_millis(0)),
        Err(NexusError::Conflict)
    );
    empty_backend.configure_faults(|f| {
        f.schema_version_override = Some(999);
    });
    assert!(matches!(
        empty_mgr
            .restore_mixed_source_intent_on_startup(&rt7, &profile7)
            .unwrap(),
        SourceIntentRestoreOutcome::BlockedPendingConfirmation {
            reason: BlockedConfirmationReason::CorruptedOrIncompleteIntent,
            ..
        }
    ));
    rt7.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

#[test]
fn route_install_receipts_blocked_states_leaf_projection_fence_and_slot_dependency_summary() {
    let (rt, profile, reg) = build_host_with_one_setting();
    let route_id = RouteId::from_bytes([0x71; 16]);
    let adapter_id = RouteAdapterId::from_bytes([0x72; 16]);
    let leaf = RouteLeafTarget {
        setting_id: reg.setting_id,
        model_entry_id: reg.model_entry_ids[0],
        binding_id: BindingId::from_bytes([0x31; 16]),
        operation: OperationKind::OpenAiResponses,
        is_gateway_entry: false,
        opaque_downstream_accepted: false,
    };

    let make_draft = |ver: &str, pure_pref: bool| RouteDraft {
        route_id,
        profile_id: profile.clone(),
        adapter_id,
        source_version: VersionLabel::new(ver).unwrap(),
        mode: RouteMode::Aggregation,
        verification_level: IntegrationLevel::RouteEgress,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        aliases: vec![RouteAliasDef {
            wire_model_id: ProviderModelId::new("alias-work").unwrap(),
            target: RouteAliasTarget::Leaf(leaf),
            is_explicit_default: false,
            enabled: true,
        }],
        groups: Vec::new(),
        uninterpreted_semantics: Vec::new(),
        pure_preference_only: pure_pref,
        estimated_projection_bytes: 512,
    };

    // 1. Publish MAX_ROUTE_RECEIPTS_PER_ROUTE + 2 projections; verify bounded receipt ring & audit.
    let mut expected_route_rev = 0u64;
    let mut expected_intent_gen = 0u64;
    let mut issued_gens = Vec::new();
    for i in 0..(MAX_ROUTE_RECEIPTS_PER_ROUTE + 2) {
        let draft = make_draft(&format!("1.0.{i}"), i > 0);
        let prepared = compile_route_projection(&draft).unwrap();
        let ticket = rt
            .approve_route_draft(
                draft,
                expected_route_rev,
                expected_intent_gen,
                1_000,
                10_000,
            )
            .unwrap();
        let receipt = rt
            .publish_route_projection(ticket, prepared, 1_000)
            .unwrap();
        expected_route_rev = receipt.installed_route_rev;
        expected_intent_gen = receipt.route_intent_gen;
        issued_gens.push(receipt.route_intent_gen);
    }

    // Oldest 2 receipts evicted; latest 8 receipts queryable by exact route_intent_gen!
    assert_eq!(
        rt.route_install_receipt(&profile, route_id, issued_gens[0])
            .unwrap(),
        None
    );
    assert_eq!(
        rt.route_install_receipt(&profile, route_id, issued_gens[1])
            .unwrap(),
        None
    );
    for &intent_gen in &issued_gens[2..] {
        let found = rt
            .route_install_receipt(&profile, route_id, intent_gen)
            .unwrap()
            .expect("retained receipt must be queryable");
        assert_eq!(found.route_intent_gen, intent_gen);
        assert_eq!(found.route_id, route_id);
    }
    let audit_events = rt.drain_host_audit_events().unwrap();
    assert!(
        audit_events
            .iter()
            .any(|e| e.action == HostAuditAction::RouteProjectionPublish)
    );

    // 2. Trusted host SlotDependencySummary accurately reports referencing settings, selection,
    //    and active route IDs before any destructive slot action!
    rt.confirm_source_selection(
        &profile,
        0,
        SelectedSource::Nexus {
            setting_id: reg.setting_id,
            model_entry_id: reg.model_entry_ids[0],
            operation: OperationKind::OpenAiResponses,
        },
    )
    .unwrap();
    let summary = rt.slot_dependency_summary(reg.slot_id).unwrap();
    assert_eq!(summary.slot_id, reg.slot_id);
    assert_eq!(summary.profile_id, profile);
    assert_eq!(summary.referencing_settings, vec![reg.setting_id]);
    assert!(summary.selected_by_profile);
    assert_eq!(summary.active_route_ids, vec![route_id]);
    assert_eq!(summary.active_grant_count, 0);

    // 3. Leaf PendingApply projection blocks BOTH in-flight route admission AND new route publish!
    let route_attempt = rt
        .prepare_route_attempt(
            &profile,
            route_id,
            Some(&ProviderModelId::new("alias-work").unwrap()),
            leaf,
        )
        .unwrap();
    let dest = CanonicalDestination::parse_https("https://api.work.example.test/v1").unwrap();
    let evidence = DialedConnectionEvidence {
        dialed_destination: dest,
        resolved_ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        verified_tls_server_name: "api.work.example.test".to_string(),
        tls_chain_verified: true,
        tls_boundary: TlsBoundary::Direct,
        proxy_authority: None,
        followed_redirect: false,
        reused_from_pool: false,
        pool_policy_epoch: 1,
        current_policy_epoch: 1,
    };
    let verified = VerifiedConnection::verify_route_with_egress_policy(
        &route_attempt,
        &evidence,
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();

    let proj_ticket = rt
        .begin_setting_projection_update(&profile, reg.setting_id)
        .unwrap();
    let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
    assert_eq!(
        rt.admit_route_attempt_record_into(&route_attempt, &verified, &mut auth),
        Err(NexusError::Unavailable)
    );
    assert!(auth.as_bytes().is_empty());
    route_attempt.finish();

    // Publish leaf projection back to Applied so route dispatch works again.
    rt.publish_setting_projection(proj_ticket).unwrap();

    // 4. mark_route_restart_required & mark_route_unknown close active dispatch & fence stale tickets.
    let rr_rev = rt.mark_route_restart_required(&profile, route_id).unwrap();
    let snap_rr = rt.route_projection_snapshot(&profile, route_id).unwrap();
    assert_eq!(snap_rr.state, RouteEntryState::RestartRequired);
    assert_eq!(snap_rr.active_route_rev, rr_rev);
    assert_eq!(
        rt.prepare_route_attempt(&profile, route_id, None, leaf)
            .err(),
        Some(NexusError::Forbidden)
    );

    let unk_rev = rt.mark_route_unknown(&profile, route_id).unwrap();
    let snap_unk = rt.route_projection_snapshot(&profile, route_id).unwrap();
    assert_eq!(snap_unk.state, RouteEntryState::Unknown);
    assert_eq!(snap_unk.active_route_rev, unk_rev);
    assert_eq!(
        rt.prepare_route_attempt(&profile, route_id, None, leaf)
            .err(),
        Some(NexusError::Forbidden)
    );

    // SlotDependencySummary drops route_id once route is no longer Applied.
    let summary_after = rt.slot_dependency_summary(reg.slot_id).unwrap();
    assert!(summary_after.active_route_ids.is_empty());

    // Recovering via a fresh approved draft restores Applied state cleanly.
    let recover_draft = make_draft("2.0.0", false);
    let recover_prepared = compile_route_projection(&recover_draft).unwrap();
    let recover_ticket = rt
        .approve_route_draft(
            recover_draft,
            snap_unk.active_route_rev,
            snap_unk.route_intent_gen,
            1_500,
            10_000,
        )
        .unwrap();
    let recover_receipt = rt
        .publish_route_projection(recover_ticket, recover_prepared, 2_000)
        .unwrap();
    assert_eq!(
        rt.route_projection_snapshot(&profile, route_id)
            .unwrap()
            .state,
        RouteEntryState::Applied
    );
    assert_eq!(
        rt.route_install_receipt(&profile, route_id, recover_receipt.route_intent_gen)
            .unwrap(),
        Some(recover_receipt)
    );

    // Confirm SettingId stays valid (unused import guard).
    let _: SettingId = reg.setting_id;
    rt.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

#[test]
fn startup_restore_blocks_invalid_target_or_max_rev_and_summary_tracks_pending_switch() {
    let (rt, profile, reg) = build_host_with_one_setting();
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let mgr = LocalPersistenceManager::new(Arc::clone(&backend), Arc::clone(&backend));

    // 1. Applying an Active(Nexus) state whose setting does not exist in this runtime MUST fail
    //    closed into BlockedPendingConfirmation(CorruptedOrIncompleteIntent) rather than resuming.
    let missing_nexus = SelectedSource::Nexus {
        setting_id: SettingId::from_bytes([0xde; 16]),
        model_entry_id: reg.model_entry_ids[0],
        operation: OperationKind::OpenAiResponses,
    };
    let applied_missing = rt
        .apply_restored_source_intent(&profile, SourceIntentState::Active(missing_nexus), 3)
        .unwrap();
    assert!(matches!(
        applied_missing.state,
        SourceIntentState::BlockedPendingConfirmation {
            reason: BlockedConfirmationReason::CorruptedOrIncompleteIntent,
            ..
        }
    ));
    assert_eq!(
        rt.begin_dispatch(&profile).err(),
        Some(NexusError::Forbidden)
    );
    assert_eq!(
        rt.apply_restored_source_intent(&profile, SourceIntentState::Unselected, u64::MAX),
        Err(NexusError::InvalidArgument)
    );

    // 2. Corrupted selection_rev == u64::MAX on disk MUST fail closed without poisoning runtime rev.
    backend
        .put_source_intent(SourceIntentRecord {
            profile_id: profile.clone(),
            selection_rev: u64::MAX,
            state: SourceIntentState::Unselected,
        })
        .unwrap();
    let restored_max = mgr
        .restore_mixed_source_intent_on_startup(&rt, &profile)
        .unwrap();
    assert!(matches!(
        restored_max,
        SourceIntentRestoreOutcome::BlockedPendingConfirmation {
            reason: BlockedConfirmationReason::CorruptedOrIncompleteIntent,
            ..
        }
    ));
    assert!(rt.source_intent_record(&profile).unwrap().selection_rev < u64::MAX);

    // 3. SlotDependencySummary reports `selected_by_profile == true` while PendingSwitch enters
    //    or drains away from a setting backed by the slot.
    let cur_rev = rt.source_intent_record(&profile).unwrap().selection_rev;
    let nexus_src = SelectedSource::Nexus {
        setting_id: reg.setting_id,
        model_entry_id: reg.model_entry_ids[0],
        operation: OperationKind::OpenAiResponses,
    };
    let (sw_in, _) = rt
        .begin_source_switch(&profile, cur_rev, nexus_src)
        .unwrap();
    assert!(
        rt.slot_dependency_summary(reg.slot_id)
            .unwrap()
            .selected_by_profile
    );
    let active_rec = rt
        .complete_source_switch(&sw_in, ShutdownDeadline::from_millis(200))
        .unwrap();
    assert!(
        rt.slot_dependency_summary(reg.slot_id)
            .unwrap()
            .selected_by_profile
    );

    // Begin switching away from Nexus to NoAuth: summary MUST keep `selected_by_profile == true`
    // while PendingSwitch is active until drain completes.
    let no_auth = SelectedSource::NoAuth(
        NoAuthTarget::loopback_http("http://127.0.0.1:11434/v1", OperationKind::OpenAiResponses)
            .unwrap(),
    );
    let (sw_out, _) = rt
        .begin_source_switch(&profile, active_rec.selection_rev, no_auth)
        .unwrap();
    assert!(
        rt.slot_dependency_summary(reg.slot_id)
            .unwrap()
            .selected_by_profile
    );
    rt.complete_source_switch(&sw_out, ShutdownDeadline::from_millis(200))
        .unwrap();
    assert!(
        !rt.slot_dependency_summary(reg.slot_id)
            .unwrap()
            .selected_by_profile
    );

    rt.stop(ShutdownDeadline::from_millis(500)).unwrap();
}
