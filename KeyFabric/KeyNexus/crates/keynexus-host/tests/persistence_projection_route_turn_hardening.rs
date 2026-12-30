#![forbid(unsafe_code)]

//! Regression tests for Branch 2 A-track hardening:
//! - `switch_source_durably` keeps profile paused until durable `Active` confirmation
//! - `recover_on_startup` + `restore_mixed_source_intent_on_startup` preserves `restored_from_backup`
//! - `NexusBuilder::restore_source_intent` preserves `selection_rev`
//! - stale setting projection build rejected when `dispatch_rev` advances concurrently
//! - binding immutability on slot reuse & percent-encoding rejection (`%3f`/`%23`/`%40`/`%0d`/`%0a`)
//! - host model block propagation across sibling settings sharing `binding_id` (including probes)
//! - early-final catalog page with `next_page_token` reports `PartialTruncated`
//! - migration deadline fail-closed without `now_ms` & `ApprovedLocalSummary` category validation
//! - stale pre-reorder turn step rejected without sealing turn; `reprepare_retry` route_rev fence;
//!   `admit_conditional_turn_ticket_with_egress_guarded_into` holds turn & host registration until drop
//! - route admission `selection_rev` & `source_state` checks, `reprepare_route_retry`,
//!   `mark_route_failed`, profile-wide group cap, and `Gateway` mode validation
//! - `RequestAdmitter` guarded admission, observation wakeups, and `Leased` slot support

#[path = "support/egress.rs"]
mod egress;

use std::sync::{Arc, Mutex};

use keynexus_core::{AuthBuffer, SecretInput};
use keynexus_host::{
    InMemoryPersistenceBackend, LocalNexusRuntime, LocalPersistenceManager, LocalSettingSpec,
    MetadataStoreBackend, ModelSpec, NexusBuilder, SelectionSpec, VerifiedConnection,
    compile_route_projection,
};
use keynexus_types::EgressNetworkPolicy;
use keynexus_types::limits::MAX_API_KEY_LEN;
use keynexus_types::{
    AllowedOperations, ApplicationId, AuthMode, BindingId, BlockedConfirmationReason,
    CanonicalDestination, CatalogCompleteness, CatalogModelItem, CatalogPageDraft,
    CatalogQueryScope, ConversationLeaf, ConversationTargetMode, DisplayLabel,
    DurableSourceSwitchOutcome, EndpointId, ExistingEntryId, ExistingTarget, HostRunId,
    IntegrationLevel, MigrationContextPolicy, NexusError, OperationKind, PersistedMetadataRecord,
    ProbeKind, ProfileId, ProviderBinding, ProviderId, ProviderModelId, RouteAdapterId,
    RouteAliasDef, RouteAliasTarget, RouteDraft, RouteEntryState, RouteGroupDef, RouteGroupId,
    RouteGroupMemberRef, RouteId, RouteLeafTarget, RouteMode, RoutePolicyKind, SelectedSource,
    SettingId, ShutdownDeadline, SlotAccessPolicy, SourceIntentRecord, SourceIntentRestoreOutcome,
    SourceIntentState, StorageError, TurnState, UpstreamPageToken, VersionLabel,
};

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

fn make_model(name: &str) -> ModelSpec {
    ModelSpec {
        provider_model_id: ProviderModelId::new(name).unwrap(),
        label: DisplayLabel::new(name).unwrap(),
        operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        enabled: true,
    }
}

/// Wrapper metadata store that runs a hook right when `put_source_intent` receives an `Active`
/// record, verifying the runtime profile is STILL paused in `PendingSwitch` prior to durable commit.
struct HookedMetadata {
    inner: Arc<InMemoryPersistenceBackend>,
    runtime: Arc<LocalNexusRuntime>,
    profile_id: ProfileId,
    observed_dispatch_during_active_put: Arc<Mutex<Option<Result<(), NexusError>>>>,
}

impl MetadataStoreBackend for HookedMetadata {
    fn schema_version(&self) -> Result<u32, StorageError> {
        self.inner.schema_version()
    }
    fn get_entry(
        &self,
        setting_id: SettingId,
    ) -> Result<Option<PersistedMetadataRecord>, StorageError> {
        self.inner.get_entry(setting_id)
    }
    fn list_entries(&self) -> Result<Vec<PersistedMetadataRecord>, StorageError> {
        self.inner.list_entries()
    }
    fn put_entry(&self, record: PersistedMetadataRecord) -> Result<(), StorageError> {
        self.inner.put_entry(record)
    }
    fn read_exit_marker(&self) -> Result<Option<keynexus_types::CleanExitMarker>, StorageError> {
        self.inner.read_exit_marker()
    }
    fn write_exit_marker(
        &self,
        marker: keynexus_types::CleanExitMarker,
    ) -> Result<(), StorageError> {
        self.inner.write_exit_marker(marker)
    }
    fn atomic_startup_transition(
        &self,
        new_host_run_id: HostRunId,
        revoke_all_auto_recovery: bool,
    ) -> Result<Vec<PersistedMetadataRecord>, StorageError> {
        self.inner
            .atomic_startup_transition(new_host_run_id, revoke_all_auto_recovery)
    }
    fn get_source_intent(
        &self,
        profile_id: &ProfileId,
    ) -> Result<Option<SourceIntentRecord>, StorageError> {
        self.inner.get_source_intent(profile_id)
    }
    fn put_source_intent(&self, record: SourceIntentRecord) -> Result<(), StorageError> {
        if matches!(record.state, SourceIntentState::Active(_)) {
            let probe = self
                .runtime
                .prepare_selected_dispatch(&self.profile_id)
                .map(|_| ());
            *self.observed_dispatch_during_active_put.lock().unwrap() = Some(probe);
        }
        self.inner.put_source_intent(record)
    }
}

#[test]
fn durable_source_switch_keeps_profile_paused_until_active_persisted_and_backup_flag_survives_recover()
 {
    let profile_id = ProfileId::new("default").unwrap();
    let mut builder = NexusBuilder::new(ApplicationId::new("app.persist").unwrap());
    builder
        .register_profile(profile_id.clone(), DisplayLabel::new("Default").unwrap())
        .unwrap();
    let setting = builder
        .register_local_setting(
            &profile_id,
            LocalSettingSpec {
                label: DisplayLabel::new("Primary").unwrap(),
                slot_label: None,
                binding: make_binding(1, "https://api.example.com/v1"),
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![make_model("gpt-4.1")],
            },
        )
        .unwrap();
    let started = builder.start_local().unwrap();
    let runtime = Arc::new(started.runtime);
    runtime
        .local_admin(setting.slot_id)
        .unwrap()
        .set_local(0, SecretInput::from_bytes(b"synthetic-switch-key").unwrap())
        .unwrap();

    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let observed = Arc::new(Mutex::new(None));
    let hooked = HookedMetadata {
        inner: Arc::clone(&backend),
        runtime: Arc::clone(&runtime),
        profile_id: profile_id.clone(),
        observed_dispatch_during_active_put: Arc::clone(&observed),
    };
    let manager = LocalPersistenceManager::new(Arc::clone(&backend), hooked);

    let target = SelectedSource::Nexus {
        setting_id: setting.setting_id,
        model_entry_id: setting.model_entry_ids[0],
        operation: OperationKind::OpenAiResponses,
    };
    let outcome = manager
        .switch_source_durably(
            &runtime,
            &profile_id,
            0,
            target,
            ShutdownDeadline::from_millis(500),
        )
        .unwrap();
    assert!(matches!(outcome, DurableSourceSwitchOutcome::Committed(_)));
    // During the durable `put_source_intent(Active)` call, new dispatches MUST still be paused (`Busy`).
    assert_eq!(
        *observed.lock().unwrap(),
        Some(Err(NexusError::Busy)),
        "profile opened dispatches before finalized Active intent was durably committed"
    );
    // After commit completes, dispatches open cleanly.
    let attempt = runtime.prepare_selected_dispatch(&profile_id).unwrap();
    drop(attempt);

    // Now test `recover_on_startup` followed by `restore_mixed_source_intent_on_startup` after backup restore!
    let existing_target = SelectedSource::Existing(ExistingTarget {
        existing_id: ExistingEntryId::new("legacy-openai").unwrap(),
        provider_model_id: None,
        operation: OperationKind::OpenAiResponses,
    });
    let sw = manager
        .switch_source_durably(
            &runtime,
            &profile_id,
            1,
            existing_target,
            ShutdownDeadline::from_millis(500),
        )
        .unwrap();
    assert!(matches!(sw, DurableSourceSwitchOutcome::Committed(_)));

    // Cleanly shut down the previous run, then simulate backup restore on the underlying backend
    // and boot a fresh runtime.
    manager
        .mark_clean_exit(&runtime, ShutdownDeadline::from_millis(500))
        .unwrap();
    backend.simulate_backup_restore();
    let mut b2 = NexusBuilder::new(ApplicationId::new("app.persist").unwrap());
    b2.register_profile(profile_id.clone(), DisplayLabel::new("Default").unwrap())
        .unwrap();
    // Also verify `NexusBuilder::restore_source_intent` preserves `selection_rev` and rejects u64::MAX.
    assert_eq!(
        b2.restore_source_intent(SourceIntentRecord {
            profile_id: profile_id.clone(),
            selection_rev: u64::MAX,
            state: SourceIntentState::Unselected,
        }),
        Err(NexusError::InvalidArgument)
    );
    b2.restore_source_intent(SourceIntentRecord {
        profile_id: profile_id.clone(),
        selection_rev: 7,
        state: SourceIntentState::Active(SelectedSource::Existing(ExistingTarget {
            existing_id: ExistingEntryId::new("legacy-openai").unwrap(),
            provider_model_id: None,
            operation: OperationKind::OpenAiResponses,
        })),
    })
    .unwrap();
    let rt2 = b2.start_local().unwrap().runtime;
    assert_eq!(
        rt2.source_intent_record(&profile_id).unwrap().selection_rev,
        7
    );

    let mgr2 = LocalPersistenceManager::new(Arc::clone(&backend), Arc::clone(&backend));
    // Calling `recover_on_startup` resets the on-disk exit marker, but MUST latch backup_restored
    // so `restore_mixed_source_intent_on_startup` still blocks `Active(Existing)` pending confirmation!
    let report = mgr2.recover_on_startup(&rt2).unwrap();
    assert!(!report.clean_previous_exit);
    let restored = mgr2
        .restore_mixed_source_intent_on_startup(&rt2, &profile_id)
        .unwrap();
    assert!(matches!(
        restored,
        SourceIntentRestoreOutcome::BlockedPendingConfirmation {
            reason: BlockedConfirmationReason::RestartRequiresConfirmation,
            ..
        }
    ));
}

#[test]
fn stale_setting_projection_binding_immutability_percent_encoding_and_sibling_model_block() {
    // 1. Percent-encoding rejects `?`, `#`, `@`, `\r`, `\n`.
    for bad in [
        "https://api.example.com/v1%3fadmin=1",
        "https://api.example.com/v1%23frag",
        "https://api.example.com/v1%40evil",
        "https://api.example.com/v1%0d%0aInjected",
    ] {
        assert_eq!(
            CanonicalDestination::parse_https(bad),
            Err(NexusError::InvalidDestination),
            "should reject {bad}"
        );
    }

    // 2. Build host with two settings sharing the same canonical slot/binding.
    let profile_id = ProfileId::new("default").unwrap();
    let mut builder = NexusBuilder::new(ApplicationId::new("app.binding").unwrap());
    builder
        .register_profile(profile_id.clone(), DisplayLabel::new("Default").unwrap())
        .unwrap();
    let b1 = make_binding(21, "https://api.example.com/v1");
    let s1 = builder
        .register_local_setting(
            &profile_id,
            LocalSettingSpec {
                label: DisplayLabel::new("S1").unwrap(),
                slot_label: None,
                binding: b1.clone(),
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![make_model("gpt-4.1")],
            },
        )
        .unwrap();
    let s2 = builder
        .register_local_setting(
            &profile_id,
            LocalSettingSpec {
                label: DisplayLabel::new("S2").unwrap(),
                slot_label: None,
                binding: make_binding(22, "https://other.example.com/v1"),
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![make_model("gpt-4.1")],
            },
        )
        .unwrap();
    let runtime = builder.start_local().unwrap().runtime;
    runtime
        .local_admin(s1.slot_id)
        .unwrap()
        .set_local(0, SecretInput::from_bytes(b"synthetic-shared-key").unwrap())
        .unwrap();

    // Binding immutability: reusing s1.slot_id with the SAME binding_id but a DIFFERENT destination
    // MUST fail with DestinationMismatch!
    let spoofed = make_binding(21, "https://attacker.example.com/v1");
    assert_eq!(
        runtime.approve_setting_binding_and_use(
            &profile_id,
            s2.setting_id,
            spoofed,
            s1.slot_id,
            None
        ),
        Err(NexusError::DestinationMismatch)
    );
    // Exact canonical binding succeeds!
    runtime
        .approve_setting_binding_and_use(&profile_id, s2.setting_id, b1.clone(), s1.slot_id, None)
        .unwrap();

    // 3. Stale setting projection build: advancing dispatch_rev concurrently (e.g. via set_model_enabled)
    // invalidates the pending build ticket so publish_setting_projection returns Conflict instead of Applied!
    let ticket = runtime
        .begin_setting_projection_update(&profile_id, s1.setting_id)
        .unwrap();
    runtime
        .set_model_enabled(&profile_id, s1.setting_id, 0, s1.model_entry_ids[0], true)
        .unwrap();
    assert_eq!(
        runtime.publish_setting_projection(ticket),
        Err(NexusError::Conflict)
    );
    // Fresh rebuild succeeds cleanly.
    let ticket2 = runtime
        .begin_setting_projection_update(&profile_id, s1.setting_id)
        .unwrap();
    runtime.publish_setting_projection(ticket2).unwrap();

    // 4. Host model block on S1 MUST propagate dispatch_rev and block a prepared billable
    // TestInference probe on sibling S2 sharing the same binding_id!
    let probe_ticket = runtime
        .begin_probe(
            &profile_id,
            s2.setting_id,
            ProbeKind::TestInference,
            Some(OperationKind::OpenAiResponses),
            Some(s2.model_entry_ids[0]),
            true,
        )
        .unwrap();
    let probe_attempt = runtime.prepare_probe_attempt(&probe_ticket).unwrap();
    let vconn = VerifiedConnection::verify_probe_with_egress_policy(
        &probe_attempt,
        &crate::egress::synthetic_direct(&b1.destination, "api.example.com"),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();

    // Host blocks ("gpt-4.1", OpenAiResponses) on S1 -> bumps S2's dispatch_rev too!
    runtime
        .set_host_model_block(
            &profile_id,
            s1.setting_id,
            ProviderModelId::new("gpt-4.1").unwrap(),
            OperationKind::OpenAiResponses,
            true,
        )
        .unwrap();
    let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
    assert!(matches!(
        runtime.admit_probe_auth_into(&probe_attempt, &vconn, &mut auth),
        Err(NexusError::Conflict | NexusError::ModelDisabled)
    ));
    assert!(auth.is_empty());

    // 5. Early-final catalog page with `next_page_token: Some(_)` MUST report `PartialTruncated`.
    let mut refresh = runtime
        .begin_catalog_refresh(
            &profile_id,
            s1.setting_id,
            CatalogQueryScope {
                operation: Some(OperationKind::OpenAiResponses),
                filter_prefix: None,
                public_reference_only: true,
            },
        )
        .unwrap();
    let page_draft = CatalogPageDraft {
        page_index: 0,
        items: vec![CatalogModelItem::new(
            ProviderModelId::new("gpt-4.1").unwrap(),
            Some(DisplayLabel::new("GPT-4.1").unwrap()),
            AllowedOperations::single(OperationKind::OpenAiResponses),
        )],
        decoded_bytes: 128,
        next_page_token: Some(UpstreamPageToken::new("cursor-page-2").unwrap()),
        truncated: false,
    };
    let snap = runtime
        .commit_catalog_refresh_page(&mut refresh, page_draft, true)
        .unwrap();
    assert_eq!(snap.completeness, CatalogCompleteness::PartialTruncated);

    // 6. Closed slot cannot be reused by approve_setting_binding_and_use.
    runtime
        .close_canonical_slot(&profile_id, s1.slot_id, true)
        .unwrap();
    assert_eq!(
        runtime.approve_setting_binding_and_use(&profile_id, s2.setting_id, b1, s1.slot_id, None),
        Err(NexusError::Closed)
    );
}

#[test]
fn conversation_migration_deadlines_stale_route_step_and_guarded_conditional_ticket() {
    let profile_id = ProfileId::new("default").unwrap();
    let mut builder = NexusBuilder::new(ApplicationId::new("app.conv").unwrap());
    builder
        .register_profile(profile_id.clone(), DisplayLabel::new("Default").unwrap())
        .unwrap();
    let b1 = make_binding(31, "https://a.example.com/v1");
    let b2 = make_binding(32, "https://b.example.com/v1");
    let s1 = builder
        .register_local_setting(
            &profile_id,
            LocalSettingSpec {
                label: DisplayLabel::new("A").unwrap(),
                slot_label: None,
                binding: b1.clone(),
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![make_model("model-a")],
            },
        )
        .unwrap();
    let s2 = builder
        .register_local_setting(
            &profile_id,
            LocalSettingSpec {
                label: DisplayLabel::new("B").unwrap(),
                slot_label: None,
                binding: b2.clone(),
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![make_model("model-b")],
            },
        )
        .unwrap();
    let runtime = builder.start_local().unwrap().runtime;
    runtime
        .local_admin(s1.slot_id)
        .unwrap()
        .set_local(0, SecretInput::from_bytes(b"synthetic-conv-key-a").unwrap())
        .unwrap();
    runtime
        .local_admin(s2.slot_id)
        .unwrap()
        .set_local(0, SecretInput::from_bytes(b"synthetic-conv-key-b").unwrap())
        .unwrap();

    let leaf_a = ConversationLeaf {
        setting_id: s1.setting_id,
        model_entry_id: s1.model_entry_ids[0],
        operation: OperationKind::OpenAiResponses,
    };
    let leaf_b = ConversationLeaf {
        setting_id: s2.setting_id,
        model_entry_id: s2.model_entry_ids[0],
        operation: OperationKind::OpenAiResponses,
    };
    // Duplicate leaves in register_route_group must be rejected.
    assert_eq!(
        runtime.register_route_group(&profile_id, vec![leaf_a, leaf_a]),
        Err(NexusError::InvalidArgument)
    );
    let group = runtime
        .register_route_group(&profile_id, vec![leaf_a, leaf_b])
        .unwrap();
    let conv_id = runtime
        .create_conversation(
            &profile_id,
            ConversationTargetMode::FollowRouteGroup {
                group_id: group.group_id,
            },
        )
        .unwrap();

    // 1. ApprovedLocalSummary rejects empty or control-char categories.
    assert_eq!(
        runtime.propose_conversation_switch(
            conv_id,
            ConversationTargetMode::FixedLeaf(leaf_b),
            MigrationContextPolicy::ApprovedLocalSummary {
                approved_categories: vec![],
            },
            true,
        ),
        Err(NexusError::InvalidArgument)
    );
    assert_eq!(
        runtime.propose_conversation_switch(
            conv_id,
            ConversationTargetMode::FixedLeaf(leaf_b),
            MigrationContextPolicy::ApprovedLocalSummary {
                approved_categories: vec!["bad\u{202E}cat".to_string()],
            },
            true,
        ),
        Err(NexusError::InvalidArgument)
    );

    // 2. Proposal WITH a deadline MUST fail closed if caller invokes `apply_conversation_switch` (no now_ms).
    let timed_prop = runtime
        .propose_conversation_switch_with_deadline(
            conv_id,
            ConversationTargetMode::FixedLeaf(leaf_b),
            MigrationContextPolicy::EmptyContext,
            true,
            Some(5_000),
        )
        .unwrap();
    assert_eq!(
        runtime.apply_conversation_switch(conv_id, timed_prop.proposal_id),
        Err(NexusError::Forbidden)
    );

    // 3. Stale pre-reorder turn step: prepare step under route_rev=0, reorder group (route_rev=1)
    // while keeping leaf A valid -> stale step is rejected with Conflict WITHOUT sealing turn,
    // and a fresh step at route_rev=1 succeeds on pinned leaf A (`21` §3.4 & G19)!
    let turn = runtime.open_conversation_turn(conv_id).unwrap();
    let stale_step = runtime.prepare_turn_step(conv_id, turn.turn_id).unwrap();
    let stale_conn = VerifiedConnection::verify_with_egress_policy(
        &stale_step,
        &crate::egress::synthetic_direct(&b1.destination, "a.example.com"),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();

    // Pure preference reorder: B moves ahead of A, advancing route_rev 0 -> 1.
    runtime
        .reorder_route_group_preferences(
            &profile_id,
            group.group_id,
            &[
                group.members[1].member_use_id,
                group.members[0].member_use_id,
            ],
        )
        .unwrap();

    let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
    assert_eq!(
        runtime.admit_prepared_auth_into(&stale_step, &stale_conn, &mut auth),
        Err(NexusError::Conflict)
    );
    assert!(auth.is_empty());
    // Turn is NOT sealed!
    assert_eq!(
        runtime.conversation_state(conv_id).unwrap().turn_state,
        TurnState::Active {
            turn_id: turn.turn_id
        }
    );
    // Retrying the old logical request under the changed route_rev is also refused by reprepare_retry!
    assert_eq!(
        runtime
            .reprepare_retry(&stale_step, turn.credential_rev)
            .err(),
        Some(NexusError::Conflict)
    );
    drop(stale_step);

    // Fresh step prepared at route_rev=1 succeeds on pinned leaf A!
    let fresh_step = runtime.prepare_turn_step(conv_id, turn.turn_id).unwrap();
    let fresh_conn = VerifiedConnection::verify_with_egress_policy(
        &fresh_step,
        &crate::egress::synthetic_direct(&b1.destination, "a.example.com"),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();
    runtime
        .admit_prepared_auth_into(&fresh_step, &fresh_conn, &mut auth)
        .unwrap();
    assert_eq!(auth.as_bytes(), b"synthetic-conv-key-a");
    auth.clear();
    drop(fresh_step);

    // 4. Guarded conditional turn ticket holds active step & host registration until dropped!
    let ticket = runtime
        .issue_conditional_turn_ticket(conv_id, turn.turn_id, 1_000, 5_000)
        .unwrap();
    assert_eq!(ticket.expected_route_rev, Some(1));
    let (guard_attempt, admitted) = runtime
        .admit_conditional_turn_ticket_with_egress_guarded_into(
            &ticket,
            &crate::egress::synthetic_direct(&b1.destination, "a.example.com"),
            &EgressNetworkPolicy::public_direct(),
            2_000,
            &mut auth,
        )
        .unwrap();
    assert_eq!(admitted.admission.credential_rev, 1);
    // While `guard_attempt` is held, the turn cannot be completed (`Busy`) and host registration is live.
    assert_eq!(
        runtime.complete_conversation_turn(conv_id, turn.turn_id),
        Err(NexusError::Busy)
    );
    assert!(runtime.active_registrations() >= 1);
    auth.clear();
    drop(guard_attempt);
    // Once dropped, turn completes cleanly.
    assert_eq!(
        runtime.complete_conversation_turn(conv_id, turn.turn_id),
        Ok(1)
    );
}

#[test]
fn route_selection_rev_source_state_retry_pinning_mark_failed_and_gateway_consistency() {
    let profile_id = ProfileId::new("default").unwrap();
    let mut builder = NexusBuilder::new(ApplicationId::new("app.route").unwrap());
    builder
        .register_profile(profile_id.clone(), DisplayLabel::new("Default").unwrap())
        .unwrap();
    let b1 = make_binding(41, "https://r1.example.com/v1");
    let s1 = builder
        .register_local_setting(
            &profile_id,
            LocalSettingSpec {
                label: DisplayLabel::new("R1").unwrap(),
                slot_label: None,
                binding: b1.clone(),
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![make_model("gpt-4.1")],
            },
        )
        .unwrap();
    let runtime = builder.start_local().unwrap().runtime;
    runtime
        .local_admin(s1.slot_id)
        .unwrap()
        .set_local(0, SecretInput::from_bytes(b"synthetic-route-key").unwrap())
        .unwrap();

    let leaf = RouteLeafTarget {
        setting_id: s1.setting_id,
        model_entry_id: s1.model_entry_ids[0],
        binding_id: b1.binding_id,
        operation: OperationKind::OpenAiResponses,
        is_gateway_entry: false,
        opaque_downstream_accepted: false,
    };
    let route_id = RouteId::from_bytes([1; 16]);
    let adapter_id = RouteAdapterId::from_bytes([2; 16]);

    // 1. `Gateway` verification level on non-GatewayEntry mode MUST be rejected.
    let bad_gateway_draft = RouteDraft {
        route_id,
        profile_id: profile_id.clone(),
        adapter_id,
        source_version: VersionLabel::new("1.0.0").unwrap(),
        mode: RouteMode::Group,
        verification_level: IntegrationLevel::Gateway,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        aliases: vec![RouteAliasDef {
            wire_model_id: ProviderModelId::new("fast").unwrap(),
            target: RouteAliasTarget::Leaf(leaf),
            enabled: true,
            is_explicit_default: false,
        }],
        groups: vec![],
        uninterpreted_semantics: vec![],
        pure_preference_only: false,
        estimated_projection_bytes: 512,
    };
    assert_eq!(
        runtime.approve_route_draft(bad_gateway_draft, 0, 0, 1_000, 10_000),
        Err(NexusError::InvalidArgument)
    );

    // 2. Valid native route install + admission + selection_rev fence + reprepare_route_retry.
    let valid_draft = RouteDraft {
        route_id,
        profile_id: profile_id.clone(),
        adapter_id,
        source_version: VersionLabel::new("1.0.0").unwrap(),
        mode: RouteMode::Aggregation,
        verification_level: IntegrationLevel::NexusHost,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        aliases: vec![RouteAliasDef {
            wire_model_id: ProviderModelId::new("fast").unwrap(),
            target: RouteAliasTarget::Leaf(leaf),
            enabled: true,
            is_explicit_default: false,
        }],
        groups: vec![],
        uninterpreted_semantics: vec![],
        pure_preference_only: false,
        estimated_projection_bytes: 512,
    };
    let ticket = runtime
        .approve_route_draft(valid_draft.clone(), 0, 0, 1_000, 10_000)
        .unwrap();
    let prepared_proj = compile_route_projection(&valid_draft).unwrap();
    runtime
        .publish_route_projection(ticket, prepared_proj, 2_000)
        .unwrap();

    let attempt1 = runtime
        .prepare_route_attempt(
            &profile_id,
            route_id,
            Some(&ProviderModelId::new("fast").unwrap()),
            leaf,
        )
        .unwrap();
    // Version-pinned retry succeeds while selection/route/credential are unchanged.
    let retry_attempt = runtime.reprepare_route_retry(&attempt1, 1).unwrap();
    let vconn_retry = VerifiedConnection::verify_route_with_egress_policy(
        &retry_attempt,
        &crate::egress::synthetic_direct(&b1.destination, "r1.example.com"),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();
    let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
    runtime
        .admit_route_attempt_into(&retry_attempt, &vconn_retry, &mut auth)
        .unwrap();
    assert_eq!(auth.as_bytes(), b"synthetic-route-key");
    auth.clear();

    // Advance profile `selection_rev` -> previously prepared `attempt1` MUST fail admission (`Conflict`)!
    runtime
        .confirm_selection(
            0,
            SelectionSpec {
                profile_id: profile_id.clone(),
                setting_id: s1.setting_id,
                model_entry_id: Some(s1.model_entry_ids[0]),
                operation: OperationKind::OpenAiResponses,
            },
        )
        .unwrap();
    let vconn1 = VerifiedConnection::verify_route_with_egress_policy(
        &attempt1,
        &crate::egress::synthetic_direct(&b1.destination, "r1.example.com"),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();
    assert_eq!(
        runtime.admit_route_attempt_into(&attempt1, &vconn1, &mut auth),
        Err(NexusError::Conflict)
    );
    assert_eq!(
        runtime.reprepare_route_retry(&attempt1, 1).err(),
        Some(NexusError::Conflict)
    );
    drop(attempt1);
    drop(retry_attempt);

    // Switching profile to Existing blocks new route attempts (`Forbidden`).
    runtime
        .confirm_source_selection(
            &profile_id,
            1,
            SelectedSource::Existing(ExistingTarget {
                existing_id: ExistingEntryId::new("legacy").unwrap(),
                provider_model_id: None,
                operation: OperationKind::OpenAiResponses,
            }),
        )
        .unwrap();
    assert_eq!(
        runtime
            .prepare_route_attempt(
                &profile_id,
                route_id,
                Some(&ProviderModelId::new("fast").unwrap()),
                leaf,
            )
            .err(),
        Some(NexusError::Forbidden)
    );

    // 3. `mark_route_failed` transitions route cleanly to `RouteEntryState::Failed`.
    runtime.mark_route_failed(&profile_id, route_id).unwrap();
    assert_eq!(
        runtime
            .route_projection_snapshot(&profile_id, route_id)
            .unwrap()
            .state,
        RouteEntryState::Failed
    );

    // 4. Profile-wide group cap (`MAX_ROUTE_GROUPS_PER_PROFILE = 128`) summed across routes!
    let make_groups_draft = |rid_byte: u8, start_gid: u16, count: u16| {
        let groups: Vec<RouteGroupDef> = (0..count)
            .map(|i| {
                let mut bytes = [0u8; 16];
                let idx = start_gid + i;
                bytes[0] = (idx >> 8) as u8;
                bytes[1] = (idx & 0xff) as u8;
                RouteGroupDef {
                    group_id: RouteGroupId::from_bytes(bytes),
                    public_alias: None,
                    enabled: true,
                    policy_kind: RoutePolicyKind::Order,
                    members: vec![RouteGroupMemberRef::Leaf(leaf)],
                }
            })
            .collect();
        RouteDraft {
            route_id: RouteId::from_bytes([rid_byte; 16]),
            profile_id: profile_id.clone(),
            adapter_id,
            source_version: VersionLabel::new("1.0.0").unwrap(),
            mode: RouteMode::Group,
            verification_level: IntegrationLevel::NexusHost,
            allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
            aliases: vec![],
            groups,
            uninterpreted_semantics: vec![],
            pure_preference_only: false,
            estimated_projection_bytes: 1024,
        }
    };
    let d_a = make_groups_draft(10, 1, 80);
    let _t_a = runtime
        .approve_route_draft(d_a, 0, 0, 5_000, 10_000)
        .unwrap();
    // 80 + 49 = 129 > 128 -> LimitExceeded even though single draft has only 49 <= 128 groups!
    let d_b = make_groups_draft(11, 100, 49);
    assert_eq!(
        runtime.approve_route_draft(d_b, 0, 0, 5_000, 10_000),
        Err(NexusError::LimitExceeded)
    );
}

#[cfg(feature = "control")]
#[test]
fn request_admitter_supports_leased_slot_guarded_drain_and_observation_notification() {
    use std::time::Duration;

    use keynexus_core::{ManualClock, VerifiedDestinationRef};
    use keynexus_host::{BindingDisclosureSpec, ControlStartConfig};
    use keynexus_types::{
        AcquireMode, AuthScheme, CertFingerprint, GrantCapabilities, OfferId, PairingOffer,
        SlotVisibility, TargetAddress, TlsBoundary, VerifiedPeerIdentity,
    };

    let profile_id = ProfileId::new("default").unwrap();
    let mut builder = NexusBuilder::new(ApplicationId::new("app.admitter").unwrap());
    builder
        .register_profile(profile_id.clone(), DisplayLabel::new("Default").unwrap())
        .unwrap();
    let b1 = make_binding(51, "https://lease.example.com/v1");
    let s1 = builder
        .register_local_setting(
            &profile_id,
            LocalSettingSpec {
                label: DisplayLabel::new("LeasedSlot").unwrap(),
                slot_label: None,
                binding: b1.clone(),
                access_policy: SlotAccessPolicy {
                    visibility: SlotVisibility::Public,
                    discover: true,
                    pair: true,
                    inspect: true,
                    write_credential: true,
                    get_key: false,
                    preview_config: false,
                    write_config: false,
                },
                initial_models: vec![make_model("gpt-4.1")],
            },
        )
        .unwrap();
    let runtime = builder.start_local().unwrap().runtime;
    let clock = ManualClock::new(10_000);
    let ctrl = runtime
        .start_control(ControlStartConfig {
            clock: clock.clone(),
            server_ca_der: vec![0x30, 0x82, 0x01, 0x0a],
            server_leaf_sha256: CertFingerprint::from_bytes([0xaa; 32]),
            registry_label: None,
        })
        .unwrap();
    ctrl.mark_listener_ready(ctrl.control_runtime_id()).unwrap();

    let admin = runtime.local_admin(s1.slot_id).unwrap();
    admin.allow_external(0).unwrap();
    let rt_id = ctrl.control_runtime_id();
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
            s1.slot_id,
            offer,
            GrantCapabilities {
                inspect: true,
                write: true,
                ..GrantCapabilities::empty()
            },
            60_000,
            Some(BindingDisclosureSpec {
                audience: "lease.example.com".to_string(),
                dialect: ProviderId::new("openai").unwrap(),
                api_version: None,
                auth_scheme: AuthScheme::Bearer,
                scope: None,
                tls_boundary: TlsBoundary::Direct,
            }),
        )
        .unwrap();
    let (rev, mat) = ctrl.approve_grant(&pending).unwrap();
    let grant_id = mat.approval.grant_id;
    let target = TargetAddress {
        instance_id: rt_id.instance_id,
        epoch: rt_id.epoch,
        profile_id: profile_id.clone(),
        slot_id: s1.slot_id,
    };
    let peer = VerifiedPeerIdentity {
        instance_id: rt_id.instance_id,
        epoch: rt_id.epoch,
        client_leaf_sha256: CertFingerprint::from_bytes([2; 32]),
    };
    let conn = ctrl.accept_connection().unwrap();
    ctrl.bind_target(conn, Some(peer), target.clone(), grant_id)
        .unwrap();
    ctrl.acquire(
        conn,
        &target,
        grant_id,
        1,
        rev,
        AcquireMode::Unleased,
        30_000,
        SecretInput::from_bytes(b"synthetic-leased-admitter-key").unwrap(),
        None,
    )
    .unwrap();

    let mut sub = runtime.subscribe().unwrap();
    let admitter = runtime.request_admitter(s1.slot_id).unwrap();
    let vref = VerifiedDestinationRef {
        host_run_id: runtime.host_run_id(),
        slot_id: s1.slot_id,
        binding_id: b1.binding_id,
    };
    let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
    let (guard, record) = admitter
        .admit_auth_guarded_into(vref, None, &mut auth)
        .unwrap();
    assert_eq!(auth.as_bytes(), b"synthetic-leased-admitter-key");
    assert_eq!(record.len, b"synthetic-leased-admitter-key".len());

    // First admission on new credential_rev MUST notify subscribers!
    assert!(
        sub.wait_change(Duration::from_millis(50))
            .unwrap()
            .is_some()
    );

    // While `guard` is held, `stop_control` cannot finish draining (`ShutdownTimeout`).
    assert_eq!(
        runtime.stop_control(ShutdownDeadline::from_millis(20)),
        Err(NexusError::ShutdownTimeout)
    );
    auth.clear();
    drop(guard);
    // Once guard drops, control drains cleanly to Stopped.
    runtime
        .stop_control(ShutdownDeadline::from_millis(500))
        .unwrap();
}
