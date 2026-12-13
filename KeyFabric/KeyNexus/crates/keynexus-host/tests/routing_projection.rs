#![forbid(unsafe_code)]

use keynexus_core::{AuthBuffer, SecretInput};
use keynexus_host::{
    LocalSettingSpec, ModelSpec, NexusBuilder, VerifiedConnection, compile_route_projection,
};
use keynexus_types::limits::{
    MAX_API_KEY_LEN, MAX_ROUTE_GROUP_DIRECT_MEMBERS, MAX_ROUTE_PROJECTION_BYTES,
};
use keynexus_types::{
    AllowedOperations, ApplicationId, AuthMode, BindingId, CanonicalDestination, DisplayLabel,
    EndpointId, IntegrationLevel, NexusError, OperationKind, ProfileId, ProviderBinding,
    ProviderId, ProviderModelId, RouteAdapterId, RouteAliasDef, RouteAliasTarget, RouteDraft,
    RouteEntryState, RouteGroupDef, RouteGroupId, RouteGroupMemberRef, RouteId, RouteLeafTarget,
    RouteMode, RoutePolicyKind, ShutdownDeadline, SlotAccessPolicy, UninterpretedSemantic,
    VersionLabel,
};

fn test_binding(seed: u8, url: &str) -> ProviderBinding {
    ProviderBinding {
        binding_id: BindingId::from_bytes([seed; 16]),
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

fn direct_leaf(
    setting_id: keynexus_types::SettingId,
    model_entry_id: keynexus_types::ModelEntryId,
    binding_id: BindingId,
) -> RouteLeafTarget {
    RouteLeafTarget {
        setting_id,
        model_entry_id,
        binding_id,
        operation: OperationKind::OpenAiResponses,
        is_gateway_entry: false,
        opaque_downstream_accepted: false,
    }
}

#[test]
fn out_of_order_b_and_c_publish_cancellation_never_resurrects_b_and_ticket_replay_expiry() {
    let mut builder = NexusBuilder::new(ApplicationId::new("route-bc-app").unwrap());
    let p1 = ProfileId::new("default").unwrap();
    builder
        .register_profile(p1.clone(), DisplayLabel::new("Default").unwrap())
        .unwrap();

    let b_a = test_binding(1, "https://vendor-a.example.com/v1");
    let b_b = test_binding(2, "https://vendor-b.example.com/v1");
    let reg_a = builder
        .register_local_setting(
            &p1,
            LocalSettingSpec {
                label: DisplayLabel::new("Vendor A").unwrap(),
                slot_label: None,
                binding: b_a.clone(),
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("fast").unwrap(),
                    label: DisplayLabel::new("Fast A").unwrap(),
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
                label: DisplayLabel::new("Vendor B").unwrap(),
                slot_label: None,
                binding: b_b.clone(),
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("fast").unwrap(),
                    label: DisplayLabel::new("Fast B").unwrap(),
                    operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                    enabled: true,
                }],
            },
        )
        .unwrap();

    let runtime = builder.start_local().unwrap().runtime;
    runtime
        .local_admin(reg_a.slot_id)
        .unwrap()
        .set_local(0, SecretInput::from_bytes(b"kf_synth_route_a").unwrap())
        .unwrap();
    runtime
        .local_admin(reg_b.slot_id)
        .unwrap()
        .set_local(0, SecretInput::from_bytes(b"kf_synth_route_b").unwrap())
        .unwrap();

    let route_id = RouteId::from_bytes([0x10; 16]);
    let adapter_id = RouteAdapterId::from_bytes([0x20; 16]);
    let group_id = RouteGroupId::from_bytes([0x30; 16]);
    let leaf_a = direct_leaf(reg_a.setting_id, reg_a.model_entry_ids[0], b_a.binding_id);
    let leaf_b = direct_leaf(reg_b.setting_id, reg_b.model_entry_ids[0], b_b.binding_id);

    let make_group_draft =
        |members: Vec<RouteGroupMemberRef>, policy: RoutePolicyKind, pure_pref: bool| RouteDraft {
            route_id,
            profile_id: p1.clone(),
            adapter_id,
            source_version: VersionLabel::new("1.0.0").unwrap(),
            mode: RouteMode::Group,
            verification_level: IntegrationLevel::RouteEgress,
            allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
            aliases: vec![RouteAliasDef {
                wire_model_id: ProviderModelId::new("grp-fast").unwrap(),
                target: RouteAliasTarget::Group(group_id),
                is_explicit_default: false,
                enabled: true,
            }],
            groups: vec![RouteGroupDef {
                group_id,
                public_alias: Some(ProviderModelId::new("grp-fast").unwrap()),
                enabled: true,
                policy_kind: policy,
                members,
            }],
            uninterpreted_semantics: Vec::new(),
            pure_preference_only: pure_pref,
            estimated_projection_bytes: 1024,
        };

    // Install initial projection A: [leaf_a, leaf_b]
    let draft_a = make_group_draft(
        vec![
            RouteGroupMemberRef::Leaf(leaf_a),
            RouteGroupMemberRef::Leaf(leaf_b),
        ],
        RoutePolicyKind::Order,
        false,
    );
    let ticket_a = runtime
        .approve_route_draft(draft_a.clone(), 0, 0, 1_000, 10_000)
        .unwrap();
    let prep_a = compile_route_projection(&draft_a).unwrap();
    let receipt_a = runtime
        .publish_route_projection(ticket_a, prep_a, 1_500)
        .unwrap();
    assert_eq!(receipt_a.installed_route_rev, 1);

    // Approve B (pure preference reorder: [leaf_b, leaf_a]) based on active A (rev 1, gen 1).
    let draft_b = make_group_draft(
        vec![
            RouteGroupMemberRef::Leaf(leaf_b),
            RouteGroupMemberRef::Leaf(leaf_a),
        ],
        RoutePolicyKind::Order,
        true,
    );
    let ticket_b = runtime
        .approve_route_draft(draft_b.clone(), 1, 1, 2_000, 10_000)
        .unwrap();
    let prep_b = compile_route_projection(&draft_b).unwrap();
    assert_eq!(ticket_b.route_intent_gen, 2);

    // Active projection A MUST remain serving while pure-preference B is pending!
    let snap_while_b = runtime.route_projection_snapshot(&p1, route_id).unwrap();
    assert_eq!(snap_while_b.state, RouteEntryState::Applied);
    assert_eq!(snap_while_b.active_route_rev, 1);

    // Approve C (pure preference weight policy) based on same active A (rev 1, gen 2).
    let draft_c = make_group_draft(
        vec![
            RouteGroupMemberRef::Leaf(leaf_b),
            RouteGroupMemberRef::Leaf(leaf_a),
        ],
        RoutePolicyKind::Weight,
        true,
    );
    let ticket_c = runtime
        .approve_route_draft(draft_c.clone(), 1, 2, 2_500, 10_000)
        .unwrap();
    let prep_c = compile_route_projection(&draft_c).unwrap();
    assert_eq!(ticket_c.route_intent_gen, 3);

    // Even while C is still preparing (NOT installed), late publish of B MUST fail!
    assert_eq!(
        runtime.publish_route_projection(ticket_b.clone(), prep_b.clone(), 3_000),
        Err(NexusError::Conflict)
    );
    assert_eq!(
        runtime
            .route_projection_snapshot(&p1, route_id)
            .unwrap()
            .active_route_rev,
        1
    );

    // Cancelling C advances route_intent_gen to 4 and MUST NOT resurrect B!
    let gen_after_cancel = runtime.cancel_route_intent(&p1, route_id, 3).unwrap();
    assert_eq!(gen_after_cancel, 4);
    assert_eq!(
        runtime.publish_route_projection(ticket_b, prep_b, 3_100),
        Err(NexusError::Conflict)
    );
    assert_eq!(
        runtime.publish_route_projection(ticket_c, prep_c, 3_100),
        Err(NexusError::Conflict)
    );

    // Approve D with fresh intent gen 4, test expiry rejection, then install fresh E and reject replay.
    let draft_d = make_group_draft(
        vec![
            RouteGroupMemberRef::Leaf(leaf_b),
            RouteGroupMemberRef::Leaf(leaf_a),
        ],
        RoutePolicyKind::Manual,
        true,
    );
    let ticket_d = runtime
        .approve_route_draft(draft_d.clone(), 1, 4, 4_000, 500)
        .unwrap();
    let prep_d = compile_route_projection(&draft_d).unwrap();
    // Expired at deadline (4_500 >= 4_500)
    assert_eq!(
        runtime.publish_route_projection(ticket_d.clone(), prep_d.clone(), 4_500),
        Err(NexusError::Forbidden)
    );
    // Valid before deadline
    let receipt_d = runtime
        .publish_route_projection(ticket_d.clone(), prep_d.clone(), 4_499)
        .unwrap();
    assert_eq!(receipt_d.installed_route_rev, ticket_d.target_route_rev);
    // Replay of consumed ticket D MUST fail!
    assert_eq!(
        runtime.publish_route_projection(ticket_d, prep_d, 4_499),
        Err(NexusError::Conflict)
    );
    // Stale base_route_rev = 1 approval MUST fail after D installed!
    assert_eq!(
        runtime.approve_route_draft(draft_a, 1, 5, 5_000, 5_000),
        Err(NexusError::Conflict)
    );

    runtime.stop(ShutdownDeadline::from_millis(1_000)).unwrap();
}

#[test]
fn structural_close_first_alias_no_default_fallback_gateway_opt_in_and_slot_disarm() {
    let mut builder = NexusBuilder::new(ApplicationId::new("route-alias-app").unwrap());
    let p1 = ProfileId::new("default").unwrap();
    builder
        .register_profile(p1.clone(), DisplayLabel::new("Default").unwrap())
        .unwrap();

    let b_a = test_binding(11, "https://agg-a.example.com/v1");
    let b_b = test_binding(12, "https://agg-b.example.com/v1");
    let reg_a = builder
        .register_local_setting(
            &p1,
            LocalSettingSpec {
                label: DisplayLabel::new("Agg A").unwrap(),
                slot_label: None,
                binding: b_a.clone(),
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
    let reg_b = builder
        .register_local_setting(
            &p1,
            LocalSettingSpec {
                label: DisplayLabel::new("Agg B").unwrap(),
                slot_label: None,
                binding: b_b.clone(),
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
        .set_local(0, SecretInput::from_bytes(b"kf_synth_agg_a_key").unwrap())
        .unwrap();
    admin_b
        .set_local(0, SecretInput::from_bytes(b"kf_synth_agg_b_key").unwrap())
        .unwrap();

    let route_id = RouteId::from_bytes([0x40; 16]);
    let adapter_id = RouteAdapterId::from_bytes([0x41; 16]);
    let leaf_a = direct_leaf(reg_a.setting_id, reg_a.model_entry_ids[0], b_a.binding_id);
    let leaf_b = direct_leaf(reg_b.setting_id, reg_b.model_entry_ids[0], b_b.binding_id);

    // 1. Opaque gateway leaf without explicit acceptance MUST be rejected.
    let unaccepted_gw = RouteLeafTarget {
        is_gateway_entry: true,
        opaque_downstream_accepted: false,
        ..leaf_a
    };
    let bad_gw_draft = RouteDraft {
        route_id,
        profile_id: p1.clone(),
        adapter_id,
        source_version: VersionLabel::new("2.0.0").unwrap(),
        mode: RouteMode::GatewayEntry,
        verification_level: IntegrationLevel::Gateway,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        aliases: vec![RouteAliasDef {
            wire_model_id: ProviderModelId::new("gw-model").unwrap(),
            target: RouteAliasTarget::Leaf(unaccepted_gw),
            is_explicit_default: false,
            enabled: true,
        }],
        groups: Vec::new(),
        uninterpreted_semantics: Vec::new(),
        pure_preference_only: false,
        estimated_projection_bytes: 512,
    };
    assert_eq!(
        runtime.approve_route_draft(bad_gw_draft, 0, 0, 1_000, 5_000),
        Err(NexusError::Forbidden)
    );

    // 2. Aggregation route: active alias "fast-a" -> A, disabled alias "fast-dead" -> A,
    //    explicit default "default" -> B.
    let agg_draft = RouteDraft {
        route_id,
        profile_id: p1.clone(),
        adapter_id,
        source_version: VersionLabel::new("2.0.0").unwrap(),
        mode: RouteMode::Aggregation,
        verification_level: IntegrationLevel::RouteEgress,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        aliases: vec![
            RouteAliasDef {
                wire_model_id: ProviderModelId::new("fast-a").unwrap(),
                target: RouteAliasTarget::Leaf(leaf_a),
                is_explicit_default: false,
                enabled: true,
            },
            RouteAliasDef {
                wire_model_id: ProviderModelId::new("fast-dead").unwrap(),
                target: RouteAliasTarget::Leaf(leaf_a),
                is_explicit_default: false,
                enabled: false,
            },
            RouteAliasDef {
                wire_model_id: ProviderModelId::new("explicit-default").unwrap(),
                target: RouteAliasTarget::Leaf(leaf_b),
                is_explicit_default: true,
                enabled: true,
            },
        ],
        groups: Vec::new(),
        uninterpreted_semantics: Vec::new(),
        pure_preference_only: false,
        estimated_projection_bytes: 512,
    };
    let ticket = runtime
        .approve_route_draft(agg_draft.clone(), 0, 0, 1_000, 5_000)
        .unwrap();
    let prep = compile_route_projection(&agg_draft).unwrap();
    runtime
        .publish_route_projection(ticket, prep, 1_100)
        .unwrap();

    // Concrete alias "fast-a" admits A's key; trying to send B under "fast-a" is Forbidden.
    let alias_a = ProviderModelId::new("fast-a").unwrap();
    assert!(matches!(
        runtime.prepare_route_attempt(&p1, route_id, Some(&alias_a), leaf_b),
        Err(NexusError::Forbidden)
    ));
    let att_a = runtime
        .prepare_route_attempt(&p1, route_id, Some(&alias_a), leaf_a)
        .unwrap();
    let conn_a = VerifiedConnection::verify_route_attempt(
        &att_a,
        b_a.destination.clone(),
        "agg-a.example.com",
        true,
    )
    .unwrap();
    let mut buf = AuthBuffer::<MAX_API_KEY_LEN>::new();
    let adm_a = runtime
        .admit_route_attempt_into(&att_a, &conn_a, &mut buf)
        .unwrap();
    assert_eq!(adm_a.setting_id, reg_a.setting_id);
    assert_eq!(buf.as_bytes(), b"kf_synth_agg_a_key");
    buf.clear();
    att_a.finish();

    // Disabled concrete alias "fast-dead" MUST return ModelDisabled and NEVER fall back to default B!
    let alias_dead = ProviderModelId::new("fast-dead").unwrap();
    assert!(matches!(
        runtime.prepare_route_attempt(&p1, route_id, Some(&alias_dead), leaf_b),
        Err(NexusError::ModelDisabled)
    ));
    assert!(matches!(
        runtime.prepare_route_attempt(&p1, route_id, Some(&alias_dead), leaf_a),
        Err(NexusError::ModelDisabled)
    ));

    // Unlisted alias uses explicit default B (and admits B's key).
    let alias_other = ProviderModelId::new("unprefixed-any").unwrap();
    let att_b = runtime
        .prepare_route_attempt(&p1, route_id, Some(&alias_other), leaf_b)
        .unwrap();
    let conn_b = VerifiedConnection::verify_route_attempt(
        &att_b,
        b_b.destination.clone(),
        "agg-b.example.com",
        true,
    )
    .unwrap();
    let adm_b = runtime
        .admit_route_attempt_into(&att_b, &conn_b, &mut buf)
        .unwrap();
    assert_eq!(adm_b.setting_id, reg_b.setting_id);
    assert_eq!(buf.as_bytes(), b"kf_synth_agg_b_key");
    buf.clear();
    att_b.finish();

    // 3. Slot emergency disarm on A immediately blocks A WITHOUT recompiling the route,
    //    while B continues serving normally!
    let att_a_before_disarm = runtime
        .prepare_route_attempt(&p1, route_id, Some(&alias_a), leaf_a)
        .unwrap();
    let conn_a2 = VerifiedConnection::verify_route_attempt(
        &att_a_before_disarm,
        b_a.destination.clone(),
        "agg-a.example.com",
        true,
    )
    .unwrap();
    admin_a.block_and_disarm().unwrap();
    assert_eq!(
        runtime.admit_route_attempt_into(&att_a_before_disarm, &conn_a2, &mut buf),
        Err(NexusError::NoCurrentValue)
    );
    assert!(buf.is_empty());
    att_a_before_disarm.finish();

    let att_b2 = runtime
        .prepare_route_attempt(&p1, route_id, Some(&alias_other), leaf_b)
        .unwrap();
    let conn_b2 = VerifiedConnection::verify_route_attempt(
        &att_b2,
        b_b.destination.clone(),
        "agg-b.example.com",
        true,
    )
    .unwrap();
    runtime
        .admit_route_attempt_into(&att_b2, &conn_b2, &mut buf)
        .unwrap();
    assert_eq!(buf.as_bytes(), b"kf_synth_agg_b_key");
    buf.clear();
    att_b2.finish();

    // 4. Attempting to smuggle structural change under pure_preference_only = true fails!
    let structural_draft_as_pref = RouteDraft {
        aliases: vec![RouteAliasDef {
            wire_model_id: ProviderModelId::new("only-b").unwrap(),
            target: RouteAliasTarget::Leaf(leaf_b),
            is_explicit_default: false,
            enabled: true,
        }],
        pure_preference_only: true,
        ..agg_draft.clone()
    };
    assert_eq!(
        runtime.approve_route_draft(structural_draft_as_pref, 1, 1, 2_000, 5_000),
        Err(NexusError::Conflict)
    );

    // 5. Structural update (pure_preference_only = false) IMMEDIATELY closes active projection
    //    before publish_route_projection!
    let structural_draft = RouteDraft {
        aliases: vec![RouteAliasDef {
            wire_model_id: ProviderModelId::new("only-b").unwrap(),
            target: RouteAliasTarget::Leaf(leaf_b),
            is_explicit_default: false,
            enabled: true,
        }],
        pure_preference_only: false,
        ..agg_draft
    };
    let ticket2 = runtime
        .approve_route_draft(structural_draft.clone(), 1, 1, 2_100, 5_000)
        .unwrap();
    assert_eq!(
        runtime
            .route_projection_snapshot(&p1, route_id)
            .unwrap()
            .state,
        RouteEntryState::PendingApply
    );
    assert!(matches!(
        runtime.prepare_route_attempt(&p1, route_id, Some(&alias_other), leaf_b),
        Err(NexusError::Forbidden)
    ));
    let prep2 = compile_route_projection(&structural_draft).unwrap();
    runtime
        .publish_route_projection(ticket2, prep2, 2_200)
        .unwrap();
    assert_eq!(
        runtime
            .route_projection_snapshot(&p1, route_id)
            .unwrap()
            .state,
        RouteEntryState::Applied
    );

    runtime.stop(ShutdownDeadline::from_millis(1_000)).unwrap();
}

#[test]
fn graph_validation_cycles_depth_limits_uninterpreted_semantics_and_dependency_revocation() {
    let mut builder = NexusBuilder::new(ApplicationId::new("route-limits-app").unwrap());
    let p1 = ProfileId::new("default").unwrap();
    builder
        .register_profile(p1.clone(), DisplayLabel::new("Default").unwrap())
        .unwrap();

    let b1 = test_binding(31, "https://lim.example.com/v1");
    let reg1 = builder
        .register_local_setting(
            &p1,
            LocalSettingSpec {
                label: DisplayLabel::new("Lim 1").unwrap(),
                slot_label: None,
                binding: b1.clone(),
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("m1").unwrap(),
                    label: DisplayLabel::new("M1").unwrap(),
                    operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                    enabled: true,
                }],
            },
        )
        .unwrap();
    let runtime = builder.start_local().unwrap().runtime;
    let leaf = direct_leaf(reg1.setting_id, reg1.model_entry_ids[0], b1.binding_id);
    let route_id = RouteId::from_bytes([0x50; 16]);
    let adapter_id = RouteAdapterId::from_bytes([0x51; 16]);

    // 1. Uninterpreted semantics rejected.
    let uninterpreted = RouteDraft {
        route_id,
        profile_id: p1.clone(),
        adapter_id,
        source_version: VersionLabel::new("1.0.0").unwrap(),
        mode: RouteMode::Direct,
        verification_level: IntegrationLevel::RouteEgress,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        aliases: vec![RouteAliasDef {
            wire_model_id: ProviderModelId::new("m1").unwrap(),
            target: RouteAliasTarget::Leaf(leaf),
            is_explicit_default: false,
            enabled: true,
        }],
        groups: Vec::new(),
        uninterpreted_semantics: vec![UninterpretedSemantic {
            code: DisplayLabel::new("unknown_plugin").unwrap(),
            summary: DisplayLabel::new("Custom JS router plugin").unwrap(),
        }],
        pure_preference_only: false,
        estimated_projection_bytes: 256,
    };
    assert_eq!(
        runtime.approve_route_draft(uninterpreted, 0, 0, 1_000, 5_000),
        Err(NexusError::InvalidArgument)
    );

    // 2. Bridge / Manual verification levels cannot register verified route projections.
    let bridge_draft = RouteDraft {
        route_id,
        profile_id: p1.clone(),
        adapter_id,
        source_version: VersionLabel::new("1.0.0").unwrap(),
        mode: RouteMode::Direct,
        verification_level: IntegrationLevel::Bridge,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        aliases: vec![RouteAliasDef {
            wire_model_id: ProviderModelId::new("m1").unwrap(),
            target: RouteAliasTarget::Leaf(leaf),
            is_explicit_default: false,
            enabled: true,
        }],
        groups: Vec::new(),
        uninterpreted_semantics: Vec::new(),
        pure_preference_only: false,
        estimated_projection_bytes: 256,
    };
    assert_eq!(
        runtime.approve_route_draft(bridge_draft, 0, 0, 1_000, 5_000),
        Err(NexusError::Forbidden)
    );

    // 3. Cycle detection (G1 -> G2 -> G1).
    let g1 = RouteGroupId::from_bytes([1; 16]);
    let g2 = RouteGroupId::from_bytes([2; 16]);
    let cyclic = RouteDraft {
        route_id,
        profile_id: p1.clone(),
        adapter_id,
        source_version: VersionLabel::new("1.0.0").unwrap(),
        mode: RouteMode::Group,
        verification_level: IntegrationLevel::RouteEgress,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        aliases: Vec::new(),
        groups: vec![
            RouteGroupDef {
                group_id: g1,
                public_alias: None,
                enabled: true,
                policy_kind: RoutePolicyKind::Order,
                members: vec![RouteGroupMemberRef::NestedGroup(g2)],
            },
            RouteGroupDef {
                group_id: g2,
                public_alias: None,
                enabled: true,
                policy_kind: RoutePolicyKind::Order,
                members: vec![RouteGroupMemberRef::NestedGroup(g1)],
            },
        ],
        uninterpreted_semantics: Vec::new(),
        pure_preference_only: false,
        estimated_projection_bytes: 256,
    };
    assert_eq!(
        runtime.approve_route_draft(cyclic, 0, 0, 1_000, 5_000),
        Err(NexusError::InvalidArgument)
    );

    // 4. Nesting depth > 8 rejected (chain of 9 groups).
    let mut deep_groups = Vec::new();
    for i in 1..=9u8 {
        let gid = RouteGroupId::from_bytes([100 + i; 16]);
        let member = if i < 9 {
            RouteGroupMemberRef::NestedGroup(RouteGroupId::from_bytes([100 + i + 1; 16]))
        } else {
            RouteGroupMemberRef::Leaf(leaf)
        };
        deep_groups.push(RouteGroupDef {
            group_id: gid,
            public_alias: None,
            enabled: true,
            policy_kind: RoutePolicyKind::Order,
            members: vec![member],
        });
    }
    let too_deep = RouteDraft {
        route_id,
        profile_id: p1.clone(),
        adapter_id,
        source_version: VersionLabel::new("1.0.0").unwrap(),
        mode: RouteMode::Group,
        verification_level: IntegrationLevel::RouteEgress,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        aliases: Vec::new(),
        groups: deep_groups,
        uninterpreted_semantics: Vec::new(),
        pure_preference_only: false,
        estimated_projection_bytes: 1024,
    };
    assert_eq!(
        runtime.approve_route_draft(too_deep, 0, 0, 1_000, 5_000),
        Err(NexusError::LimitExceeded)
    );

    // 5. > 64 direct members and > 256 KiB projection bytes rejected.
    let too_wide_members = (0..=MAX_ROUTE_GROUP_DIRECT_MEMBERS)
        .map(|i| RouteGroupMemberRef::NestedGroup(RouteGroupId::from_bytes([i as u8; 16])))
        .collect();
    let too_wide = RouteDraft {
        route_id,
        profile_id: p1.clone(),
        adapter_id,
        source_version: VersionLabel::new("1.0.0").unwrap(),
        mode: RouteMode::Group,
        verification_level: IntegrationLevel::RouteEgress,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        aliases: Vec::new(),
        groups: vec![RouteGroupDef {
            group_id: g1,
            public_alias: None,
            enabled: true,
            policy_kind: RoutePolicyKind::Order,
            members: too_wide_members,
        }],
        uninterpreted_semantics: Vec::new(),
        pure_preference_only: false,
        estimated_projection_bytes: 1024,
    };
    assert_eq!(
        runtime.approve_route_draft(too_wide, 0, 0, 1_000, 5_000),
        Err(NexusError::LimitExceeded)
    );

    let oversized_bytes = RouteDraft {
        route_id,
        profile_id: p1.clone(),
        adapter_id,
        source_version: VersionLabel::new("1.0.0").unwrap(),
        mode: RouteMode::Direct,
        verification_level: IntegrationLevel::RouteEgress,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        aliases: vec![RouteAliasDef {
            wire_model_id: ProviderModelId::new("m1").unwrap(),
            target: RouteAliasTarget::Leaf(leaf),
            is_explicit_default: false,
            enabled: true,
        }],
        groups: Vec::new(),
        uninterpreted_semantics: Vec::new(),
        pure_preference_only: false,
        estimated_projection_bytes: MAX_ROUTE_PROJECTION_BYTES + 1,
    };
    assert_eq!(
        runtime.approve_route_draft(oversized_bytes, 0, 0, 1_000, 5_000),
        Err(NexusError::LimitExceeded)
    );

    // 6. Leaf disabled between approve_route_draft and publish_route_projection MUST block install!
    let valid_draft = RouteDraft {
        route_id,
        profile_id: p1.clone(),
        adapter_id,
        source_version: VersionLabel::new("1.0.0").unwrap(),
        mode: RouteMode::Direct,
        verification_level: IntegrationLevel::RouteEgress,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        aliases: vec![RouteAliasDef {
            wire_model_id: ProviderModelId::new("m1").unwrap(),
            target: RouteAliasTarget::Leaf(leaf),
            is_explicit_default: false,
            enabled: true,
        }],
        groups: Vec::new(),
        uninterpreted_semantics: Vec::new(),
        pure_preference_only: false,
        estimated_projection_bytes: 512,
    };
    let ticket = runtime
        .approve_route_draft(valid_draft.clone(), 0, 0, 1_000, 5_000)
        .unwrap();
    let prep = compile_route_projection(&valid_draft).unwrap();
    runtime
        .set_setting_disabled(&p1, reg1.setting_id, true)
        .unwrap();
    assert_eq!(
        runtime.publish_route_projection(ticket, prep, 1_100),
        Err(NexusError::Forbidden)
    );

    runtime.stop(ShutdownDeadline::from_millis(1_000)).unwrap();
}

#[test]
fn descending_group_ids_cannot_bypass_depth_limit_disabled_nested_groups_isolated_and_cancelled_metadata_preserved()
 {
    let mut builder = NexusBuilder::new(ApplicationId::new("route-regression-app").unwrap());
    let p1 = ProfileId::new("default").unwrap();
    builder
        .register_profile(p1.clone(), DisplayLabel::new("Default").unwrap())
        .unwrap();

    let b_a = test_binding(41, "https://reg-a.example.com/v1");
    let b_b = test_binding(42, "https://reg-b.example.com/v1");
    let reg_a = builder
        .register_local_setting(
            &p1,
            LocalSettingSpec {
                label: DisplayLabel::new("Reg A").unwrap(),
                slot_label: None,
                binding: b_a.clone(),
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("m-a").unwrap(),
                    label: DisplayLabel::new("MA").unwrap(),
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
                label: DisplayLabel::new("Reg B").unwrap(),
                slot_label: None,
                binding: b_b.clone(),
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("m-b").unwrap(),
                    label: DisplayLabel::new("MB").unwrap(),
                    operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                    enabled: true,
                }],
            },
        )
        .unwrap();

    let runtime = builder.start_local().unwrap().runtime;
    runtime
        .local_admin(reg_a.slot_id)
        .unwrap()
        .set_local(0, SecretInput::from_bytes(b"kf_synth_reg_a").unwrap())
        .unwrap();
    runtime
        .local_admin(reg_b.slot_id)
        .unwrap()
        .set_local(0, SecretInput::from_bytes(b"kf_synth_reg_b").unwrap())
        .unwrap();

    let leaf_a = direct_leaf(reg_a.setting_id, reg_a.model_entry_ids[0], b_a.binding_id);
    let leaf_b = direct_leaf(reg_b.setting_id, reg_b.model_entry_ids[0], b_b.binding_id);
    let route_id = RouteId::from_bytes([0x60; 16]);
    let adapter_a = RouteAdapterId::from_bytes([0x61; 16]);
    let adapter_b = RouteAdapterId::from_bytes([0x62; 16]);

    // 1. Descending RouteGroupId chain of 9 groups MUST STILL fail MAX_ROUTE_GROUP_DEPTH (8)
    //    even though BTreeMap visits lower IDs (deeper descendants) first and memoizes them.
    let mut desc_groups = Vec::new();
    for i in 0..9u8 {
        let gid = RouteGroupId::from_bytes([209 - i; 16]);
        let member = if i < 8 {
            RouteGroupMemberRef::NestedGroup(RouteGroupId::from_bytes([209 - (i + 1); 16]))
        } else {
            RouteGroupMemberRef::Leaf(leaf_a)
        };
        desc_groups.push(RouteGroupDef {
            group_id: gid,
            public_alias: None,
            enabled: true,
            policy_kind: RoutePolicyKind::Order,
            members: vec![member],
        });
    }
    let too_deep_desc = RouteDraft {
        route_id,
        profile_id: p1.clone(),
        adapter_id: adapter_a,
        source_version: VersionLabel::new("1.0.0").unwrap(),
        mode: RouteMode::Group,
        verification_level: IntegrationLevel::RouteEgress,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        aliases: Vec::new(),
        groups: desc_groups,
        uninterpreted_semantics: Vec::new(),
        pure_preference_only: false,
        estimated_projection_bytes: 1024,
    };
    assert_eq!(
        compile_route_projection(&too_deep_desc),
        Err(NexusError::LimitExceeded)
    );
    assert_eq!(
        runtime.approve_route_draft(too_deep_desc, 0, 0, 1_000, 5_000),
        Err(NexusError::LimitExceeded)
    );

    // 2. Under-reported estimated_projection_bytes = 0 cannot bypass MAX_ROUTE_PROJECTION_BYTES.
    let huge_aliases: Vec<RouteAliasDef> = (0..4_200usize)
        .map(|i| RouteAliasDef {
            wire_model_id: ProviderModelId::new(format!("alias-{i:05}")).unwrap(),
            target: RouteAliasTarget::Leaf(leaf_a),
            is_explicit_default: false,
            enabled: true,
        })
        .collect();
    let spoofed_bytes_draft = RouteDraft {
        route_id,
        profile_id: p1.clone(),
        adapter_id: adapter_a,
        source_version: VersionLabel::new("1.0.0").unwrap(),
        mode: RouteMode::Aggregation,
        verification_level: IntegrationLevel::RouteEgress,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        aliases: huge_aliases,
        groups: Vec::new(),
        uninterpreted_semantics: Vec::new(),
        pure_preference_only: false,
        estimated_projection_bytes: 0,
    };
    assert_eq!(
        compile_route_projection(&spoofed_bytes_draft),
        Err(NexusError::LimitExceeded)
    );
    assert_eq!(
        runtime.approve_route_draft(spoofed_bytes_draft, 0, 0, 1_000, 5_000),
        Err(NexusError::LimitExceeded)
    );

    // 3. Disabled nested group MUST NOT leak its leaves into an enabled parent group, and an
    //    enabled group referencing only disabled nested groups is rejected as empty.
    let g_parent = RouteGroupId::from_bytes([0x71; 16]);
    let g_disabled = RouteGroupId::from_bytes([0x72; 16]);
    let only_disabled_child = RouteDraft {
        route_id,
        profile_id: p1.clone(),
        adapter_id: adapter_a,
        source_version: VersionLabel::new("1.0.0").unwrap(),
        mode: RouteMode::Group,
        verification_level: IntegrationLevel::RouteEgress,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        aliases: Vec::new(),
        groups: vec![
            RouteGroupDef {
                group_id: g_parent,
                public_alias: None,
                enabled: true,
                policy_kind: RoutePolicyKind::Order,
                members: vec![RouteGroupMemberRef::NestedGroup(g_disabled)],
            },
            RouteGroupDef {
                group_id: g_disabled,
                public_alias: None,
                enabled: false,
                policy_kind: RoutePolicyKind::Order,
                members: vec![RouteGroupMemberRef::Leaf(leaf_b)],
            },
        ],
        uninterpreted_semantics: Vec::new(),
        pure_preference_only: false,
        estimated_projection_bytes: 512,
    };
    assert_eq!(
        runtime.approve_route_draft(only_disabled_child, 0, 0, 1_000, 5_000),
        Err(NexusError::InvalidArgument)
    );

    let mixed_parent = RouteDraft {
        route_id,
        profile_id: p1.clone(),
        adapter_id: adapter_a,
        source_version: VersionLabel::new("1.0.0").unwrap(),
        mode: RouteMode::Group,
        verification_level: IntegrationLevel::RouteEgress,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        aliases: vec![RouteAliasDef {
            wire_model_id: ProviderModelId::new("grp-main").unwrap(),
            target: RouteAliasTarget::Group(g_parent),
            is_explicit_default: false,
            enabled: true,
        }],
        groups: vec![
            RouteGroupDef {
                group_id: g_parent,
                public_alias: Some(ProviderModelId::new("grp-main").unwrap()),
                enabled: true,
                policy_kind: RoutePolicyKind::Order,
                members: vec![
                    RouteGroupMemberRef::Leaf(leaf_a),
                    RouteGroupMemberRef::NestedGroup(g_disabled),
                ],
            },
            RouteGroupDef {
                group_id: g_disabled,
                public_alias: None,
                enabled: false,
                policy_kind: RoutePolicyKind::Order,
                members: vec![RouteGroupMemberRef::Leaf(leaf_b)],
            },
        ],
        uninterpreted_semantics: Vec::new(),
        pure_preference_only: false,
        estimated_projection_bytes: 512,
    };
    let t1 = runtime
        .approve_route_draft(mixed_parent.clone(), 0, 0, 1_000, 5_000)
        .unwrap();
    let p_prep = compile_route_projection(&mixed_parent).unwrap();
    runtime.publish_route_projection(t1, p_prep, 1_100).unwrap();

    let grp_alias = ProviderModelId::new("grp-main").unwrap();
    let att_a = runtime
        .prepare_route_attempt(&p1, route_id, Some(&grp_alias), leaf_a)
        .unwrap();
    att_a.finish();
    // leaf_b belongs only to g_disabled and MUST NOT be authorized!
    assert!(matches!(
        runtime.prepare_route_attempt(&p1, route_id, Some(&grp_alias), leaf_b),
        Err(NexusError::Forbidden)
    ));
    assert!(matches!(
        runtime.prepare_route_attempt(&p1, route_id, None, leaf_b),
        Err(NexusError::Forbidden)
    ));

    // 4. Changing `adapter_id` is structural (rejected under `pure_preference_only: true`),
    //    while a same-adapter pure-preference draft does NOT overwrite active `source_version`
    //    before publish, and cancelling a structural PendingApply clears state to Disabled.
    let bad_adapter_pref = RouteDraft {
        adapter_id: adapter_b,
        source_version: VersionLabel::new("2.0.0").unwrap(),
        pure_preference_only: true,
        ..mixed_parent.clone()
    };
    assert_eq!(
        runtime.approve_route_draft(bad_adapter_pref, 1, 1, 2_000, 5_000),
        Err(NexusError::Conflict)
    );

    let pref_v2 = RouteDraft {
        adapter_id: adapter_a,
        source_version: VersionLabel::new("2.0.0").unwrap(),
        pure_preference_only: true,
        ..mixed_parent.clone()
    };
    let _t_pref = runtime
        .approve_route_draft(pref_v2, 1, 1, 2_000, 5_000)
        .unwrap();
    let snap_during_pref = runtime.route_projection_snapshot(&p1, route_id).unwrap();
    assert_eq!(snap_during_pref.adapter_id, adapter_a);
    assert_eq!(snap_during_pref.source_version.as_str(), "1.0.0");
    assert_eq!(snap_during_pref.state, RouteEntryState::Applied);

    let gen_after_cancel_pref = runtime.cancel_route_intent(&p1, route_id, 2).unwrap();
    assert_eq!(gen_after_cancel_pref, 3);
    let snap_after_cancel_pref = runtime.route_projection_snapshot(&p1, route_id).unwrap();
    assert_eq!(snap_after_cancel_pref.adapter_id, adapter_a);
    assert_eq!(snap_after_cancel_pref.source_version.as_str(), "1.0.0");
    assert_eq!(snap_after_cancel_pref.state, RouteEntryState::Applied);

    let structural_v3 = RouteDraft {
        adapter_id: adapter_b,
        source_version: VersionLabel::new("3.0.0").unwrap(),
        pure_preference_only: false,
        ..mixed_parent
    };
    let _t_struct = runtime
        .approve_route_draft(structural_v3, 1, 3, 3_000, 5_000)
        .unwrap();
    assert_eq!(
        runtime
            .route_projection_snapshot(&p1, route_id)
            .unwrap()
            .state,
        RouteEntryState::PendingApply
    );
    runtime.cancel_route_intent(&p1, route_id, 4).unwrap();
    let snap_after_struct_cancel = runtime.route_projection_snapshot(&p1, route_id).unwrap();
    assert_eq!(snap_after_struct_cancel.state, RouteEntryState::Disabled);
    assert_eq!(snap_after_struct_cancel.pending_target_rev, None);
    assert_eq!(snap_after_struct_cancel.adapter_id, adapter_a);
    assert_eq!(snap_after_struct_cancel.source_version.as_str(), "1.0.0");

    runtime.stop(ShutdownDeadline::from_millis(1_000)).unwrap();
}
