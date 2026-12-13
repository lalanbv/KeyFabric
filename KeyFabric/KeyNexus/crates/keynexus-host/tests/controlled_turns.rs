#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicUsize, Ordering};

use keynexus_core::{AuthBuffer, SecretInput};
use keynexus_host::{
    LocalNexusRuntime, LocalSettingSpec, ModelSpec, NexusBuilder, RegisteredLocalSetting,
    SelectionSpec, VerifiedConnection,
};
use keynexus_types::limits::{MAX_API_KEY_LEN, MAX_TOOL_ACTIONS_PER_TURN};
use keynexus_types::{
    AllowedOperations, ApplicationId, AuthMode, BindingId, CanonicalDestination, ConversationLeaf,
    ConversationTargetMode, DisplayLabel, EndpointId, MigrationContextPolicy, NexusError,
    OperationKind, ProfileId, ProviderBinding, ProviderId, ProviderModelId, ShutdownDeadline,
    SlotAccessPolicy, ToolActionOutcome, TurnBlockedReason, TurnState,
};

struct FakeUpstream {
    destination: CanonicalDestination,
    expected_key: Vec<u8>,
    expected_model: String,
    request_count: AtomicUsize,
}

impl FakeUpstream {
    fn new(url: &str, expected_key: &[u8], expected_model: &str) -> Self {
        Self {
            destination: CanonicalDestination::parse_https(url).unwrap(),
            expected_key: expected_key.to_vec(),
            expected_model: expected_model.to_string(),
            request_count: AtomicUsize::new(0),
        }
    }

    fn execute_turn_step(
        &self,
        runtime: &LocalNexusRuntime,
        attempt: &keynexus_host::PreparedAttempt,
    ) -> Result<u64, NexusError> {
        let conn = VerifiedConnection::verify(
            attempt,
            self.destination.clone(),
            self.destination.tls_server_name(),
            true,
        )?;
        let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
        let admitted = runtime.admit_prepared_auth_into(attempt, &conn, &mut auth)?;
        assert_eq!(auth.as_bytes(), self.expected_key.as_slice());
        assert_eq!(admitted.provider_model_id.as_str(), self.expected_model);
        auth.clear();
        self.request_count.fetch_add(1, Ordering::SeqCst);
        Ok(admitted.admission.credential_rev)
    }

    fn count(&self) -> usize {
        self.request_count.load(Ordering::SeqCst)
    }
}

fn setup_two_model_runtime() -> (
    LocalNexusRuntime,
    ProfileId,
    RegisteredLocalSetting,
    RegisteredLocalSetting,
    ConversationLeaf,
    ConversationLeaf,
) {
    let mut builder = NexusBuilder::new(ApplicationId::new("com.example.kf16").unwrap());
    let profile = builder
        .register_profile(
            ProfileId::new("workspace").unwrap(),
            DisplayLabel::new("Workspace").unwrap(),
        )
        .unwrap();

    let reg_a = builder
        .register_local_setting(
            &profile,
            LocalSettingSpec {
                label: DisplayLabel::new("Provider A").unwrap(),
                slot_label: None,
                binding: ProviderBinding {
                    binding_id: BindingId::from_bytes([0xa1; 16]),
                    provider_id: ProviderId::new("openai").unwrap(),
                    endpoint_id: EndpointId::new("endpoint-a").unwrap(),
                    destination: CanonicalDestination::parse_https("https://up-a.example.test/v1")
                        .unwrap(),
                    auth_mode: AuthMode::ApiKey,
                    allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                },
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("model-a").unwrap(),
                    label: DisplayLabel::new("Model A").unwrap(),
                    operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                    enabled: true,
                }],
            },
        )
        .unwrap();

    let reg_b = builder
        .register_local_setting(
            &profile,
            LocalSettingSpec {
                label: DisplayLabel::new("Provider B").unwrap(),
                slot_label: None,
                binding: ProviderBinding {
                    binding_id: BindingId::from_bytes([0xb2; 16]),
                    provider_id: ProviderId::new("anthropic").unwrap(),
                    endpoint_id: EndpointId::new("endpoint-b").unwrap(),
                    destination: CanonicalDestination::parse_https("https://up-b.example.test/v1")
                        .unwrap(),
                    auth_mode: AuthMode::ApiKey,
                    allowed_operations: AllowedOperations::single(OperationKind::AnthropicMessages),
                },
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("model-b").unwrap(),
                    label: DisplayLabel::new("Model B").unwrap(),
                    operations: AllowedOperations::single(OperationKind::AnthropicMessages),
                    enabled: true,
                }],
            },
        )
        .unwrap();

    let started = builder.start_local().unwrap();
    let runtime = started.runtime;

    runtime
        .local_admin(reg_a.slot_id)
        .unwrap()
        .set_local(0, SecretInput::from_bytes(b"synthetic-key-a-v1").unwrap())
        .unwrap();
    runtime
        .local_admin(reg_b.slot_id)
        .unwrap()
        .set_local(0, SecretInput::from_bytes(b"synthetic-key-b-v1").unwrap())
        .unwrap();

    let leaf_a = ConversationLeaf {
        setting_id: reg_a.setting_id,
        model_entry_id: reg_a.model_entry_ids[0],
        operation: OperationKind::OpenAiResponses,
    };
    let leaf_b = ConversationLeaf {
        setting_id: reg_b.setting_id,
        model_entry_id: reg_b.model_entry_ids[0],
        operation: OperationKind::AnthropicMessages,
    };
    (runtime, profile, reg_a, reg_b, leaf_a, leaf_b)
}

/// <summary>先结清 A 的一轮，后续跨接收方时需要单独取得同意。</summary>
fn complete_first_turn(runtime: &LocalNexusRuntime, id: keynexus_types::ConversationId) {
    let turn = runtime.open_conversation_turn(id).unwrap();
    assert_eq!(runtime.complete_conversation_turn(id, turn.turn_id), Ok(1));
}

/// <summary>组首选成员的同意不能跨越凭证、派发或成员代际，重新确认后才允许打开下一轮。</summary>
#[test]
fn recipient_consent_is_bound_to_the_exact_candidate_at_approval() {
    for change in 0..3 {
        let (runtime, profile, _, b, leaf_a, leaf_b) = setup_two_model_runtime();
        let group = runtime
            .register_route_group(&profile, vec![leaf_a, leaf_b])
            .unwrap();
        let gid = group.group_id;
        let a_id = group.members[0].member_use_id;
        let b_id = group.members[1].member_use_id;
        let conv = runtime
            .create_conversation(
                &profile,
                ConversationTargetMode::FollowRouteGroup { group_id: gid },
            )
            .unwrap();
        complete_first_turn(&runtime, conv);
        runtime
            .reorder_route_group_preferences(&profile, gid, &[b_id, a_id])
            .unwrap();
        let approve = || {
            runtime.approve_next_turn_recipient_consent(
                conv,
                leaf_b.setting_id,
                leaf_b.model_entry_id,
                BindingId::from_bytes([0xb2; 16]),
                leaf_b.operation,
            )
        };
        approve().unwrap();
        match change {
            0 => {
                runtime
                    .local_admin(b.slot_id)
                    .unwrap()
                    .set_local(1, SecretInput::from_bytes(b"synthetic-key-b-v2").unwrap())
                    .unwrap();
            }
            1 => {
                runtime
                    .set_setting_disabled(&profile, b.setting_id, true)
                    .unwrap();
                runtime
                    .set_setting_disabled(&profile, b.setting_id, false)
                    .unwrap();
            }
            _ => {
                runtime
                    .remove_route_group_member(&profile, gid, b_id)
                    .unwrap();
                let (fresh, _) = runtime
                    .add_route_group_member(&profile, gid, leaf_b, 0)
                    .unwrap();
                assert_ne!(b_id, fresh);
                runtime
                    .reorder_route_group_preferences(&profile, gid, &[fresh, a_id])
                    .unwrap();
            }
        }
        assert_eq!(
            runtime.open_conversation_turn(conv),
            Err(NexusError::Forbidden)
        );
        let blocked = runtime.conversation_state(conv).unwrap();
        assert_eq!(
            blocked.turn_state,
            TurnState::Blocked {
                reason: TurnBlockedReason::MigrationPendingConfirmation
            }
        );
        assert_eq!(blocked.settled_history_rev, 1);
        assert!(blocked.active_turn.is_none());
        approve().unwrap();
        let next = runtime.open_conversation_turn(conv).unwrap();
        assert_eq!(next.setting_id, leaf_b.setting_id);
        assert_eq!(next.credential_rev, if change == 0 { 2 } else { 1 });
    }
}

/// <summary>提议到应用、应用到开轮分别检查目标。两段中任一发生换钥都不能沿用旧批准。</summary>
#[test]
fn summary_migration_rechecks_the_destination_before_apply_and_before_open() {
    for rotate_before_apply in [true, false] {
        let (runtime, profile, _, b, leaf_a, leaf_b) = setup_two_model_runtime();
        let conv = runtime
            .create_conversation(&profile, ConversationTargetMode::FixedLeaf(leaf_a))
            .unwrap();
        complete_first_turn(&runtime, conv);
        let proposal = runtime
            .propose_conversation_switch(
                conv,
                ConversationTargetMode::FixedLeaf(leaf_b),
                MigrationContextPolicy::ApprovedLocalSummary {
                    approved_categories: vec!["summary".to_owned()],
                },
                true,
            )
            .unwrap();
        let apply = || runtime.apply_conversation_switch(conv, proposal.proposal_id);
        if !rotate_before_apply {
            assert_eq!(apply(), Ok(1));
        }
        runtime
            .local_admin(b.slot_id)
            .unwrap()
            .set_local(1, SecretInput::from_bytes(b"synthetic-key-b-v2").unwrap())
            .unwrap();
        if rotate_before_apply {
            assert_eq!(apply(), Err(NexusError::Conflict));
            let state = runtime.conversation_state(conv).unwrap();
            assert_eq!(state.selection_rev, 0);
            assert_eq!(state.target_mode, ConversationTargetMode::FixedLeaf(leaf_a));
            assert!(state.pending_proposal.is_none());
            assert_eq!(apply(), Err(NexusError::Forbidden));
        } else {
            assert_eq!(
                runtime.open_conversation_turn(conv),
                Err(NexusError::Forbidden)
            );
        }
    }
}

/// <summary>候选以外、活动中或提议待决时均不得提前批准。替换、撤销、过期不恢复旧同意。</summary>
#[test]
fn replacing_or_expiring_a_switch_does_not_restore_recipient_consent() {
    let (runtime, profile, _, _, leaf_a, leaf_b) = setup_two_model_runtime();
    let group = runtime
        .register_route_group(&profile, vec![leaf_a, leaf_b])
        .unwrap();
    let mode = ConversationTargetMode::FollowRouteGroup {
        group_id: group.group_id,
    };
    let conv = runtime.create_conversation(&profile, mode).unwrap();
    let approve_b = || {
        runtime.approve_next_turn_recipient_consent(
            conv,
            leaf_b.setting_id,
            leaf_b.model_entry_id,
            BindingId::from_bytes([0xb2; 16]),
            leaf_b.operation,
        )
    };
    assert_eq!(approve_b(), Err(NexusError::DestinationMismatch));
    let turn = runtime.open_conversation_turn(conv).unwrap();
    runtime
        .reorder_route_group_preferences(
            &profile,
            group.group_id,
            &[
                group.members[1].member_use_id,
                group.members[0].member_use_id,
            ],
        )
        .unwrap();
    assert_eq!(approve_b(), Err(NexusError::Busy));
    assert_eq!(
        runtime.complete_conversation_turn(conv, turn.turn_id),
        Ok(1)
    );
    approve_b().unwrap();

    let propose = || {
        runtime
            .propose_conversation_switch_with_deadline(
                conv,
                ConversationTargetMode::FixedLeaf(leaf_b),
                MigrationContextPolicy::EmptyContext,
                false,
                Some(100),
            )
            .unwrap()
            .proposal_id
    };
    let original = propose();
    let replacement = propose();
    assert_ne!(original, replacement);
    assert_eq!(approve_b(), Err(NexusError::Busy));
    assert_eq!(
        runtime.cancel_conversation_switch(conv, original),
        Ok(false)
    );
    assert_eq!(
        runtime.apply_conversation_switch_at(conv, original, 99),
        Err(NexusError::Forbidden)
    );
    assert_eq!(
        runtime.cancel_conversation_switch(conv, replacement),
        Ok(true)
    );
    assert_eq!(
        runtime.apply_conversation_switch_at(conv, replacement, 99),
        Err(NexusError::Forbidden)
    );
    let expired = propose();
    assert_eq!(
        runtime.apply_conversation_switch_at(conv, expired, 100),
        Err(NexusError::Forbidden)
    );
    assert_eq!(
        runtime.apply_conversation_switch_at(conv, expired, 99),
        Err(NexusError::Forbidden)
    );
    let state = runtime.conversation_state(conv).unwrap();
    assert!(state.pending_proposal.is_none());
    assert_eq!(state.target_mode, mode);
    assert_eq!(state.selection_rev, 0);
    assert_eq!(
        runtime.open_conversation_turn(conv),
        Err(NexusError::Forbidden)
    );
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>目标在应用前被停用时清除旧提议，原对话仍可继续，恢复目标也不能复用提议。</summary>
#[test]
fn rejected_switch_releases_the_original_conversation() {
    let (runtime, profile, _, b, leaf_a, leaf_b) = setup_two_model_runtime();
    let original = ConversationTargetMode::FixedLeaf(leaf_a);
    let conv = runtime.create_conversation(&profile, original).unwrap();
    complete_first_turn(&runtime, conv);
    let proposal = runtime
        .propose_conversation_switch(
            conv,
            ConversationTargetMode::FixedLeaf(leaf_b),
            MigrationContextPolicy::EmptyContext,
            false,
        )
        .unwrap();
    runtime
        .set_setting_disabled(&profile, b.setting_id, true)
        .unwrap();
    assert_eq!(
        runtime.apply_conversation_switch(conv, proposal.proposal_id),
        Err(NexusError::Forbidden)
    );
    let state = runtime.conversation_state(conv).unwrap();
    assert!(state.pending_proposal.is_none());
    assert_eq!(state.target_mode, original);
    assert_eq!(state.settled_history_rev, 1);
    runtime
        .set_setting_disabled(&profile, b.setting_id, false)
        .unwrap();
    assert_eq!(
        runtime.apply_conversation_switch(conv, proposal.proposal_id),
        Err(NexusError::Forbidden)
    );
    let turn = runtime.open_conversation_turn(conv).unwrap();
    assert_eq!(turn.setting_id, leaf_a.setting_id);
    assert_eq!(
        runtime.complete_conversation_turn(conv, turn.turn_id),
        Ok(2)
    );
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>额度按一轮累计登记数计算。满额后错误、重复和跨轮回报不能提前归还其他登记。</summary>
#[test]
fn tool_capacity_is_per_turn_and_drain_needs_every_original_action() {
    let (runtime, profile, _, _, leaf_a, _) = setup_two_model_runtime();
    let conv = runtime
        .create_conversation(&profile, ConversationTargetMode::FixedLeaf(leaf_a))
        .unwrap();
    let turn = runtime.open_conversation_turn(conv).unwrap().turn_id;
    let mut actions = Vec::new();
    for _ in 0..MAX_TOOL_ACTIONS_PER_TURN {
        let id = runtime.register_turn_tool_action(conv, turn).unwrap();
        assert!(!actions.contains(&id));
        actions.push(id);
    }
    assert_eq!(
        runtime.register_turn_tool_action(conv, turn),
        Err(NexusError::LimitExceeded)
    );
    let first = actions.pop().unwrap();
    let settle = |id, outcome| runtime.settle_turn_tool_action(conv, turn, id, outcome);
    assert_eq!(
        settle(first, ToolActionOutcome::InFlight),
        Err(NexusError::InvalidArgument)
    );
    settle(first, ToolActionOutcome::Succeeded).unwrap();
    assert_eq!(
        settle(first, ToolActionOutcome::Succeeded),
        Err(NexusError::Conflict)
    );
    assert_eq!(
        runtime.register_turn_tool_action(conv, turn),
        Err(NexusError::LimitExceeded)
    );
    for action in actions {
        settle(action, ToolActionOutcome::NotExecuted).unwrap();
    }
    assert_eq!(runtime.complete_conversation_turn(conv, turn), Ok(1));
    let next = runtime.open_conversation_turn(conv).unwrap().turn_id;
    let last = runtime.register_turn_tool_action(conv, next).unwrap();
    assert_eq!(
        settle(last, ToolActionOutcome::Succeeded),
        Err(NexusError::Forbidden)
    );
    assert_eq!(
        runtime.settle_turn_tool_action(conv, next, first, ToolActionOutcome::Succeeded),
        Err(NexusError::NotFound)
    );
    assert_eq!(
        runtime.stop(ShutdownDeadline::from_millis(1)),
        Err(NexusError::ShutdownTimeout)
    );
    runtime
        .settle_turn_tool_action(conv, next, last, ToolActionOutcome::NotExecuted)
        .unwrap();
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>工具先于下一次模型调用发现换钥或成员失效时，只允许之前已登记的动作结算。</summary>
#[test]
fn tool_registration_rechecks_the_pinned_member_and_key_before_dispatch() {
    for rotate in [true, false] {
        let (runtime, profile, a, _, leaf_a, leaf_b) = setup_two_model_runtime();
        let group = runtime
            .register_route_group(&profile, vec![leaf_a, leaf_b])
            .unwrap();
        let gid = group.group_id;
        let aid = group.members[0].member_use_id;
        let bid = group.members[1].member_use_id;
        let conv = runtime
            .create_conversation(
                &profile,
                ConversationTargetMode::FollowRouteGroup { group_id: gid },
            )
            .unwrap();
        let turn = runtime.open_conversation_turn(conv).unwrap().turn_id;
        runtime
            .reorder_route_group_preferences(&profile, gid, &[bid, aid])
            .unwrap();
        let existing = runtime.register_turn_tool_action(conv, turn).unwrap();
        let (error, reason) = if rotate {
            runtime
                .local_admin(a.slot_id)
                .unwrap()
                .set_local(1, SecretInput::from_bytes(b"synthetic-key-a-v2").unwrap())
                .unwrap();
            (NexusError::Conflict, TurnBlockedReason::KeyRotated)
        } else {
            runtime
                .remove_route_group_member(&profile, gid, aid)
                .unwrap();
            let (fresh, _) = runtime
                .add_route_group_member(&profile, gid, leaf_a, 0)
                .unwrap();
            assert_ne!(fresh, aid);
            (NexusError::Forbidden, TurnBlockedReason::AuthorityRevoked)
        };
        assert_eq!(runtime.register_turn_tool_action(conv, turn), Err(error));
        assert_eq!(
            runtime.conversation_state(conv).unwrap().turn_state,
            TurnState::Draining { turn_id: turn }
        );
        assert_eq!(
            runtime.prepare_turn_step(conv, turn).err(),
            Some(NexusError::Forbidden)
        );
        assert_eq!(
            runtime.settle_turn_tool_action(conv, turn, existing, ToolActionOutcome::Succeeded),
            Ok(TurnState::Blocked { reason })
        );
        assert_eq!(
            runtime
                .conversation_state(conv)
                .unwrap()
                .settled_history_rev,
            0
        );
        runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
    }
}

/// <summary>组织策略禁止目标后拒绝旧提议和新工具。原有动作仍能结算，其他目标继续服务。</summary>
#[test]
fn policy_denial_fences_migration_and_new_tools_without_blocking_settlement() {
    let (runtime, profile, _, b, leaf_a, leaf_b) = setup_two_model_runtime();
    let mode = ConversationTargetMode::FixedLeaf(leaf_b);
    let source = runtime
        .create_conversation(&profile, ConversationTargetMode::FixedLeaf(leaf_a))
        .unwrap();
    let target = runtime.create_conversation(&profile, mode).unwrap();
    let turn = runtime.open_conversation_turn(target).unwrap().turn_id;
    let tool = runtime.register_turn_tool_action(target, turn).unwrap();
    let propose = || {
        runtime.propose_conversation_switch(
            source,
            mode,
            MigrationContextPolicy::EmptyContext,
            false,
        )
    };
    let proposal = propose().unwrap();
    runtime
        .local_admin(b.slot_id)
        .unwrap()
        .set_organization_allows(false)
        .unwrap();
    assert_eq!(
        runtime.apply_conversation_switch(source, proposal.proposal_id),
        Err(NexusError::Forbidden)
    );
    assert_eq!(propose().err(), Some(NexusError::Forbidden));
    assert_eq!(
        runtime.register_turn_tool_action(target, turn),
        Err(NexusError::Forbidden)
    );
    assert_eq!(
        runtime.settle_turn_tool_action(target, turn, tool, ToolActionOutcome::NotExecuted),
        Ok(TurnState::Blocked {
            reason: TurnBlockedReason::AuthorityRevoked
        })
    );
    complete_first_turn(&runtime, source);
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>同一接收方的旧同意不能把换钥降级成可用普通迁移确认解除的阻断。</summary>
#[test]
fn same_recipient_rotation_takes_precedence_over_a_stale_approval() {
    let (runtime, profile, a, _, leaf, _) = setup_two_model_runtime();
    let conv = runtime
        .create_conversation(&profile, ConversationTargetMode::FixedLeaf(leaf))
        .unwrap();
    complete_first_turn(&runtime, conv);
    let approve = || {
        runtime.approve_next_turn_recipient_consent(
            conv,
            leaf.setting_id,
            leaf.model_entry_id,
            BindingId::from_bytes([0xa1; 16]),
            leaf.operation,
        )
    };
    approve().unwrap();
    runtime
        .local_admin(a.slot_id)
        .unwrap()
        .set_local(1, SecretInput::from_bytes(b"synthetic-key-a-v2").unwrap())
        .unwrap();
    assert_eq!(
        runtime.open_conversation_turn(conv),
        Err(NexusError::Conflict)
    );
    assert_eq!(
        runtime.conversation_state(conv).unwrap().turn_state,
        TurnState::Blocked {
            reason: TurnBlockedReason::KeyRotated
        }
    );
    assert_eq!(approve(), Err(NexusError::Forbidden));
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>停机后已登记工具仍可按原回合结算。未结清时不能报告停止完成。</summary>
#[test]
fn shutdown_drains_registered_tools_and_preserves_unknown_outcome() {
    let (runtime, profile, _, _, leaf_a, _) = setup_two_model_runtime();
    let conv = runtime
        .create_conversation(&profile, ConversationTargetMode::FixedLeaf(leaf_a))
        .unwrap();
    let turn = runtime.open_conversation_turn(conv).unwrap().turn_id;
    let first = runtime.register_turn_tool_action(conv, turn).unwrap();
    let last = runtime.register_turn_tool_action(conv, turn).unwrap();
    let timeout = ShutdownDeadline::from_millis(1);
    assert_eq!(runtime.stop(timeout), Err(NexusError::ShutdownTimeout));
    assert_eq!(
        runtime.conversation_state(conv).unwrap().turn_state,
        TurnState::Draining { turn_id: turn }
    );
    assert_eq!(
        runtime.register_turn_tool_action(conv, turn),
        Err(NexusError::RuntimeStopping)
    );
    runtime
        .settle_turn_tool_action(conv, turn, first, ToolActionOutcome::Unknown)
        .unwrap();
    assert_eq!(
        runtime.settle_turn_tool_action(conv, turn, first, ToolActionOutcome::Succeeded),
        Err(NexusError::Conflict)
    );
    assert_eq!(runtime.stop(timeout), Err(NexusError::ShutdownTimeout));
    assert_eq!(
        runtime.settle_turn_tool_action(conv, turn, last, ToolActionOutcome::NotExecuted),
        Ok(TurnState::Blocked {
            reason: TurnBlockedReason::DeliveryUnknown
        })
    );
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

#[test]
fn fixed_leaf_conversations_ignore_workspace_default_and_renames() {
    let (runtime, profile, reg_a, reg_b, leaf_a, leaf_b) = setup_two_model_runtime();
    let up_a = FakeUpstream::new(
        "https://up-a.example.test/v1",
        b"synthetic-key-a-v1",
        "model-a",
    );
    let up_b = FakeUpstream::new(
        "https://up-b.example.test/v1",
        b"synthetic-key-b-v1",
        "model-b",
    );

    // Workspace default starts on A; open two conversations C1 and C2 pinned to A.
    let sel0 = runtime
        .confirm_selection(
            0,
            SelectionSpec {
                profile_id: profile.clone(),
                setting_id: reg_a.setting_id,
                model_entry_id: Some(reg_a.model_entry_ids[0]),
                operation: OperationKind::OpenAiResponses,
            },
        )
        .unwrap();
    let conv1 = runtime
        .create_conversation(&profile, ConversationTargetMode::FixedLeaf(leaf_a))
        .unwrap();
    let conv2 = runtime
        .create_conversation(&profile, ConversationTargetMode::FixedLeaf(leaf_a))
        .unwrap();

    // Workspace default switches to B and new conversation C3 picks B.
    let _sel1 = runtime
        .confirm_selection(
            sel0.selection_rev,
            SelectionSpec {
                profile_id: profile.clone(),
                setting_id: reg_b.setting_id,
                model_entry_id: Some(reg_b.model_entry_ids[0]),
                operation: OperationKind::AnthropicMessages,
            },
        )
        .unwrap();
    let conv3 = runtime
        .create_conversation(&profile, ConversationTargetMode::FixedLeaf(leaf_b))
        .unwrap();

    // C1 and C2 run turns on A while C3 runs concurrently on B; renaming A does NOT disrupt turns.
    let t1 = runtime.open_conversation_turn(conv1).unwrap();
    let t2 = runtime.open_conversation_turn(conv2).unwrap();
    let t3 = runtime.open_conversation_turn(conv3).unwrap();

    runtime
        .rename_setting(
            &profile,
            reg_a.setting_id,
            0,
            DisplayLabel::new("Provider A Renamed").unwrap(),
        )
        .unwrap();

    let s1 = runtime.prepare_turn_step(conv1, t1.turn_id).unwrap();
    assert_eq!(up_a.execute_turn_step(&runtime, &s1), Ok(1));
    s1.finish();

    let s2 = runtime.prepare_turn_step(conv2, t2.turn_id).unwrap();
    assert_eq!(up_a.execute_turn_step(&runtime, &s2), Ok(1));
    s2.finish();

    let s3 = runtime.prepare_turn_step(conv3, t3.turn_id).unwrap();
    assert_eq!(up_b.execute_turn_step(&runtime, &s3), Ok(1));
    s3.finish();

    assert_eq!(runtime.complete_conversation_turn(conv1, t1.turn_id), Ok(1));
    assert_eq!(runtime.complete_conversation_turn(conv2, t2.turn_id), Ok(1));
    assert_eq!(runtime.complete_conversation_turn(conv3, t3.turn_id), Ok(1));
    assert_eq!(up_a.count(), 2);
    assert_eq!(up_b.count(), 1);

    // Explicitly switch ONLY conv1 to B (with EmptyContext); conv2 stays pinned to A!
    let prop = runtime
        .propose_conversation_switch(
            conv1,
            ConversationTargetMode::FixedLeaf(leaf_b),
            MigrationContextPolicy::EmptyContext,
            false,
        )
        .unwrap();
    assert_eq!(
        runtime.apply_conversation_switch(conv1, prop.proposal_id),
        Ok(1)
    );

    let t1_next = runtime.open_conversation_turn(conv1).unwrap();
    assert_eq!(t1_next.setting_id, reg_b.setting_id);
    let s1_next = runtime.prepare_turn_step(conv1, t1_next.turn_id).unwrap();
    assert_eq!(up_b.execute_turn_step(&runtime, &s1_next), Ok(1));
    s1_next.finish();
    runtime
        .complete_conversation_turn(conv1, t1_next.turn_id)
        .unwrap();

    let t2_next = runtime.open_conversation_turn(conv2).unwrap();
    assert_eq!(t2_next.setting_id, reg_a.setting_id);
    let s2_next = runtime.prepare_turn_step(conv2, t2_next.turn_id).unwrap();
    assert_eq!(up_a.execute_turn_step(&runtime, &s2_next), Ok(1));
    s2_next.finish();
    runtime
        .complete_conversation_turn(conv2, t2_next.turn_id)
        .unwrap();

    assert_eq!(up_a.count(), 3);
    assert_eq!(up_b.count(), 2);
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

#[test]
fn follow_route_group_pins_active_turn_across_preference_reorder_and_gates_next_turn_consent() {
    let (runtime, profile, reg_a, reg_b, leaf_a, leaf_b) = setup_two_model_runtime();
    let up_a = FakeUpstream::new(
        "https://up-a.example.test/v1",
        b"synthetic-key-a-v1",
        "model-a",
    );
    let up_b = FakeUpstream::new(
        "https://up-b.example.test/v1",
        b"synthetic-key-b-v1",
        "model-b",
    );

    let group = runtime
        .register_route_group(&profile, vec![leaf_a, leaf_b])
        .unwrap();
    let member_a_id = group.members[0].member_use_id;
    let member_b_id = group.members[1].member_use_id;

    let conv = runtime
        .create_conversation(
            &profile,
            ConversationTargetMode::FollowRouteGroup {
                group_id: group.group_id,
            },
        )
        .unwrap();

    // Turn 1 opens on top-priority member A.
    let t1 = runtime.open_conversation_turn(conv).unwrap();
    assert_eq!(t1.setting_id, reg_a.setting_id);
    assert_eq!(t1.route_rev, Some(0));
    assert_eq!(t1.route_member_use_id, Some(member_a_id));

    let step1 = runtime.prepare_turn_step(conv, t1.turn_id).unwrap();
    assert_eq!(up_a.execute_turn_step(&runtime, &step1), Ok(1));
    step1.finish();

    let tool1 = runtime.register_turn_tool_action(conv, t1.turn_id).unwrap();

    // Mid-turn pure preference reorder promotes B ahead of A (preserves member_use_ids!).
    let reordered = runtime
        .reorder_route_group_preferences(&profile, group.group_id, &[member_b_id, member_a_id])
        .unwrap();
    assert_eq!(reordered.route_rev, 1);

    // Tool settles and Turn 1 executes follow-up model call -> MUST stay pinned to A!
    runtime
        .settle_turn_tool_action(conv, t1.turn_id, tool1, ToolActionOutcome::Succeeded)
        .unwrap();
    let step2 = runtime.prepare_turn_step(conv, t1.turn_id).unwrap();
    assert_eq!(step2.setting_id(), reg_a.setting_id);
    assert_eq!(up_a.execute_turn_step(&runtime, &step2), Ok(1));
    step2.finish();
    assert_eq!(runtime.complete_conversation_turn(conv, t1.turn_id), Ok(1));
    assert_eq!(up_a.count(), 2);
    assert_eq!(up_b.count(), 0);

    // Turn 2 now resolves B from the updated route group, but because prior settled history
    // exists on A, opening Turn 2 without explicit recipient data consent is REFUSED (`Forbidden`)!
    assert_eq!(
        runtime.open_conversation_turn(conv),
        Err(NexusError::Forbidden)
    );
    assert_eq!(
        runtime.conversation_state(conv).unwrap().turn_state,
        TurnState::Blocked {
            reason: TurnBlockedReason::MigrationPendingConfirmation,
        }
    );
    assert_eq!(up_b.count(), 0);

    // Host explicitly approves next-turn data consent for B -> Turn 2 opens cleanly on B!
    let b_binding_id = runtime
        .setting_snapshot(&profile, reg_b.setting_id)
        .unwrap()
        .binding
        .unwrap()
        .binding_id;
    runtime
        .approve_next_turn_recipient_consent(
            conv,
            reg_b.setting_id,
            reg_b.model_entry_ids[0],
            b_binding_id,
            OperationKind::AnthropicMessages,
        )
        .unwrap();

    let t2 = runtime.open_conversation_turn(conv).unwrap();
    assert_eq!(t2.setting_id, reg_b.setting_id);
    assert_eq!(t2.route_rev, Some(1));
    assert_eq!(t2.route_member_use_id, Some(member_b_id));

    let step_b1 = runtime.prepare_turn_step(conv, t2.turn_id).unwrap();
    assert_eq!(up_b.execute_turn_step(&runtime, &step_b1), Ok(1));
    step_b1.finish();
    assert_eq!(up_b.count(), 1);

    // Removing member B and re-adding the SAME leaf B mints a new RouteMemberUseId ->
    // active Turn 2 pinned to old `member_b_id` is IMMEDIATELY blocked and NOT revived by name!
    runtime
        .remove_route_group_member(&profile, group.group_id, member_b_id)
        .unwrap();
    let (new_member_b_id, _snap) = runtime
        .add_route_group_member(&profile, group.group_id, leaf_b, 0)
        .unwrap();
    assert_ne!(new_member_b_id, member_b_id);

    assert_eq!(
        runtime.prepare_turn_step(conv, t2.turn_id).err(),
        Some(NexusError::Forbidden)
    );
    assert_eq!(
        runtime.conversation_state(conv).unwrap().turn_state,
        TurnState::Blocked {
            reason: TurnBlockedReason::AuthorityRevoked,
        }
    );
    assert_eq!(up_b.count(), 1);

    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

#[test]
fn key_rotation_mid_turn_blocks_follow_up_steps_and_tools_and_requires_next_turn_confirmation() {
    let (runtime, profile, reg_a, _reg_b, leaf_a, _leaf_b) = setup_two_model_runtime();
    let up_a_v1 = FakeUpstream::new(
        "https://up-a.example.test/v1",
        b"synthetic-key-a-v1",
        "model-a",
    );
    let up_a_v2 = FakeUpstream::new(
        "https://up-a.example.test/v1",
        b"synthetic-key-a-v2",
        "model-a",
    );

    let conv = runtime
        .create_conversation(&profile, ConversationTargetMode::FixedLeaf(leaf_a))
        .unwrap();

    // Open Turn 1 at credential_rev = 1; step 1 succeeds with key v1.
    let t1 = runtime.open_conversation_turn(conv).unwrap();
    assert_eq!(t1.credential_rev, 1);
    let step1 = runtime.prepare_turn_step(conv, t1.turn_id).unwrap();
    assert_eq!(up_a_v1.execute_turn_step(&runtime, &step1), Ok(1));
    step1.finish();

    // Prepare step 2 BEFORE key rotation, then rotate slot A to key v2 (`credential_rev = 2`).
    let pre_rot_step = runtime.prepare_turn_step(conv, t1.turn_id).unwrap();
    runtime
        .local_admin(reg_a.slot_id)
        .unwrap()
        .set_local(1, SecretInput::from_bytes(b"synthetic-key-a-v2").unwrap())
        .unwrap();

    // Pre-rotation step fails admission with Conflict (neither leaks v1 nor adopts v2!),
    // and seals Turn 1 as Draining -> Blocked(KeyRotated) once `pre_rot_step` drops.
    assert_eq!(
        up_a_v1.execute_turn_step(&runtime, &pre_rot_step),
        Err(NexusError::Conflict)
    );
    assert_eq!(
        up_a_v2.execute_turn_step(&runtime, &pre_rot_step),
        Err(NexusError::Forbidden)
    );
    // New tool registration and new step on Turn 1 are immediately rejected!
    assert_eq!(
        runtime.register_turn_tool_action(conv, t1.turn_id),
        Err(NexusError::Forbidden)
    );
    assert_eq!(
        runtime.prepare_turn_step(conv, t1.turn_id).err(),
        Some(NexusError::Forbidden)
    );
    pre_rot_step.finish();

    assert_eq!(
        runtime.conversation_state(conv).unwrap().turn_state,
        TurnState::Blocked {
            reason: TurnBlockedReason::KeyRotated,
        }
    );
    // Cannot open Turn 2 without explicit host confirmation!
    assert_eq!(
        runtime.open_conversation_turn(conv),
        Err(NexusError::Forbidden)
    );

    // Host acknowledges key-rotation checkpoint and starts fresh upstream context.
    runtime
        .acknowledge_blocked_turn_checkpoint(conv, None, true)
        .unwrap();
    let t2 = runtime.open_conversation_turn(conv).unwrap();
    assert_eq!(t2.credential_rev, 2);
    let step2 = runtime.prepare_turn_step(conv, t2.turn_id).unwrap();
    assert_eq!(up_a_v2.execute_turn_step(&runtime, &step2), Ok(2));
    step2.finish();
    runtime
        .complete_conversation_turn(conv, t2.turn_id)
        .unwrap();

    // Now test rotation WHILE IDLE between Turn 2 (cred_rev=2) and Turn 3 (cred_rev=3):
    runtime
        .local_admin(reg_a.slot_id)
        .unwrap()
        .set_local(2, SecretInput::from_bytes(b"synthetic-key-a-v3").unwrap())
        .unwrap();
    assert_eq!(
        runtime.open_conversation_turn(conv),
        Err(NexusError::Conflict)
    );
    assert_eq!(
        runtime.conversation_state(conv).unwrap().turn_state,
        TurnState::Blocked {
            reason: TurnBlockedReason::KeyRotated,
        }
    );
    assert_eq!(up_a_v1.count(), 1);
    assert_eq!(up_a_v2.count(), 1);

    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

#[test]
fn cancel_unknown_delivery_and_unsettled_tool_migration_fences() {
    let (runtime, profile, _reg_a, _reg_b, leaf_a, leaf_b) = setup_two_model_runtime();
    let conv = runtime
        .create_conversation(&profile, ConversationTargetMode::FixedLeaf(leaf_a))
        .unwrap();

    // Open Turn 1, start a step and a tool action.
    let t1 = runtime.open_conversation_turn(conv).unwrap();
    let step1 = runtime.prepare_turn_step(conv, t1.turn_id).unwrap();
    let tool1 = runtime.register_turn_tool_action(conv, t1.turn_id).unwrap();

    // Proposing switch to B while Turn 1 is active is allowed, but applying it MUST fail Busy!
    let prop = runtime
        .propose_conversation_switch(
            conv,
            ConversationTargetMode::FixedLeaf(leaf_b),
            MigrationContextPolicy::ApprovedLocalSummary {
                approved_categories: vec!["user-summary".to_string()],
            },
            false,
        )
        .unwrap();
    assert_eq!(
        runtime.apply_conversation_switch(conv, prop.proposal_id),
        Err(NexusError::Busy)
    );
    // Cancelling proposal does not disturb Turn 1 on A.
    assert_eq!(
        runtime.cancel_conversation_switch(conv, prop.proposal_id),
        Ok(true)
    );
    // Applying cancelled proposal fails Forbidden.
    assert_eq!(
        runtime.apply_conversation_switch(conv, prop.proposal_id),
        Err(NexusError::Forbidden)
    );

    // Cancel Turn 1 while step1 and tool1 are still in-flight -> enters Draining!
    assert_eq!(
        runtime.cancel_conversation_turn(conv, t1.turn_id),
        Ok(TurnState::Draining {
            turn_id: t1.turn_id
        })
    );
    // No new steps or tools may start while Draining.
    assert_eq!(
        runtime.prepare_turn_step(conv, t1.turn_id).err(),
        Some(NexusError::Forbidden)
    );
    assert_eq!(
        runtime.register_turn_tool_action(conv, t1.turn_id),
        Err(NexusError::Forbidden)
    );
    assert_eq!(
        runtime.complete_conversation_turn(conv, t1.turn_id),
        Err(NexusError::Forbidden)
    );

    // Late tool callback settles tool1 ONCE; duplicate settlement is rejected with Conflict!
    assert_eq!(
        runtime.settle_turn_tool_action(conv, t1.turn_id, tool1, ToolActionOutcome::Succeeded),
        Ok(TurnState::Draining {
            turn_id: t1.turn_id
        })
    );
    assert_eq!(
        runtime.settle_turn_tool_action(conv, t1.turn_id, tool1, ToolActionOutcome::Succeeded),
        Err(NexusError::Conflict)
    );

    // Finishing step1 completes drain -> transitions to Blocked(Cancelled), NOT Idle!
    step1.finish();
    let st = runtime.conversation_state(conv).unwrap();
    assert_eq!(
        st.turn_state,
        TurnState::Blocked {
            reason: TurnBlockedReason::Cancelled,
        }
    );
    assert_eq!(st.settled_history_rev, 0);

    // Recover checkpoint, open Turn 2, settle a tool with Unknown outcome -> cannot complete!
    runtime
        .acknowledge_blocked_turn_checkpoint(conv, None, true)
        .unwrap();
    let t2 = runtime.open_conversation_turn(conv).unwrap();
    let tool2 = runtime.register_turn_tool_action(conv, t2.turn_id).unwrap();
    let _ = runtime
        .settle_turn_tool_action(conv, t2.turn_id, tool2, ToolActionOutcome::Unknown)
        .unwrap();
    assert_eq!(
        runtime.conversation_state(conv).unwrap().turn_state,
        TurnState::Blocked {
            reason: TurnBlockedReason::DeliveryUnknown,
        }
    );
    // Cannot migrate directly out of Blocked(DeliveryUnknown)!
    let prop_blocked = runtime
        .propose_conversation_switch(
            conv,
            ConversationTargetMode::FixedLeaf(leaf_b),
            MigrationContextPolicy::EmptyContext,
            true,
        )
        .unwrap();
    assert_eq!(
        runtime.apply_conversation_switch(conv, prop_blocked.proposal_id),
        Err(NexusError::Forbidden)
    );

    // Recover checkpoint, complete a clean Turn 3, then test history consent on migration proposal:
    runtime
        .acknowledge_blocked_turn_checkpoint(conv, None, true)
        .unwrap();
    let t3 = runtime.open_conversation_turn(conv).unwrap();
    assert_eq!(runtime.complete_conversation_turn(conv, t3.turn_id), Ok(1));

    // ApprovedLocalSummary with explicit_data_consent == false MUST be rejected (`Forbidden`)!
    let prop_no_consent = runtime
        .propose_conversation_switch(
            conv,
            ConversationTargetMode::FixedLeaf(leaf_b),
            MigrationContextPolicy::ApprovedLocalSummary {
                approved_categories: vec!["summary".to_string()],
            },
            false,
        )
        .unwrap();
    assert_eq!(
        runtime.apply_conversation_switch(conv, prop_no_consent.proposal_id),
        Err(NexusError::Forbidden)
    );

    // Explicit consent == true succeeds at settled Idle boundary!
    let prop_consented = runtime
        .propose_conversation_switch(
            conv,
            ConversationTargetMode::FixedLeaf(leaf_b),
            MigrationContextPolicy::ApprovedLocalSummary {
                approved_categories: vec!["summary".to_string()],
            },
            true,
        )
        .unwrap();
    assert_eq!(
        runtime.apply_conversation_switch(conv, prop_consented.proposal_id),
        Ok(1)
    );
    let t4 = runtime.open_conversation_turn(conv).unwrap();
    assert_eq!(t4.setting_id, leaf_b.setting_id);
    runtime
        .complete_conversation_turn(conv, t4.turn_id)
        .unwrap();

    runtime.close_conversation(conv).unwrap();
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

#[test]
fn unknown_tool_outcome_immediately_drains_active_turn_until_sibling_tool_settles() {
    let (runtime, profile, _reg_a, _reg_b, leaf_a, _leaf_b) = setup_two_model_runtime();
    let conv = runtime
        .create_conversation(&profile, ConversationTargetMode::FixedLeaf(leaf_a))
        .unwrap();
    let turn = runtime.open_conversation_turn(conv).unwrap();

    let tool_1 = runtime
        .register_turn_tool_action(conv, turn.turn_id)
        .unwrap();
    let tool_2 = runtime
        .register_turn_tool_action(conv, turn.turn_id)
        .unwrap();

    // Settling one tool as Unknown while another tool is still InFlight must immediately move
    // the turn from Active -> Draining (never leave it Active).
    let state = runtime
        .settle_turn_tool_action(conv, turn.turn_id, tool_1, ToolActionOutcome::Unknown)
        .unwrap();
    assert_eq!(
        state,
        TurnState::Draining {
            turn_id: turn.turn_id
        }
    );
    assert_eq!(
        runtime.register_turn_tool_action(conv, turn.turn_id),
        Err(NexusError::Forbidden)
    );

    // Settling the remaining tool finishes draining into Blocked { DeliveryUnknown }.
    let final_state = runtime
        .settle_turn_tool_action(conv, turn.turn_id, tool_2, ToolActionOutcome::Succeeded)
        .unwrap();
    assert_eq!(
        final_state,
        TurnState::Blocked {
            reason: TurnBlockedReason::DeliveryUnknown
        }
    );

    // Cancelling first and then settling an in-flight tool as Unknown must still block with DeliveryUnknown.
    runtime
        .acknowledge_blocked_turn_checkpoint(conv, None, true)
        .unwrap();
    let turn2 = runtime.open_conversation_turn(conv).unwrap();
    let tool_3 = runtime
        .register_turn_tool_action(conv, turn2.turn_id)
        .unwrap();
    assert_eq!(
        runtime.cancel_conversation_turn(conv, turn2.turn_id),
        Ok(TurnState::Draining {
            turn_id: turn2.turn_id
        })
    );
    assert_eq!(
        runtime.settle_turn_tool_action(conv, turn2.turn_id, tool_3, ToolActionOutcome::Unknown),
        Ok(TurnState::Blocked {
            reason: TurnBlockedReason::DeliveryUnknown
        })
    );

    runtime.close_conversation(conv).unwrap();
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}
