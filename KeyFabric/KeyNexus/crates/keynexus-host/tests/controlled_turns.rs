#![forbid(unsafe_code)]

#[path = "controlled_turns/fixed.rs"]
mod fixed;
#[path = "controlled_turns/handoff.rs"]
mod handoff;
#[path = "controlled_turns/https.rs"]
mod https;
#[path = "controlled_turns/recovery.rs"]
mod recovery;
#[path = "controlled_turns/tickets.rs"]
mod tickets;
#[path = "controlled_turns/tool_flow.rs"]
mod tool_flow;

#[path = "support/egress.rs"]
mod egress;
#[path = "support/loopback.rs"]
mod loopback;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use https::{Exchange, FakeHttpsUpstream, HttpsGate, send_turn_step_over_https};
use keynexus_core::{AuthBuffer, SecretInput};
use keynexus_host::{
    LocalNexusRuntime, LocalSettingSpec, ModelSpec, NexusBuilder, RegisteredLocalSetting,
    SelectionSpec, VerifiedConnection,
};
use keynexus_types::EgressNetworkPolicy;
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
        let conn = VerifiedConnection::verify_with_egress_policy(
            attempt,
            &crate::egress::synthetic_direct(&self.destination, self.destination.tls_server_name()),
            &EgressNetworkPolicy::public_direct(),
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

/// <summary>两种模型配置共用宿主和工作区，保留各自的登记与对话叶子。</summary>
type ModelPair = (
    LocalNexusRuntime,
    ProfileId,
    RegisteredLocalSetting,
    RegisteredLocalSetting,
    ConversationLeaf,
    ConversationLeaf,
);

/// <summary>建立无需真实网络的两模型测试环境。</summary>
fn setup_two_model_runtime() -> ModelPair {
    setup_two_model_runtime_with_destinations(
        "https://up-a.example.test/v1",
        "https://up-b.example.test/v1",
    )
}

/// <summary>以可指定目的地建立兩模型回合測試執行期，讓 HTTPS 測試使用臨時 loopback 埠。</summary>
fn setup_two_model_runtime_with_destinations(
    destination_a: &str,
    destination_b: &str,
) -> ModelPair {
    setup_model_pair(destination_a, destination_b, "model-b")
}

/// <summary>允许两个不同协议的上游提供同名模型，迁移时必须依靠实际接收方身份区分。</summary>
fn setup_model_pair(destination_a: &str, destination_b: &str, model_b: &str) -> ModelPair {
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
                    destination: CanonicalDestination::parse_https(destination_a).unwrap(),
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
                    destination: CanonicalDestination::parse_https(destination_b).unwrap(),
                    auth_mode: AuthMode::ApiKey,
                    allowed_operations: AllowedOperations::single(OperationKind::AnthropicMessages),
                },
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new(model_b).unwrap(),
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

/// <summary>未显式完成的活动回合即使没有在途步骤，也不能随对话一起删除。</summary>
#[test]
fn close_conversation_requires_completed_turn() {
    let (runtime, profile, _, _, leaf_a, _) = setup_two_model_runtime();
    let conversation = runtime
        .create_conversation(&profile, ConversationTargetMode::FixedLeaf(leaf_a))
        .unwrap();
    let turn = runtime.open_conversation_turn(conversation).unwrap();

    assert_eq!(
        runtime.close_conversation(conversation),
        Err(NexusError::Busy)
    );
    assert_eq!(
        runtime.conversation_state(conversation).unwrap().turn_state,
        TurnState::Active {
            turn_id: turn.turn_id
        }
    );
    assert_eq!(
        runtime.complete_conversation_turn(conversation, turn.turn_id),
        Ok(1)
    );
    runtime.close_conversation(conversation).unwrap();
    assert_eq!(
        runtime.close_conversation(conversation),
        Err(NexusError::NotFound)
    );
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>拒绝关闭时保留原轮票据。取消后须等步骤和工具都退出，才可关闭已阻断的对话。</summary>
#[test]
fn close_conversation_preserves_tickets_and_waits_for_drain() {
    let (runtime, profile, _, _, leaf_a, _) = setup_two_model_runtime();
    let id = runtime
        .create_conversation(&profile, ConversationTargetMode::FixedLeaf(leaf_a))
        .unwrap();
    let turn_id = runtime.open_conversation_turn(id).unwrap().turn_id;
    let ticket = runtime
        .issue_conditional_turn_ticket(id, turn_id, 100, 500)
        .unwrap();
    assert_eq!(runtime.close_conversation(id), Err(NexusError::Busy));

    // 实际消费原票据，确认失败的关闭操作没有提前清退它。
    let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
    let (step, _) = runtime
        .admit_conditional_turn_ticket_with_egress_guarded_into(
            &ticket,
            &crate::egress::synthetic_direct(
                &ticket.destination,
                ticket.destination.tls_server_name(),
            ),
            &EgressNetworkPolicy::public_direct(),
            101,
            &mut auth,
        )
        .unwrap();
    auth.clear();
    let tool = runtime.register_turn_tool_action(id, turn_id).unwrap();
    assert_eq!(
        runtime.cancel_conversation_turn(id, turn_id),
        Ok(TurnState::Draining { turn_id })
    );
    assert_eq!(runtime.close_conversation(id), Err(NexusError::Busy));
    step.finish();
    assert_eq!(runtime.close_conversation(id), Err(NexusError::Busy));
    assert_eq!(
        runtime.settle_turn_tool_action(id, turn_id, tool, ToolActionOutcome::NotExecuted),
        Ok(TurnState::Blocked {
            reason: TurnBlockedReason::Cancelled
        })
    );
    assert_eq!(
        runtime.conversation_state(id).unwrap().settled_history_rev,
        0
    );
    runtime.close_conversation(id).unwrap();
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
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

/// <summary>核对 A 唯一收到的请求及其合成认证、正文，防止仅靠请求次数掩盖误发。</summary>
fn assert_single_a_request(upstream: &FakeHttpsUpstream, body: &str) {
    let requests = upstream.recorded();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].path, "/v1/responses");
    assert_eq!(
        requests[0].credential_header_name.as_deref(),
        Some("authorization")
    );
    assert_eq!(
        requests[0].credential_header_value.as_deref(),
        Some("Bearer synthetic-key-a-v1")
    );
    assert_eq!(requests[0].body, body);
}

/// <summary>同为 localhost 且证书可信时，拨到 B 的端口也不能交付 A 的请求。</summary>
#[test]
fn verified_localhost_on_another_port_cannot_receive_the_pinned_turn() {
    let upstream_a = FakeHttpsUpstream::start("port-a");
    let (tls_only, confirmed) = HttpsGate::pair();
    let upstream_b =
        FakeHttpsUpstream::start_controlled("port-b", vec![Exchange::TlsOnly(tls_only)]);
    let (runtime, profile, _, _, leaf_a, _) =
        setup_two_model_runtime_with_destinations(&upstream_a.base_url(), &upstream_b.base_url());
    let conversation = runtime
        .create_conversation(&profile, ConversationTargetMode::FixedLeaf(leaf_a))
        .unwrap();
    let turn = runtime.open_conversation_turn(conversation).unwrap();
    let attempt = runtime
        .prepare_turn_step(conversation, turn.turn_id)
        .unwrap();
    let result = send_turn_step_over_https(
        &runtime,
        &attempt,
        &upstream_b,
        r#"{"model":"model-a","input":"wrong-port"}"#,
        None,
    );
    assert_eq!(result, Err(NexusError::DestinationMismatch));
    confirmed.wait();
    assert!(upstream_a.recorded().is_empty());
    assert!(upstream_b.recorded().is_empty());
    attempt.finish();
    runtime
        .cancel_conversation_turn(conversation, turn.turn_id)
        .unwrap();
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>路由偏好在 TLS 握手後重排時拒絕舊准入，且重新準備仍只向本輪固定葉子發送。</summary>
#[test]
fn preference_reorder_between_tls_and_admission_rejects_stale_attempt_then_reprepares_same_leaf() {
    let (tls_only, confirmed) = HttpsGate::pair();
    let upstream_a = FakeHttpsUpstream::start_controlled(
        "preference-race-a",
        vec![
            Exchange::TlsOnly(tls_only),
            Exchange::Stream("preference-race-a", None),
        ],
    );
    let upstream_b = FakeHttpsUpstream::start("preference-race-b");
    let (runtime, profile, _, _, leaf_a, leaf_b) =
        setup_two_model_runtime_with_destinations(&upstream_a.base_url(), &upstream_b.base_url());
    let group = runtime
        .register_route_group(&profile, vec![leaf_a, leaf_b])
        .unwrap();
    let member_a = group.members[0].member_use_id;
    let member_b = group.members[1].member_use_id;
    let conversation = runtime
        .create_conversation(
            &profile,
            ConversationTargetMode::FollowRouteGroup {
                group_id: group.group_id,
            },
        )
        .unwrap();
    let turn = runtime.open_conversation_turn(conversation).unwrap();
    assert_eq!(turn.setting_id, leaf_a.setting_id);
    let stale_attempt = runtime
        .prepare_turn_step(conversation, turn.turn_id)
        .unwrap();
    let stale_id = stale_attempt.attempt_id();
    assert_eq!(turn.route_rev, Some(group.route_rev));
    assert_eq!(turn.route_member_use_id, Some(member_a));
    let (handshake_gate, admission_gate) = HttpsGate::pair();

    let stale_result = thread::scope(|scope| {
        let send = scope.spawn(|| {
            let result = send_turn_step_over_https(
                &runtime,
                &stale_attempt,
                &upstream_a,
                r#"{"model":"model-a","input":"stale-route-preparation"}"#,
                Some(handshake_gate),
            );
            stale_attempt.finish();
            result
        });
        admission_gate.while_paused(|| {
            let reordered = runtime
                .reorder_route_group_preferences(&profile, group.group_id, &[member_b, member_a])
                .unwrap();
            assert_eq!(reordered.route_rev, group.route_rev + 1);
            assert_eq!(reordered.members[0].member_use_id, member_b);
        });
        send.join().unwrap()
    });

    assert_eq!(stale_result, Err(NexusError::Conflict));
    confirmed.wait();
    assert_eq!(
        runtime.conversation_state(conversation).unwrap().turn_state,
        TurnState::Active {
            turn_id: turn.turn_id
        }
    );
    assert!(upstream_a.recorded().is_empty());
    assert!(upstream_b.recorded().is_empty());

    // 纯偏好变化使旧准备过时，但本轮仍可在同一获准叶子上重新准备。
    let fresh_attempt = runtime
        .prepare_turn_step(conversation, turn.turn_id)
        .unwrap();
    assert_ne!(fresh_attempt.attempt_id(), stale_id);
    assert_eq!(fresh_attempt.setting_id(), turn.setting_id);
    assert_eq!(fresh_attempt.dispatch_rev(), turn.dispatch_rev);
    assert_eq!(fresh_attempt.credential_rev(), Some(turn.credential_rev));
    let body = r#"{"model":"model-a","input":"reprepared-same-leaf"}"#;
    let fresh_result = send_turn_step_over_https(&runtime, &fresh_attempt, &upstream_a, body, None);
    fresh_attempt.finish();
    assert_eq!(
        fresh_result,
        Ok((
            turn.credential_rev,
            "data: preference-race-a-first\n\ndata: preference-race-a-last\n\ndata: [DONE]\n\n"
                .to_owned()
        ))
    );
    assert_single_a_request(&upstream_a, body);
    assert!(upstream_b.recorded().is_empty());
    assert_eq!(
        runtime.complete_conversation_turn(conversation, turn.turn_id),
        Ok(1)
    );
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>偏好重排只有在原叶子仍可用时才允许重准备，不能遮住同时发生的停用。</summary>
#[test]
fn stale_preparation_still_detects_disabled_setting() {
    check_stale_preparation(TurnBlockedReason::AuthorityRevoked);
}

/// <summary>只有偏好变化时可以重准备；槽版本也变化时必须封闭当前回合。</summary>
#[test]
fn stale_preparation_still_detects_key_rotation() {
    check_stale_preparation(TurnBlockedReason::KeyRotated);
}

/// <summary>在原准备之后同时发布偏好和硬中断，按原轮的停止信号与最终原因核对。</summary>
fn check_stale_preparation(reason: TurnBlockedReason) {
    let (runtime, profile, setting, _, leaf_a, leaf_b) = setup_two_model_runtime();
    let group = runtime
        .register_route_group(&profile, vec![leaf_a, leaf_b])
        .unwrap();
    let mode = ConversationTargetMode::FollowRouteGroup {
        group_id: group.group_id,
    };
    let id = runtime.create_conversation(&profile, mode).unwrap();
    let turn = runtime.open_conversation_turn(id).unwrap();
    let step = runtime.prepare_turn_step(id, turn.turn_id).unwrap();
    let conn = VerifiedConnection::verify_with_egress_policy(
        &step,
        &crate::egress::synthetic_direct(&turn.destination, turn.destination.tls_server_name()),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();
    let [first, second] = group.members[..] else {
        panic!("夹具应有两个候选成员");
    };
    runtime
        .reorder_route_group_preferences(
            &profile,
            group.group_id,
            &[second.member_use_id, first.member_use_id],
        )
        .unwrap();
    let error = if reason == TurnBlockedReason::KeyRotated {
        runtime
            .local_admin(setting.slot_id)
            .unwrap()
            .set_local(1, SecretInput::from_bytes(b"synthetic-key-a-v2").unwrap())
            .unwrap();
        NexusError::Conflict
    } else {
        runtime
            .set_setting_disabled(&profile, setting.setting_id, true)
            .unwrap();
        NexusError::Forbidden
    };
    let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
    assert_eq!(
        runtime
            .admit_prepared_auth_into(&step, &conn, &mut auth)
            .err(),
        Some(error)
    );
    assert!(auth.is_empty());
    assert!(step.is_cancelled());
    assert_eq!(
        runtime.conversation_state(id).unwrap().turn_state,
        TurnState::Draining {
            turn_id: turn.turn_id
        }
    );
    step.finish();
    let state = runtime.conversation_state(id).unwrap();
    assert_eq!(state.settled_history_rev, 0);
    assert_eq!(state.turn_state, TurnState::Blocked { reason });
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>在實際准入交接前移除固定葉子的路由授權，驗證撤權後兩條假上游均無收件。</summary>
#[test]
fn removing_pinned_member_between_tls_and_admission_blocks_the_turn_without_egress() {
    check_interrupted_turn(Interruption::RemoveMember, PauseAt::Handshake);
}

/// <summary>撤权后只能收尾已交接的响应，重加同名成员不能复活旧回合。</summary>
#[test]
fn removing_pinned_member_during_sse_drains_the_admitted_attempt() {
    check_interrupted_turn(Interruption::RemoveMember, PauseAt::FirstEvent);
}

/// <summary>握手后换钥不得送出任一版本的凭证。</summary>
#[test]
fn rotating_key_between_tls_and_admission_rejects_the_original_turn() {
    check_interrupted_turn(Interruption::RotateKey, PauseAt::Handshake);
}

/// <summary>流中换钥时只有原请求使用旧版本，后续动作不得采用新版本继续。</summary>
#[test]
fn rotating_key_during_sse_drains_the_admitted_attempt() {
    check_interrupted_turn(Interruption::RotateKey, PauseAt::FirstEvent);
}

/// <summary>握手后取消阻止 HTTP 交接。</summary>
#[test]
fn cancelling_between_tls_and_admission_prevents_handoff() {
    check_interrupted_turn(Interruption::Cancel, PauseAt::Handshake);
}

/// <summary>流中取消即使收到完整尾段也不能推进历史。</summary>
#[test]
fn cancelling_during_sse_drains_without_completing_the_turn() {
    check_interrupted_turn(Interruption::Cancel, PauseAt::FirstEvent);
}

/// <summary>由宿主发起、会封闭当前回合入口的变更。</summary>
enum Interruption {
    RemoveMember,
    RotateKey,
    Cancel,
}

/// <summary>在客户端握手后、准入后或上游首段写出后交错同一项变更。</summary>
#[derive(Clone, Copy, PartialEq, Eq)]
enum PauseAt {
    Handshake,
    Admitted,
    FirstEvent,
}

/// <summary>检查变更与发送三种顺序的收件差异，以及尾段到达前后回合的封闭和排空。</summary>
fn check_interrupted_turn(change: Interruption, pause: PauseAt) {
    let (transport, host) = HttpsGate::pair();
    let (client, exchange, confirmed) = match pause {
        PauseAt::Handshake | PauseAt::Admitted => {
            let (tls_only, confirmed) = HttpsGate::pair();
            let client = if pause == PauseAt::Handshake {
                https::ClientPause::Handshake(transport)
            } else {
                https::ClientPause::Admitted(transport)
            };
            (Some(client), Exchange::TlsOnly(tls_only), Some(confirmed))
        }
        PauseAt::FirstEvent => (None, Exchange::Stream("interrupt-a", Some(transport)), None),
    };
    let upstream_a = FakeHttpsUpstream::start_controlled("interrupt-a", vec![exchange]);
    let upstream_b = FakeHttpsUpstream::start("interrupt-b");
    let (runtime, profile, reg_a, _, leaf_a, leaf_b) =
        setup_two_model_runtime_with_destinations(&upstream_a.base_url(), &upstream_b.base_url());
    let group = runtime
        .register_route_group(&profile, vec![leaf_a, leaf_b])
        .unwrap();
    let member_a = group.members[0].member_use_id;
    let conversation = runtime
        .create_conversation(
            &profile,
            ConversationTargetMode::FollowRouteGroup {
                group_id: group.group_id,
            },
        )
        .unwrap();
    let turn = runtime.open_conversation_turn(conversation).unwrap();
    let attempt = runtime
        .prepare_turn_step(conversation, turn.turn_id)
        .unwrap();
    assert_eq!(turn.conversation_id, conversation);
    assert_eq!(turn.route_rev, Some(group.route_rev));
    assert_eq!(turn.route_member_use_id, Some(member_a));
    assert_eq!(turn.setting_id, leaf_a.setting_id);
    assert_eq!(attempt.dispatch_rev(), turn.dispatch_rev);
    assert_eq!(attempt.credential_rev(), Some(turn.credential_rev));
    let body = r#"{"model":"model-a","input":"interrupt-sentinel"}"#;
    let (first_error, reason) = match change {
        Interruption::RemoveMember => (NexusError::Forbidden, TurnBlockedReason::AuthorityRevoked),
        Interruption::RotateKey => (NexusError::Conflict, TurnBlockedReason::KeyRotated),
        Interruption::Cancel => (NexusError::Forbidden, TurnBlockedReason::Cancelled),
    };
    let draining = TurnState::Draining {
        turn_id: turn.turn_id,
    };

    let send_result = thread::scope(|scope| {
        let send = scope
            .spawn(|| https::exchange_turn_step(&runtime, &attempt, &upstream_a, body, client));
        host.while_paused(|| {
            assert!(!attempt.is_cancelled());
            assert_eq!(
                runtime.complete_conversation_turn(conversation, turn.turn_id),
                Err(NexusError::Busy)
            );
            if pause == PauseAt::FirstEvent {
                assert_single_a_request(&upstream_a, body);
            }
            match change {
                Interruption::RemoveMember => {
                    runtime
                        .remove_route_group_member(&profile, group.group_id, member_a)
                        .unwrap();
                    if pause == PauseAt::FirstEvent {
                        let (fresh, _) = runtime
                            .add_route_group_member(&profile, group.group_id, leaf_a, 0)
                            .unwrap();
                        assert_ne!(fresh, member_a);
                    }
                }
                Interruption::RotateKey => {
                    runtime
                        .local_admin(reg_a.slot_id)
                        .unwrap()
                        .set_local(
                            turn.credential_rev,
                            SecretInput::from_bytes(b"synthetic-key-a-v2").unwrap(),
                        )
                        .unwrap();
                }
                Interruption::Cancel => {
                    assert_eq!(
                        runtime.cancel_conversation_turn(conversation, turn.turn_id),
                        Ok(draining)
                    );
                }
            }
            // 准入后（含首段已发时）由工具登记先复核资格。握手后尚未准入时则由原请求先复核。
            if pause != PauseAt::Handshake {
                assert_eq!(
                    runtime.register_turn_tool_action(conversation, turn.turn_id),
                    Err(first_error)
                );
                assert!(attempt.is_cancelled());
                assert_eq!(
                    runtime.conversation_state(conversation).unwrap().turn_state,
                    draining
                );
                assert_eq!(
                    runtime.prepare_turn_step(conversation, turn.turn_id).err(),
                    Some(NexusError::Forbidden)
                );
            }
        });
        send.join().unwrap()
    });

    match confirmed {
        Some(confirmed) => {
            if pause == PauseAt::Handshake {
                assert_eq!(send_result, Err(first_error));
            } else {
                assert_eq!(
                    send_result,
                    Ok((turn.credential_rev, https::TurnReply::CancelledBeforeWrite))
                );
            }
            confirmed.wait();
            assert!(upstream_a.recorded().is_empty());
        }
        None => {
            assert_eq!(
                send_result,
                Ok((
                    turn.credential_rev,
                    https::TurnReply::Complete(
                        "data: interrupt-a-first\n\ndata: interrupt-a-last\n\ndata: [DONE]\n\n"
                            .to_owned()
                    )
                ))
            );
            assert_single_a_request(&upstream_a, body);
        }
    }
    // 已有响应只能结算原尝试，不能派生工具或把中断的轮次变成可迁移历史。
    assert_eq!(
        runtime.conversation_state(conversation).unwrap().turn_state,
        draining
    );
    assert_eq!(
        runtime.register_turn_tool_action(conversation, turn.turn_id),
        Err(NexusError::Forbidden)
    );
    attempt.finish();
    let state = runtime.conversation_state(conversation).unwrap();
    assert_eq!(state.turn_state, TurnState::Blocked { reason });
    assert_eq!(state.selection_rev, turn.conversation_selection_rev);
    assert_eq!(state.settled_history_rev, 0);
    assert_eq!(
        runtime.open_conversation_turn(conversation),
        Err(NexusError::Forbidden)
    );
    assert!(upstream_b.recorded().is_empty());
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

/// <summary>停用先提交则检查点原样保留；改选先提交则后续停用在开轮时生效。</summary>
#[test]
fn checkpoint_reselection_and_disabling_observe_commit_order() {
    let (runtime, profile, _, setting, leaf_a, leaf_b) = setup_two_model_runtime();
    let id = runtime
        .create_conversation(&profile, ConversationTargetMode::FixedLeaf(leaf_a))
        .unwrap();
    let turn = runtime.open_conversation_turn(id).unwrap();
    runtime.cancel_conversation_turn(id, turn.turn_id).unwrap();
    let target = ConversationTargetMode::FixedLeaf(leaf_b);
    runtime
        .propose_conversation_switch(id, target, MigrationContextPolicy::EmptyContext, false)
        .unwrap();
    let blocked = runtime.conversation_state(id).unwrap();
    let disable = |value| {
        runtime
            .set_setting_disabled(&profile, setting.setting_id, value)
            .unwrap();
    };
    let recover = || runtime.acknowledge_blocked_turn_checkpoint(id, Some(target), true);
    disable(true);
    assert_eq!(recover(), Err(NexusError::Forbidden));
    assert_eq!(runtime.conversation_state(id).unwrap(), blocked);
    disable(false);
    assert_eq!(recover(), Ok(1));
    let idle = runtime.conversation_state(id).unwrap();
    assert_eq!(idle.target_mode, target);
    assert_eq!(idle.turn_state, TurnState::Idle);
    assert!(idle.pending_proposal.is_none());
    disable(true);
    assert_eq!(
        runtime.open_conversation_turn(id),
        Err(NexusError::Forbidden)
    );
    assert_eq!(runtime.conversation_state(id).unwrap(), idle);
    runtime.close_conversation(id).unwrap();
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
    check_tool_recheck(1);
}

/// <summary>已用满工具额度时仍要识别硬中断，未结算的最后一个动作继续负责排空。</summary>
#[test]
fn full_tool_table_does_not_hide_rotation_or_member_loss() {
    check_tool_recheck(MAX_TOOL_ACTIONS_PER_TURN);
}

/// <summary>分别保留一个在途动作和若干已结算动作，核对新登记失败后的原轮状态。</summary>
fn check_tool_recheck(used: usize) {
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
        for _ in 1..used {
            let action = runtime.register_turn_tool_action(conv, turn).unwrap();
            runtime
                .settle_turn_tool_action(conv, turn, action, ToolActionOutcome::Succeeded)
                .unwrap();
        }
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
    let step = runtime.prepare_turn_step(conv, turn).unwrap();
    assert!(!step.is_cancelled());
    let timeout = ShutdownDeadline::from_millis(1);
    assert_eq!(runtime.stop(timeout), Err(NexusError::ShutdownTimeout));
    assert!(step.is_cancelled());
    step.finish();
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
    // Turn 2 loses authority immediately. The next preparation seals it on recheck;
    // reusing the leaf name never revives the old `member_b_id`.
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

/// <summary>原轮尚未封闭时，已交接的结果只能按原接收方结算一次，不能为下一轮续权。</summary>
#[test]
fn settled_turn_records_original_recipient_once_without_renewing_authority() {
    for rotate_key in [true, false] {
        let (runtime, profile, reg_a, _reg_b, leaf_a, leaf_b) = setup_two_model_runtime();
        let up_a = FakeUpstream::new(
            "https://up-a.example.test/v1",
            b"synthetic-key-a-v1",
            "model-a",
        );
        let group = runtime
            .register_route_group(&profile, vec![leaf_a, leaf_b])
            .unwrap();
        let conv = runtime
            .create_conversation(
                &profile,
                ConversationTargetMode::FollowRouteGroup {
                    group_id: group.group_id,
                },
            )
            .unwrap();
        let turn = runtime.open_conversation_turn(conv).unwrap();
        assert_eq!(turn.setting_id, reg_a.setting_id);
        let step = runtime.prepare_turn_step(conv, turn.turn_id).unwrap();
        assert_eq!(up_a.execute_turn_step(&runtime, &step), Ok(1));

        // 只改变下一次核权的依据，不登记工具或准备新步骤，以免提前封闭原轮。
        let (next_error, reason) = if rotate_key {
            runtime
                .local_admin(reg_a.slot_id)
                .unwrap()
                .set_local(1, SecretInput::from_bytes(b"synthetic-key-a-v2").unwrap())
                .unwrap();
            (NexusError::Conflict, TurnBlockedReason::KeyRotated)
        } else {
            runtime
                .remove_route_group_member(&profile, group.group_id, group.members[0].member_use_id)
                .unwrap();
            (
                NexusError::Forbidden,
                TurnBlockedReason::MigrationPendingConfirmation,
            )
        };

        assert_eq!(
            runtime.complete_conversation_turn(conv, turn.turn_id),
            Err(NexusError::Busy)
        );
        let active = runtime.conversation_state(conv).unwrap();
        assert_eq!(active.settled_history_rev, 0);
        assert_eq!(active.active_turn.as_ref(), Some(&turn));
        step.finish();
        assert_eq!(
            runtime.complete_conversation_turn(conv, turn.turn_id),
            Ok(1)
        );
        let settled = runtime.conversation_state(conv).unwrap();
        assert_eq!(settled.turn_state, TurnState::Idle);
        assert_eq!(settled.settled_history_rev, 1);
        assert!(settled.active_turn.is_none());
        assert_eq!(
            runtime.complete_conversation_turn(conv, turn.turn_id),
            Err(NexusError::Forbidden)
        );
        assert_eq!(
            runtime.prepare_turn_step(conv, turn.turn_id).err(),
            Some(NexusError::Forbidden)
        );
        assert_eq!(
            runtime.register_turn_tool_action(conv, turn.turn_id),
            Err(NexusError::Forbidden)
        );
        assert_eq!(runtime.conversation_state(conv).unwrap(), settled);

        // 若完成时写入新版本或当前首选 B，下一轮就会误用本应重新确认的上下文。
        assert_eq!(runtime.open_conversation_turn(conv), Err(next_error));
        let blocked = runtime.conversation_state(conv).unwrap();
        assert_eq!(blocked.turn_state, TurnState::Blocked { reason });
        assert_eq!(blocked.settled_history_rev, 1);
        assert!(blocked.active_turn.is_none());
        assert_eq!(up_a.count(), 1);
        runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
    }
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

/// <summary>並發執行固定於不同供應商的兩個回合，驗證實際 HTTPS 收件與分離的 SSE 回應流。</summary>
#[test]
fn concurrent_https_turns_keep_received_requests_and_sse_streams_separate() {
    let upstream_a = FakeHttpsUpstream::start("route-a");
    let upstream_b = FakeHttpsUpstream::start("route-b");
    let (runtime, profile, _, _, leaf_a, leaf_b) =
        setup_two_model_runtime_with_destinations(&upstream_a.base_url(), &upstream_b.base_url());
    let conversation_a = runtime
        .create_conversation(&profile, ConversationTargetMode::FixedLeaf(leaf_a))
        .unwrap();
    let conversation_b = runtime
        .create_conversation(&profile, ConversationTargetMode::FixedLeaf(leaf_b))
        .unwrap();
    let turn_a = runtime.open_conversation_turn(conversation_a).unwrap();
    let turn_b = runtime.open_conversation_turn(conversation_b).unwrap();
    let step_a = runtime
        .prepare_turn_step(conversation_a, turn_a.turn_id)
        .unwrap();
    let step_b = runtime
        .prepare_turn_step(conversation_b, turn_b.turn_id)
        .unwrap();
    let (gate_a, gate_b) = HttpsGate::pair();
    let upstream_a_ref = &upstream_a;
    let upstream_b_ref = &upstream_b;
    let runtime_ref = &runtime;

    let (result_a, result_b) = thread::scope(|scope| {
        let send_a = scope.spawn(move || {
            let result = send_turn_step_over_https(
                runtime_ref,
                &step_a,
                upstream_a_ref,
                r#"{"model":"model-a","input":"turn-sentinel-a"}"#,
                Some(gate_a),
            );
            step_a.finish();
            result
        });
        let send_b = scope.spawn(move || {
            let result = send_turn_step_over_https(
                runtime_ref,
                &step_b,
                upstream_b_ref,
                r#"{"model":"model-b","messages":[{"role":"user","content":"turn-sentinel-b"}]}"#,
                Some(gate_b),
            );
            step_b.finish();
            result
        });
        (send_a.join().unwrap(), send_b.join().unwrap())
    });
    assert_eq!(
        result_a,
        Ok((
            1,
            "data: route-a-first\n\ndata: route-a-last\n\ndata: [DONE]\n\n".to_owned()
        ))
    );
    assert_eq!(
        result_b,
        Ok((
            1,
            "data: route-b-first\n\ndata: route-b-last\n\ndata: [DONE]\n\n".to_owned()
        ))
    );

    let requests_a = upstream_a.recorded();
    assert_eq!(requests_a.len(), 1);
    assert_eq!(requests_a[0].path, "/v1/responses");
    assert_eq!(
        requests_a[0].credential_header_name.as_deref(),
        Some("authorization")
    );
    assert_eq!(
        requests_a[0].credential_header_value.as_deref(),
        Some("Bearer synthetic-key-a-v1")
    );
    assert_eq!(
        requests_a[0].body,
        r#"{"model":"model-a","input":"turn-sentinel-a"}"#
    );

    let requests_b = upstream_b.recorded();
    assert_eq!(requests_b.len(), 1);
    assert_eq!(requests_b[0].path, "/v1/messages");
    assert_eq!(
        requests_b[0].credential_header_name.as_deref(),
        Some("x-api-key")
    );
    assert_eq!(
        requests_b[0].credential_header_value.as_deref(),
        Some("synthetic-key-b-v1")
    );
    assert_eq!(
        requests_b[0].body,
        r#"{"model":"model-b","messages":[{"role":"user","content":"turn-sentinel-b"}]}"#
    );

    assert_eq!(
        runtime.complete_conversation_turn(conversation_a, turn_a.turn_id),
        Ok(1)
    );
    assert_eq!(
        runtime.complete_conversation_turn(conversation_b, turn_b.turn_id),
        Ok(1)
    );
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>以假 HTTPS 收件核對工具往返期間固定在原路由，並只在獲得新輪同意後跟隨新首選。</summary>
#[test]
fn https_tool_roundtrip_pins_current_route_and_follows_only_after_next_turn_consent() {
    check_tool_roundtrip(ReorderAt::ToolExecution);
}

/// <summary>首段输出后发布新首选，原流、工具与续派仍属于 A，获准的新轮才切换至 B。</summary>
#[test]
fn preference_reorder_during_sse_keeps_tool_roundtrip_on_the_admitted_leaf() {
    check_tool_roundtrip(ReorderAt::FirstEvent);
}

/// <summary>分别在准入后、首段流输出和工具结算前改变路由偏好。</summary>
enum ReorderAt {
    Admitted,
    FirstEvent,
    ToolExecution,
}

/// <summary>三种发布时机共用相同的收件、工具计数和跨接收方同意断言。</summary>
fn check_tool_roundtrip(reorder_at: ReorderAt) {
    let (client, stream_gate, host_gate) = match reorder_at {
        ReorderAt::Admitted => {
            let (sender, host) = HttpsGate::pair();
            (Some(https::ClientPause::Admitted(sender)), None, Some(host))
        }
        ReorderAt::FirstEvent => {
            let (stream, host) = HttpsGate::pair();
            (None, Some(stream), Some(host))
        }
        ReorderAt::ToolExecution => (None, None, None),
    };
    let upstream_a = FakeHttpsUpstream::start_controlled(
        "tool-roundtrip-a",
        vec![
            Exchange::Stream("tool-call", stream_gate),
            Exchange::Stream("tool-final", None),
        ],
    );
    let upstream_b = FakeHttpsUpstream::start("route-b");
    let (runtime, profile, _, reg_b, leaf_a, leaf_b) =
        setup_two_model_runtime_with_destinations(&upstream_a.base_url(), &upstream_b.base_url());
    let group = runtime
        .register_route_group(&profile, vec![leaf_a, leaf_b])
        .unwrap();
    let member_a = group.members[0].member_use_id;
    let member_b = group.members[1].member_use_id;
    let conversation = runtime
        .create_conversation(
            &profile,
            ConversationTargetMode::FollowRouteGroup {
                group_id: group.group_id,
            },
        )
        .unwrap();
    let first_turn = runtime.open_conversation_turn(conversation).unwrap();
    assert_eq!(first_turn.setting_id, leaf_a.setting_id);
    assert_eq!(first_turn.route_rev, Some(group.route_rev));
    assert_eq!(first_turn.route_member_use_id, Some(member_a));
    let reorder = || {
        let updated = runtime
            .reorder_route_group_preferences(&profile, group.group_id, &[member_b, member_a])
            .unwrap();
        assert_eq!(updated.route_rev, group.route_rev + 1);
        assert_eq!(updated.members[0].member_use_id, member_b);
        assert_eq!(updated.members[1].member_use_id, member_a);
    };

    let first_step = runtime
        .prepare_turn_step(conversation, first_turn.turn_id)
        .unwrap();
    let first_id = first_step.attempt_id();
    let body = r#"{"model":"model-a","input":"tool-roundtrip-user-sentinel"}"#;
    let first_send = thread::scope(|scope| {
        let send = scope
            .spawn(|| https::exchange_turn_step(&runtime, &first_step, &upstream_a, body, client));
        if let Some(gate) = host_gate {
            gate.while_paused(|| {
                if matches!(reorder_at, ReorderAt::Admitted) {
                    assert!(upstream_a.recorded().is_empty());
                } else {
                    assert_single_a_request(&upstream_a, body);
                }
                reorder();
                assert!(!first_step.is_cancelled());
                assert_eq!(
                    runtime.complete_conversation_turn(conversation, first_turn.turn_id),
                    Err(NexusError::Busy)
                );
                assert!(upstream_b.recorded().is_empty());
            });
        }
        send.join().unwrap()
    });
    first_step.finish();
    let (first_credential_rev, reply) = first_send.unwrap();
    let https::TurnReply::Complete(first_stream) = reply else {
        panic!("仅改变偏好时原请求仍应收到完整响应");
    };
    assert_eq!(first_credential_rev, 1);
    assert_eq!(
        first_stream,
        "data: tool-call-first\n\ndata: tool-call-last\n\ndata: [DONE]\n\n"
    );

    // 測試夾具模擬工具呼叫解析與執行，再向宿主結算一項工具動作。
    let tool_action = runtime
        .register_turn_tool_action(conversation, first_turn.turn_id)
        .unwrap();
    let tool_execution_count = AtomicUsize::new(0);
    assert!(first_stream.contains("tool-call"));
    assert_eq!(tool_execution_count.fetch_add(1, Ordering::SeqCst), 0);
    if matches!(reorder_at, ReorderAt::ToolExecution) {
        reorder();
    }
    runtime
        .settle_turn_tool_action(
            conversation,
            first_turn.turn_id,
            tool_action,
            ToolActionOutcome::Succeeded,
        )
        .unwrap();

    let follow_up_step = runtime
        .prepare_turn_step(conversation, first_turn.turn_id)
        .unwrap();
    assert_eq!(follow_up_step.setting_id(), leaf_a.setting_id);
    assert_ne!(follow_up_step.attempt_id(), first_id);
    assert_eq!(follow_up_step.dispatch_rev(), first_turn.dispatch_rev);
    assert_eq!(
        follow_up_step.credential_rev(),
        Some(first_turn.credential_rev)
    );
    let follow_up_send = send_turn_step_over_https(
        &runtime,
        &follow_up_step,
        &upstream_a,
        r#"{"model":"model-a","input":[{"type":"function_call","call_id":"tool-call-sentinel","name":"fixture_tool","arguments":"{}"},{"type":"function_call_output","call_id":"tool-call-sentinel","output":"tool-result-sentinel"}]}"#,
        None,
    );
    follow_up_step.finish();
    let (follow_up_credential_rev, follow_up_stream) = follow_up_send.unwrap();
    assert_eq!(follow_up_credential_rev, 1);
    assert_eq!(
        follow_up_stream,
        "data: tool-final-first\n\ndata: tool-final-last\n\ndata: [DONE]\n\n"
    );
    assert_eq!(tool_execution_count.load(Ordering::SeqCst), 1);
    assert_eq!(
        runtime.complete_conversation_turn(conversation, first_turn.turn_id),
        Ok(1)
    );

    assert_eq!(
        runtime.open_conversation_turn(conversation),
        Err(NexusError::Forbidden)
    );
    assert!(upstream_b.recorded().is_empty());
    let binding_b = runtime
        .setting_snapshot(&profile, reg_b.setting_id)
        .unwrap()
        .binding
        .unwrap()
        .binding_id;
    runtime
        .approve_next_turn_recipient_consent(
            conversation,
            leaf_b.setting_id,
            leaf_b.model_entry_id,
            binding_b,
            leaf_b.operation,
        )
        .unwrap();
    let second_turn = runtime.open_conversation_turn(conversation).unwrap();
    assert_eq!(second_turn.setting_id, leaf_b.setting_id);
    assert_ne!(second_turn.turn_id, first_turn.turn_id);
    assert_eq!(second_turn.route_rev, Some(group.route_rev + 1));
    assert_eq!(second_turn.route_member_use_id, Some(member_b));
    let second_step = runtime
        .prepare_turn_step(conversation, second_turn.turn_id)
        .unwrap();
    let second_send = send_turn_step_over_https(
        &runtime,
        &second_step,
        &upstream_b,
        r#"{"model":"model-b","messages":[{"role":"user","content":"new-turn-sentinel"}]}"#,
        None,
    );
    second_step.finish();
    assert_eq!(
        second_send.unwrap(),
        (
            1,
            "data: route-b-first\n\ndata: route-b-last\n\ndata: [DONE]\n\n".to_owned()
        )
    );
    assert_eq!(
        runtime.complete_conversation_turn(conversation, second_turn.turn_id),
        Ok(2)
    );

    let requests_a = upstream_a.recorded();
    assert_eq!(requests_a.len(), 2);
    for request in &requests_a {
        assert_eq!(request.path, "/v1/responses");
        assert_eq!(
            request.credential_header_name.as_deref(),
            Some("authorization")
        );
        assert_eq!(
            request.credential_header_value.as_deref(),
            Some("Bearer synthetic-key-a-v1")
        );
    }
    assert_eq!(
        requests_a[0].body,
        r#"{"model":"model-a","input":"tool-roundtrip-user-sentinel"}"#
    );
    assert_eq!(
        requests_a[1].body,
        r#"{"model":"model-a","input":[{"type":"function_call","call_id":"tool-call-sentinel","name":"fixture_tool","arguments":"{}"},{"type":"function_call_output","call_id":"tool-call-sentinel","output":"tool-result-sentinel"}]}"#
    );
    let requests_b = upstream_b.recorded();
    assert_eq!(requests_b.len(), 1);
    assert_eq!(requests_b[0].path, "/v1/messages");
    assert_eq!(
        requests_b[0].credential_header_name.as_deref(),
        Some("x-api-key")
    );
    assert_eq!(
        requests_b[0].credential_header_value.as_deref(),
        Some("synthetic-key-b-v1")
    );
    assert_eq!(
        requests_b[0].body,
        r#"{"model":"model-b","messages":[{"role":"user","content":"new-turn-sentinel"}]}"#
    );
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>同目标换钥后，已明确批准并应用的 ApprovedLocalSummary 切换应放行对应的新凭证版本。</summary>
#[test]
fn approved_local_summary_switch_honors_rotated_key_on_same_target() {
    let (runtime, profile, reg_a, _reg_b, leaf_a, _leaf_b) = setup_two_model_runtime();
    let conv = runtime
        .create_conversation(&profile, ConversationTargetMode::FixedLeaf(leaf_a))
        .unwrap();
    let t1 = runtime.open_conversation_turn(conv).unwrap();
    assert_eq!(t1.credential_rev, 1);
    assert_eq!(runtime.complete_conversation_turn(conv, t1.turn_id), Ok(1));

    // 同槽换钥至 credential_rev = 2。
    runtime
        .local_admin(reg_a.slot_id)
        .unwrap()
        .set_local(1, SecretInput::from_bytes(b"synthetic-key-a-v2").unwrap())
        .unwrap();

    let proposal = runtime
        .propose_conversation_switch(
            conv,
            ConversationTargetMode::FixedLeaf(leaf_a),
            MigrationContextPolicy::ApprovedLocalSummary {
                approved_categories: vec!["summary".to_string()],
            },
            true,
        )
        .unwrap();
    assert_eq!(
        runtime.apply_conversation_switch(conv, proposal.proposal_id),
        Ok(1)
    );

    let t2 = runtime.open_conversation_turn(conv).unwrap();
    assert_eq!(t2.credential_rev, 2);
    assert_eq!(runtime.complete_conversation_turn(conv, t2.turn_id), Ok(2));

    // 再次换钥至 credential_rev = 3 且未经新确认时，仍应阻断为 KeyRotated。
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
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>无效对话的条件票据签发请求不得修改或清理其它活动对话的票据表。</summary>
#[test]
fn invalid_conditional_ticket_request_does_not_prune_other_conversations_tickets() {
    let (runtime, profile, _reg_a, _reg_b, leaf_a, _leaf_b) = setup_two_model_runtime();
    let conv = runtime
        .create_conversation(&profile, ConversationTargetMode::FixedLeaf(leaf_a))
        .unwrap();
    let turn = runtime.open_conversation_turn(conv).unwrap();
    let ticket = runtime
        .issue_conditional_turn_ticket(conv, turn.turn_id, 100, 50)
        .unwrap();

    // 伪造不存在的对话与过大的 now_ms，失败返回 NotFound，不应清理原对话的有效票据。
    let bogus_conv = keynexus_types::ConversationId::from_bytes([0xEE; 16]);
    assert_eq!(
        runtime.issue_conditional_turn_ticket(bogus_conv, turn.turn_id, 999_999, 50),
        Err(NexusError::NotFound)
    );

    let mut out = AuthBuffer::<256>::new();
    let admitted = runtime
        .admit_conditional_turn_ticket_with_egress_into(
            &ticket,
            &crate::egress::synthetic_direct(&ticket.destination, ticket.destination.host()),
            &EgressNetworkPolicy::public_direct(),
            120,
            &mut out,
        )
        .unwrap();
    assert_eq!(admitted.admission.credential_rev, 1);
    out.clear();
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>向已有路由组添加重复叶子成员时应拒绝，防止同一叶子出现多个活跃成员标识。</summary>
#[test]
fn add_route_group_member_rejects_duplicate_leaf() {
    let (runtime, profile, _reg_a, _reg_b, leaf_a, leaf_b) = setup_two_model_runtime();
    let group = runtime
        .register_route_group(&profile, vec![leaf_a])
        .unwrap();
    assert_eq!(
        runtime.add_route_group_member(&profile, group.group_id, leaf_a, 1),
        Err(NexusError::AlreadyExists)
    );
    assert!(
        runtime
            .add_route_group_member(&profile, group.group_id, leaf_b, 1)
            .is_ok()
    );
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}
