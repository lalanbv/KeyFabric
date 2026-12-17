//! KF-16 故障与恢复。分别核对接收端、调用方和宿主看到的结果。

use std::thread;

use keynexus_types::{
    ConversationTargetMode, MigrationContextPolicy, NexusError, ShutdownDeadline,
    ToolActionOutcome, TurnBlockedReason, TurnState,
};

use super::https::{
    ClientPause, Exchange, FakeHttpsUpstream, HttpsGate, TurnReply, exchange_turn_step,
    send_turn_step_over_https,
};
use super::{assert_single_a_request, setup_model_pair, setup_two_model_runtime_with_destinations};

/// <summary>收件后丢失整份回复。报告投递未知后，即使再取消也不能覆盖原结果。</summary>
#[test]
fn lost_reply_blocks_replay_even_after_late_cancellation() {
    check_delivery(Exchange::LoseReply, TurnReply::NoStatus);
}

/// <summary>仅收到完整首段就断流。取消先发生时，迟到的未知报告仍须优先。</summary>
#[test]
fn interrupted_stream_overrides_cancellation_before_cleanup() {
    check_delivery(
        Exchange::CutStream,
        TurnReply::Interrupted("data: partial-a\n\n".to_owned()),
    );
}

/// <summary>传输层已收到结束块，缺少事件流结束标记仍按未知处理。</summary>
#[test]
fn complete_http_without_final_event_does_not_complete_the_turn() {
    check_delivery(
        Exchange::MissingDone,
        TurnReply::MissingDone("data: partial-a\n\n".to_owned()),
    );
}

/// <summary>收到完整限流应答后，由调用方明确终止本轮，不能把原请求交给下一成员。</summary>
#[test]
fn rate_limited_turn_stops_without_member_fallback() {
    check_delivery(Exchange::RateLimit, TurnReply::RateLimited);
}

/// <summary>对端确认原尝试未交接后，可在原轮另备一步。偏好重排也不能把它改派到 B。</summary>
#[test]
fn confirmed_unsent_step_can_retry_only_on_the_original_member() {
    for reorder in [false, true] {
        let (server, confirmed) = HttpsGate::pair();
        let a = FakeHttpsUpstream::start_controlled(
            "unsent-a",
            vec![
                Exchange::TlsOnly(server),
                Exchange::Stream("unsent-a", None),
            ],
        );
        let b = FakeHttpsUpstream::start("unsent-b");
        let (runtime, profile, _, _, leaf_a, leaf_b) =
            setup_two_model_runtime_with_destinations(&a.base_url(), &b.base_url());
        let group = runtime
            .register_route_group(&profile, vec![leaf_a, leaf_b])
            .unwrap();
        let mode = ConversationTargetMode::FollowRouteGroup {
            group_id: group.group_id,
        };
        let id = runtime.create_conversation(&profile, mode).unwrap();
        let binding = runtime.open_conversation_turn(id).unwrap();
        let turn_id = binding.turn_id;
        assert_eq!(binding.setting_id, leaf_a.setting_id);
        assert_eq!(
            binding.route_member_use_id,
            Some(group.members[0].member_use_id)
        );
        let original = runtime.prepare_turn_step(id, turn_id).unwrap();
        let original_id = original.attempt_id();
        let body = r#"{"model":"model-a","input":"confirmed-unsent"}"#;
        let (client, host) = HttpsGate::pair();
        let outcome = thread::scope(|scope| {
            let exchange = scope.spawn(|| {
                exchange_turn_step(
                    &runtime,
                    &original,
                    &a,
                    body,
                    Some(ClientPause::Admitted(client)),
                )
            });
            host.while_paused(|| {
                if reorder {
                    let updated = runtime
                        .reorder_route_group_preferences(
                            &profile,
                            group.group_id,
                            &[
                                group.members[1].member_use_id,
                                group.members[0].member_use_id,
                            ],
                        )
                        .unwrap();
                    assert_eq!(updated.route_rev, group.route_rev + 1);
                }
                original.cancel();
            });
            exchange.join().unwrap()
        });
        assert_eq!(
            outcome,
            Ok((binding.credential_rev, TurnReply::CancelledBeforeWrite))
        );
        confirmed.wait();
        assert!(a.recorded().is_empty());
        assert!(b.recorded().is_empty());
        assert_eq!(
            runtime
                .reprepare_retry(&original, binding.credential_rev)
                .err(),
            Some(NexusError::Forbidden)
        );
        original.finish();
        let state = runtime.conversation_state(id).unwrap();
        assert_eq!(state.turn_state, TurnState::Active { turn_id });
        assert_eq!(state.active_turn.as_ref(), Some(&binding));
        assert_eq!(state.settled_history_rev, 0);

        let retry = runtime.prepare_turn_step(id, turn_id).unwrap();
        assert_ne!(retry.attempt_id(), original_id);
        assert_eq!(retry.setting_id(), binding.setting_id);
        assert_eq!(retry.model_entry_id(), binding.model_entry_id);
        assert_eq!(retry.destination(), &binding.destination);
        assert_eq!(retry.dispatch_rev(), binding.dispatch_rev);
        assert_eq!(retry.selection_rev(), binding.conversation_selection_rev);
        assert_eq!(retry.credential_rev(), Some(binding.credential_rev));
        let (revision, _) = send_turn_step_over_https(&runtime, &retry, &a, body, None).unwrap();
        assert_eq!(revision, binding.credential_rev);
        retry.finish();
        assert_single_a_request(&a, body);
        assert!(b.recorded().is_empty());
        assert_eq!(runtime.complete_conversation_turn(id, turn_id), Ok(1));
        runtime.close_conversation(id).unwrap();
        runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
    }
}

/// <summary>保留同轮的第二个准备，直到首个尝试报告结果。复核旧准备和新入口都已封闭。</summary>
fn check_delivery(exchange: Exchange, expected: TurnReply) {
    let (replay, replay_rejected) = HttpsGate::pair();
    let (tls_only, confirmed) = HttpsGate::pair();
    let a = FakeHttpsUpstream::start_controlled(
        "delivery-a",
        vec![
            exchange,
            Exchange::TlsOnly(replay),
            Exchange::TlsOnly(tls_only),
        ],
    );
    let b = FakeHttpsUpstream::start("delivery-b");
    let (runtime, profile, _, _, leaf_a, leaf_b) =
        setup_two_model_runtime_with_destinations(&a.base_url(), &b.base_url());
    let group = runtime
        .register_route_group(&profile, vec![leaf_a, leaf_b])
        .unwrap();
    let mode = ConversationTargetMode::FollowRouteGroup {
        group_id: group.group_id,
    };
    let id = runtime.create_conversation(&profile, mode).unwrap();
    let binding = runtime.open_conversation_turn(id).unwrap();
    let turn = binding.turn_id;
    let first = runtime.prepare_turn_step(id, turn).unwrap();
    let pending = runtime.prepare_turn_step(id, turn).unwrap();
    assert_ne!(first.attempt_id(), pending.attempt_id());
    assert_eq!(binding.route_rev, Some(group.route_rev));
    assert_eq!(
        binding.route_member_use_id,
        Some(group.members[0].member_use_id)
    );
    assert_eq!(first.dispatch_rev(), binding.dispatch_rev);
    let body = r#"{"model":"model-a","input":"delivery-sentinel"}"#;
    let (rev, reply) = exchange_turn_step(&runtime, &first, &a, body, None).unwrap();
    assert_eq!(rev, binding.credential_rev);
    assert_eq!(reply, expected);
    assert_single_a_request(&a, body);

    // 调用方在释放尝试前按原轮报告。限流是已收到的响应，不能据此推断请求从未提交。
    let draining = TurnState::Draining { turn_id: turn };
    let cancel = || assert_eq!(runtime.cancel_conversation_turn(id, turn), Ok(draining));
    let unknown = || assert_eq!(runtime.mark_turn_delivery_unknown(id, turn), Ok(draining));
    let reason = match reply {
        TurnReply::NoStatus => {
            unknown();
            assert!(first.is_cancelled());
            assert!(pending.is_cancelled());
            assert_eq!(
                runtime.register_turn_tool_action(id, turn),
                Err(NexusError::Forbidden)
            );
            cancel();
            TurnBlockedReason::DeliveryUnknown
        }
        TurnReply::Interrupted(_) | TurnReply::MissingDone(_) => {
            cancel();
            unknown();
            TurnBlockedReason::DeliveryUnknown
        }
        TurnReply::RateLimited => {
            cancel();
            TurnBlockedReason::Cancelled
        }
        TurnReply::Complete(_) => panic!("故障用例意外收到完整事件流"),
        TurnReply::CancelledBeforeWrite => panic!("故障用例须先交接请求"),
    };
    assert!(first.is_cancelled());
    assert!(pending.is_cancelled());
    // 分别挑战已准入的原尝试和仍未准入的同轮准备。两次握手均不得再产生应用数据。
    assert_eq!(
        exchange_turn_step(&runtime, &first, &a, body, None),
        Err(NexusError::AlreadyExists)
    );
    replay_rejected.wait();
    first.finish();
    assert_eq!(runtime.conversation_state(id).unwrap().turn_state, draining);
    assert_eq!(
        runtime.acknowledge_blocked_turn_checkpoint(id, None, true),
        Err(NexusError::Conflict)
    );
    // 旧准备在原路由版本下就必须被拒绝，防止版本过时掩盖回合入口仍开放。
    assert_eq!(
        exchange_turn_step(&runtime, &pending, &a, body, None),
        Err(NexusError::Forbidden)
    );
    confirmed.wait();
    pending.finish();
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
    let state = runtime.conversation_state(id).unwrap();
    assert_eq!(state.turn_state, TurnState::Blocked { reason });
    assert_eq!(state.selection_rev, binding.conversation_selection_rev);
    assert_eq!(state.settled_history_rev, 0);
    assert_eq!(state.target_mode, mode);
    assert!(state.active_turn.is_none());
    assert_eq!(
        runtime.prepare_turn_step(id, turn).err(),
        Some(NexusError::Forbidden)
    );
    assert_eq!(
        runtime.complete_conversation_turn(id, turn),
        Err(NexusError::Forbidden)
    );
    assert_eq!(
        runtime.open_conversation_turn(id),
        Err(NexusError::Forbidden)
    );
    assert_single_a_request(&a, body);
    assert!(b.recorded().is_empty());
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>先确认时仍有工具在途。结算后，旧提议不能沿用结算前的历史版本。</summary>
#[test]
fn confirmation_before_tool_callback_cannot_commit_a_switch() {
    check_switch_order(true, ToolActionOutcome::Succeeded);
    check_switch_order(true, ToolActionOutcome::Unknown);
}

/// <summary>工具先回报时，分别检查历史已更新和结果未知两种边界。</summary>
#[test]
fn tool_callback_before_confirmation_invalidates_the_original_proposal() {
    check_switch_order(false, ToolActionOutcome::Succeeded);
    check_switch_order(false, ToolActionOutcome::Unknown);
}

/// <summary>用同一个工具回调分别在确认前后结算。新轮打开后重送回调，核对新轮未被修改。</summary>
fn check_switch_order(confirm_first: bool, outcome: ToolActionOutcome) {
    let a = FakeHttpsUpstream::start("run-tool");
    let b = FakeHttpsUpstream::start("other-recipient");
    let (runtime, profile, _, _, leaf_a, leaf_b) =
        setup_two_model_runtime_with_destinations(&a.base_url(), &b.base_url());
    let original = ConversationTargetMode::FixedLeaf(leaf_a);
    let id = runtime.create_conversation(&profile, original).unwrap();
    let turn = runtime.open_conversation_turn(id).unwrap().turn_id;
    let step = runtime.prepare_turn_step(id, turn).unwrap();
    let body = r#"{"model":"model-a","input":"tool-order"}"#;
    let (_, events) = send_turn_step_over_https(&runtime, &step, &a, body, None).unwrap();
    step.finish();
    // 假工具只对约定事件执行，保存执行记录。迟到回调只报告这次执行的终态。
    let mut executions = Vec::new();
    for event in events.lines() {
        if event == "data: run-tool-first" {
            executions.push(runtime.register_turn_tool_action(id, turn).unwrap());
        }
    }
    let [action] = executions[..] else {
        panic!("首段必须触发且仅触发一次工具执行");
    };
    let proposal = runtime
        .propose_conversation_switch(
            id,
            ConversationTargetMode::FixedLeaf(leaf_b),
            summary_policy(),
            true,
        )
        .unwrap();
    let apply = || runtime.apply_conversation_switch(id, proposal.proposal_id);
    let settle = || runtime.settle_turn_tool_action(id, turn, action, outcome);
    let blocked = TurnState::Blocked {
        reason: TurnBlockedReason::DeliveryUnknown,
    };
    let known = outcome == ToolActionOutcome::Succeeded;
    let rejected = if known {
        NexusError::Conflict
    } else {
        NexusError::Forbidden
    };
    let (callback, host) = HttpsGate::pair();
    thread::scope(|scope| {
        let worker = scope.spawn(|| {
            let report = || {
                if known {
                    assert_eq!(settle(), Ok(TurnState::Active { turn_id: turn }));
                    assert_eq!(settle(), Err(NexusError::Conflict));
                    assert_eq!(runtime.complete_conversation_turn(id, turn), Ok(1));
                } else {
                    assert_eq!(settle(), Ok(blocked));
                    assert_eq!(
                        runtime.complete_conversation_turn(id, turn),
                        Err(NexusError::Forbidden)
                    );
                }
            };
            if confirm_first {
                callback.wait();
                report();
            } else {
                report();
                callback.wait();
            }
        });
        host.while_paused(|| {
            if confirm_first {
                assert_eq!(
                    runtime.complete_conversation_turn(id, turn),
                    Err(NexusError::Busy)
                );
                assert_eq!(apply(), Err(NexusError::Busy));
                assert_eq!(
                    runtime
                        .conversation_state(id)
                        .unwrap()
                        .pending_proposal
                        .as_ref(),
                    Some(&proposal)
                );
            } else {
                assert_eq!(apply(), Err(rejected));
            }
            assert!(b.recorded().is_empty());
        });
        worker.join().unwrap();
    });
    if confirm_first {
        assert_eq!(apply(), Err(rejected));
    }
    let state = runtime.conversation_state(id).unwrap();
    assert_eq!(state.target_mode, original);
    assert_eq!(state.selection_rev, 0);
    assert_eq!(state.settled_history_rev, u64::from(known));
    if known {
        assert_eq!(state.turn_state, TurnState::Idle);
        assert!(state.pending_proposal.is_none());
    } else {
        assert_eq!(state.turn_state, blocked);
        runtime
            .acknowledge_blocked_turn_checkpoint(id, None, true)
            .unwrap();
    }
    assert_eq!(apply(), Err(NexusError::Forbidden));
    let next = runtime.open_conversation_turn(id).unwrap();
    assert_ne!(next.turn_id, turn);
    assert_eq!(next.setting_id, leaf_a.setting_id);
    let before = runtime.conversation_state(id).unwrap();
    assert_eq!(settle(), Err(NexusError::Forbidden));
    assert_eq!(runtime.conversation_state(id).unwrap(), before);
    assert_single_a_request(&a, body);
    assert!(b.recorded().is_empty());
    runtime.cancel_conversation_turn(id, next.turn_id).unwrap();
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>同名模型使用不同的操作与认证。新接收方只接收获准的本地摘要，或仅接收新消息。</summary>
#[test]
fn same_named_model_receives_only_the_selected_context_after_fresh_confirmation() {
    check_migration(MigrationContextPolicy::EmptyContext, false);
    check_migration(summary_policy(), false);
}

/// <summary>已批准的接收方在握手后被移除再重加，原摘要请求不能交接。</summary>
#[test]
fn replacing_the_approved_member_during_handshake_withholds_the_summary() {
    check_migration(summary_policy(), true);
}

/// <summary>夹具只允许传递用户选定的一份本地摘要。</summary>
fn summary_policy() -> MigrationContextPolicy {
    MigrationContextPolicy::ApprovedLocalSummary {
        approved_categories: vec!["summary".into()],
    }
}

/// <summary>模拟可信调用方按已应用的提议重建请求。旧远端状态、工具和私有内容不进入新正文。</summary>
fn migration_body(proposal: &keynexus_types::MigrationProposal, summary: &str) -> String {
    let prefix = match &proposal.context_policy {
        MigrationContextPolicy::EmptyContext => String::new(),
        MigrationContextPolicy::ApprovedLocalSummary {
            approved_categories,
        } => {
            assert!(proposal.explicit_data_consent);
            assert_eq!(approved_categories, &["summary"]);
            format!("{summary} ")
        }
    };
    format!(
        r#"{{"model":"model-a","messages":[{{"role":"user","content":"{prefix}fresh-message"}}]}}"#
    )
}

/// <summary>在提议、确认和实际发送处分别检查候选。只允许最新成员接收重新构造的正文。</summary>
fn check_migration(policy: MigrationContextPolicy, replace_at_handshake: bool) {
    let a = FakeHttpsUpstream::start("source-a");
    let (tls_only, confirmed) = HttpsGate::pair();
    let b = if replace_at_handshake {
        FakeHttpsUpstream::start_controlled("target-b", vec![Exchange::TlsOnly(tls_only)])
    } else {
        FakeHttpsUpstream::start("target-b")
    };
    let (runtime, profile, _, _, leaf_a, leaf_b) =
        setup_model_pair(&a.base_url(), &b.base_url(), "model-a");
    let original = ConversationTargetMode::FixedLeaf(leaf_a);
    let id = runtime.create_conversation(&profile, original).unwrap();
    let source = runtime.open_conversation_turn(id).unwrap();
    let source_step = runtime.prepare_turn_step(id, source.turn_id).unwrap();
    let source_body = r#"{"model":"model-a","previous_response_id":"only-a-id","input":[{"type":"function_call_output","call_id":"only-a-tool","output":"private-a-sentinel"}]}"#;
    send_turn_step_over_https(&runtime, &source_step, &a, source_body, None).unwrap();
    source_step.finish();
    assert_eq!(
        runtime.complete_conversation_turn(id, source.turn_id),
        Ok(1)
    );
    assert_single_a_request(&a, source_body);

    let group = runtime
        .register_route_group(&profile, vec![leaf_b, leaf_a])
        .unwrap();
    let gid = group.group_id;
    let mb = group.members[0].member_use_id;
    let ma = group.members[1].member_use_id;
    let target = ConversationTargetMode::FollowRouteGroup { group_id: gid };
    let propose = |context, consent| {
        runtime
            .propose_conversation_switch(id, target, context, consent)
            .unwrap()
    };
    let apply = |pid| runtime.apply_conversation_switch(id, pid);
    let denied = propose(summary_policy(), false);
    assert_eq!(apply(denied.proposal_id), Err(NexusError::Forbidden));
    let stale = propose(summary_policy(), true);
    // 首选 B → A → B 后，成员标识相同，但旧确认不能跨越这两次发布。
    runtime
        .reorder_route_group_preferences(&profile, gid, &[ma, mb])
        .unwrap();
    let updated = runtime
        .reorder_route_group_preferences(&profile, gid, &[mb, ma])
        .unwrap();
    assert_eq!(updated.route_rev, group.route_rev + 2);
    assert_eq!(apply(stale.proposal_id), Err(NexusError::Conflict));
    let state = runtime.conversation_state(id).unwrap();
    assert_eq!(state.target_mode, original);
    assert_eq!(state.selection_rev, 0);
    assert_eq!(state.settled_history_rev, 1);
    let summary = matches!(policy, MigrationContextPolicy::ApprovedLocalSummary { .. });
    let current = propose(policy, summary);
    assert_eq!(apply(stale.proposal_id), Err(NexusError::Forbidden));
    assert_eq!(runtime.open_conversation_turn(id), Err(NexusError::Busy));
    assert!(b.recorded().is_empty());
    assert_eq!(apply(current.proposal_id), Ok(1));
    let next = runtime.open_conversation_turn(id).unwrap();
    assert_eq!(next.conversation_selection_rev, 1);
    assert_eq!(next.provider_model_id, source.provider_model_id);
    assert_ne!(next.binding_id, source.binding_id);
    assert_ne!(next.operation, source.operation);
    assert_eq!(next.setting_id, leaf_b.setting_id);
    assert_eq!(next.route_member_use_id, Some(mb));
    assert_eq!(next.route_rev, Some(updated.route_rev));
    let step = runtime.prepare_turn_step(id, next.turn_id).unwrap();
    let body = migration_body(&current, "selected-summary");
    let (client, host) = HttpsGate::pair();
    let result = thread::scope(|scope| {
        let send =
            scope.spawn(|| send_turn_step_over_https(&runtime, &step, &b, &body, Some(client)));
        host.while_paused(|| {
            assert!(b.recorded().is_empty());
            if replace_at_handshake {
                runtime
                    .remove_route_group_member(&profile, gid, mb)
                    .unwrap();
                let (new_member, _) = runtime
                    .add_route_group_member(&profile, gid, leaf_b, 0)
                    .unwrap();
                assert_ne!(new_member, mb);
            }
        });
        send.join().unwrap()
    });
    step.finish();
    if replace_at_handshake {
        assert_eq!(result, Err(NexusError::Forbidden));
        confirmed.wait();
        assert!(b.recorded().is_empty());
        let state = runtime.conversation_state(id).unwrap();
        assert_eq!(state.settled_history_rev, 1);
        assert_eq!(
            state.turn_state,
            TurnState::Blocked {
                reason: TurnBlockedReason::AuthorityRevoked
            }
        );
    } else {
        let (revision, events) = result.unwrap();
        assert_eq!(revision, next.credential_rev);
        assert_eq!(
            events,
            "data: target-b-first\n\ndata: target-b-last\n\ndata: [DONE]\n\n"
        );
        let received = b.recorded();
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].path, "/v1/messages");
        assert_eq!(
            received[0].credential_header_name.as_deref(),
            Some("x-api-key")
        );
        assert_eq!(
            received[0].credential_header_value.as_deref(),
            Some("synthetic-key-b-v1")
        );
        // 独立写出完整期望值，避免用发送端生成的正文自证隔离。
        let expected = if summary {
            r#"{"model":"model-a","messages":[{"role":"user","content":"selected-summary fresh-message"}]}"#
        } else {
            r#"{"model":"model-a","messages":[{"role":"user","content":"fresh-message"}]}"#
        };
        assert_eq!(received[0].body, expected);
        assert_eq!(runtime.complete_conversation_turn(id, next.turn_id), Ok(2));
    }
    assert_single_a_request(&a, source_body);
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}
