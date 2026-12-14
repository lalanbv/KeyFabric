//! KF-16 工作区默认、固定对话和请求投影各自的版本边界。

use std::thread;

use keynexus_host::{LocalNexusRuntime, SelectionSnapshot, SelectionSpec};
use keynexus_types::{
    ConversationId, ConversationLeaf, ConversationTargetMode, DisplayLabel, MigrationContextPolicy,
    NexusError, OperationKind, ProfileId, SelectedSource, ShutdownDeadline, TurnBlockedReason,
    TurnState,
};

use super::https::{Exchange, FakeHttpsUpstream, HttpsGate, send_turn_step_over_https};
use super::{setup_two_model_runtime, setup_two_model_runtime_with_destinations};

/// <summary>用调用方最后观察的选择版本更新工作区默认目标。</summary>
fn select(
    runtime: &LocalNexusRuntime,
    profile: &ProfileId,
    revision: u64,
    leaf: ConversationLeaf,
) -> SelectionSnapshot {
    runtime
        .confirm_selection(
            revision,
            SelectionSpec {
                profile_id: profile.clone(),
                setting_id: leaf.setting_id,
                model_entry_id: Some(leaf.model_entry_id),
                operation: leaf.operation,
            },
        )
        .unwrap()
}

/// <summary>同轮重新准备仍应报告开轮所用的对话选择版本，独立派发才报告工作区版本。</summary>
#[test]
fn turn_attempt_and_retry_keep_the_conversation_selection_revision() {
    let (runtime, profile, _, _, a, b) = setup_two_model_runtime();
    let id = runtime
        .create_conversation(&profile, ConversationTargetMode::FixedLeaf(a))
        .unwrap();
    let turn = runtime.open_conversation_turn(id).unwrap();
    let step = runtime.prepare_turn_step(id, turn.turn_id).unwrap();
    assert_eq!(step.selection_rev(), turn.conversation_selection_rev);
    let workspace = select(&runtime, &profile, 0, b);
    let other = runtime.prepare_selected_dispatch(&profile).unwrap();
    assert_eq!(other.selection_rev(), workspace.selection_rev);
    assert_eq!(other.setting_id(), b.setting_id);
    other.finish();

    let retry = runtime.reprepare_retry(&step, turn.credential_rev).unwrap();
    assert_ne!(step.attempt_id(), retry.attempt_id());
    assert_eq!(retry.setting_id(), a.setting_id);
    assert_eq!(retry.selection_rev(), turn.conversation_selection_rev);
    retry.finish();
    step.finish();
    assert_eq!(runtime.complete_conversation_turn(id, turn.turn_id), Ok(1));
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>没有当前受管目标或来源正在切换时不猜测默认值，也不能借用别的运行期或替换快照目标。</summary>
#[test]
fn invalid_or_pending_default_does_not_reserve_a_conversation() {
    let (runtime, profile, _, _, a, b) = setup_two_model_runtime();
    let empty = runtime.selection_snapshot(&profile).unwrap();
    assert_eq!(
        runtime.create_conversation_from_selection(&empty),
        Err(NexusError::NoModelSelected)
    );
    let first = select(&runtime, &profile, 0, a);
    let (other, _, _, _, _, _) = setup_two_model_runtime();
    assert_eq!(
        other.create_conversation_from_selection(&first),
        Err(NexusError::WrongTarget)
    );
    assert_eq!(other.resource_watermarks().unwrap().active_conversations, 0);
    other.stop(ShutdownDeadline::from_millis(500)).unwrap();

    let mut changed = first.clone();
    changed.selected.as_mut().unwrap().operation = b.operation;
    assert_eq!(
        runtime.create_conversation_from_selection(&changed),
        Err(NexusError::Conflict)
    );
    let (pending, _) = runtime
        .begin_source_switch(
            &profile,
            first.selection_rev,
            SelectedSource::Nexus {
                setting_id: b.setting_id,
                model_entry_id: b.model_entry_id,
                operation: b.operation,
            },
        )
        .unwrap();
    assert_eq!(
        runtime.create_conversation_from_selection(&first),
        Err(NexusError::Busy)
    );
    runtime
        .complete_source_switch(&pending, ShutdownDeadline::from_millis(500))
        .unwrap();
    let current = runtime.selection_snapshot(&profile).unwrap();
    assert_eq!(
        runtime.create_conversation_from_selection(&first),
        Err(NexusError::Conflict)
    );
    runtime
        .set_model_enabled(&profile, b.setting_id, 0, b.model_entry_id, false)
        .unwrap();
    assert_eq!(
        runtime.create_conversation_from_selection(&current),
        Err(NexusError::ModelDisabled)
    );
    assert_eq!(
        runtime.resource_watermarks().unwrap().active_conversations,
        0
    );
    assert_eq!(runtime.active_registrations(), 0);
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>关闭后用同一默认值重建，旧对话和旧回合都不能影响新轮。</summary>
#[test]
fn reopening_the_same_default_keeps_old_callbacks_out() {
    let (runtime, profile, _, _, a, _) = setup_two_model_runtime();
    let selected = select(&runtime, &profile, 0, a);
    let old = runtime
        .create_conversation_from_selection(&selected)
        .unwrap();
    let prior = runtime.open_conversation_turn(old).unwrap();
    assert_eq!(
        runtime.complete_conversation_turn(old, prior.turn_id),
        Ok(1)
    );
    runtime.close_conversation(old).unwrap();
    let new = runtime
        .create_conversation_from_selection(&selected)
        .unwrap();
    let fresh = runtime.open_conversation_turn(new).unwrap();
    assert_ne!(old, new);
    assert_ne!(prior.turn_id, fresh.turn_id);
    assert_eq!(
        runtime.cancel_conversation_turn(old, prior.turn_id),
        Err(NexusError::NotFound)
    );
    assert_eq!(
        runtime.cancel_conversation_turn(new, prior.turn_id),
        Err(NexusError::Forbidden)
    );
    assert_eq!(
        runtime.complete_conversation_turn(new, fresh.turn_id),
        Ok(1)
    );
    runtime.close_conversation(new).unwrap();
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>按实际开轮结果构造测试正文，用独立指定的上游和标记核对该轮的交接与响应。</summary>
fn send_fixed(
    runtime: &LocalNexusRuntime,
    id: ConversationId,
    selection_rev: u64,
    history_after: u64,
    upstream: &FakeHttpsUpstream,
    marker: &str,
) {
    let turn = runtime.open_conversation_turn(id).unwrap();
    assert_eq!(turn.conversation_id, id);
    assert_eq!(turn.conversation_selection_rev, selection_rev);
    assert_eq!(turn.route_rev, None);
    let attempt = runtime.prepare_turn_step(id, turn.turn_id).unwrap();
    assert_eq!(attempt.setting_id(), turn.setting_id);
    assert_eq!(attempt.model_entry_id(), turn.model_entry_id);
    assert_eq!(attempt.selection_rev(), selection_rev);
    assert_eq!(attempt.dispatch_rev(), turn.dispatch_rev);
    assert_eq!(attempt.credential_rev(), Some(turn.credential_rev));
    let model = attempt.provider_model_id().as_str();
    let body = match attempt.operation() {
        OperationKind::OpenAiResponses => format!(r#"{{"model":"{model}","input":"{marker}"}}"#),
        OperationKind::AnthropicMessages => {
            format!(r#"{{"model":"{model}","messages":[{{"role":"user","content":"{marker}"}}]}}"#)
        }
        _ => {
            panic!("固定对话出现未知操作");
        }
    };
    assert_eq!(
        send_turn_step_over_https(runtime, &attempt, upstream, &body, None),
        Ok((
            1,
            format!("data: {marker}-first\n\ndata: {marker}-last\n\ndata: [DONE]\n\n")
        ))
    );
    attempt.finish();
    assert_eq!(
        runtime.complete_conversation_turn(id, turn.turn_id),
        Ok(history_after)
    );
}

/// <summary>按上游实际读取的完整请求和顺序核对，任何额外请求或跨轮正文都使测试失败。</summary>
fn check_receipts(upstream: &FakeHttpsUpstream, leaf: ConversationLeaf, expected: &[&str]) {
    let requests = upstream.recorded();
    assert_eq!(requests.len(), expected.len());
    for (request, marker) in requests.iter().zip(expected) {
        let (path, name, value, body) = match leaf.operation {
            OperationKind::OpenAiResponses => (
                "/v1/responses",
                "authorization",
                "Bearer synthetic-key-a-v1",
                format!(r#"{{"model":"model-a","input":"{marker}"}}"#),
            ),
            OperationKind::AnthropicMessages => (
                "/v1/messages",
                "x-api-key",
                "synthetic-key-b-v1",
                format!(
                    r#"{{"model":"model-b","messages":[{{"role":"user","content":"{marker}"}}]}}"#
                ),
            ),
            _ => {
                panic!("未配置的假上游");
            }
        };
        assert_eq!(request.path, path);
        assert_eq!(request.credential_header_name.as_deref(), Some(name));
        assert_eq!(request.credential_header_value.as_deref(), Some(value));
        assert_eq!(request.body, body);
    }
}

/// <summary>两个已有对话各走两轮 A，新对话采用 B。仅第一条对话在第三轮前切换。</summary>
#[test]
fn workspace_default_and_rename_leave_existing_https_conversations_pinned() {
    let on_a = ["first-1", "second-1", "first-2", "second-2", "second-3"];
    let on_b = ["third-1", "first-3", "third-2"];
    let a = FakeHttpsUpstream::start_controlled(
        "fixed-a",
        on_a.map(|m| Exchange::Stream(m, None)).into(),
    );
    let b = FakeHttpsUpstream::start_controlled(
        "fixed-b",
        on_b.map(|m| Exchange::Stream(m, None)).into(),
    );
    let (runtime, profile, _, _, leaf_a, leaf_b) =
        setup_two_model_runtime_with_destinations(&a.base_url(), &b.base_url());
    let initial = select(&runtime, &profile, 0, leaf_a);
    let first = runtime
        .create_conversation_from_selection(&initial)
        .unwrap();
    let second = runtime
        .create_conversation_from_selection(&initial)
        .unwrap();
    let current = select(&runtime, &profile, initial.selection_rev, leaf_b);
    let third = runtime
        .create_conversation_from_selection(&current)
        .unwrap();
    send_fixed(&runtime, first, 0, 1, &a, "first-1");
    send_fixed(&runtime, second, 0, 1, &a, "second-1");
    send_fixed(&runtime, third, 0, 1, &b, "third-1");

    let before = runtime
        .setting_snapshot(&profile, leaf_a.setting_id)
        .unwrap();
    let renamed = runtime
        .rename_setting(
            &profile,
            leaf_a.setting_id,
            before.setting_rev,
            DisplayLabel::new("Renamed A").unwrap(),
        )
        .unwrap();
    runtime
        .rename_model(
            &profile,
            leaf_a.setting_id,
            renamed,
            leaf_a.model_entry_id,
            DisplayLabel::new("Updated label").unwrap(),
        )
        .unwrap();
    let after = runtime
        .setting_snapshot(&profile, leaf_a.setting_id)
        .unwrap();
    assert_eq!(after.dispatch_rev, before.dispatch_rev);
    assert_eq!(after.setting_rev, before.setting_rev + 2);
    send_fixed(&runtime, first, 0, 2, &a, "first-2");
    send_fixed(&runtime, second, 0, 2, &a, "second-2");

    let proposal = runtime
        .propose_conversation_switch(
            first,
            ConversationTargetMode::FixedLeaf(leaf_b),
            MigrationContextPolicy::EmptyContext,
            false,
        )
        .unwrap();
    assert_eq!(
        runtime.apply_conversation_switch(first, proposal.proposal_id),
        Ok(1)
    );
    send_fixed(&runtime, first, 1, 3, &b, "first-3");
    send_fixed(&runtime, second, 0, 3, &a, "second-3");
    send_fixed(&runtime, third, 0, 2, &b, "third-2");
    assert_eq!(runtime.selection_snapshot(&profile).unwrap(), current);
    check_receipts(&a, leaf_a, &on_a);
    check_receipts(&b, leaf_b, &on_b);
    for id in [first, second, third] {
        runtime.close_conversation(id).unwrap();
    }
    assert_eq!(
        runtime.resource_watermarks().unwrap().active_conversations,
        0
    );
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>先在旧默认 A 上握手，再切到 B 并切回 A。旧快照不能建对话，旧独立请求不能准入。</summary>
#[test]
fn returning_to_a_rejects_old_default_snapshot_and_https_attempt() {
    let (tls, confirmed) = HttpsGate::pair();
    let a = FakeHttpsUpstream::start_controlled(
        "return-a",
        vec![Exchange::TlsOnly(tls), Exchange::Stream("fresh", None)],
    );
    let b = FakeHttpsUpstream::start("return-b");
    let (runtime, profile, _, _, leaf_a, leaf_b) =
        setup_two_model_runtime_with_destinations(&a.base_url(), &b.base_url());
    let first = select(&runtime, &profile, 0, leaf_a);
    let stale = runtime.prepare_selected_dispatch(&profile).unwrap();
    assert_eq!(stale.selection_rev(), first.selection_rev);
    let (client, host) = HttpsGate::pair();
    let result = thread::scope(|scope| {
        let send = scope.spawn(|| {
            send_turn_step_over_https(&runtime, &stale, &a, "obsolete-default", Some(client))
        });
        host.while_paused(|| {
            let middle = select(&runtime, &profile, first.selection_rev, leaf_b);
            let last = select(&runtime, &profile, middle.selection_rev, leaf_a);
            assert_eq!(first.selected, last.selected);
            assert_eq!(last.selection_rev, first.selection_rev + 2);
            assert_eq!(
                runtime.create_conversation_from_selection(&first),
                Err(NexusError::Conflict)
            );
            assert_eq!(
                runtime.resource_watermarks().unwrap().active_conversations,
                0
            );
        });
        send.join().unwrap()
    });
    assert_eq!(result, Err(NexusError::Conflict));
    confirmed.wait();
    assert!(a.recorded().is_empty());
    assert_eq!(
        runtime.reprepare_retry(&stale, 1).err(),
        Some(NexusError::Conflict)
    );
    stale.finish();
    let current = runtime.selection_snapshot(&profile).unwrap();
    let id = runtime
        .create_conversation_from_selection(&current)
        .unwrap();
    send_fixed(&runtime, id, 0, 1, &a, "fresh");
    check_receipts(&a, leaf_a, &["fresh"]);
    assert!(b.recorded().is_empty());
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>握手后已开始重建但尚未发布，原轮不能继续使用旧投影。</summary>
#[test]
fn pending_projection_blocks_the_open_turn_before_https_admission() {
    check_projection_change(false);
}

/// <summary>新版已发布也不得为旧准备放行。独立对话不受影响。</summary>
#[test]
fn published_projection_does_not_revalidate_an_old_https_attempt() {
    check_projection_change(true);
}

/// <summary>只改变请求投影。分别让旧准备在发布前后遇到门控，核对排空、原历史和显式恢复。</summary>
fn check_projection_change(publish_before_admission: bool) {
    let (tls, confirmed) = HttpsGate::pair();
    let a = FakeHttpsUpstream::start_controlled(
        "projection-a",
        vec![Exchange::TlsOnly(tls), Exchange::Stream("recovered", None)],
    );
    let b = FakeHttpsUpstream::start("unaffected");
    let (runtime, profile, _, _, leaf_a, leaf_b) =
        setup_two_model_runtime_with_destinations(&a.base_url(), &b.base_url());
    let selected = select(&runtime, &profile, 0, leaf_a);
    let id = runtime
        .create_conversation_from_selection(&selected)
        .unwrap();
    let independent = runtime
        .create_conversation(&profile, ConversationTargetMode::FixedLeaf(leaf_b))
        .unwrap();
    let turn = runtime.open_conversation_turn(id).unwrap();
    let stale = runtime.prepare_turn_step(id, turn.turn_id).unwrap();
    let (client, host) = HttpsGate::pair();
    let mut pending = None;
    let result = thread::scope(|scope| {
        let send = scope.spawn(|| {
            send_turn_step_over_https(&runtime, &stale, &a, "obsolete-projection", Some(client))
        });
        host.while_paused(|| {
            let ticket = runtime
                .begin_setting_projection_update(&profile, leaf_a.setting_id)
                .unwrap();
            assert_eq!(
                runtime.create_conversation_from_selection(&selected),
                Err(NexusError::Unavailable)
            );
            if publish_before_admission {
                assert_eq!(
                    runtime.publish_setting_projection(ticket),
                    Ok(turn.dispatch_rev + 1)
                );
            } else {
                pending = Some(ticket);
            }
        });
        send.join().unwrap()
    });
    let error = if publish_before_admission {
        NexusError::Conflict
    } else {
        NexusError::Unavailable
    };
    assert_eq!(result, Err(error));
    confirmed.wait();
    assert!(a.recorded().is_empty());
    assert!(stale.is_cancelled());
    assert_eq!(
        runtime.conversation_state(id).unwrap().turn_state,
        TurnState::Draining {
            turn_id: turn.turn_id
        }
    );
    assert_eq!(
        runtime.register_turn_tool_action(id, turn.turn_id),
        Err(NexusError::Forbidden)
    );
    stale.finish();
    send_fixed(&runtime, independent, 0, 1, &b, "unaffected");
    if let Some(ticket) = pending {
        assert_eq!(
            runtime.publish_setting_projection(ticket),
            Ok(turn.dispatch_rev + 1)
        );
    }
    let blocked = runtime.conversation_state(id).unwrap();
    assert_eq!(
        blocked.turn_state,
        TurnState::Blocked {
            reason: TurnBlockedReason::AuthorityRevoked
        }
    );
    assert_eq!(blocked.settled_history_rev, 0);
    assert_eq!(runtime.selection_snapshot(&profile).unwrap(), selected);
    assert_eq!(
        runtime.open_conversation_turn(id),
        Err(NexusError::Forbidden)
    );
    assert_eq!(
        runtime.acknowledge_blocked_turn_checkpoint(id, None, true),
        Ok(0)
    );
    send_fixed(&runtime, id, 0, 1, &a, "recovered");
    check_receipts(&a, leaf_a, &["recovered"]);
    check_receipts(&b, leaf_b, &["unaffected"]);
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}
