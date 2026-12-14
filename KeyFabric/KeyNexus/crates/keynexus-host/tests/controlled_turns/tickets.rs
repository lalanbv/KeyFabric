//! KF-16 条件回合票据与真实交接之间的版本、资格及排空边界。

use keynexus_core::{AuthBuffer, SecretInput};
use keynexus_host::LocalNexusRuntime;
use keynexus_types::limits::{MAX_API_KEY_LEN, MAX_CONDITIONAL_TURN_TICKETS};
use keynexus_types::{
    ConditionalTurnTicket, ConversationTargetMode, NexusError, ShutdownDeadline, ToolActionOutcome,
    TurnBlockedReason, TurnState,
};

use super::setup_two_model_runtime;

/// <summary>在原目的地消费已失效票据。不得复制认证，也不得留下额外的在途登记。</summary>
fn assert_retired(runtime: &LocalNexusRuntime, ticket: &ConditionalTurnTicket) {
    let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
    let before = runtime.active_registrations();
    assert_eq!(
        runtime
            .admit_conditional_turn_ticket_guarded_into(
                ticket,
                ticket.destination.clone(),
                ticket.destination.tls_server_name(),
                true,
                101,
                &mut auth,
            )
            .err(),
        Some(NexusError::Forbidden)
    );
    assert!(auth.is_empty());
    assert_eq!(runtime.active_registrations(), before);
}

/// <summary>原成员移除后重加，即使成员名称和位置相同，也不能给旧轮签发新票据。</summary>
#[test]
fn rejoined_member_cannot_get_a_ticket_for_its_previous_turn() {
    let (runtime, profile, _, _, a, b) = setup_two_model_runtime();
    let group = runtime.register_route_group(&profile, vec![a, b]).unwrap();
    let gid = group.group_id;
    let id = runtime
        .create_conversation(
            &profile,
            ConversationTargetMode::FollowRouteGroup { group_id: gid },
        )
        .unwrap();
    let turn = runtime.open_conversation_turn(id).unwrap();
    let issue = || runtime.issue_conditional_turn_ticket(id, turn.turn_id, 100, 500);
    let old = issue().unwrap();
    let step = runtime.prepare_turn_step(id, turn.turn_id).unwrap();
    let tool = runtime.register_turn_tool_action(id, turn.turn_id).unwrap();
    let member = group.members[0].member_use_id;
    runtime
        .remove_route_group_member(&profile, gid, member)
        .unwrap();
    let (new_member, _) = runtime.add_route_group_member(&profile, gid, a, 0).unwrap();
    assert_ne!(new_member, member);
    assert_eq!(issue().err(), Some(NexusError::Forbidden));
    assert!(step.is_cancelled());
    assert_retired(&runtime, &old);
    step.finish();
    assert_eq!(
        runtime.conversation_state(id).unwrap().turn_state,
        TurnState::Draining {
            turn_id: turn.turn_id
        }
    );
    assert_eq!(
        runtime.settle_turn_tool_action(id, turn.turn_id, tool, ToolActionOutcome::NotExecuted),
        Ok(TurnState::Blocked {
            reason: TurnBlockedReason::AuthorityRevoked
        })
    );
    assert_eq!(
        runtime.conversation_state(id).unwrap().settled_history_rev,
        0
    );
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>满额时仍核对原轮换钥，清退该轮全部票据。另一对话可在同一时刻占用全部名额。</summary>
#[test]
fn rotation_at_capacity_seals_the_turn_and_releases_only_its_tickets() {
    let (runtime, profile, reg_a, _, a, b) = setup_two_model_runtime();
    let open = |leaf| {
        let id = runtime
            .create_conversation(&profile, ConversationTargetMode::FixedLeaf(leaf))
            .unwrap();
        runtime.open_conversation_turn(id).unwrap()
    };
    let first = open(a);
    let other = open(b);
    let issue_a =
        || runtime.issue_conditional_turn_ticket(first.conversation_id, first.turn_id, 100, 500);
    let issue_b =
        || runtime.issue_conditional_turn_ticket(other.conversation_id, other.turn_id, 100, 500);
    let survivor = issue_b().unwrap();
    let old = issue_a().unwrap();
    for _ in 2..MAX_CONDITIONAL_TURN_TICKETS {
        issue_a().unwrap();
    }
    assert_eq!(issue_a().err(), Some(NexusError::CapacityExhausted));
    assert_eq!(
        runtime
            .conversation_state(first.conversation_id)
            .unwrap()
            .turn_state,
        TurnState::Active {
            turn_id: first.turn_id
        }
    );
    runtime
        .local_admin(reg_a.slot_id)
        .unwrap()
        .set_local(
            first.credential_rev,
            SecretInput::from_bytes(b"synthetic-key-a-v2").unwrap(),
        )
        .unwrap();
    assert_eq!(issue_a().err(), Some(NexusError::Conflict));
    assert_eq!(
        runtime
            .conversation_state(first.conversation_id)
            .unwrap()
            .turn_state,
        TurnState::Blocked {
            reason: TurnBlockedReason::KeyRotated
        }
    );
    for _ in 1..MAX_CONDITIONAL_TURN_TICKETS {
        issue_b().unwrap();
    }
    assert_eq!(issue_b().err(), Some(NexusError::CapacityExhausted));
    assert_retired(&runtime, &old);
    let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
    let (attempt, _) = runtime
        .admit_conditional_turn_ticket_guarded_into(
            &survivor,
            survivor.destination.clone(),
            survivor.destination.tls_server_name(),
            true,
            101,
            &mut auth,
        )
        .unwrap();
    assert_eq!(auth.as_bytes(), b"synthetic-key-b-v1");
    auth.clear();
    attempt.finish();
    assert_eq!(
        runtime.complete_conversation_turn(other.conversation_id, other.turn_id),
        Ok(1)
    );
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>期限尚未到时票据继续占用容量，到期时签发入口清理旧副本并回收容量。</summary>
#[test]
fn expired_tickets_are_pruned_before_capacity_check() {
    let (runtime, profile, _, _, a, _) = setup_two_model_runtime();
    let id = runtime
        .create_conversation(&profile, ConversationTargetMode::FixedLeaf(a))
        .unwrap();
    let turn = runtime.open_conversation_turn(id).unwrap();
    let issue =
        |now_ms, ttl_ms| runtime.issue_conditional_turn_ticket(id, turn.turn_id, now_ms, ttl_ms);

    let expired = issue(100, 10).unwrap();
    for _ in 1..MAX_CONDITIONAL_TURN_TICKETS {
        issue(100, 10).unwrap();
    }
    assert_eq!(issue(109, 500).err(), Some(NexusError::CapacityExhausted));

    let current = issue(110, 500).unwrap();
    assert_retired(&runtime, &expired);
    let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
    let (attempt, _) = runtime
        .admit_conditional_turn_ticket_guarded_into(
            &current,
            current.destination.clone(),
            current.destination.tls_server_name(),
            true,
            111,
            &mut auth,
        )
        .unwrap();
    assert_eq!(auth.as_bytes(), b"synthetic-key-a-v1");
    auth.clear();
    attempt.finish();
    assert_eq!(runtime.complete_conversation_turn(id, turn.turn_id), Ok(1));
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>模型停用、使用权撤销、组织策略拒绝或投影重建均须在签发时封闭旧轮。</summary>
#[test]
fn ticket_issuance_rechecks_the_pinned_model_authority_and_projection() {
    for change in 0..4 {
        let (runtime, profile, reg, _, a, _) = setup_two_model_runtime();
        let id = runtime
            .create_conversation(&profile, ConversationTargetMode::FixedLeaf(a))
            .unwrap();
        let turn = runtime.open_conversation_turn(id).unwrap();
        let issue = || runtime.issue_conditional_turn_ticket(id, turn.turn_id, 100, 500);
        let old = issue().unwrap();
        let expected = match change {
            0 => {
                runtime
                    .set_model_enabled(&profile, a.setting_id, 0, a.model_entry_id, false)
                    .unwrap();
                NexusError::ModelDisabled
            }
            1 => {
                runtime.revoke_setting_use(&profile, a.setting_id).unwrap();
                NexusError::Forbidden
            }
            2 => {
                runtime
                    .local_admin(reg.slot_id)
                    .unwrap()
                    .set_organization_allows(false)
                    .unwrap();
                NexusError::Forbidden
            }
            _ => {
                let update = runtime
                    .begin_setting_projection_update(&profile, a.setting_id)
                    .unwrap();
                runtime.publish_setting_projection(update).unwrap();
                NexusError::Conflict
            }
        };
        assert_eq!(issue().err(), Some(expected), "变更 {change}");
        assert_eq!(
            runtime.conversation_state(id).unwrap().turn_state,
            TurnState::Blocked {
                reason: TurnBlockedReason::AuthorityRevoked
            }
        );
        assert_retired(&runtime, &old);
        assert_eq!(runtime.active_registrations(), 0);
        runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
    }
}
