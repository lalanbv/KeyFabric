//! KF-16 条件回合票据与真实交接之间的版本、资格及排空边界。

use std::sync::Barrier;
use std::thread;

use keynexus_core::{AuthBuffer, SecretInput};
use keynexus_host::LocalNexusRuntime;
use keynexus_types::EgressNetworkPolicy;
use keynexus_types::limits::{MAX_API_KEY_LEN, MAX_CONDITIONAL_TURN_TICKETS};
use keynexus_types::{
    ConditionalTurnTicket, ConversationTargetMode, NexusError, ShutdownDeadline, ToolActionOutcome,
    TurnBindingSnapshot, TurnBlockedReason, TurnState,
};

use super::https::{
    ClientPause, Exchange, FakeHttpsUpstream, HttpsGate, RecordedHttpsRequest, TurnReply,
    exchange_conditional_ticket,
};
use super::{setup_two_model_runtime, setup_two_model_runtime_with_destinations};

/// <summary>只在兼容对照中调用两个旧签名，验证原来的消费顺序与登记归属。这里不做网络交接。</summary>
#[test]
fn legacy_ticket_entry_points_preserve_consumption_and_drain_boundaries() {
    for guarded in [false, true] {
        let (runtime, profile, _, _, leaf, _) = setup_two_model_runtime();
        let conversation = runtime
            .create_conversation(&profile, ConversationTargetMode::FixedLeaf(leaf))
            .unwrap();
        let turn = runtime.open_conversation_turn(conversation).unwrap();
        let issue = || {
            runtime
                .issue_conditional_turn_ticket(conversation, turn.turn_id, 100, 500)
                .unwrap()
        };
        let before = runtime.active_registrations();
        let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
        let consume =
            |ticket: &ConditionalTurnTicket, chain, out: &mut AuthBuffer<MAX_API_KEY_LEN>| {
                let destination = &ticket.destination;
                if guarded {
                    runtime
                        .admit_conditional_turn_ticket_guarded_into(
                            ticket,
                            destination.clone(),
                            destination.tls_server_name(),
                            chain,
                            101,
                            out,
                        )
                        .map(|(attempt, admitted)| (Some(attempt), admitted))
                } else {
                    runtime
                        .admit_conditional_turn_ticket_into(
                            ticket,
                            destination.clone(),
                            destination.tls_server_name(),
                            chain,
                            101,
                            out,
                        )
                        .map(|admitted| (None, admitted))
                }
            };

        let valid = issue();
        let (attempt, admitted) = consume(&valid, true, &mut auth).unwrap();
        assert_eq!(admitted.admission.credential_rev, turn.credential_rev);
        assert!(!auth.is_empty());
        assert_eq!(
            runtime.active_registrations(),
            before + usize::from(guarded)
        );
        if guarded {
            assert_eq!(
                runtime.complete_conversation_turn(conversation, turn.turn_id),
                Err(NexusError::Busy)
            );
        }
        auth.clear();
        drop(attempt);
        assert_eq!(runtime.active_registrations(), before);

        // 证书拒绝发生在消费后。修复连接证据也不能重用原票据，更不能留下尝试登记。
        let rejected = issue();
        for (chain, expected) in [
            (false, NexusError::DestinationMismatch),
            (true, NexusError::Forbidden),
        ] {
            assert_eq!(consume(&rejected, chain, &mut auth).err(), Some(expected));
            assert!(auth.is_empty());
            assert_eq!(runtime.active_registrations(), before);
        }
        assert_eq!(
            runtime.complete_conversation_turn(conversation, turn.turn_id),
            Ok(1)
        );
        runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
    }
}

/// <summary>两个调用者争用一张票据时，只复制一次认证，并且胜出的原登记在释放前阻止提交历史。</summary>
#[test]
fn guarded_ticket_has_one_winner_under_concurrent_consumption() {
    let (runtime, profile, _, _, leaf, _) = setup_two_model_runtime();
    let conversation = runtime
        .create_conversation(&profile, ConversationTargetMode::FixedLeaf(leaf))
        .unwrap();
    let turn = runtime.open_conversation_turn(conversation).unwrap();
    let ticket = runtime
        .issue_conditional_turn_ticket(conversation, turn.turn_id, 100, 500)
        .unwrap();
    let before = runtime.active_registrations();
    let start = Barrier::new(2);
    let consume = |hold: HttpsGate| {
        let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
        start.wait();
        let result = runtime.admit_conditional_turn_ticket_with_egress_guarded_into(
            &ticket,
            &crate::egress::synthetic_direct(
                &ticket.destination,
                ticket.destination.tls_server_name(),
            ),
            &EgressNetworkPolicy::public_direct(),
            101,
            &mut auth,
        );
        let accepted = match &result {
            Ok((_, admitted)) => {
                assert_eq!(admitted.admission.credential_rev, turn.credential_rev);
                assert_eq!(auth.as_bytes(), b"synthetic-key-a-v1");
                true
            }
            Err(error) => {
                assert_eq!(*error, NexusError::Forbidden);
                assert!(auth.is_empty());
                false
            }
        };
        auth.clear();
        hold.wait();
        drop(result);
        accepted
    };
    let (first_held, release_first) = HttpsGate::pair();
    let (second_held, release_second) = HttpsGate::pair();
    let (first, second) = thread::scope(|scope| {
        let first = scope.spawn(|| consume(first_held));
        let second = scope.spawn(|| consume(second_held));
        release_first.while_paused(|| {
            release_second.while_paused(|| {
                assert_eq!(runtime.active_registrations(), before + 1);
                assert_eq!(
                    runtime.complete_conversation_turn(conversation, turn.turn_id),
                    Err(NexusError::Busy)
                );
                assert_eq!(
                    runtime
                        .conversation_state(conversation)
                        .unwrap()
                        .settled_history_rev,
                    0
                );
            });
        });
        (first.join().unwrap(), second.join().unwrap())
    });
    assert_ne!(first, second, "一张票据只允许一个调用者取得认证");
    assert_eq!(runtime.active_registrations(), before);
    assert_retired(&runtime, &ticket);
    assert_eq!(
        runtime.complete_conversation_turn(conversation, turn.turn_id),
        Ok(1)
    );
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>为回环上游创建固定回合，核对票据与开轮时的身份及版本一致。</summary>
fn setup_fixed_https_ticket(
    upstream: &FakeHttpsUpstream,
) -> (
    LocalNexusRuntime,
    TurnBindingSnapshot,
    ConditionalTurnTicket,
) {
    let (runtime, profile, _, _, leaf, _) = setup_two_model_runtime_with_destinations(
        &upstream.base_url(),
        "https://up-b.example.test/v1",
    );
    let conversation = runtime
        .create_conversation(&profile, ConversationTargetMode::FixedLeaf(leaf))
        .unwrap();
    let turn = runtime.open_conversation_turn(conversation).unwrap();
    let ticket = runtime
        .issue_conditional_turn_ticket(conversation, turn.turn_id, 100, 500)
        .unwrap();
    assert_eq!(ticket.conversation_id, turn.conversation_id);
    assert_eq!(ticket.turn_id, turn.turn_id);
    assert_eq!(ticket.expected_dispatch_rev, turn.dispatch_rev);
    assert_eq!(ticket.expected_credential_rev, turn.credential_rev);
    (runtime, turn, ticket)
}

/// <summary>按接收端实际解析的请求复核 A 的路径、唯一合成认证和胜出调用者的正文。</summary>
fn assert_ticket_request(request: &RecordedHttpsRequest, body: &str) {
    assert_eq!(request.path, "/v1/responses");
    assert_eq!(
        request.credential_header_name.as_deref(),
        Some("authorization")
    );
    assert_eq!(
        request.credential_header_value.as_deref(),
        Some("Bearer synthetic-key-a-v1")
    );
    assert_eq!(request.body, body);
}

/// <summary>两条已握手的连接争用同一张票据，只有胜出者的正文到达；流中取消不能撤回交接。</summary>
#[test]
fn guarded_ticket_race_hands_off_once_and_drains_the_winning_stream() {
    for cancel in [false, true] {
        let (first_event, inspect) = HttpsGate::pair();
        let upstream = FakeHttpsUpstream::start_controlled(
            "ticket-race",
            vec![Exchange::TicketRace(first_event)],
        );
        let (runtime, turn, ticket) = setup_fixed_https_ticket(&upstream);
        let conversation = turn.conversation_id;
        let before = runtime.active_registrations();
        let left_body = r#"{"model":"model-a","input":"left"}"#;
        let right_body = r#"{"model":"model-a","input":"right"}"#;
        let send = |body, ready| {
            exchange_conditional_ticket(
                &runtime,
                &ticket,
                101,
                &upstream,
                body,
                Some(ClientPause::Handshake(ready)),
            )
        };
        // 两个客户端在握手后互相放行，既不按拨号顺序分配票据，也不等前一笔响应结束。
        let (left_ready, right_ready) = HttpsGate::pair();
        let results = thread::scope(|scope| {
            let left = scope.spawn(|| send(left_body, left_ready));
            let right = scope.spawn(|| send(right_body, right_ready));
            inspect.while_paused(|| {
                assert_eq!(upstream.recorded().len(), 1);
                assert_eq!(runtime.active_registrations(), before + 1);
                assert_eq!(
                    runtime.complete_conversation_turn(conversation, turn.turn_id),
                    Err(NexusError::Busy)
                );
                if cancel {
                    assert_eq!(
                        runtime.cancel_conversation_turn(conversation, turn.turn_id),
                        Ok(TurnState::Draining {
                            turn_id: turn.turn_id
                        })
                    );
                    assert_eq!(
                        runtime.close_conversation(conversation),
                        Err(NexusError::Busy)
                    );
                    assert_eq!(runtime.active_registrations(), before + 1);
                }
            });
            (left.join().unwrap(), right.join().unwrap())
        });
        let (reply, expected_body) = match results {
            (Ok(reply), Err(NexusError::Forbidden)) => (reply, left_body),
            (Err(NexusError::Forbidden), Ok(reply)) => (reply, right_body),
            other => panic!("应当只有一条连接交接成功，实际为 {other:?}"),
        };
        assert_eq!(
            reply,
            (
                turn.credential_rev,
                TurnReply::Complete(
                    "data: ticket-race-first\n\ndata: ticket-race-last\n\ndata: [DONE]\n\n"
                        .to_owned()
                )
            )
        );
        let recorded = upstream.recorded();
        assert_eq!(recorded.len(), 1);
        assert_ticket_request(&recorded[0], expected_body);
        assert_eq!(runtime.active_registrations(), before);
        assert_retired(&runtime, &ticket);
        let state = runtime.conversation_state(conversation).unwrap();
        assert_eq!(state.settled_history_rev, 0);
        if cancel {
            assert_eq!(
                state.turn_state,
                TurnState::Blocked {
                    reason: TurnBlockedReason::Cancelled
                }
            );
        } else {
            assert_eq!(
                runtime.complete_conversation_turn(conversation, turn.turn_id),
                Ok(1)
            );
        }
        runtime.close_conversation(conversation).unwrap();
        runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
    }
}

/// <summary>握手完成但还未消费票据时取消，接收端须确认正常关闭且没有任何应用字节。</summary>
#[test]
fn guarded_ticket_cancelled_before_admission_sends_no_https_request() {
    let (closed, verified) = HttpsGate::pair();
    let (ready, cancel) = HttpsGate::pair();
    let upstream = FakeHttpsUpstream::start_controlled(
        "cancel-before-ticket",
        vec![Exchange::TlsOnly(closed)],
    );
    let (runtime, turn, ticket) = setup_fixed_https_ticket(&upstream);
    let conversation = turn.conversation_id;
    let before = runtime.active_registrations();
    let blocked = TurnState::Blocked {
        reason: TurnBlockedReason::Cancelled,
    };
    let result = thread::scope(|scope| {
        let sender = scope.spawn(|| {
            exchange_conditional_ticket(
                &runtime,
                &ticket,
                101,
                &upstream,
                r#"{"input":"must-not-send"}"#,
                Some(ClientPause::Handshake(ready)),
            )
        });
        cancel.while_paused(|| {
            assert_eq!(runtime.active_registrations(), before);
            assert_eq!(
                runtime.cancel_conversation_turn(conversation, turn.turn_id),
                Ok(blocked)
            );
        });
        verified.wait();
        sender.join().unwrap()
    });
    assert_eq!(result, Err(NexusError::Forbidden));
    assert!(upstream.recorded().is_empty());
    assert_retired(&runtime, &ticket);
    assert_eq!(runtime.active_registrations(), before);
    let state = runtime.conversation_state(conversation).unwrap();
    assert_eq!(state.turn_state, blocked);
    assert_eq!(state.settled_history_rev, 0);
    runtime.close_conversation(conversation).unwrap();
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>成功票据只能交接一次；偏好重排后不能用旧版本交接，重新签发仍发给原成员。</summary>
#[test]
fn guarded_ticket_replay_and_stale_route_send_no_https_request() {
    let (replay_closed, replay_verified) = HttpsGate::pair();
    let (stale_closed, stale_verified) = HttpsGate::pair();
    let upstream_a = FakeHttpsUpstream::start_controlled(
        "ticket-a",
        vec![
            Exchange::Stream("ticket-first", None),
            Exchange::TlsOnly(replay_closed),
            Exchange::TlsOnly(stale_closed),
            Exchange::Stream("ticket-reissued", None),
        ],
    );
    let upstream_b = FakeHttpsUpstream::start("ticket-b");
    let (runtime, profile, _, _, leaf_a, leaf_b) =
        setup_two_model_runtime_with_destinations(&upstream_a.base_url(), &upstream_b.base_url());
    let group = runtime
        .register_route_group(&profile, vec![leaf_a, leaf_b])
        .unwrap();
    let conversation = runtime
        .create_conversation(
            &profile,
            ConversationTargetMode::FollowRouteGroup {
                group_id: group.group_id,
            },
        )
        .unwrap();
    let turn = runtime.open_conversation_turn(conversation).unwrap();
    let issue = || {
        runtime
            .issue_conditional_turn_ticket(conversation, turn.turn_id, 100, 500)
            .unwrap()
    };
    let first = issue();
    let stale = issue();
    let send =
        |ticket, body| exchange_conditional_ticket(&runtime, ticket, 101, &upstream_a, body, None);
    let first_body = r#"{"model":"model-a","input":"ticket-first"}"#;
    assert_eq!(
        send(&first, first_body),
        Ok((
            turn.credential_rev,
            TurnReply::Complete(
                "data: ticket-first-first\n\ndata: ticket-first-last\n\ndata: [DONE]\n\n"
                    .to_owned()
            )
        ))
    );
    assert_eq!(send(&first, first_body), Err(NexusError::Forbidden));
    replay_verified.wait();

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
    assert_eq!(send(&stale, first_body), Err(NexusError::Conflict));
    stale_verified.wait();
    assert_eq!(upstream_a.recorded().len(), 1);
    assert_eq!(runtime.active_registrations(), 0);

    let reissued = issue();
    assert_ne!(reissued.expected_route_rev, stale.expected_route_rev);
    assert_eq!(reissued.route_member_use_id, stale.route_member_use_id);
    assert_eq!(reissued.setting_id, leaf_a.setting_id);
    let reissued_body = r#"{"model":"model-a","input":"ticket-reissued"}"#;
    assert_eq!(
        send(&reissued, reissued_body),
        Ok((
            turn.credential_rev,
            TurnReply::Complete(
                "data: ticket-reissued-first\n\ndata: ticket-reissued-last\n\ndata: [DONE]\n\n"
                    .to_owned()
            )
        ))
    );
    let recorded = upstream_a.recorded();
    assert_eq!(recorded.len(), 2);
    for (request, body) in recorded.iter().zip([first_body, reissued_body]) {
        assert_ticket_request(request, body);
    }
    assert!(upstream_b.recorded().is_empty());
    assert_eq!(runtime.active_registrations(), 0);
    assert_eq!(
        runtime.complete_conversation_turn(conversation, turn.turn_id),
        Ok(1)
    );
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>条件准入后的取消保留原登记至 TLS 清理结束，接收端确认零应用字节。</summary>
#[test]
fn guarded_ticket_cancelled_after_admission_drains_through_tls_close() {
    let (closed, verified) = HttpsGate::pair();
    let (admitted, cancel) = HttpsGate::pair();
    let (before_close, check_drain) = HttpsGate::pair();
    let upstream = FakeHttpsUpstream::start_controlled(
        "cancelled-ticket",
        vec![Exchange::TlsOnlyPaused {
            before_close,
            confirmed: closed,
        }],
    );
    let (runtime, turn, ticket) = setup_fixed_https_ticket(&upstream);
    let conversation = turn.conversation_id;
    let before = runtime.active_registrations();
    let draining = TurnState::Draining {
        turn_id: turn.turn_id,
    };
    let result = thread::scope(|scope| {
        let sender = scope.spawn(|| {
            exchange_conditional_ticket(
                &runtime,
                &ticket,
                101,
                &upstream,
                r#"{"input":"must-not-send"}"#,
                Some(ClientPause::Admitted(admitted)),
            )
        });
        cancel.while_paused(|| {
            assert_eq!(runtime.active_registrations(), before + 1);
            assert_eq!(
                runtime.cancel_conversation_turn(conversation, turn.turn_id),
                Ok(draining)
            );
        });
        check_drain.while_paused(|| {
            assert_eq!(runtime.active_registrations(), before + 1);
            assert_eq!(
                runtime.conversation_state(conversation).unwrap().turn_state,
                draining
            );
            assert_eq!(
                runtime.close_conversation(conversation),
                Err(NexusError::Busy)
            );
        });
        verified.wait();
        sender.join().unwrap()
    });
    assert_eq!(
        result,
        Ok((turn.credential_rev, TurnReply::CancelledBeforeWrite))
    );
    assert!(upstream.recorded().is_empty());
    assert_retired(&runtime, &ticket);
    assert_eq!(runtime.active_registrations(), before);
    let state = runtime.conversation_state(conversation).unwrap();
    assert_eq!(
        state.turn_state,
        TurnState::Blocked {
            reason: TurnBlockedReason::Cancelled
        }
    );
    assert_eq!(state.settled_history_rev, 0);
    runtime.close_conversation(conversation).unwrap();
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>在原目的地消费已失效票据。不得复制认证，也不得留下额外的在途登记。</summary>
fn assert_retired(runtime: &LocalNexusRuntime, ticket: &ConditionalTurnTicket) {
    // 两组已回收票据分别来自回环端点和模拟公网。使用各自匹配的前提，确保拒绝源于票据失效。
    let policy = if ticket.destination.host() == "localhost" {
        EgressNetworkPolicy::loopback_direct()
    } else {
        EgressNetworkPolicy::public_direct()
    };
    let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
    let before = runtime.active_registrations();
    assert_eq!(
        runtime
            .admit_conditional_turn_ticket_with_egress_guarded_into(
                ticket,
                &crate::egress::synthetic_direct(
                    &ticket.destination,
                    ticket.destination.tls_server_name()
                ),
                &policy,
                101,
                &mut auth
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
        .admit_conditional_turn_ticket_with_egress_guarded_into(
            &survivor,
            &crate::egress::synthetic_direct(
                &survivor.destination,
                survivor.destination.tls_server_name(),
            ),
            &EgressNetworkPolicy::public_direct(),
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

/// <summary>签发时刻可用，截止时刻不可用；早于签发时刻的读数同样拒绝并消费原票据。</summary>
#[test]
fn ticket_accepts_only_samples_inside_its_original_time_window() {
    let (runtime, profile, _, _, leaf, _) = setup_two_model_runtime();
    let id = runtime
        .create_conversation(&profile, ConversationTargetMode::FixedLeaf(leaf))
        .unwrap();
    let turn = runtime.open_conversation_turn(id).unwrap();
    for (now, valid) in [(99, false), (100, true), (109, true), (110, false)] {
        let ticket = runtime
            .issue_conditional_turn_ticket(id, turn.turn_id, 100, 10)
            .unwrap();
        let before = runtime.active_registrations();
        let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
        let result = runtime.admit_conditional_turn_ticket_with_egress_guarded_into(
            &ticket,
            &crate::egress::synthetic_direct(
                &ticket.destination,
                ticket.destination.tls_server_name(),
            ),
            &EgressNetworkPolicy::public_direct(),
            now,
            &mut auth,
        );
        if valid {
            let (attempt, _) = result.unwrap();
            assert_eq!(auth.as_bytes(), b"synthetic-key-a-v1");
            auth.clear();
            attempt.finish();
        } else {
            assert_eq!(result.err(), Some(NexusError::Forbidden));
            assert!(auth.is_empty());
        }
        assert_eq!(runtime.active_registrations(), before);
        assert_retired(&runtime, &ticket);
    }
    assert_eq!(runtime.complete_conversation_turn(id, turn.turn_id), Ok(1));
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
        .admit_conditional_turn_ticket_with_egress_guarded_into(
            &current,
            &crate::egress::synthetic_direct(
                &current.destination,
                current.destination.tls_server_name(),
            ),
            &EgressNetworkPolicy::public_direct(),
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
