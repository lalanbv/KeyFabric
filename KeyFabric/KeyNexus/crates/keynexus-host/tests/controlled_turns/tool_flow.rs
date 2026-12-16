//! KF-16 受控本地工具：只在独立临时文件中追加合成数值，按原轮结算。

use std::fs::{self, File};
use std::io::{Read, Seek, Write};
use std::path::PathBuf;
use std::thread;

use keynexus_types::{
    ConversationTargetMode, NexusError, ShutdownDeadline, ToolActionOutcome, TurnBlockedReason,
    TurnState,
};

use super::https::{Exchange, FakeHttpsUpstream, HttpsGate, send_turn_step_over_https};
use super::{
    assert_single_a_request, setup_two_model_runtime, setup_two_model_runtime_with_destinations,
};

/// <summary>测试侧保留独占文件句柄。上游只能传入数字，不能指定文件名或操作。</summary>
struct LocalTool {
    file: File,
    path: PathBuf,
}

impl LocalTool {
    /// <summary>每个场景只创建自己的临时文件，不覆盖或清理其他测试的输出。</summary>
    fn new() -> Self {
        let mut nonce = [0_u8; 16];
        getrandom::getrandom(&mut nonce).unwrap();
        let name = format!("kf16-tool-{:032x}", u128::from_le_bytes(nonce));
        let path = std::env::temp_dir().join(name);
        let file = File::create_new(&path).unwrap();
        Self { file, path }
    }

    /// <summary>执行一次追加，用文件实际长度和回读值作为结果，不从请求拼出假回执。</summary>
    fn execute(&mut self, value: u8) -> String {
        self.file.seek(std::io::SeekFrom::End(0)).unwrap();
        self.file.write_all(&[value]).unwrap();
        self.file.rewind().unwrap();
        let mut records = Vec::new();
        self.file.read_to_end(&mut records).unwrap();
        format!("record-{}-{}", records.len(), records.last().unwrap())
    }
}

impl Drop for LocalTool {
    /// <summary>断言失败时也尝试移除本次创建的文件。</summary>
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// <summary>仅接受一条完整的夹具调用，首尾参数必须相同，不能从中断或重复事件派生动作。</summary>
fn append_argument(events: &str) -> Option<u8> {
    let value = events
        .strip_prefix("data: append-")?
        .split_once("-first\n\n")?
        .0
        .parse::<u8>()
        .ok()?;
    let expected =
        format!("data: append-{value}-first\n\ndata: append-{value}-last\n\ndata: [DONE]\n\n");
    (events == expected).then_some(value)
}

/// <summary>首轮响应驱动工具，待其副作用完成后改变组首选。原轮的实际结果仍只发给原叶子。</summary>
#[test]
fn file_result_follows_the_original_member_after_reorder() {
    let upstream = FakeHttpsUpstream::start_controlled(
        "tool-flow",
        vec![
            Exchange::Stream("append-73", None),
            Exchange::Stream("final", None),
        ],
    );
    let other = FakeHttpsUpstream::start("other");
    let (runtime, profile, _, _, original, alternate) =
        setup_two_model_runtime_with_destinations(&upstream.base_url(), &other.base_url());
    let group = runtime
        .register_route_group(&profile, vec![original, alternate])
        .unwrap();
    let mode = ConversationTargetMode::FollowRouteGroup {
        group_id: group.group_id,
    };
    let id = runtime.create_conversation(&profile, mode).unwrap();
    let turn = runtime.open_conversation_turn(id).unwrap();
    let first = runtime.prepare_turn_step(id, turn.turn_id).unwrap();
    let attempt = first.attempt_id();
    let body = r#"{"model":"model-a","input":"append-request"}"#;
    let (rev, events) = send_turn_step_over_https(&runtime, &first, &upstream, body, None).unwrap();
    first.finish();
    assert_eq!(rev, turn.credential_rev);
    assert_single_a_request(&upstream, body);
    let mut tool = LocalTool::new();
    let value = append_argument(&events).unwrap();
    let action = runtime.register_turn_tool_action(id, turn.turn_id).unwrap();
    let output = tool.execute(value);
    let reordered = runtime
        .reorder_route_group_preferences(
            &profile,
            group.group_id,
            &[
                group.members[1].member_use_id,
                group.members[0].member_use_id,
            ],
        )
        .unwrap();
    assert_eq!(reordered.route_rev, group.route_rev + 1);
    assert_eq!(reordered.members[0].leaf, alternate);
    runtime
        .settle_turn_tool_action(id, turn.turn_id, action, ToolActionOutcome::Succeeded)
        .unwrap();
    let step = runtime.prepare_turn_step(id, turn.turn_id).unwrap();
    assert_ne!(step.attempt_id(), attempt);
    assert_eq!(step.setting_id(), original.setting_id);
    assert_eq!(step.selection_rev(), turn.conversation_selection_rev);
    assert_eq!(step.dispatch_rev(), turn.dispatch_rev);
    let result = format!(
        r#"{{"model":"model-a","input":[{{"type":"function_call_output","call_id":"append","output":"{output}"}}]}}"#
    );
    let (rev, events) =
        send_turn_step_over_https(&runtime, &step, &upstream, &result, None).unwrap();
    step.finish();
    assert_eq!(rev, turn.credential_rev);
    assert_eq!(
        events,
        "data: final-first\n\ndata: final-last\n\ndata: [DONE]\n\n"
    );
    assert_eq!(runtime.complete_conversation_turn(id, turn.turn_id), Ok(1));
    let received = upstream.recorded();
    assert_eq!(received.len(), 2);
    assert_eq!(received[1].path, "/v1/responses");
    assert_eq!(
        received[1].credential_header_name.as_deref(),
        Some("authorization")
    );
    assert_eq!(
        received[1].credential_header_value.as_deref(),
        Some("Bearer synthetic-key-a-v1")
    );
    assert_eq!(
        received[1].body,
        r#"{"model":"model-a","input":[{"type":"function_call_output","call_id":"append","output":"record-1-73"}]}"#
    );
    assert_eq!(fs::read(&tool.path).unwrap(), [73]);
    assert!(other.recorded().is_empty());
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>工具已经登记但仍可取消时不写文件，已经写入时如实回报。两者均不得续派。</summary>
#[test]
fn cancellation_on_either_side_of_the_effect_waits_for_the_original_report() {
    for written in [false, true] {
        let (runtime, profile, _, _, leaf, _) = setup_two_model_runtime();
        let id = runtime
            .create_conversation(&profile, ConversationTargetMode::FixedLeaf(leaf))
            .unwrap();
        let turn = runtime.open_conversation_turn(id).unwrap().turn_id;
        let action = runtime.register_turn_tool_action(id, turn).unwrap();
        let mut tool = LocalTool::new();
        let path = tool.path.clone();
        let (worker, host) = HttpsGate::pair();
        let draining = TurnState::Draining { turn_id: turn };
        let outcome = thread::scope(|scope| {
            let execution = scope.spawn(|| {
                if written {
                    tool.execute(41);
                }
                worker.wait();
                if written {
                    return ToolActionOutcome::Succeeded;
                }
                // <summary>执行方在可撤回处观察原轮，不以“已登记”推断动作必须执行。</summary>
                if runtime.conversation_state(id).unwrap().turn_state
                    == (TurnState::Active { turn_id: turn })
                {
                    tool.execute(41);
                    return ToolActionOutcome::Succeeded;
                }
                ToolActionOutcome::NotExecuted
            });
            host.while_paused(|| {
                assert_eq!(fs::metadata(&path).unwrap().len(), u64::from(written));
                assert_eq!(runtime.cancel_conversation_turn(id, turn), Ok(draining));
                assert_eq!(runtime.close_conversation(id), Err(NexusError::Busy));
                assert_eq!(
                    runtime.register_turn_tool_action(id, turn),
                    Err(NexusError::Forbidden)
                );
            });
            execution.join().unwrap()
        });
        let expected = if written {
            ToolActionOutcome::Succeeded
        } else {
            ToolActionOutcome::NotExecuted
        };
        assert_eq!(outcome, expected);
        assert_eq!(
            runtime.settle_turn_tool_action(id, turn, action, outcome),
            Ok(TurnState::Blocked {
                reason: TurnBlockedReason::Cancelled
            })
        );
        assert_eq!(
            runtime.prepare_turn_step(id, turn).err(),
            Some(NexusError::Forbidden)
        );
        assert_eq!(
            runtime.conversation_state(id).unwrap().settled_history_rev,
            0
        );
        assert_eq!(fs::read(path).unwrap(), vec![41; usize::from(written)]);
        runtime.close_conversation(id).unwrap();
        runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
    }
}

/// <summary>工具已写入但回报丢失，两个结算顺序都保留未知原因，拒绝旧准备和重复执行。</summary>
#[test]
fn lost_tool_result_seals_the_original_step_even_when_cancelled() {
    for cancel_first in [false, true] {
        let (runtime, profile, _, _, leaf, _) = setup_two_model_runtime();
        let id = runtime
            .create_conversation(&profile, ConversationTargetMode::FixedLeaf(leaf))
            .unwrap();
        let turn = runtime.open_conversation_turn(id).unwrap().turn_id;
        let action = runtime.register_turn_tool_action(id, turn).unwrap();
        let step = runtime.prepare_turn_step(id, turn).unwrap();
        let mut tool = LocalTool::new();
        tool.execute(83);
        let draining = TurnState::Draining { turn_id: turn };
        let cancel = || assert_eq!(runtime.cancel_conversation_turn(id, turn), Ok(draining));
        let unknown = || {
            assert_eq!(
                runtime.settle_turn_tool_action(id, turn, action, ToolActionOutcome::Unknown),
                Ok(draining)
            );
        };
        if cancel_first {
            cancel();
            unknown();
        } else {
            unknown();
            cancel();
        }
        assert!(step.is_cancelled());
        assert_eq!(
            runtime.settle_turn_tool_action(id, turn, action, ToolActionOutcome::Succeeded),
            Err(NexusError::Conflict)
        );
        assert_eq!(
            runtime.register_turn_tool_action(id, turn),
            Err(NexusError::Forbidden)
        );
        step.finish();
        let state = runtime.conversation_state(id).unwrap();
        assert_eq!(
            state.turn_state,
            TurnState::Blocked {
                reason: TurnBlockedReason::DeliveryUnknown
            }
        );
        assert_eq!(state.settled_history_rev, 0);
        assert_eq!(
            runtime.open_conversation_turn(id),
            Err(NexusError::Forbidden)
        );
        assert_eq!(fs::read(&tool.path).unwrap(), [83]);
        runtime.close_conversation(id).unwrap();
        runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
    }
}

/// <summary>响应在取消前已交接，恢复后才分发的事件只能尝试登记原轮，不能借用新轮。</summary>
#[test]
fn late_stream_and_callback_cannot_execute_in_a_recovered_turn() {
    let upstream = FakeHttpsUpstream::start("append-95");
    let other = FakeHttpsUpstream::start("other");
    let (runtime, profile, _, _, leaf, _) =
        setup_two_model_runtime_with_destinations(&upstream.base_url(), &other.base_url());
    let id = runtime
        .create_conversation(&profile, ConversationTargetMode::FixedLeaf(leaf))
        .unwrap();
    let old = runtime.open_conversation_turn(id).unwrap().turn_id;
    let step = runtime.prepare_turn_step(id, old).unwrap();
    let body = r#"{"model":"model-a","input":"late-event"}"#;
    let (_, queued) = send_turn_step_over_https(&runtime, &step, &upstream, body, None).unwrap();
    let previous = runtime.register_turn_tool_action(id, old).unwrap();
    runtime.cancel_conversation_turn(id, old).unwrap();
    step.finish();
    runtime
        .settle_turn_tool_action(id, old, previous, ToolActionOutcome::NotExecuted)
        .unwrap();
    runtime
        .acknowledge_blocked_turn_checkpoint(id, None, true)
        .unwrap();
    let current = runtime.open_conversation_turn(id).unwrap().turn_id;
    let current_action = runtime.register_turn_tool_action(id, current).unwrap();
    let before = runtime.conversation_state(id).unwrap();
    let mut tool = LocalTool::new();
    let value = append_argument(&queued).unwrap();
    let late = runtime
        .register_turn_tool_action(id, old)
        .map(|_| tool.execute(value));
    assert_eq!(late, Err(NexusError::Forbidden));
    assert_eq!(
        runtime.settle_turn_tool_action(id, old, previous, ToolActionOutcome::Succeeded),
        Err(NexusError::Forbidden)
    );
    assert_eq!(
        runtime.settle_turn_tool_action(id, current, previous, ToolActionOutcome::Unknown),
        Err(NexusError::NotFound)
    );
    assert_eq!(runtime.conversation_state(id).unwrap(), before);
    assert_eq!(
        runtime.complete_conversation_turn(id, current),
        Err(NexusError::Busy)
    );
    assert_eq!(tool.execute(12), "record-1-12");
    runtime
        .settle_turn_tool_action(id, current, current_action, ToolActionOutcome::Succeeded)
        .unwrap();
    assert_eq!(runtime.complete_conversation_turn(id, current), Ok(1));
    assert_eq!(fs::read(&tool.path).unwrap(), [12]);
    assert_single_a_request(&upstream, body);
    assert!(other.recorded().is_empty());
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>实际写入后只回报一次，重复结算不得再次执行工具或提交历史。</summary>
#[test]
fn one_local_effect_survives_duplicate_settlement_without_reexecution() {
    let (runtime, profile, _, _, leaf, _) = setup_two_model_runtime();
    let id = runtime
        .create_conversation(&profile, ConversationTargetMode::FixedLeaf(leaf))
        .unwrap();
    let turn = runtime.open_conversation_turn(id).unwrap().turn_id;
    let before = runtime.active_registrations();
    let action = runtime.register_turn_tool_action(id, turn).unwrap();
    let mut tool = LocalTool::new();
    let path = tool.path.clone();
    assert_eq!(tool.execute(37), "record-1-37");
    assert_eq!(runtime.active_registrations(), before + 1);
    assert_eq!(
        runtime.complete_conversation_turn(id, turn),
        Err(NexusError::Busy)
    );
    let report = || runtime.settle_turn_tool_action(id, turn, action, ToolActionOutcome::Succeeded);
    assert_eq!(report(), Ok(TurnState::Active { turn_id: turn }));
    assert_eq!(report(), Err(NexusError::Conflict));
    assert_eq!(runtime.active_registrations(), before);
    assert_eq!(runtime.complete_conversation_turn(id, turn), Ok(1));
    assert_eq!(report(), Err(NexusError::Forbidden));
    assert_eq!(fs::read(&path).unwrap(), [37]);
    drop(tool);
    assert!(!path.try_exists().unwrap());
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}
