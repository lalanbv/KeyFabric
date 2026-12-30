//! KF-16 已准入尝试的取消传播与传输交接。

use keynexus_host::{
    HostPluginAdapter, PluginAdmissionOutcome, PluginAdmissionRequest, PluginCancellationToken,
    VerifiedConnection,
};
use keynexus_types::EgressNetworkPolicy;
use keynexus_types::limits::MAX_API_KEY_LEN;
use keynexus_types::{
    ConversationTargetMode, IntegrationLevel, NexusError, ShutdownDeadline, TurnBlockedReason,
    TurnState,
};

use super::{FakeUpstream, Interruption, PauseAt, check_interrupted_turn, setup_two_model_runtime};

/// <summary>在插件实际交接前触发宿主操作，核对回调持有的只读取消令牌。</summary>
struct HandoffPlugin<'a> {
    interrupt: &'a (dyn Fn() + Sync),
}

impl HostPluginAdapter for HandoffPlugin<'_> {
    /// <summary>模拟持有请求边界的测试宿主。</summary>
    fn integration_level(&self) -> IntegrationLevel {
        IntegrationLevel::NexusHost
    }

    /// <summary>测试只验证插件回调，实际传输由回环用例独立核对。</summary>
    fn proves_verified_request_boundary(&self) -> bool {
        true
    }

    /// <summary>仅在取得当前尝试的认证后执行变更，随后再次读取同一个令牌。</summary>
    fn send_with_admitted_auth(
        &self,
        request: &PluginAdmissionRequest,
        auth_bytes: &[u8],
        cancel: &PluginCancellationToken<'_>,
    ) -> Result<PluginAdmissionOutcome, NexusError> {
        assert_eq!(request.credential_rev, 1);
        assert!(!auth_bytes.is_empty());
        assert!(!cancel.is_cancelled());
        (self.interrupt)();
        assert!(cancel.is_cancelled(), "回合封闭后插件仍准备交接");
        Ok(PluginAdmissionOutcome::Cancelled)
    }
}

/// <summary>插件已获得认证时，宿主取消必须对该插件和同轮其他尝试可见。</summary>
#[test]
fn plugin_observes_turn_cancellation_before_handoff() {
    let (runtime, profile, _, _, leaf, _) = setup_two_model_runtime();
    let mode = ConversationTargetMode::FixedLeaf(leaf);
    let id = runtime.create_conversation(&profile, mode).unwrap();
    let turn_id = runtime.open_conversation_turn(id).unwrap().turn_id;
    let first = runtime.prepare_turn_step(id, turn_id).unwrap();
    let sibling = runtime.prepare_turn_step(id, turn_id).unwrap();
    let verified = VerifiedConnection::verify_with_egress_policy(
        &first,
        &crate::egress::synthetic_direct(
            first.destination(),
            first.destination().tls_server_name(),
        ),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();
    let draining = TurnState::Draining { turn_id };
    let plugin = HandoffPlugin {
        interrupt: &|| {
            assert_eq!(runtime.cancel_conversation_turn(id, turn_id), Ok(draining));
        },
    };
    let (_, outcome) = runtime
        .execute_plugin_dispatch::<MAX_API_KEY_LEN>(&plugin, &first, &verified)
        .unwrap();
    assert_eq!(outcome, PluginAdmissionOutcome::Cancelled);
    assert!(first.is_cancelled());
    assert!(sibling.is_cancelled());
    first.finish();
    assert_eq!(runtime.conversation_state(id).unwrap().turn_state, draining);
    sibling.finish();
    assert_eq!(
        runtime.conversation_state(id).unwrap().turn_state,
        TurnState::Blocked {
            reason: TurnBlockedReason::Cancelled,
        }
    );
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>准入后仅改变偏好不会封闭原轮。实际交接、工具和续派仍留在 A。</summary>
#[test]
fn preference_reorder_after_admission_keeps_the_original_handoff() {
    super::check_tool_roundtrip(super::ReorderAt::Admitted);
}

/// <summary>已准入且尚未写入时取消，接收端验证正常关闭且没有读到任何应用字节。</summary>
#[test]
fn turn_cancellation_after_admission_stops_https_before_write() {
    check_interrupted_turn(Interruption::Cancel, PauseAt::Admitted);
}

/// <summary>换钥后工具登记先发现版本冲突，已准入的旧步骤在写入前停止。</summary>
#[test]
fn rotation_detected_after_admission_stops_https_before_write() {
    check_interrupted_turn(Interruption::RotateKey, PauseAt::Admitted);
}

/// <summary>撤销成员后工具登记先发现失权，已准入的旧步骤在写入前停止。</summary>
#[test]
fn member_removal_detected_after_admission_stops_https_before_write() {
    check_interrupted_turn(Interruption::RemoveMember, PauseAt::Admitted);
}

/// <summary>单次取消不封闭同轮其他步骤。封闭整轮也不影响同一槽上的其他对话或恢复后的新轮。</summary>
#[test]
fn cancellation_is_scoped_to_attempt_turn_and_conversation() {
    let (runtime, profile, _, _, leaf, _) = setup_two_model_runtime();
    let mode = ConversationTargetMode::FixedLeaf(leaf);
    let up = FakeUpstream::new(
        "https://up-a.example.test/v1",
        b"synthetic-key-a-v1",
        "model-a",
    );
    let id = runtime.create_conversation(&profile, mode).unwrap();
    let other = runtime.create_conversation(&profile, mode).unwrap();
    let turn_id = runtime.open_conversation_turn(id).unwrap().turn_id;
    let other_turn = runtime.open_conversation_turn(other).unwrap().turn_id;
    let first = runtime.prepare_turn_step(id, turn_id).unwrap();
    let sibling = runtime.prepare_turn_step(id, turn_id).unwrap();
    let independent = runtime.prepare_turn_step(other, other_turn).unwrap();
    first.cancel();
    assert!(first.is_cancelled());
    assert!(!sibling.is_cancelled());
    assert_eq!(
        up.execute_turn_step(&runtime, &first),
        Err(NexusError::Forbidden)
    );
    first.finish();
    assert_eq!(up.execute_turn_step(&runtime, &sibling), Ok(1));
    assert_eq!(
        runtime.cancel_conversation_turn(id, turn_id),
        Ok(TurnState::Draining { turn_id })
    );
    assert!(sibling.is_cancelled());
    assert!(!independent.is_cancelled());
    assert_eq!(up.execute_turn_step(&runtime, &independent), Ok(1));
    independent.finish();
    assert_eq!(runtime.complete_conversation_turn(other, other_turn), Ok(1));
    sibling.finish();

    // 旧回调不能取消恢复后的新轮，即便设置、操作和凭证版本完全一致。
    runtime
        .acknowledge_blocked_turn_checkpoint(id, None, true)
        .unwrap();
    let fresh_turn = runtime.open_conversation_turn(id).unwrap().turn_id;
    assert_ne!(fresh_turn, turn_id);
    let fresh = runtime.prepare_turn_step(id, fresh_turn).unwrap();
    assert_eq!(
        runtime.cancel_conversation_turn(id, turn_id),
        Err(NexusError::Forbidden)
    );
    assert!(!fresh.is_cancelled());
    assert_eq!(up.execute_turn_step(&runtime, &fresh), Ok(1));
    fresh.finish();
    assert_eq!(runtime.complete_conversation_turn(id, fresh_turn), Ok(1));
    assert_eq!(up.count(), 3);
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}
