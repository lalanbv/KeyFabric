use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use keynexus_core::Registration;
use keynexus_types::limits::{
    MAX_ACTIVE_TURNS_PER_HOST, MAX_CONDITIONAL_TURN_TICKETS, MAX_CONVERSATIONS_PER_HOST,
};
use keynexus_types::{
    BindingId, ConditionalTurnTicket, ConversationId, ConversationTargetMode, ConversationUiState,
    MigrationProposal, MigrationProposalId, ModelEntryId, NexusError, OperationKind, ProfileId,
    RouteGroupId, RouteMemberUseId, SettingId, SlotId, ToolActionId, ToolActionOutcome,
    TurnBindingSnapshot, TurnBlockedReason, TurnId, TurnState, UseAuthId,
};

use crate::conversation_table::OrderedSlotTable;

/// <summary>对话选择和历史均保留最大值；版本耗尽不能复用上一版或回绕。</summary>
pub(crate) fn next_conversation_rev(current: u64) -> Result<u64, NexusError> {
    current
        .checked_add(1)
        .filter(|next| *next < u64::MAX)
        .ok_or(NexusError::Unavailable)
}

/// Identity of the last target/credential that committed a completed turn in a conversation.
///
/// Used to enforce key-rotation and cross-recipient data-migration boundaries (`21` §3.5, §4).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct CommittedTargetIdentity {
    pub(crate) setting_id: SettingId,
    pub(crate) model_entry_id: ModelEntryId,
    pub(crate) slot_id: SlotId,
    pub(crate) binding_id: BindingId,
    pub(crate) operation: OperationKind,
    pub(crate) credential_rev: u64,
}

impl CommittedTargetIdentity {
    pub(crate) fn same_recipient(&self, other: &Self) -> bool {
        self.setting_id == other.setting_id
            && self.model_entry_id == other.model_entry_id
            && self.slot_id == other.slot_id
            && self.binding_id == other.binding_id
            && self.operation == other.operation
    }
}

/// <summary>一次迁移同意对应的确切接收方。仅保留版本，不保留模型正文或认证数据。</summary>
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TurnRecipient {
    pub(crate) identity: CommittedTargetIdentity,
    pub(crate) dispatch_rev: u64,
    pub(crate) use_auth_id: UseAuthId,
    pub(crate) route_group_id: Option<RouteGroupId>,
    pub(crate) route_rev: Option<u64>,
    pub(crate) member_use_id: Option<RouteMemberUseId>,
}

/// <summary>对外仍返回原提议，实际应用时还须核对宿主在提议时捕获的接收方。</summary>
pub(crate) struct PendingSwitch {
    pub(crate) proposal: MigrationProposal,
    pub(crate) recipient: TurnRecipient,
    #[cfg(test)]
    pub(crate) drop_probe: Option<PendingSwitchDropProbe>,
}

/// <summary>仅在测试中于提议字段析构后观察原对话锁；不进入正式 SDK。</summary>
#[cfg(test)]
pub(crate) struct PendingSwitchDropProbe(pub(crate) Box<dyn Fn() + Send>);

#[cfg(test)]
impl Drop for PendingSwitchDropProbe {
    fn drop(&mut self) {
        (self.0)();
    }
}

/// <summary>工具登记覆盖外部动作的整个生命周期。结算后只保留结果以拒绝重复回报。</summary>
pub(crate) struct TurnTool {
    pub(crate) id: ToolActionId,
    pub(crate) outcome: ToolActionOutcome,
    pub(crate) registration: Option<Registration>,
}

/// Active turn state stored inside one [`ConversationRecord`].
pub(crate) struct ActiveTurnState {
    pub(crate) binding: TurnBindingSnapshot,
    pub(crate) in_flight_steps: usize,
    pub(crate) tool_actions: Vec<TurnTool>,
    pub(crate) sealed_reason: Option<TurnBlockedReason>,
    /// 只供原轮的交接方读取。封闭原因和排空状态仍由对话锁保护。
    pub(crate) sealed: Arc<AtomicBool>,
}

impl ActiveTurnState {
    pub(crate) fn has_in_flight_tools(&self) -> bool {
        self.tool_actions
            .iter()
            .any(|tool| !tool.outcome.is_terminal())
    }

    pub(crate) fn has_unknown_tools(&self) -> bool {
        self.tool_actions
            .iter()
            .any(|tool| tool.outcome == ToolActionOutcome::Unknown)
    }

    pub(crate) fn is_settled(&self) -> bool {
        self.in_flight_steps == 0 && !self.has_in_flight_tools()
    }
}

/// Authoritative host state for a single conversation scope (`21-conversation-continuity.md` §3-4).
pub(crate) struct ConversationRecord {
    pub(crate) conversation_id: ConversationId,
    pub(crate) profile_id: ProfileId,
    pub(crate) selection_rev: u64,
    pub(crate) settled_history_rev: u64,
    pub(crate) target_mode: ConversationTargetMode,
    pub(crate) turn_state: TurnState,
    pub(crate) active_turn: Option<ActiveTurnState>,
    pub(crate) pending_proposal: Option<PendingSwitch>,
    pub(crate) last_committed_target: Option<CommittedTargetIdentity>,
    /// Explicit host consent allowing the NEXT turn to send prior history to this exact recipient.
    pub(crate) approved_next_recipient: Option<TurnRecipient>,
}

impl ConversationRecord {
    pub(crate) fn ui_state(&self) -> ConversationUiState {
        ConversationUiState {
            conversation_id: self.conversation_id,
            profile_id: self.profile_id.clone(),
            selection_rev: self.selection_rev,
            settled_history_rev: self.settled_history_rev,
            target_mode: self.target_mode,
            turn_state: self.turn_state,
            active_turn: self.active_turn.as_ref().map(|t| t.binding.clone()),
            pending_proposal: self
                .pending_proposal
                .as_ref()
                .map(|pending| pending.proposal.clone()),
        }
    }

    /// Seals an active turn (rejecting any further steps or tool registrations).
    /// Immediately transitions to `Blocked { reason }` if all steps and tools are already settled,
    /// otherwise transitions to `Draining { turn_id }` until remaining work settles.
    pub(crate) fn seal_active_turn(&mut self, reason: TurnBlockedReason) -> TurnState {
        if let Some(active) = self.active_turn.as_mut() {
            if active.sealed_reason.is_none() || reason == TurnBlockedReason::DeliveryUnknown {
                active.sealed_reason = Some(reason);
            }
            // 发布一次性停止信号，不在对话锁内遍历尝试、执行回调或等待传输。
            active.sealed.store(true, Ordering::Release);
            let effective_reason = if active.has_unknown_tools() {
                TurnBlockedReason::DeliveryUnknown
            } else {
                active.sealed_reason.unwrap_or(reason)
            };
            let turn_id = active.binding.turn_id;
            if active.is_settled() {
                self.active_turn = None;
                self.turn_state = TurnState::Blocked {
                    reason: effective_reason,
                };
            } else {
                self.turn_state = TurnState::Draining { turn_id };
            }
        }
        self.turn_state
    }

    /// Finalizes a draining turn into `Blocked { reason }` once `in_flight_steps == 0`
    /// and every registered tool action is terminal.
    pub(crate) fn maybe_finish_drain(&mut self) {
        if let Some(active) = self.active_turn.as_ref() {
            if let Some(reason) = active.sealed_reason {
                if active.is_settled() {
                    let final_reason = if active.has_unknown_tools() {
                        TurnBlockedReason::DeliveryUnknown
                    } else {
                        reason
                    };
                    self.active_turn = None;
                    self.turn_state = TurnState::Blocked {
                        reason: final_reason,
                    };
                }
            }
        }
    }
}

/// <summary>签发时间只由宿主保存，公开票据仍沿用原有字段。</summary>
#[derive(Debug, PartialEq)]
pub(crate) struct IssuedTicket {
    pub(crate) ticket: ConditionalTurnTicket,
    pub(crate) issued_at_ms: u64,
}

pub(crate) struct ConversationManagerInner {
    pub(crate) conversations:
        OrderedSlotTable<ConversationId, ConversationRecord, MAX_CONVERSATIONS_PER_HOST>,
    /// 固定容量票據表。容量在管理器建立時預留，短許可內只能移動已構造的票據。
    pub(crate) conditional_tickets: Vec<IssuedTicket>,
}

impl ConversationManagerInner {
    /// <summary>封闭或完成回合时一并移除票据及其签发时间，不影响其他回合。</summary>
    pub(crate) fn retire_turn_tickets(&mut self, turn_id: TurnId) {
        self.conditional_tickets
            .retain(|item| item.ticket.turn_id != turn_id);
    }
}

/// Bounded host conversation manager.
///
/// Strict lock ordering: `ConversationManager -> ProfileDirectory -> single SlotCore -> CommitPermit(s)`.
pub(crate) struct ConversationManager {
    pub(crate) inner: Mutex<ConversationManagerInner>,
}

impl ConversationManager {
    pub(crate) fn new() -> Arc<Self> {
        let inner = Mutex::new(ConversationManagerInner {
            conversations: OrderedSlotTable::new(),
            conditional_tickets: Vec::with_capacity(MAX_CONDITIONAL_TURN_TICKETS),
        });
        drop(inner.lock());
        Arc::new(Self { inner })
    }

    pub(crate) fn active_turn_count(inner: &ConversationManagerInner) -> usize {
        inner
            .conversations
            .values()
            .filter(|c| c.active_turn.is_some())
            .count()
    }

    /// <summary>调用方持有对话与配置锁，已核验目标并预留运行期内不复用的对话标识。</summary>
    pub(crate) fn insert_conversation(
        inner: &mut ConversationManagerInner,
        reg: &keynexus_core::Registration,
        conversation_id: ConversationId,
        profile_id: ProfileId,
        target_mode: ConversationTargetMode,
    ) -> Result<ConversationId, NexusError> {
        let prepared = inner.conversations.prepare_insert(
            conversation_id,
            ConversationRecord {
                conversation_id,
                profile_id,
                selection_rev: 0,
                settled_history_rev: 0,
                target_mode,
                turn_state: TurnState::Idle,
                active_turn: None,
                pending_proposal: None,
                last_committed_target: None,
                approved_next_recipient: None,
            },
        );
        prepared.commit(reg)?;
        Ok(conversation_id)
    }

    pub(crate) fn conversation_state(
        &self,
        conversation_id: ConversationId,
    ) -> Result<ConversationUiState, NexusError> {
        let inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        inner
            .conversations
            .get(&conversation_id)
            .map(ConversationRecord::ui_state)
            .ok_or(NexusError::NotFound)
    }

    pub(crate) fn check_can_open_turn(
        inner: &ConversationManagerInner,
        conversation_id: ConversationId,
    ) -> Result<&ConversationRecord, NexusError> {
        if Self::active_turn_count(inner) >= MAX_ACTIVE_TURNS_PER_HOST {
            return Err(NexusError::Busy);
        }
        let conv = inner
            .conversations
            .get(&conversation_id)
            .ok_or(NexusError::NotFound)?;
        if conv.pending_proposal.is_some() {
            return Err(NexusError::Busy);
        }
        match conv.turn_state {
            TurnState::Idle => {
                // 同一对话最多一轮活动。开轮前确认历史仍有版本可提交，不等到工具执行后才拒绝。
                next_conversation_rev(conv.settled_history_rev)?;
                Ok(conv)
            }
            TurnState::Active { .. } | TurnState::Draining { .. } => Err(NexusError::Busy),
            TurnState::Blocked { .. } => Err(NexusError::Forbidden),
        }
    }

    /// <summary>仅接受原回合已登记的工具结果，失败或重复回报均不释放其他登记。</summary>
    pub(crate) fn settle_tool_action(
        &self,
        conversation_id: ConversationId,
        turn_id: TurnId,
        action_id: ToolActionId,
        outcome: ToolActionOutcome,
    ) -> Result<TurnState, NexusError> {
        if !outcome.is_terminal() {
            return Err(NexusError::InvalidArgument);
        }
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let conv = inner
            .conversations
            .get_mut(&conversation_id)
            .ok_or(NexusError::NotFound)?;
        let active = conv.active_turn.as_mut().ok_or(NexusError::Forbidden)?;
        if active.binding.turn_id != turn_id {
            return Err(NexusError::Forbidden);
        }
        let tool = active
            .tool_actions
            .iter_mut()
            .find(|tool| tool.id == action_id)
            .ok_or(NexusError::NotFound)?;
        if tool.outcome.is_terminal() {
            // Prevent duplicate settlement or re-execution of an already-settled tool action.
            return Err(NexusError::Conflict);
        }
        // 先提交真实结算结果和排空状态，再在对话锁外唤醒关停等待者。
        tool.outcome = outcome;
        let registration = tool.registration.take();
        let state = if outcome == ToolActionOutcome::Unknown {
            let state = conv.seal_active_turn(TurnBlockedReason::DeliveryUnknown);
            inner.retire_turn_tickets(turn_id);
            state
        } else {
            conv.maybe_finish_drain();
            conv.turn_state
        };
        drop(inner);
        drop(registration);
        Ok(state)
    }

    pub(crate) fn cancel_turn(
        &self,
        conversation_id: ConversationId,
        turn_id: TurnId,
    ) -> Result<TurnState, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let conv = inner
            .conversations
            .get_mut(&conversation_id)
            .ok_or(NexusError::NotFound)?;
        let active_matches = conv
            .active_turn
            .as_ref()
            .is_some_and(|a| a.binding.turn_id == turn_id);
        if !active_matches {
            return Err(NexusError::Forbidden);
        }
        let state = conv.seal_active_turn(TurnBlockedReason::Cancelled);
        inner.retire_turn_tickets(turn_id);
        Ok(state)
    }

    pub(crate) fn mark_delivery_unknown(
        &self,
        conversation_id: ConversationId,
        turn_id: TurnId,
    ) -> Result<TurnState, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let conv = inner
            .conversations
            .get_mut(&conversation_id)
            .ok_or(NexusError::NotFound)?;
        let active_matches = conv
            .active_turn
            .as_ref()
            .is_some_and(|a| a.binding.turn_id == turn_id);
        if !active_matches {
            return Err(NexusError::Forbidden);
        }
        let state = conv.seal_active_turn(TurnBlockedReason::DeliveryUnknown);
        inner.retire_turn_tickets(turn_id);
        Ok(state)
    }

    /// <summary>回合成功完成是一次历史提交。持对话锁核对原轮后，再与宿主停止争取提交许可。</summary>
    pub(crate) fn complete_turn(
        &self,
        registration: &Registration,
        conversation_id: ConversationId,
        turn_id: TurnId,
    ) -> Result<u64, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let conv = inner
            .conversations
            .get_mut(&conversation_id)
            .ok_or(NexusError::NotFound)?;
        if conv.turn_state != (TurnState::Active { turn_id }) {
            return Err(NexusError::Forbidden);
        }
        let active = conv.active_turn.as_ref().ok_or(NexusError::Forbidden)?;
        if active.binding.turn_id != turn_id {
            return Err(NexusError::Forbidden);
        }
        if !active.is_settled() {
            return Err(NexusError::Busy);
        }
        let blocked = active.sealed_reason.or_else(|| {
            active
                .has_unknown_tools()
                .then_some(TurnBlockedReason::DeliveryUnknown)
        });
        let committed = CommittedTargetIdentity {
            setting_id: active.binding.setting_id,
            model_entry_id: active.binding.model_entry_id,
            slot_id: active.binding.slot_id,
            binding_id: active.binding.binding_id,
            operation: active.binding.operation,
            credential_rev: active.binding.credential_rev,
        };
        let permit = registration.try_permit()?;
        let next_history_rev = next_conversation_rev(conv.settled_history_rev)?;
        let retired_turn = conv.active_turn.take();
        let result = if let Some(reason) = blocked {
            conv.turn_state = TurnState::Blocked { reason };
            Err(NexusError::Conflict)
        } else {
            conv.turn_state = TurnState::Idle;
            conv.settled_history_rev = next_history_rev;
            conv.last_committed_target = Some(committed);
            conv.approved_next_recipient = None;
            Ok(conv.settled_history_rev)
        };
        drop(permit);
        inner.retire_turn_tickets(turn_id);
        drop(inner);
        drop(retired_turn);
        result
    }

    /// Explicitly confirms a blocked conversation checkpoint (after cancel, key rotation,
    /// revocation, or unknown delivery) so the conversation may open fresh turns again.
    ///
    /// Resets `last_committed_target` when `start_fresh_upstream_context == true` (the default
    /// safe recovery when credentials rotated or the previous turn failed/cancelled).
    /// <summary>调用者持有对话锁；有改选时还须持有已核验的配置锁。</summary>
    pub(crate) fn acknowledge_blocked_checkpoint(
        inner: &mut ConversationManagerInner,
        reg: &keynexus_core::Registration,
        conversation_id: ConversationId,
        target_mode_override: Option<ConversationTargetMode>,
        start_fresh_upstream_context: bool,
    ) -> Result<u64, NexusError> {
        let permit = reg.try_permit()?;
        let conv = inner
            .conversations
            .get_mut(&conversation_id)
            .ok_or(NexusError::NotFound)?;
        if !matches!(conv.turn_state, TurnState::Blocked { .. }) {
            return Err(NexusError::Conflict);
        }
        if conv.active_turn.is_some() {
            return Err(NexusError::Busy);
        }
        if let Some(mode) = target_mode_override {
            // 先完成所有可能失败的版本检查，禁止在旧版本下发布新目标。
            let next_selection_rev = next_conversation_rev(conv.selection_rev)?;
            conv.target_mode = mode;
            conv.selection_rev = next_selection_rev;
        }
        if start_fresh_upstream_context {
            conv.last_committed_target = None;
        }
        conv.approved_next_recipient = None;
        let retired = conv.pending_proposal.take();
        conv.turn_state = TurnState::Idle;
        let rev = conv.selection_rev;
        drop(permit);
        drop(retired);
        inner
            .conditional_tickets
            .retain(|item| item.ticket.conversation_id != conversation_id);
        Ok(rev)
    }

    /// Explicitly approves sending prior conversation history to a specific next recipient
    /// (e.g. when a `FollowRouteGroup` group reorders from A to B for the next user turn).
    /// <summary>在对话、配置与槽锁内保存核验后的接收方。仅解除迁移确认阻断。</summary>
    pub(crate) fn approve_next_turn_recipient_consent(
        conv: &mut ConversationRecord,
        recipient: TurnRecipient,
    ) {
        conv.approved_next_recipient = Some(recipient);
        conv.turn_state = TurnState::Idle;
    }

    /// Opens a single pending switch/migration proposal bound to this conversation's current
    /// `selection_rev` and `settled_history_rev` (replaces any earlier pending proposal).
    /// <summary>只交换已备好的提议。旧提议和类别文本在短许可外释放。</summary>
    pub(crate) fn propose_switch(
        conv: &mut ConversationRecord,
        proposal: MigrationProposal,
        recipient: TurnRecipient,
    ) -> Option<PendingSwitch> {
        conv.approved_next_recipient = None;
        conv.pending_proposal.replace(PendingSwitch {
            proposal,
            recipient,
            #[cfg(test)]
            drop_probe: None,
        })
    }

    /// <summary>在已持有对话锁和回合提交守卫时登记短期单次票据。</summary>
    /// <remarks>调用方必须先完成目标、使用权和凭证的实时核验。容量检查放在这些核验之后，因此容量耗尽不会掩盖回合已经失权或换钥的结果。</remarks>
    pub(crate) fn issue_conditional_ticket_locked(
        inner: &mut ConversationManagerInner,
        ticket: ConditionalTurnTicket,
        issued_at_ms: u64,
    ) -> Result<(), NexusError> {
        // 調用方在持有同一對話鎖期間已清理過期票據，這裡不在槽內短許可中重複掃描或釋放票據。
        let conv = inner
            .conversations
            .get(&ticket.conversation_id)
            .ok_or(NexusError::NotFound)?;
        if conv.turn_state
            != (TurnState::Active {
                turn_id: ticket.turn_id,
            })
        {
            return Err(NexusError::Forbidden);
        }
        let active = conv.active_turn.as_ref().ok_or(NexusError::Forbidden)?;
        if active.binding.host_run_id != ticket.host_run_id
            || active.binding.conversation_id != ticket.conversation_id
            || active.binding.turn_id != ticket.turn_id
            || active.sealed_reason.is_some()
        {
            return Err(NexusError::Forbidden);
        }
        if active.binding.profile_id != ticket.profile_id
            || active.binding.setting_id != ticket.setting_id
            || active.binding.model_entry_id != ticket.model_entry_id
            || active.binding.provider_model_id != ticket.provider_model_id
            || active.binding.slot_id != ticket.slot_id
            || active.binding.binding_id != ticket.binding_id
            || active.binding.destination != ticket.destination
            || active.binding.operation != ticket.operation
            || active.binding.dispatch_rev != ticket.expected_dispatch_rev
            || active.binding.credential_rev != ticket.expected_credential_rev
            || active.binding.route_group_id != ticket.route_group_id
            || active.binding.route_member_use_id != ticket.route_member_use_id
        {
            return Err(NexusError::Conflict);
        }
        if inner.conditional_tickets.len() >= MAX_CONDITIONAL_TURN_TICKETS {
            return Err(NexusError::CapacityExhausted);
        }
        inner.conditional_tickets.push(IssuedTicket {
            ticket,
            issued_at_ms,
        });
        Ok(())
    }

    /// Seals all active turns and drops all pending conditional tickets on host shutdown.
    pub(crate) fn seal_all_for_shutdown(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.conditional_tickets.clear();
            inner.conversations.for_each_value_mut(|conv| {
                conv.pending_proposal = None;
                if conv.active_turn.is_some() {
                    let _ = conv.seal_active_turn(TurnBlockedReason::Cancelled);
                }
            });
        }
    }

    /// Atomically consumes a single-use conditional ticket and verifies the turn is still
    /// active and unexpired (`issued_at_ms <= now_ms < deadline_ms`).
    pub(crate) fn consume_conditional_ticket(
        &self,
        ticket: &ConditionalTurnTicket,
        now_ms: u64,
    ) -> Result<ConditionalTurnTicket, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let index = inner
            .conditional_tickets
            .iter()
            .position(|item| item.ticket.ticket_id == ticket.ticket_id)
            .ok_or(NexusError::Forbidden)?;
        let issued = inner.conditional_tickets.swap_remove(index);
        let stored = issued.ticket;
        if stored != *ticket || !(issued.issued_at_ms..stored.deadline_ms).contains(&now_ms) {
            return Err(NexusError::Forbidden);
        }
        let conv = inner
            .conversations
            .get(&stored.conversation_id)
            .ok_or(NexusError::Forbidden)?;
        if conv.turn_state
            != (TurnState::Active {
                turn_id: stored.turn_id,
            })
        {
            return Err(NexusError::Forbidden);
        }
        let active = conv.active_turn.as_ref().ok_or(NexusError::Forbidden)?;
        if active.binding.turn_id != stored.turn_id
            || active.sealed_reason.is_some()
            || active.binding.setting_id != stored.setting_id
            || active.binding.model_entry_id != stored.model_entry_id
            || active.binding.slot_id != stored.slot_id
            || active.binding.binding_id != stored.binding_id
            || active.binding.operation != stored.operation
            || active.binding.credential_rev != stored.expected_credential_rev
            || active.binding.route_member_use_id != stored.route_member_use_id
        {
            return Err(NexusError::Forbidden);
        }
        Ok(stored)
    }

    /// Cancels a pending migration proposal without affecting the currently authorized target.
    pub(crate) fn cancel_switch(
        &self,
        conversation_id: ConversationId,
        proposal_id: MigrationProposalId,
    ) -> Result<bool, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let conv = inner
            .conversations
            .get_mut(&conversation_id)
            .ok_or(NexusError::NotFound)?;
        if conv
            .pending_proposal
            .as_ref()
            .is_some_and(|p| p.proposal.proposal_id == proposal_id)
        {
            conv.pending_proposal = None;
            return Ok(true);
        }
        Ok(false)
    }

    /// Closes a conversation, releasing its slot in the bounded conversation table.
    /// <summary>只回收空闲或已排空阻断的对话；待决提议与票据清理完成前不对外归还容量。</summary>
    pub(crate) fn close_conversation(
        &self,
        conversation_id: ConversationId,
    ) -> Result<(), NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let conv = inner
            .conversations
            .get(&conversation_id)
            .ok_or(NexusError::NotFound)?;
        // 两个步骤之间也可能没有在途工作。显式完成或封闭并排空后，宿主才会移除回合记录。
        if conv.active_turn.is_some()
            || !matches!(conv.turn_state, TurnState::Idle | TurnState::Blocked { .. })
        {
            return Err(NexusError::Busy);
        }
        drop(inner.conversations.remove(&conversation_id));
        inner
            .conditional_tickets
            .retain(|item| item.ticket.conversation_id != conversation_id);
        Ok(())
    }

    /// Returns `(active_conversations, active_turns)` for non-secret resource watermarks.
    pub(crate) fn counts(&self) -> (usize, usize) {
        self.inner
            .lock()
            .map(|inner| {
                let conversations = inner.conversations.len();
                let active_turns = inner
                    .conversations
                    .values()
                    .filter(|c| c.active_turn.is_some())
                    .count();
                (conversations, active_turns)
            })
            .unwrap_or((0, 0))
    }
}

/// RAII token tracking one prepared in-flight step inside an active conversation turn.
pub(crate) struct TurnStepToken {
    manager: Arc<ConversationManager>,
    conversation_id: ConversationId,
    turn_id: TurnId,
}

impl TurnStepToken {
    pub(crate) fn new(
        manager: Arc<ConversationManager>,
        conversation_id: ConversationId,
        turn_id: TurnId,
    ) -> Self {
        Self {
            manager,
            conversation_id,
            turn_id,
        }
    }
}

impl Drop for TurnStepToken {
    fn drop(&mut self) {
        if let Ok(mut inner) = self.manager.inner.lock() {
            if let Some(conv) = inner.conversations.get_mut(&self.conversation_id) {
                if let Some(active) = conv.active_turn.as_mut() {
                    if active.binding.turn_id == self.turn_id {
                        active.in_flight_steps = active.in_flight_steps.saturating_sub(1);
                    }
                }
                conv.maybe_finish_drain();
            }
        }
    }
}

/// Authoritative turn-step pin attached to a [`crate::PreparedAttempt`] created by
/// [`crate::LocalNexusRuntime::prepare_turn_step`].
pub(crate) struct TurnStepPin {
    pub(crate) conversation_id: ConversationId,
    pub(crate) turn_id: TurnId,
    pub(crate) pinned_credential_rev: u64,
    pub(crate) route_group_id: Option<RouteGroupId>,
    pub(crate) prepared_route_rev: Option<u64>,
    pub(crate) route_member_use_id: Option<RouteMemberUseId>,
    pub(crate) sealed: Arc<AtomicBool>,
    pub(crate) _step_token: TurnStepToken,
}

#[cfg(test)]
mod tests {
    use super::*;
    use keynexus_core::RuntimeGate;
    use keynexus_types::{ConversationLeaf, ModelEntryId, RuntimeLifecycleState, SettingId};
    use std::collections::BTreeMap;
    use std::hint::black_box;
    use std::mem::size_of;
    use std::time::Instant;

    fn test_mode() -> ConversationTargetMode {
        ConversationTargetMode::FixedLeaf(ConversationLeaf {
            setting_id: SettingId::from_bytes([0x11; 16]),
            model_entry_id: ModelEntryId::from_bytes([0x22; 16]),
            operation: OperationKind::OpenAiResponses,
        })
    }

    fn test_record(
        conversation_id: ConversationId,
        profile_id: &ProfileId,
        target_mode: ConversationTargetMode,
    ) -> ConversationRecord {
        ConversationRecord {
            conversation_id,
            profile_id: profile_id.clone(),
            selection_rev: 0,
            settled_history_rev: 0,
            target_mode,
            turn_state: TurnState::Idle,
            active_turn: None,
            pending_proposal: None,
            last_committed_target: None,
            approved_next_recipient: None,
        }
    }

    /// <summary>倒序发布两个已准备标识，核对回收槽不会让旧标识命中新记录。</summary>
    #[test]
    fn conversation_table_publishes_in_order_and_isolates_recycled_slots() {
        let gate = RuntimeGate::new(8);
        let registration = gate.register().unwrap();
        let manager = ConversationManager::new();
        let profile = ProfileId::new("work").unwrap();
        let mode = test_mode();
        let low = ConversationId::from_bytes([1; 16]);
        let high = ConversationId::from_bytes([2; 16]);
        let replacement = ConversationId::from_bytes([0; 16]);
        let mut inner = manager.inner.lock().unwrap();

        inner
            .conversations
            .prepare_insert(high, test_record(high, &profile, mode))
            .commit(&registration)
            .unwrap();
        inner
            .conversations
            .prepare_insert(low, test_record(low, &profile, mode))
            .commit(&registration)
            .unwrap();
        assert!(inner.conversations.get(&low).is_some());
        assert!(inner.conversations.get(&high).is_some());
        assert_eq!(inner.conversations.len(), 2);

        let removed = inner.conversations.remove(&high).unwrap();
        assert_eq!(removed.conversation_id, high);
        assert!(inner.conversations.get(&high).is_none());
        inner
            .conversations
            .prepare_insert(replacement, test_record(replacement, &profile, mode))
            .commit(&registration)
            .unwrap();
        assert!(inner.conversations.get(&high).is_none());
        assert!(inner.conversations.get(&low).is_some());
        assert!(inner.conversations.get(&replacement).is_some());
        assert_eq!(inner.conversations.len(), 2);
        assert!(
            inner
                .conversations
                .values()
                .map(|record| record.conversation_id)
                .eq([replacement, low])
        );
        let mut expected = [replacement, low].into_iter();
        inner.conversations.for_each_value_mut(|record| {
            assert_eq!(Some(record.conversation_id), expected.next());
        });
        assert_eq!(expected.next(), None);
        drop(inner);
        registration.finish();
    }

    /// <summary>覆盖首次、满额、拒绝、回收后再建及满表不能遮蔽停止错误。</summary>
    #[test]
    fn conversation_table_capacity_and_recycle_preserve_error_priority() {
        let gate = RuntimeGate::new(MAX_CONVERSATIONS_PER_HOST + 4);
        let registration = gate.register().unwrap();
        let manager = ConversationManager::new();
        let profile = ProfileId::new("work").unwrap();
        let mode = test_mode();
        let mut inner = manager.inner.lock().unwrap();

        for index in (0..MAX_CONVERSATIONS_PER_HOST).rev() {
            let id = ConversationId::from_bytes([u8::try_from(index).unwrap(); 16]);
            ConversationManager::insert_conversation(
                &mut inner,
                &registration,
                id,
                profile.clone(),
                mode,
            )
            .unwrap();
        }
        assert_eq!(inner.conversations.len(), MAX_CONVERSATIONS_PER_HOST);
        for index in 0..MAX_CONVERSATIONS_PER_HOST {
            let id = ConversationId::from_bytes([u8::try_from(index).unwrap(); 16]);
            assert!(inner.conversations.get(&id).is_some());
        }

        let extra = ConversationId::from_bytes([0xEE; 16]);
        assert_eq!(
            ConversationManager::insert_conversation(
                &mut inner,
                &registration,
                extra,
                profile.clone(),
                mode,
            ),
            Err(NexusError::CapacityExhausted)
        );
        assert_eq!(inner.conversations.len(), MAX_CONVERSATIONS_PER_HOST);
        assert!(inner.conversations.get(&extra).is_none());

        let closed = ConversationId::from_bytes([0x2A; 16]);
        let removed = inner.conversations.remove(&closed).unwrap();
        assert_eq!(removed.conversation_id, closed);
        let replacement = ConversationId::from_bytes([0xEF; 16]);
        ConversationManager::insert_conversation(
            &mut inner,
            &registration,
            replacement,
            profile.clone(),
            mode,
        )
        .unwrap();
        assert!(inner.conversations.get(&closed).is_none());
        assert!(inner.conversations.get(&replacement).is_some());
        assert_eq!(inner.conversations.len(), MAX_CONVERSATIONS_PER_HOST);

        gate.request_stop();
        let rejected = ConversationId::from_bytes([0xF0; 16]);
        assert_eq!(
            ConversationManager::insert_conversation(
                &mut inner,
                &registration,
                rejected,
                profile,
                mode,
            ),
            Err(NexusError::RuntimeStopping)
        );
        assert_eq!(inner.conversations.len(), MAX_CONVERSATIONS_PER_HOST);
        assert!(inner.conversations.get(&rejected).is_none());
        drop(inner);
        registration.finish();
    }

    /// <summary>受控核对三种停止决定次序：登记后停止保留，许可后停止可发布，停止先于许可则拒绝。</summary>
    #[test]
    fn conversation_registration_orders_stop_and_permit_decisions() {
        let profile = ProfileId::new("work").unwrap();
        let mode = test_mode();

        let gate = RuntimeGate::new(4);
        let registration = gate.register().unwrap();
        let manager = ConversationManager::new();
        let id = ConversationId::from_bytes([0x31; 16]);
        {
            let mut inner = manager.inner.lock().unwrap();
            ConversationManager::insert_conversation(
                &mut inner,
                &registration,
                id,
                profile.clone(),
                mode,
            )
            .unwrap();
        }
        gate.request_stop();
        assert!(manager.conversation_state(id).is_ok());
        manager.close_conversation(id).unwrap();
        registration.finish();
        assert_eq!(gate.lifecycle_state(), RuntimeLifecycleState::Stopped);

        let gate = RuntimeGate::new(4);
        let registration = gate.register().unwrap();
        let manager = ConversationManager::new();
        let id = ConversationId::from_bytes([0x32; 16]);
        let mut inner = manager.inner.lock().unwrap();
        let mut prepared = inner
            .conversations
            .prepare_insert(id, test_record(id, &profile, mode));
        let permit = registration.try_permit().unwrap();
        gate.request_stop();
        assert_eq!(gate.active_permits(), 1);
        assert_eq!(gate.lifecycle_state(), RuntimeLifecycleState::Draining);
        prepared.publish(&permit).unwrap();
        drop(permit);
        drop(prepared);
        assert!(inner.conversations.get(&id).is_some());
        drop(inner);
        registration.finish();
        assert_eq!(gate.lifecycle_state(), RuntimeLifecycleState::Stopped);

        let gate = RuntimeGate::new(4);
        let registration = gate.register().unwrap();
        let manager = ConversationManager::new();
        let id = ConversationId::from_bytes([0x33; 16]);
        gate.request_stop();
        let mut inner = manager.inner.lock().unwrap();
        assert_eq!(
            ConversationManager::insert_conversation(&mut inner, &registration, id, profile, mode,),
            Err(NexusError::RuntimeStopping)
        );
        assert_eq!(inner.conversations.len(), 0);
        drop(inner);
        registration.finish();
    }

    /// <summary>以正式记录比较空表、逆序登记、密集查询与反复回收；时间仅用于本地选型。</summary>
    fn measure_layout<Table>(
        label: &str,
        mut table: Table,
        empty_bytes: usize,
        mut insert: impl FnMut(&mut Table, ConversationRecord),
        get: impl Fn(&Table, ConversationId) -> bool,
        remove: impl Fn(&mut Table, ConversationId) -> ConversationRecord,
    ) {
        let profile = ProfileId::new("work").unwrap();
        let key = |value| ConversationId::from_bytes([value; 16]);
        let size = u8::try_from(MAX_CONVERSATIONS_PER_HOST).unwrap();
        let records: Vec<_> = (0..size)
            .rev()
            .map(|index| test_record(key(index), &profile, test_mode()))
            .collect();

        let started = Instant::now();
        for record in records {
            insert(&mut table, black_box(record));
        }
        let reverse_insert = started.elapsed();
        let started = Instant::now();
        for index in 0..1_048_576 {
            assert!(get(
                black_box(&table),
                black_box(key((index % usize::from(size)) as u8))
            ));
        }
        let lookup = started.elapsed();
        let started = Instant::now();
        let mut current = key(size / 2);
        for _ in 0..65_536 {
            let mut record = remove(black_box(&mut table), current);
            current = if current == key(size / 2) {
                key(size)
            } else {
                key(size / 2)
            };
            record.conversation_id = current;
            insert(black_box(&mut table), black_box(record));
        }
        let recycle = started.elapsed();
        assert!(get(&table, current));
        eprintln!(
            "{label}: empty={empty_bytes} B, reverse={reverse_insert:?}, lookup={lookup:?}, recycle={recycle:?}"
        );
    }

    /// <summary>运行优化版量测；不把单台机器的耗时当成跨平台门槛。</summary>
    #[test]
    #[ignore = "本地选型量测，不设耗时断言"]
    fn compare_conversation_table_layouts() {
        const CAPACITY: usize = MAX_CONVERSATIONS_PER_HOST;
        type Slots = OrderedSlotTable<ConversationId, ConversationRecord, CAPACITY>;
        type Baseline = BTreeMap<ConversationId, ConversationRecord>;
        let gate = RuntimeGate::new(1);
        let registration = gate.register().unwrap();
        eprintln!(
            "record={} B, capacity={CAPACITY}",
            size_of::<ConversationRecord>()
        );
        measure_layout(
            "baseline BTreeMap",
            Baseline::new(),
            size_of::<Baseline>(),
            |table, record| {
                let _permit = registration.try_permit().unwrap();
                assert!(table.len() < CAPACITY);
                table.insert(record.conversation_id, record);
            },
            |table, id| table.get(&id).is_some(),
            |table, id| table.remove(&id).unwrap(),
        );
        measure_layout(
            "slots",
            Slots::new(),
            size_of::<Slots>() + CAPACITY * size_of::<Option<ConversationRecord>>(),
            |table, record| {
                table
                    .prepare_insert(record.conversation_id, record)
                    .commit(&registration)
                    .unwrap()
            },
            |table, id| table.get(&id).is_some(),
            |table, id| table.remove(&id).unwrap(),
        );
        measure_layout(
            "reserved Vec",
            Vec::<ConversationRecord>::with_capacity(CAPACITY),
            size_of::<Vec<ConversationRecord>>() + CAPACITY * size_of::<ConversationRecord>(),
            |table, record| {
                let position = table
                    .binary_search_by_key(&record.conversation_id, |row| row.conversation_id)
                    .unwrap_err();
                let _permit = registration.try_permit().unwrap();
                table.insert(position, record);
            },
            |table, id| {
                table
                    .binary_search_by_key(&id, |row| row.conversation_id)
                    .is_ok()
            },
            |table, id| {
                let position = table
                    .binary_search_by_key(&id, |row| row.conversation_id)
                    .unwrap();
                table.remove(position)
            },
        );
        measure_layout(
            "reserved Vec of Boxes",
            Vec::<Box<ConversationRecord>>::with_capacity(CAPACITY),
            size_of::<Vec<Box<ConversationRecord>>>()
                + CAPACITY * size_of::<Box<ConversationRecord>>(),
            |table, record| {
                let position = table
                    .binary_search_by_key(&record.conversation_id, |row| row.conversation_id)
                    .unwrap_err();
                let candidate = Box::new(record);
                let _permit = registration.try_permit().unwrap();
                table.insert(position, candidate);
            },
            |table, id| {
                table
                    .binary_search_by_key(&id, |row| row.conversation_id)
                    .is_ok()
            },
            |table, id| {
                let position = table
                    .binary_search_by_key(&id, |row| row.conversation_id)
                    .unwrap();
                *table.remove(position)
            },
        );
        registration.finish();
    }
}
