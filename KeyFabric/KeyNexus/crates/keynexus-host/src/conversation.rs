use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use keynexus_types::limits::{
    MAX_ACTIVE_TURNS_PER_HOST, MAX_CONDITIONAL_TURN_TICKETS, MAX_CONVERSATIONS_PER_HOST,
    MAX_TOOL_ACTIONS_PER_TURN,
};
use keynexus_types::{
    BindingId, ConditionalTurnTicket, ConditionalTurnTicketId, ConversationId,
    ConversationTargetMode, ConversationUiState, HostRunId, MigrationContextPolicy,
    MigrationProposal, MigrationProposalId, ModelEntryId, NexusError, OperationKind, ProfileId,
    RouteGroupId, RouteMemberUseId, SettingId, SlotId, ToolActionId, ToolActionOutcome,
    TurnBindingSnapshot, TurnBlockedReason, TurnId, TurnState,
};

use crate::id_gen::random_id;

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

/// Active turn state stored inside one [`ConversationRecord`].
pub(crate) struct ActiveTurnState {
    pub(crate) binding: TurnBindingSnapshot,
    pub(crate) in_flight_steps: usize,
    pub(crate) tool_actions: BTreeMap<ToolActionId, ToolActionOutcome>,
    pub(crate) sealed_reason: Option<TurnBlockedReason>,
}

impl ActiveTurnState {
    pub(crate) fn has_in_flight_tools(&self) -> bool {
        self.tool_actions
            .values()
            .any(|outcome| !outcome.is_terminal())
    }

    pub(crate) fn has_unknown_tools(&self) -> bool {
        self.tool_actions
            .values()
            .any(|outcome| matches!(outcome, ToolActionOutcome::Unknown))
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
    pub(crate) pending_proposal: Option<MigrationProposal>,
    pub(crate) last_committed_target: Option<CommittedTargetIdentity>,
    /// Explicit host consent allowing the NEXT turn to send prior history to this exact recipient.
    pub(crate) approved_next_recipient: Option<(SettingId, ModelEntryId, BindingId, OperationKind)>,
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
            pending_proposal: self.pending_proposal.clone(),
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

pub(crate) struct ConversationManagerInner {
    pub(crate) conversations: BTreeMap<ConversationId, ConversationRecord>,
    pub(crate) conditional_tickets: BTreeMap<ConditionalTurnTicketId, ConditionalTurnTicket>,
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
            conversations: BTreeMap::new(),
            conditional_tickets: BTreeMap::new(),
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

    pub(crate) fn create_conversation(
        &self,
        reg: &keynexus_core::Registration,
        profile_id: ProfileId,
        target_mode: ConversationTargetMode,
    ) -> Result<ConversationId, NexusError> {
        let conversation_id = ConversationId::from_bytes(random_id()?);
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = reg.try_permit()?;
        if inner.conversations.len() >= MAX_CONVERSATIONS_PER_HOST {
            return Err(NexusError::CapacityExhausted);
        }
        inner.conversations.insert(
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
            TurnState::Idle => Ok(conv),
            TurnState::Active { .. } | TurnState::Draining { .. } => Err(NexusError::Busy),
            TurnState::Blocked { .. } => Err(NexusError::Forbidden),
        }
    }

    pub(crate) fn register_tool_in_locked(
        inner: &mut ConversationManagerInner,
        conversation_id: ConversationId,
        turn_id: TurnId,
    ) -> Result<ToolActionId, NexusError> {
        let conv = inner
            .conversations
            .get_mut(&conversation_id)
            .ok_or(NexusError::NotFound)?;
        if conv.turn_state != (TurnState::Active { turn_id }) {
            return Err(NexusError::Forbidden);
        }
        let active = conv.active_turn.as_mut().ok_or(NexusError::Forbidden)?;
        if active.binding.turn_id != turn_id || active.sealed_reason.is_some() {
            return Err(NexusError::Forbidden);
        }
        if active.tool_actions.len() >= MAX_TOOL_ACTIONS_PER_TURN {
            return Err(NexusError::LimitExceeded);
        }
        let action_id = ToolActionId::from_bytes(random_id()?);
        active
            .tool_actions
            .insert(action_id, ToolActionOutcome::InFlight);
        Ok(action_id)
    }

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
        let slot = active
            .tool_actions
            .get_mut(&action_id)
            .ok_or(NexusError::NotFound)?;
        if slot.is_terminal() {
            // Prevent duplicate settlement or re-execution of an already-settled tool action.
            return Err(NexusError::Conflict);
        }
        *slot = outcome;
        if outcome == ToolActionOutcome::Unknown {
            let state = conv.seal_active_turn(TurnBlockedReason::DeliveryUnknown);
            inner
                .conditional_tickets
                .retain(|_, t| t.turn_id != turn_id);
            return Ok(state);
        }
        conv.maybe_finish_drain();
        Ok(conv.turn_state)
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
        inner
            .conditional_tickets
            .retain(|_, t| t.turn_id != turn_id);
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
        inner
            .conditional_tickets
            .retain(|_, t| t.turn_id != turn_id);
        Ok(state)
    }

    pub(crate) fn complete_turn(
        &self,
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
        if active.has_unknown_tools() || active.sealed_reason.is_some() {
            let reason = active
                .sealed_reason
                .unwrap_or(TurnBlockedReason::DeliveryUnknown);
            conv.active_turn = None;
            conv.turn_state = TurnState::Blocked { reason };
            return Err(NexusError::Conflict);
        }
        let committed = CommittedTargetIdentity {
            setting_id: active.binding.setting_id,
            model_entry_id: active.binding.model_entry_id,
            slot_id: active.binding.slot_id,
            binding_id: active.binding.binding_id,
            operation: active.binding.operation,
            credential_rev: active.binding.credential_rev,
        };
        conv.active_turn = None;
        conv.turn_state = TurnState::Idle;
        conv.settled_history_rev = conv.settled_history_rev.saturating_add(1);
        conv.last_committed_target = Some(committed);
        conv.approved_next_recipient = None;
        let settled = conv.settled_history_rev;
        inner
            .conditional_tickets
            .retain(|_, t| t.turn_id != turn_id);
        Ok(settled)
    }

    /// Explicitly confirms a blocked conversation checkpoint (after cancel, key rotation,
    /// revocation, or unknown delivery) so the conversation may open fresh turns again.
    ///
    /// Resets `last_committed_target` when `start_fresh_upstream_context == true` (the default
    /// safe recovery when credentials rotated or the previous turn failed/cancelled).
    pub(crate) fn acknowledge_blocked_checkpoint(
        &self,
        reg: &keynexus_core::Registration,
        conversation_id: ConversationId,
        target_mode_override: Option<ConversationTargetMode>,
        start_fresh_upstream_context: bool,
    ) -> Result<u64, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = reg.try_permit()?;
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
            conv.target_mode = mode;
            conv.selection_rev = conv
                .selection_rev
                .checked_add(1)
                .filter(|&r| r < u64::MAX)
                .ok_or(NexusError::Unavailable)?;
        }
        if start_fresh_upstream_context {
            conv.last_committed_target = None;
        }
        conv.approved_next_recipient = None;
        conv.pending_proposal = None;
        conv.turn_state = TurnState::Idle;
        let rev = conv.selection_rev;
        inner
            .conditional_tickets
            .retain(|_, t| t.conversation_id != conversation_id);
        Ok(rev)
    }

    /// Explicitly approves sending prior conversation history to a specific next recipient
    /// (e.g. when a `FollowRouteGroup` group reorders from A to B for the next user turn).
    pub(crate) fn approve_next_turn_recipient_consent(
        &self,
        reg: &keynexus_core::Registration,
        conversation_id: ConversationId,
        setting_id: SettingId,
        model_entry_id: ModelEntryId,
        binding_id: BindingId,
        operation: OperationKind,
    ) -> Result<(), NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = reg.try_permit()?;
        let conv = inner
            .conversations
            .get_mut(&conversation_id)
            .ok_or(NexusError::NotFound)?;
        conv.approved_next_recipient = Some((setting_id, model_entry_id, binding_id, operation));
        if matches!(
            conv.turn_state,
            TurnState::Blocked {
                reason: TurnBlockedReason::MigrationPendingConfirmation
            }
        ) {
            conv.turn_state = TurnState::Idle;
        }
        Ok(())
    }

    /// Opens a single pending switch/migration proposal bound to this conversation's current
    /// `selection_rev` and `settled_history_rev` (replaces any earlier pending proposal).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn propose_switch(
        &self,
        reg: &keynexus_core::Registration,
        conversation_id: ConversationId,
        target_mode: ConversationTargetMode,
        target_route_rev: Option<u64>,
        context_policy: MigrationContextPolicy,
        explicit_data_consent: bool,
        deadline_ms: Option<u64>,
    ) -> Result<MigrationProposal, NexusError> {
        context_policy.validate()?;
        let proposal_id = MigrationProposalId::from_bytes(random_id()?);
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = reg.try_permit()?;
        let conv = inner
            .conversations
            .get_mut(&conversation_id)
            .ok_or(NexusError::NotFound)?;
        let proposal = MigrationProposal {
            proposal_id,
            conversation_id,
            expected_selection_rev: conv.selection_rev,
            settled_history_rev: conv.settled_history_rev,
            target_mode,
            target_route_rev,
            context_policy,
            explicit_data_consent,
            deadline_ms,
        };
        conv.pending_proposal = Some(proposal.clone());
        Ok(proposal)
    }

    /// Mints a short-lived, single-use conditional-send ticket bound to the active turn's
    /// exact target, versions, and member identity (`21-conversation-continuity.md` §2).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn issue_conditional_ticket(
        &self,
        reg: &keynexus_core::Registration,
        host_run_id: HostRunId,
        conversation_id: ConversationId,
        turn_id: TurnId,
        current_route_rev: Option<u64>,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<ConditionalTurnTicket, NexusError> {
        if ttl_ms == 0 {
            return Err(NexusError::InvalidArgument);
        }
        let deadline_ms = now_ms
            .checked_add(ttl_ms)
            .ok_or(NexusError::InvalidArgument)?;
        let ticket_id = ConditionalTurnTicketId::from_bytes(random_id()?);
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = reg.try_permit()?;
        // Prune expired tickets first before checking bounded capacity.
        inner
            .conditional_tickets
            .retain(|_, t| now_ms < t.deadline_ms);
        if inner.conditional_tickets.len() >= MAX_CONDITIONAL_TURN_TICKETS {
            return Err(NexusError::CapacityExhausted);
        }
        let conv = inner
            .conversations
            .get(&conversation_id)
            .ok_or(NexusError::NotFound)?;
        if conv.turn_state != (TurnState::Active { turn_id }) {
            return Err(NexusError::Forbidden);
        }
        let active = conv.active_turn.as_ref().ok_or(NexusError::Forbidden)?;
        if active.binding.turn_id != turn_id || active.sealed_reason.is_some() {
            return Err(NexusError::Forbidden);
        }
        let ticket = ConditionalTurnTicket {
            ticket_id,
            host_run_id,
            conversation_id,
            turn_id,
            profile_id: conv.profile_id.clone(),
            setting_id: active.binding.setting_id,
            model_entry_id: active.binding.model_entry_id,
            provider_model_id: active.binding.provider_model_id.clone(),
            slot_id: active.binding.slot_id,
            binding_id: active.binding.binding_id,
            destination: active.binding.destination.clone(),
            operation: active.binding.operation,
            expected_dispatch_rev: active.binding.dispatch_rev,
            expected_credential_rev: active.binding.credential_rev,
            route_group_id: active.binding.route_group_id,
            expected_route_rev: current_route_rev.or(active.binding.route_rev),
            route_member_use_id: active.binding.route_member_use_id,
            deadline_ms,
        };
        inner.conditional_tickets.insert(ticket_id, ticket.clone());
        Ok(ticket)
    }

    /// Seals all active turns and drops all pending conditional tickets on host shutdown.
    pub(crate) fn seal_all_for_shutdown(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.conditional_tickets.clear();
            for conv in inner.conversations.values_mut() {
                conv.pending_proposal = None;
                if conv.active_turn.is_some() {
                    let _ = conv.seal_active_turn(TurnBlockedReason::Cancelled);
                }
            }
        }
    }

    /// Atomically consumes a single-use conditional ticket and verifies the turn is still
    /// active and unexpired (`now_ms < deadline_ms`).
    pub(crate) fn consume_conditional_ticket(
        &self,
        ticket: &ConditionalTurnTicket,
        now_ms: u64,
    ) -> Result<ConditionalTurnTicket, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let stored = inner
            .conditional_tickets
            .remove(&ticket.ticket_id)
            .ok_or(NexusError::Forbidden)?;
        if stored != *ticket || now_ms >= stored.deadline_ms {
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
            .is_some_and(|p| p.proposal_id == proposal_id)
        {
            conv.pending_proposal = None;
            return Ok(true);
        }
        Ok(false)
    }

    /// Closes a conversation, releasing its slot in the bounded conversation table.
    pub(crate) fn close_conversation(
        &self,
        conversation_id: ConversationId,
    ) -> Result<(), NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let conv = inner
            .conversations
            .get(&conversation_id)
            .ok_or(NexusError::NotFound)?;
        if conv.active_turn.as_ref().is_some_and(|t| !t.is_settled()) {
            return Err(NexusError::Busy);
        }
        inner.conversations.remove(&conversation_id);
        inner
            .conditional_tickets
            .retain(|_, t| t.conversation_id != conversation_id);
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
    pub(crate) _step_token: TurnStepToken,
}
