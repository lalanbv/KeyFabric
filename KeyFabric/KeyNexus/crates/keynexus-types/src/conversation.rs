use crate::{
    BindingId, CanonicalDestination, ConditionalTurnTicketId, ConversationId, HostRunId,
    MigrationProposalId, ModelEntryId, NexusError, OperationKind, ProfileId, ProviderModelId,
    RouteGroupId, RouteMemberUseId, SettingId, SlotId, TurnId, UseAuthId,
};

/// Concrete model leaf pinned by a conversation or referenced by a route group member.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct ConversationLeaf {
    pub setting_id: SettingId,
    pub model_entry_id: ModelEntryId,
    pub operation: OperationKind,
}

/// Target selection policy owned independently by one conversation (`21-conversation-continuity.md` §1).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum ConversationTargetMode {
    /// Pins this conversation to one concrete model leaf across all turns.
    /// Workspace default changes affect only future conversations.
    FixedLeaf(ConversationLeaf),
    /// Explicitly opts into consuming the applied route group at each NEW user turn
    /// while keeping the selected member pinned for the entire active turn.
    FollowRouteGroup { group_id: RouteGroupId },
}

/// One authorized member inside a host route group (`21-conversation-continuity.md` §3.2).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct RouteGroupMember {
    pub member_use_id: RouteMemberUseId,
    pub leaf: ConversationLeaf,
    pub priority: u32,
}

/// Non-secret snapshot of one host route group.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteGroupSnapshot {
    pub group_id: RouteGroupId,
    pub route_rev: u64,
    pub members: Vec<RouteGroupMember>,
}

/// Reason why a conversation entered the [`TurnState::Blocked`] state (`21` §4).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum TurnBlockedReason {
    /// Turn was explicitly cancelled; cancelled turns are never treated as completed or migratable.
    Cancelled,
    /// Slot credential rotated while a turn was active or before explicit re-verification.
    KeyRotated,
    /// Setting, model, `use` authority, route member, or grant was revoked/disabled/expired.
    AuthorityRevoked,
    /// Downstream delivery or tool side-effect outcome is unknown; auto-replay is forbidden.
    DeliveryUnknown,
    /// Target changed across turns and requires explicit migration/data-consent confirmation.
    MigrationPendingConfirmation,
}

/// Turn lifecycle state for a single conversation branch (`21-conversation-continuity.md` §4).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum TurnState {
    /// No active turn; a new user turn may open.
    Idle,
    /// One turn is active and accepting follow-up steps and tool registrations.
    Active { turn_id: TurnId },
    /// Entry is sealed (cancel/revocation/rotation); only settling already-registered work.
    Draining { turn_id: TurnId },
    /// Blocked until the host explicitly confirms a safe checkpoint, migration, or branch.
    Blocked { reason: TurnBlockedReason },
}

/// Explicit settlement status of a registered tool action inside a turn (`21` §4).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum ToolActionOutcome {
    InFlight,
    Succeeded,
    Failed,
    NotExecuted,
    /// Side-effect outcome could not be verified; cannot be auto-replayed or migrated as safe.
    Unknown,
}

impl ToolActionOutcome {
    /// Returns true once this tool action has reached a terminal outcome.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        !matches!(self, Self::InFlight)
    }
}

/// Non-secret authoritative binding captured when a conversation turn opens (`21` §3.1).
///
/// Contains zero secret bytes, auth headers, or conversation text.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TurnBindingSnapshot {
    pub host_run_id: HostRunId,
    pub conversation_id: ConversationId,
    pub turn_id: TurnId,
    pub profile_id: ProfileId,
    pub conversation_selection_rev: u64,
    pub setting_id: SettingId,
    pub model_entry_id: ModelEntryId,
    pub provider_model_id: ProviderModelId,
    pub slot_id: SlotId,
    pub binding_id: BindingId,
    pub destination: CanonicalDestination,
    pub operation: OperationKind,
    pub dispatch_rev: u64,
    pub use_auth_id: UseAuthId,
    pub credential_rev: u64,
    pub route_group_id: Option<RouteGroupId>,
    pub route_rev: Option<u64>,
    pub route_member_use_id: Option<RouteMemberUseId>,
}

/// Approved context transfer policy when migrating a conversation to a different target (`21` §4).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MigrationContextPolicy {
    /// Start a clean upstream context with zero transferred history.
    EmptyContext,
    /// Transfer only explicitly user-approved local history categories (never remote session IDs,
    /// encrypted reasoning blocks, tool handles, or secret material).
    ApprovedLocalSummary { approved_categories: Vec<String> },
}

impl MigrationContextPolicy {
    /// Validates `ApprovedLocalSummary` categories: non-empty, at most 16 categories,
    /// each 1..=64 UTF-8 bytes without Unicode `Cc` or bidi format controls (`21` §4).
    pub fn validate(&self) -> Result<(), NexusError> {
        match self {
            Self::EmptyContext => Ok(()),
            Self::ApprovedLocalSummary {
                approved_categories,
            } => {
                if approved_categories.is_empty() || approved_categories.len() > 16 {
                    return Err(NexusError::InvalidArgument);
                }
                for category in approved_categories {
                    if category.is_empty() || category.len() > 64 {
                        return Err(NexusError::InvalidArgument);
                    }
                    for ch in category.chars() {
                        if ch.is_control()
                            || matches!(
                                ch,
                                '\u{061C}'
                                    | '\u{200E}'
                                    | '\u{200F}'
                                    | '\u{202A}'..='\u{202E}'
                                    | '\u{2066}'..='\u{2069}'
                            )
                        {
                            return Err(NexusError::InvalidArgument);
                        }
                    }
                }
                Ok(())
            }
        }
    }
}

/// Pending switch/migration proposal bound to one conversation's exact state (`21` §4).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MigrationProposal {
    pub proposal_id: MigrationProposalId,
    pub conversation_id: ConversationId,
    pub expected_selection_rev: u64,
    pub settled_history_rev: u64,
    pub target_mode: ConversationTargetMode,
    pub target_route_rev: Option<u64>,
    pub context_policy: MigrationContextPolicy,
    pub explicit_data_consent: bool,
    /// Optional monotonic expiry deadline (`now_ms >= deadline_ms` rejects the proposal).
    pub deadline_ms: Option<u64>,
}

/// Short-lived, single-use conditional-send ticket minted by the trusted host for cooperative
/// gateway/data-plane turn-pinned sends (`21-conversation-continuity.md` §2 "提出候选 → 有条件发送").
///
/// Contains zero secrets or conversation history. At the actual egress boundary, the ticket is
/// consumed atomically only if the turn, member, versions, destination, and deadline still match.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConditionalTurnTicket {
    pub ticket_id: ConditionalTurnTicketId,
    pub host_run_id: HostRunId,
    pub conversation_id: ConversationId,
    pub turn_id: TurnId,
    pub profile_id: ProfileId,
    pub setting_id: SettingId,
    pub model_entry_id: ModelEntryId,
    pub provider_model_id: ProviderModelId,
    pub slot_id: SlotId,
    pub binding_id: BindingId,
    pub destination: CanonicalDestination,
    pub operation: OperationKind,
    pub expected_dispatch_rev: u64,
    pub expected_credential_rev: u64,
    pub route_group_id: Option<RouteGroupId>,
    pub expected_route_rev: Option<u64>,
    pub route_member_use_id: Option<RouteMemberUseId>,
    pub deadline_ms: u64,
}

/// Non-secret UI / observability state separating conversation selection, actual turn binding,
/// and pending migration (`21-conversation-continuity.md` §4).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConversationUiState {
    pub conversation_id: ConversationId,
    pub profile_id: ProfileId,
    pub selection_rev: u64,
    pub settled_history_rev: u64,
    pub target_mode: ConversationTargetMode,
    pub turn_state: TurnState,
    pub active_turn: Option<TurnBindingSnapshot>,
    pub pending_proposal: Option<MigrationProposal>,
}
