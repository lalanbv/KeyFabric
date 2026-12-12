use crate::{
    AllowedOperations, BindingId, DisplayLabel, HostRunId, ModelEntryId, OperationKind, ProfileId,
    ProjectionDigest, ProviderModelId, RouteAdapterId, RouteGroupId, RouteId, RouteTicketId,
    SettingId, VersionLabel,
};

/// Verified integration/compatibility level declared by a host or adapter (`06-integration.md`, `11-routing.md`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum IntegrationLevel {
    /// Native KeyNexus host with verified actual request boundary and per-attempt admission.
    NexusHost,
    /// Verified route sender proving actual upstream egress leaf and per-member admission.
    RouteEgress,
    /// Verified HTTPS gateway first-hop only (downstream members are opaque to KeyNexus).
    Gateway,
    /// Public config bridge without verified per-request boundary (cannot claim `NexusHost`).
    Bridge,
    /// Manual configuration without automated runtime dispatch integration.
    Manual,
}

impl IntegrationLevel {
    /// Returns true if this level proves verified per-request / per-egress admission boundary.
    #[must_use]
    pub const fn proves_verified_request_boundary(self) -> bool {
        matches!(self, Self::NexusHost | Self::RouteEgress)
    }
}

/// Native routing compatibility mode (`11-routing.md` §1).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum RouteMode {
    /// Direct host-selected setting/model dispatch.
    Direct,
    /// Verified HTTPS gateway first-hop entry.
    GatewayEntry,
    /// Aggregation / stack exposing explicit wire model aliases and optional explicit default.
    Aggregation,
    /// External routing group with ordered/weighted/manual members evaluated by the data plane.
    Group,
}

/// Lifecycle/application state of one host route entry (`11-routing.md` §4).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum RouteEntryState {
    Draft,
    PendingApply,
    Applied,
    RestartRequired,
    Unknown,
    Failed,
    Disabled,
}

/// Non-executing external policy metadata retained on a route group (`11-routing.md` §2).
///
/// KeyNexus records this metadata for display and validation but NEVER executes external
/// routing strategies, failover, or load balancing.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum RoutePolicyKind {
    Order,
    Weight,
    Manual,
    OpaqueExternal,
}

/// Concrete leaf target referenced by a route alias or route group (`11-routing.md` §2).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct RouteLeafTarget {
    pub setting_id: SettingId,
    pub model_entry_id: ModelEntryId,
    pub binding_id: BindingId,
    pub operation: OperationKind,
    /// True when this leaf represents a verified HTTPS gateway first-hop rather than a direct vendor.
    pub is_gateway_entry: bool,
    /// Required `true` when `is_gateway_entry` is true and the user/organization has explicitly
    /// accepted opaque downstream gateway behavior (`11-routing.md` §1).
    pub opaque_downstream_accepted: bool,
}

/// Member reference inside a [`RouteGroupDef`]: either a concrete leaf or a nested group in the same profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum RouteGroupMemberRef {
    Leaf(RouteLeafTarget),
    NestedGroup(RouteGroupId),
}

/// Non-secret route group definition submitted in a [`RouteDraft`] (`11-routing.md` §2).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteGroupDef {
    pub group_id: RouteGroupId,
    pub public_alias: Option<ProviderModelId>,
    pub enabled: bool,
    pub policy_kind: RoutePolicyKind,
    pub members: Vec<RouteGroupMemberRef>,
}

/// Target of a published wire model alias (`11-routing.md` §2).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum RouteAliasTarget {
    Leaf(RouteLeafTarget),
    Group(RouteGroupId),
}

/// Non-secret wire model alias definition (`11-routing.md` §2).
///
/// `wire_model_id` is matched strictly and case-sensitively. Disabled concrete aliases are
/// retained as disabled and NEVER fall back to an explicit default rule.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteAliasDef {
    pub wire_model_id: ProviderModelId,
    pub target: RouteAliasTarget,
    /// True only for an explicitly approved prefixless default rule.
    pub is_explicit_default: bool,
    pub enabled: bool,
}

/// Structured non-secret diagnostic indicating an unsupported or uninterpreted external rule.
///
/// Any [`RouteDraft`] with a non-empty `uninterpreted_semantics` list MUST be rejected for
/// verified route approval (`11-routing.md` §2).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UninterpretedSemantic {
    pub code: DisplayLabel,
    pub summary: DisplayLabel,
}

/// Non-secret route draft prepared off-lock by a trusted product adapter for host approval
/// (`rust-sdk.md` §可选的路由适配入口, `11-routing.md` §2-3).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteDraft {
    pub route_id: RouteId,
    pub profile_id: ProfileId,
    pub adapter_id: RouteAdapterId,
    pub source_version: VersionLabel,
    pub mode: RouteMode,
    pub verification_level: IntegrationLevel,
    pub allowed_operations: AllowedOperations,
    pub aliases: Vec<RouteAliasDef>,
    pub groups: Vec<RouteGroupDef>,
    pub uninterpreted_semantics: Vec<UninterpretedSemantic>,
    /// True only when approved leaf scope, bindings, aliases, operations, and hard constraints
    /// are unchanged and only external ordering/preference metadata changed.
    pub pure_preference_only: bool,
    pub estimated_projection_bytes: usize,
}

/// Time-bounded single-use ticket authorizing the trusted sender to install one approved
/// route projection (`rust-sdk.md`, `11-routing.md` §3).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteProjectionTicket {
    pub ticket_id: RouteTicketId,
    pub host_run_id: HostRunId,
    pub route_id: RouteId,
    pub profile_id: ProfileId,
    pub adapter_id: RouteAdapterId,
    pub source_version: VersionLabel,
    pub base_route_rev: u64,
    pub route_intent_gen: u64,
    pub target_route_rev: u64,
    pub approved_projection_digest: ProjectionDigest,
    pub pure_preference_only: bool,
    pub deadline_ms: u64,
}

/// Compiled immutable non-secret projection handed to `publish_route_projection` at the
/// authoritative sender commit domain (`11-routing.md` §3).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedRouteProjection {
    pub route_id: RouteId,
    pub adapter_id: RouteAdapterId,
    pub source_version: VersionLabel,
    pub digest: ProjectionDigest,
    pub estimated_bytes: usize,
}

/// Authoritative installation receipt produced ONLY when `publish_route_projection` commits
/// at the real sender commit domain (`11-routing.md` §3).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteInstallReceipt {
    pub ticket_id: RouteTicketId,
    pub host_run_id: HostRunId,
    pub route_id: RouteId,
    pub installed_route_rev: u64,
    pub route_intent_gen: u64,
    pub projection_digest: ProjectionDigest,
    pub installed_at_ms: u64,
}

/// Non-secret status snapshot of one host route entry (`11-routing.md` §4).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteProjectionSnapshot {
    pub host_run_id: HostRunId,
    pub profile_id: ProfileId,
    pub route_id: RouteId,
    pub adapter_id: RouteAdapterId,
    pub source_version: VersionLabel,
    pub mode: RouteMode,
    pub state: RouteEntryState,
    pub verification_level: IntegrationLevel,
    pub active_route_rev: u64,
    pub route_intent_gen: u64,
    pub pending_target_rev: Option<u64>,
    pub alias_count: usize,
    pub group_count: usize,
    pub expanded_leaf_count: usize,
}
