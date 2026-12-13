use core::time::Duration;

use crate::{
    AuthMode, BindingId, EndpointId, HostRunId, ProfileId, ProviderId, RouteId, SettingId,
    SlotAccessPolicy, SlotId, SlotLabel, SlotStateKind,
};

/// Lifecycle state of a KeyNexus host or control runtime (`rust-sdk.md`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum RuntimeLifecycleState {
    Created,
    Configured,
    Starting,
    Serving,
    Draining,
    Stopped,
}

/// Bounded deadline for graceful runtime shutdown (`rust-sdk.md`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ShutdownDeadline(Duration);

impl ShutdownDeadline {
    /// Constructs a shutdown deadline from milliseconds.
    #[must_use]
    pub const fn from_millis(millis: u64) -> Self {
        Self(Duration::from_millis(millis))
    }

    /// Constructs a shutdown deadline from a [`Duration`].
    #[must_use]
    pub const fn from_duration(duration: Duration) -> Self {
        Self(duration)
    }

    /// Returns the deadline as a [`Duration`].
    #[must_use]
    pub const fn as_duration(self) -> Duration {
        self.0
    }
}

/// Immutable registration metadata for creating a local credential slot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SlotSpec {
    pub profile_id: ProfileId,
    pub binding_id: BindingId,
    pub provider_id: ProviderId,
    pub endpoint_id: EndpointId,
    pub slot_label: Option<SlotLabel>,
    pub auth_mode: AuthMode,
    pub access_policy: SlotAccessPolicy,
}

/// Non-secret public snapshot of a slot's authoritative state.
///
/// Contains neither secret bytes nor secret length (`05-security.md` S1).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SlotSnapshot {
    pub host_run_id: HostRunId,
    pub profile_id: ProfileId,
    pub slot_id: SlotId,
    pub binding_id: BindingId,
    pub provider_id: ProviderId,
    pub endpoint_id: EndpointId,
    pub slot_label: Option<SlotLabel>,
    pub auth_mode: AuthMode,
    pub state: SlotStateKind,
    pub rev: u64,
    pub policy_rev: u64,
    pub credential_rev: Option<u64>,
    pub last_admitted_credential_rev: Option<u64>,
    pub external_writes_allowed: bool,
    pub access_policy: SlotAccessPolicy,
    pub change_seq: u64,
}

/// Result metadata returned after a complete credential admission copy.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct AdmissionRecord {
    pub host_run_id: HostRunId,
    pub slot_id: SlotId,
    pub credential_rev: u64,
    pub len: usize,
}

/// Non-secret snapshot of one bounded runtime pool's current occupancy, peak watermark,
/// and capacity-exhaustion rejections (`Contracts/0/runtime-budgets.md`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub struct PoolWatermarkSnapshot {
    pub capacity: usize,
    pub in_use: usize,
    pub peak_in_use: usize,
    pub rejections: u64,
}

/// Non-secret host runtime resource watermark snapshot (`Contracts/0/runtime-budgets.md`,
/// `07-validation.md` §性能预算).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostResourceWatermarks {
    pub slots_active: usize,
    pub slots_capacity: usize,
    pub host_registrations: usize,
    pub host_local_registrations: usize,
    pub host_control_registrations: usize,
    pub local_write_preparations: PoolWatermarkSnapshot,
    pub local_views: PoolWatermarkSnapshot,
    pub local_attempts: PoolWatermarkSnapshot,
    pub subscriptions_active: usize,
    pub issued_slot_ids: usize,
    pub active_conversations: usize,
    pub active_turns: usize,
    pub catalog_cached_bytes: usize,
    pub active_probes: usize,
    pub active_catalog_refreshes: usize,
    pub projection_builds: PoolWatermarkSnapshot,
    pub retired_projections: PoolWatermarkSnapshot,
    pub audit_dropped_events: u64,
    pub audit_sink_failures: u64,
}

/// Non-secret impact summary for one canonical slot, used by trusted host UIs before
/// `BlockAndDisarm` or `close_canonical_slot` (`20-release-readiness.md` §宿主操作和影响范围,
/// `17-multi-config-catalog.md` §4).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SlotDependencySummary {
    pub host_run_id: HostRunId,
    pub profile_id: ProfileId,
    pub slot_id: SlotId,
    /// Settings in `profile_id` currently referencing `slot_id` with active `use` authority.
    pub referencing_settings: Vec<SettingId>,
    /// True if `profile_id`'s current active selection targets a setting backed by `slot_id`.
    pub selected_by_profile: bool,
    /// Active route entries whose compiled projection references a leaf backed by `slot_id`.
    pub active_route_ids: Vec<RouteId>,
    /// Number of currently live external grants on `slot_id` (`0` when control is inactive).
    pub active_grant_count: usize,
}
