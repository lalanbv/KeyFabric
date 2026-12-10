use core::time::Duration;

use crate::{
    AuthMode, BindingId, EndpointId, HostRunId, ProfileId, ProviderId, SlotAccessPolicy, SlotId,
    SlotLabel, SlotStateKind,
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
