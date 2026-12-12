use crate::{GrantId, HostRunId, InstanceId, SlotId};

/// Non-secret actor identity recorded in a [`HostAuditEvent`] (`05-security.md` §4).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum HostAuditActor {
    /// Trusted local host user or management action (`"local"`).
    Local,
    /// Authenticated external controller identified solely by its opaque `grantId`.
    ControlGrant(GrantId),
}

/// Fixed non-secret lifecycle action recorded in [`HostAuditEvent`] (`05-security.md` §4).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum HostAuditAction {
    SetLocal,
    ClearLocal,
    BlockAndDisarm,
    CloseSlot,
    SetAccessPolicy,
    AllowExternal,
    PauseExternal,
    ApproveGrant,
    RemoveGrant,
    GetKeyPermittedReturn,
    SourceSwitch,
    SettingProjectionPublish,
    RouteProjectionPublish,
    ConditionalTurnAdmit,
}

/// Fixed non-secret outcome code recorded in [`HostAuditEvent`] (`05-security.md` §4).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum HostAuditOutcome {
    Ok,
    Forbidden,
    Conflict,
    Busy,
    Unavailable,
}

/// Structured non-secret host security audit event (`05-security.md` §秘密生命周期与事件响应 #4).
///
/// Intentionally carries ONLY opaque identifiers, action, version numbers, outcome code,
/// and elapsed microseconds. Strictly forbids `readId`, secret bytes, secret length,
/// authentication headers, raw errors, or request bodies.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct HostAuditEvent {
    pub host_run_id: HostRunId,
    pub instance_id: Option<InstanceId>,
    pub slot_id: Option<SlotId>,
    pub actor: HostAuditActor,
    pub action: HostAuditAction,
    pub rev: Option<u64>,
    pub credential_rev: Option<u64>,
    pub outcome: HostAuditOutcome,
    pub elapsed_us: u64,
}
