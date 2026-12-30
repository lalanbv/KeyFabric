use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use keynexus_core::{
    AttemptAdmission, ControlAdmissionContext, ControlClockGuard, PoolLease, Registration,
};
use keynexus_types::{
    AdmissionRecord, AttemptId, BindingId, CanonicalDestination, ControlRuntimeId,
    EgressNetworkPolicy, ExistingTarget, GrantId, HostRunId, ModelEntryId, NexusError,
    NoAuthTarget, OperationKind, ProfileId, ProviderModelId, SettingId, SlotId, SwitchId,
    TlsBoundary, UseAuthId,
};

use crate::catalog::{CatalogPageAttempt, ProbeAttempt};
use crate::conversation::TurnStepPin;
use crate::directory::ProfileDispatchToken;
use crate::routing::PreparedRouteAttempt;

/// Control-epoch attachment carried by a [`PreparedAttempt`] when targeting a `Leased` slot
/// or a setting whose `use` authority explicitly depends on a control grant on the same slot.
pub(crate) struct PreparedControlAttempt {
    #[cfg_attr(not(feature = "control"), allow(dead_code))]
    pub(crate) control_runtime: ControlRuntimeId,
    #[cfg_attr(not(feature = "control"), allow(dead_code))]
    pub(crate) _control_attempt_lease: PoolLease,
    #[cfg_attr(not(feature = "control"), allow(dead_code))]
    pub(crate) clock_guard: Arc<ControlClockGuard>,
    #[cfg_attr(not(feature = "control"), allow(dead_code))]
    pub(crate) required_use_grant: Option<GrantId>,
    // Return the attempt lease before allowing this control epoch to drain.
    #[cfg_attr(not(feature = "control"), allow(dead_code))]
    pub(crate) control_registration: Registration,
}

impl PreparedControlAttempt {
    pub(crate) fn as_admission_context(&self) -> ControlAdmissionContext<'_> {
        ControlAdmissionContext {
            control_registration: &self.control_registration,
            control_runtime: self.control_runtime,
            clock: &self.clock_guard,
            required_use_grant: self.required_use_grant,
        }
    }
}

/// Single-attempt dispatch handle holding the host's in-flight registration
/// and attempt pool reservation until response/cancellation cleanup finishes.
///
/// The host runtime cannot transition from `Draining` to `Stopped` while any
/// [`PreparedAttempt`] remains live (`27-runtime-lifecycle-contract.md` §3).
pub struct PreparedAttempt {
    pub(crate) host_run_id: HostRunId,
    pub(crate) attempt_id: AttemptId,
    pub(crate) profile_id: ProfileId,
    pub(crate) setting_id: SettingId,
    pub(crate) model_entry_id: ModelEntryId,
    pub(crate) provider_model_id: ProviderModelId,
    pub(crate) slot_id: SlotId,
    pub(crate) binding_id: BindingId,
    pub(crate) destination: CanonicalDestination,
    pub(crate) operation: OperationKind,
    pub(crate) selection_rev: u64,
    pub(crate) dispatch_rev: u64,
    pub(crate) use_auth_id: UseAuthId,
    pub(crate) credential_rev: Option<u64>,
    pub(crate) _attempt_lease: PoolLease,
    pub(crate) _profile_dispatch: ProfileDispatchToken,
    pub(crate) control: Option<PreparedControlAttempt>,
    pub(crate) turn_pin: Option<TurnStepPin>,
    pub(crate) admission: AttemptAdmission,
    pub(crate) registration: Registration,
}

impl PreparedAttempt {
    /// Returns the owning host runtime identifier.
    #[must_use]
    pub const fn host_run_id(&self) -> HostRunId {
        self.host_run_id
    }

    /// Returns the unique attempt identifier bound to this dispatch.
    #[must_use]
    pub const fn attempt_id(&self) -> AttemptId {
        self.attempt_id
    }

    /// Returns the profile identifier captured at preparation time.
    #[must_use]
    pub fn profile_id(&self) -> &ProfileId {
        &self.profile_id
    }

    /// Returns the setting identifier captured at preparation time.
    #[must_use]
    pub const fn setting_id(&self) -> SettingId {
        self.setting_id
    }

    /// Returns the model entry identifier captured at preparation time.
    #[must_use]
    pub const fn model_entry_id(&self) -> ModelEntryId {
        self.model_entry_id
    }

    /// Returns the provider model identifier captured at preparation time.
    #[must_use]
    pub fn provider_model_id(&self) -> &ProviderModelId {
        &self.provider_model_id
    }

    /// Returns the target slot identifier.
    #[must_use]
    pub const fn slot_id(&self) -> SlotId {
        self.slot_id
    }

    /// Returns the approved binding identifier.
    #[must_use]
    pub const fn binding_id(&self) -> BindingId {
        self.binding_id
    }

    /// Returns the approved canonical HTTPS destination for transport dialing.
    #[must_use]
    pub fn destination(&self) -> &CanonicalDestination {
        &self.destination
    }

    /// Returns the selected operation kind.
    #[must_use]
    pub const fn operation(&self) -> OperationKind {
        self.operation
    }

    /// Returns the `selection_rev` captured at preparation time.
    /// <summary>独立派发返回工作区选择版本，回合步骤及其续试返回开轮时的对话选择版本。
    /// 不同选择范围的版本不能相互比较。</summary>
    #[must_use]
    pub const fn selection_rev(&self) -> u64 {
        self.selection_rev
    }

    /// Returns the `dispatch_rev` captured at preparation time.
    #[must_use]
    pub const fn dispatch_rev(&self) -> u64 {
        self.dispatch_rev
    }

    /// Returns the host-approved `use` authorization identity captured at preparation time.
    #[must_use]
    pub const fn use_auth_id(&self) -> UseAuthId {
        self.use_auth_id
    }

    /// Returns the credential revision captured when this attempt was prepared.
    #[must_use]
    pub const fn credential_rev(&self) -> Option<u64> {
        self.credential_rev
    }

    /// Marks this attempt as cancelled so any subsequent admission or handoff is blocked.
    pub fn cancel(&self) {
        self.admission.cancel();
    }

    /// Returns true if [`Self::cancel`] has been called on this attempt.
    /// <summary>本次尝试已显式取消，或所属回合已封闭时返回真。
    /// 适配器应在交接前复读，仍可停止时清理认证缓冲。该信号不证明上游未收件。</summary>
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.admission.is_cancelled()
            || self
                .turn_pin
                .as_ref()
                .is_some_and(|pin| pin.sealed.load(Ordering::Acquire))
    }

    /// Releases any control-epoch registration and dispatch pool slot held by this attempt
    /// after authentication handoff/cleanup completes, while keeping the host registration
    /// alive for the remainder of the business response or stream (`27-runtime-lifecycle-contract.md` §3).
    /// Releasing a required control registration before admission cancels the attempt.
    pub fn release_control_resources(&mut self) {
        if self.control.is_some() && self.admission.admitted_rev().is_none() {
            self.cancel();
        }
        self.control = None;
    }

    /// Returns true if this attempt currently holds control-epoch resources.
    #[must_use]
    pub fn holds_control_resources(&self) -> bool {
        self.control.is_some()
    }

    pub(crate) fn control_admission_context(&self) -> Option<ControlAdmissionContext<'_>> {
        self.control
            .as_ref()
            .map(PreparedControlAttempt::as_admission_context)
    }

    /// Completes cleanup for this attempt and releases its host registration and pool slot.
    pub fn finish(self) {
        drop(self);
    }
}

/// Proof constructed by a trusted transport adapter after verifying the actual
/// dialed peer, TLS certificate chain, and server name for one [`PreparedAttempt`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedConnection {
    pub(crate) host_run_id: HostRunId,
    pub(crate) attempt_id: AttemptId,
    pub(crate) destination: CanonicalDestination,
}

/// Transport-layer proof for a dialed or pooled connection (`16-provider-catalog.md` §认证绑定,
/// `07-validation.md` §实际连接不变性).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DialedConnectionEvidence {
    pub dialed_destination: CanonicalDestination,
    pub resolved_ip: IpAddr,
    pub verified_tls_server_name: String,
    pub tls_chain_verified: bool,
    pub tls_boundary: TlsBoundary,
    pub proxy_authority: Option<String>,
    pub followed_redirect: bool,
    pub reused_from_pool: bool,
    pub pool_policy_epoch: u64,
    pub current_policy_epoch: u64,
}

impl VerifiedConnection {
    fn verify_egress(
        host_run_id: HostRunId,
        attempt_id: AttemptId,
        expected_destination: &CanonicalDestination,
        evidence: &DialedConnectionEvidence,
        policy: &EgressNetworkPolicy,
    ) -> Result<Self, NexusError> {
        policy.validate()?;
        if evidence.followed_redirect {
            return Err(NexusError::DestinationMismatch);
        }
        if evidence.reused_from_pool && evidence.pool_policy_epoch != evidence.current_policy_epoch
        {
            return Err(NexusError::DestinationMismatch);
        }
        if evidence.tls_boundary != policy.tls_boundary
            || evidence.proxy_authority != policy.approved_proxy_authority
        {
            return Err(NexusError::DestinationMismatch);
        }
        policy.validate_resolved_ip(evidence.resolved_ip)?;
        Self::verify_parts(
            host_run_id,
            attempt_id,
            expected_destination,
            evidence.dialed_destination.clone(),
            &evidence.verified_tls_server_name,
            evidence.tls_chain_verified,
        )
    }

    /// Constructs a [`VerifiedConnection`] after validating resolved IP class (including
    /// IPv4-mapped IPv6), TLS boundary/proxy authority, redirect prohibition, and connection-pool
    /// policy epoch (`16-provider-catalog.md` §认证绑定).
    pub fn verify_with_egress_policy(
        attempt: &PreparedAttempt,
        evidence: &DialedConnectionEvidence,
        policy: &EgressNetworkPolicy,
    ) -> Result<Self, NexusError> {
        Self::verify_egress(
            attempt.host_run_id,
            attempt.attempt_id,
            &attempt.destination,
            evidence,
            policy,
        )
    }

    /// Constructs a [`VerifiedConnection`] for a route attempt after validating egress IP,
    /// proxy/TLS boundary, redirect prohibition, and connection-pool policy epoch.
    pub fn verify_route_with_egress_policy(
        attempt: &PreparedRouteAttempt,
        evidence: &DialedConnectionEvidence,
        policy: &EgressNetworkPolicy,
    ) -> Result<Self, NexusError> {
        Self::verify_egress(
            attempt.host_run_id,
            attempt.attempt_id,
            &attempt.destination,
            evidence,
            policy,
        )
    }

    fn verify_parts(
        host_run_id: HostRunId,
        attempt_id: AttemptId,
        expected_destination: &CanonicalDestination,
        dialed_destination: CanonicalDestination,
        verified_tls_server_name: &str,
        tls_chain_verified: bool,
    ) -> Result<Self, NexusError> {
        if !tls_chain_verified {
            return Err(NexusError::DestinationMismatch);
        }
        if dialed_destination != *expected_destination {
            return Err(NexusError::DestinationMismatch);
        }
        if !verified_tls_server_name.eq_ignore_ascii_case(expected_destination.tls_server_name()) {
            return Err(NexusError::DestinationMismatch);
        }
        Ok(Self {
            host_run_id,
            attempt_id,
            destination: dialed_destination,
        })
    }

    /// Constructs a verified connection token only after actual TLS chain and server-name
    /// verification has succeeded for `destination`.
    /// 仅供兼容。受管请求改用 [`Self::verify_with_egress_policy`]，核对真实连接与批准的出网策略。
    #[deprecated(note = "请改用 verify_with_egress_policy 并核对出网策略")]
    pub fn verify(
        attempt: &PreparedAttempt,
        dialed_destination: CanonicalDestination,
        verified_tls_server_name: &str,
        tls_chain_verified: bool,
    ) -> Result<Self, NexusError> {
        Self::verify_legacy_attempt(
            attempt,
            dialed_destination,
            verified_tls_server_name,
            tls_chain_verified,
        )
    }

    /// <summary>仅供旧连接和旧票据入口共用原有核验顺序。旧签名没有对端地址等证据，不能推定出网策略已通过。</summary>
    pub(super) fn verify_legacy_attempt(
        attempt: &PreparedAttempt,
        dialed_destination: CanonicalDestination,
        verified_tls_server_name: &str,
        tls_chain_verified: bool,
    ) -> Result<Self, NexusError> {
        Self::verify_parts(
            attempt.host_run_id,
            attempt.attempt_id,
            &attempt.destination,
            dialed_destination,
            verified_tls_server_name,
            tls_chain_verified,
        )
    }

    /// <summary>为一页目录尝试核验实际连接证据与出网策略后签发连接令牌。</summary>
    /// <remarks>与发送尝试共用同一校验路径：解析地址类别、TLS 边界、代理授权、重定向禁止、池策略纪元、目的地与服务器名。无策略入口保留仅为兼容，受管请求应改用本入口。</remarks>
    pub fn verify_catalog_page_with_egress_policy(
        attempt: &CatalogPageAttempt,
        evidence: &DialedConnectionEvidence,
        policy: &EgressNetworkPolicy,
    ) -> Result<Self, NexusError> {
        Self::verify_egress(
            attempt.host_run_id,
            attempt.attempt_id,
            &attempt.destination,
            evidence,
            policy,
        )
    }

    /// Constructs a verified connection token for one [`CatalogPageAttempt`].
    /// 仅供兼容。受管请求改用 [`Self::verify_catalog_page_with_egress_policy`]，核对真实连接与批准的出网策略。
    #[deprecated(note = "请改用 verify_catalog_page_with_egress_policy 并核对出网策略")]
    pub fn verify_catalog_page(
        attempt: &CatalogPageAttempt,
        dialed_destination: CanonicalDestination,
        verified_tls_server_name: &str,
        tls_chain_verified: bool,
    ) -> Result<Self, NexusError> {
        Self::verify_parts(
            attempt.host_run_id,
            attempt.attempt_id,
            &attempt.destination,
            dialed_destination,
            verified_tls_server_name,
            tls_chain_verified,
        )
    }

    /// <summary>为一次探测尝试核验实际连接证据与出网策略后签发连接令牌。</summary>
    /// <remarks>与发送尝试共用同一校验路径；证据或策略任一项不符时返回 `DestinationMismatch`，不签发令牌也不取 Key。</remarks>
    pub fn verify_probe_with_egress_policy(
        attempt: &ProbeAttempt,
        evidence: &DialedConnectionEvidence,
        policy: &EgressNetworkPolicy,
    ) -> Result<Self, NexusError> {
        Self::verify_egress(
            attempt.host_run_id,
            attempt.attempt_id,
            &attempt.destination,
            evidence,
            policy,
        )
    }

    /// Constructs a verified connection token for one [`ProbeAttempt`].
    /// 仅供兼容。受管请求改用 [`Self::verify_probe_with_egress_policy`]，核对真实连接与批准的出网策略。
    #[deprecated(note = "请改用 verify_probe_with_egress_policy 并核对出网策略")]
    pub fn verify_probe(
        attempt: &ProbeAttempt,
        dialed_destination: CanonicalDestination,
        verified_tls_server_name: &str,
        tls_chain_verified: bool,
    ) -> Result<Self, NexusError> {
        Self::verify_parts(
            attempt.host_run_id,
            attempt.attempt_id,
            &attempt.destination,
            dialed_destination,
            verified_tls_server_name,
            tls_chain_verified,
        )
    }

    /// Constructs a verified connection token for one [`PreparedRouteAttempt`].
    /// 仅供兼容。受管请求改用 [`Self::verify_route_with_egress_policy`]，核对真实连接与批准的出网策略。
    #[deprecated(note = "请改用 verify_route_with_egress_policy 并核对出网策略")]
    pub fn verify_route_attempt(
        attempt: &PreparedRouteAttempt,
        dialed_destination: CanonicalDestination,
        verified_tls_server_name: &str,
        tls_chain_verified: bool,
    ) -> Result<Self, NexusError> {
        Self::verify_parts(
            attempt.host_run_id,
            attempt.attempt_id,
            &attempt.destination,
            dialed_destination,
            verified_tls_server_name,
            tls_chain_verified,
        )
    }
}

/// Non-secret metadata returned when a prepared dispatch attempt is admitted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmittedDispatch {
    pub admission: AdmissionRecord,
    pub setting_id: SettingId,
    pub model_entry_id: ModelEntryId,
    pub provider_model_id: ProviderModelId,
    pub operation: OperationKind,
    pub destination: CanonicalDestination,
}

/// Active dispatch scope for a host application's native `Existing` credential path
/// (`14-existing-app-integration.md` §3).
///
/// Tracks the in-flight legacy dispatch so scoped source switching drains it before
/// switching to a KeyNexus source, without touching any Nexus slot, key, or control runtime.
pub struct ExistingDispatchHandle {
    pub(crate) host_run_id: HostRunId,
    pub(crate) profile_id: ProfileId,
    pub(crate) selection_rev: u64,
    pub(crate) target: ExistingTarget,
    pub(crate) _profile_dispatch: ProfileDispatchToken,
    // Host drain must not finish before the profile dispatch count is released.
    pub(crate) _registration: Registration,
}

impl ExistingDispatchHandle {
    #[must_use]
    pub const fn host_run_id(&self) -> HostRunId {
        self.host_run_id
    }

    #[must_use]
    pub fn profile_id(&self) -> &ProfileId {
        &self.profile_id
    }

    #[must_use]
    pub const fn selection_rev(&self) -> u64 {
        self.selection_rev
    }

    #[must_use]
    pub fn target(&self) -> &ExistingTarget {
        &self.target
    }

    /// Completes this legacy dispatch and releases its scoped drain token and host registration.
    pub fn finish(self) {
        drop(self);
    }
}

/// Active dispatch scope for an explicitly approved credential-free (`NoAuth`) path.
///
/// Never accesses any KeyNexus credential slot or control runtime.
pub struct NoAuthDispatchHandle {
    pub(crate) host_run_id: HostRunId,
    pub(crate) profile_id: ProfileId,
    pub(crate) selection_rev: u64,
    pub(crate) target: NoAuthTarget,
    pub(crate) _profile_dispatch: ProfileDispatchToken,
    // Host drain must not finish before the profile dispatch count is released.
    pub(crate) _registration: Registration,
}

impl NoAuthDispatchHandle {
    #[must_use]
    pub const fn host_run_id(&self) -> HostRunId {
        self.host_run_id
    }

    #[must_use]
    pub fn profile_id(&self) -> &ProfileId {
        &self.profile_id
    }

    #[must_use]
    pub const fn selection_rev(&self) -> u64 {
        self.selection_rev
    }

    #[must_use]
    pub fn target(&self) -> &NoAuthTarget {
        &self.target
    }

    /// Completes this no-auth dispatch and releases its scoped drain token and host registration.
    pub fn finish(self) {
        drop(self);
    }
}

/// Unified dispatch branch returned by [`crate::LocalNexusRuntime::begin_dispatch`]
/// (`14-existing-app-integration.md` §3).
#[allow(clippy::large_enum_variant)]
pub enum DispatchedRoute {
    /// Route through the host application's native legacy client (`Existing`).
    Existing(ExistingDispatchHandle),
    /// Route through KeyNexus verified connection & per-attempt admission (`Nexus`).
    Nexus(PreparedAttempt),
    /// Route through an approved credential-free transport (`NoAuth`).
    NoAuth(NoAuthDispatchHandle),
}

/// Handle representing an in-progress scoped source switch on one profile.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceSwitchHandle {
    pub(crate) host_run_id: HostRunId,
    pub(crate) profile_id: ProfileId,
    pub(crate) switch_id: SwitchId,
}

impl SourceSwitchHandle {
    #[must_use]
    pub const fn host_run_id(&self) -> HostRunId {
        self.host_run_id
    }

    #[must_use]
    pub fn profile_id(&self) -> &ProfileId {
        &self.profile_id
    }

    #[must_use]
    pub const fn switch_id(&self) -> SwitchId {
        self.switch_id
    }
}
