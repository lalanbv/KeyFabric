use std::sync::Arc;

use keynexus_core::{
    AttemptAdmission, AuthBuffer, Registration, RuntimeGate, SlotCore, VerifiedDestinationRef,
};
use keynexus_types::{
    AdmissionRecord, AuthMode, BindingId, CanonicalDestination, HostRunId, IntegrationLevel,
    NexusError, OperationKind, ProviderModelId, RuntimeLifecycleState, SlotId,
};

use crate::runtime::LocalNexusRuntime;

/// Capability-restricted local request admission handle scoped to one slot (`rust-sdk.md`).
///
/// Allows ONLY bounded `admit_auth_into` / `admit_auth_with_rev_into` into a caller-owned
/// [`AuthBuffer`]. Cannot mutate slot policy, read raw keys via `GetKey`, approve grants,
/// or modify host selection/routes.
///
/// Applications offering Key/model selection MUST use [`LocalNexusRuntime::prepare_selected_dispatch`]
/// / [`LocalNexusRuntime::admit_prepared_auth_into`] or [`LocalNexusRuntime::admit_route_attempt_into`]
/// rather than bypassing host selection with raw slot admission (`rust-sdk.md`).
pub struct RequestAdmitter {
    pub(crate) host_run_id: HostRunId,
    pub(crate) slot: Arc<SlotCore>,
    pub(crate) host_gate: Arc<RuntimeGate>,
    pub(crate) binding_id: BindingId,
    pub(crate) auth_mode: AuthMode,
}

impl RequestAdmitter {
    #[must_use]
    pub const fn host_run_id(&self) -> HostRunId {
        self.host_run_id
    }

    #[must_use]
    pub fn slot_id(&self) -> SlotId {
        self.slot.slot_id()
    }

    #[must_use]
    pub const fn binding_id(&self) -> BindingId {
        self.binding_id
    }

    #[must_use]
    pub const fn auth_mode(&self) -> AuthMode {
        self.auth_mode
    }

    /// Admits the current local `Baseline` credential into `out` after verifying `verified_dest`.
    ///
    /// Clears `out` on every failure path. Performs zero heap allocations in initialized builds.
    pub fn admit_auth_into<const N: usize>(
        &self,
        verified_dest: VerifiedDestinationRef,
        out: &mut AuthBuffer<N>,
    ) -> Result<AdmissionRecord, NexusError> {
        out.clear();
        if verified_dest.host_run_id != self.host_run_id
            || verified_dest.slot_id != self.slot.slot_id()
        {
            return Err(NexusError::WrongTarget);
        }
        if verified_dest.binding_id != self.binding_id {
            return Err(NexusError::DestinationMismatch);
        }
        let registration = self.host_gate.register()?;
        self.slot
            .admit_auth_into(&registration, verified_dest, None, out)
    }

    /// Admits the local `Baseline` credential into `out` only if its `credentialRev` matches
    /// `expected_credential_rev`.
    pub fn admit_auth_with_rev_into<const N: usize>(
        &self,
        verified_dest: VerifiedDestinationRef,
        expected_credential_rev: u64,
        out: &mut AuthBuffer<N>,
    ) -> Result<AdmissionRecord, NexusError> {
        out.clear();
        if verified_dest.host_run_id != self.host_run_id
            || verified_dest.slot_id != self.slot.slot_id()
        {
            return Err(NexusError::WrongTarget);
        }
        if verified_dest.binding_id != self.binding_id {
            return Err(NexusError::DestinationMismatch);
        }
        let registration = self.host_gate.register()?;
        self.slot.admit_auth_into(
            &registration,
            verified_dest,
            Some(expected_credential_rev),
            out,
        )
    }
}

/// Non-secret cancellation signal passed to a trusted host plugin during one bounded send.
pub struct PluginCancellationToken<'a> {
    pub(crate) admission: &'a AttemptAdmission,
}

impl PluginCancellationToken<'_> {
    /// Returns true if the host or caller has cancelled this attempt.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.admission.is_cancelled()
    }
}

/// Non-secret metadata handed to a trusted [`HostPluginAdapter`] (`rust-sdk.md` §宿主插件).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PluginAdmissionRequest {
    pub verified_destination: CanonicalDestination,
    pub auth_mode: AuthMode,
    pub operation: OperationKind,
    pub provider_model_id: ProviderModelId,
    pub credential_rev: u64,
    pub integration_level: IntegrationLevel,
}

/// Non-secret outcome reported by a [`HostPluginAdapter`] after one bounded send attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum PluginAdmissionOutcome {
    Delivered,
    Cancelled,
    TransportFailed,
    RejectedByUpstream,
    Unsupported,
}

/// Trusted host provider plugin boundary (`rust-sdk.md` §宿主插件).
///
/// Plugins receive ONLY:
/// - a verified destination and auth mode ([`PluginAdmissionRequest`]),
/// - a transient slice into a host-owned fixed-capacity [`AuthBuffer`] (immediately zeroized
///   upon return),
/// - a non-secret `credential_rev`, cancellation signal, and result code.
///
/// Plugins cannot obtain a permanent secret handle, mutate slot policy, pair controllers,
/// create grants, or decide routes. Adapters that cannot prove they own the actual request
/// boundary are capped at [`IntegrationLevel::Bridge`] and rejected for managed admission.
pub trait HostPluginAdapter: Send + Sync {
    /// Integration level claimed by this plugin.
    fn integration_level(&self) -> IntegrationLevel;

    /// Returns true ONLY when this plugin controls and verifies the actual outbound TLS peer
    /// and request handoff boundary.
    fn proves_verified_request_boundary(&self) -> bool;

    /// Performs one bounded outbound send using the transient `auth_bytes` slice.
    ///
    /// Implementations MUST NOT persist or log `auth_bytes` beyond this single handoff.
    fn send_with_admitted_auth(
        &self,
        request: &PluginAdmissionRequest,
        auth_bytes: &[u8],
        cancel: &PluginCancellationToken<'_>,
    ) -> Result<PluginAdmissionOutcome, NexusError>;
}

/// Validates that a plugin's claimed [`IntegrationLevel`] is consistent with its ability to
/// prove the actual request boundary (`rust-sdk.md` §宿主插件).
pub fn validate_plugin_boundary(
    plugin: &dyn HostPluginAdapter,
) -> Result<IntegrationLevel, NexusError> {
    let claimed = plugin.integration_level();
    let proves_boundary = plugin.proves_verified_request_boundary();
    if !proves_boundary {
        // An adapter unable to prove the actual request boundary can at most be `BRIDGE`
        // and MUST NOT receive managed KeyNexus credential admission.
        return Err(NexusError::Forbidden);
    }
    if !claimed.proves_verified_request_boundary() {
        return Err(NexusError::Forbidden);
    }
    Ok(claimed)
}

/// Explicit FFI / external callback registration guard (`07-validation.md` G16, `12-rust-sdk.md` §6).
///
/// Holds a live host runtime [`Registration`] until [`Self::unregister`] or `Drop`, ensuring
/// the runtime CANNOT report `Stopped` or safely unload while any external callback or
/// un-handoffed FFI handle remains active.
pub struct ExternalCallbackHandle {
    pub(crate) host_run_id: HostRunId,
    pub(crate) host_gate: Arc<RuntimeGate>,
    pub(crate) registration: Option<Registration>,
}

impl ExternalCallbackHandle {
    #[must_use]
    pub const fn host_run_id(&self) -> HostRunId {
        self.host_run_id
    }

    /// Returns true if the owning runtime has requested shutdown and is draining or stopped.
    #[must_use]
    pub fn is_runtime_stopping(&self) -> bool {
        self.host_gate.lifecycle_state() != RuntimeLifecycleState::Serving
    }

    /// Executes `f` within the owning runtime's callback-reentrancy fence so the callback
    /// cannot deadlock by synchronously calling `runtime.stop(...)` on its own drain.
    pub fn invoke<F, R>(&self, runtime: &LocalNexusRuntime, f: F) -> Result<R, NexusError>
    where
        F: FnOnce() -> R,
    {
        if runtime.host_run_id() != self.host_run_id {
            return Err(NexusError::WrongTarget);
        }
        if self.registration.is_none() {
            return Err(NexusError::Closed);
        }
        Ok(runtime.enter_callback_scope(f))
    }

    /// Explicitly unregisters this callback handle and releases its host registration so
    /// graceful shutdown draining can complete (`G16`).
    pub fn unregister(mut self) {
        self.registration = None;
        drop(self);
    }
}
