use std::sync::Arc;

use keynexus_core::{
    AttemptAdmission, AuthBuffer, Registration, RuntimeGate, SlotCore, VerifiedDestinationRef,
};
pub use keynexus_plugin_api::{
    CancellationProbe, HostPluginAdapter, PLUGIN_API_VERSION, PluginAdmissionOutcome,
    PluginAdmissionRequest, PluginCancellationToken, PluginDescriptor, validate_plugin_boundary,
};
use keynexus_types::{
    AdmissionRecord, AuthMode, BindingId, HostRunId, NexusError, RuntimeLifecycleState, SlotId,
};

use crate::runtime::LocalNexusRuntime;

/// Bridges [`AttemptAdmission`] cancellation state into [`CancellationProbe`] without
/// exposing `keynexus-core` internals across `keynexus-plugin-api`.
pub(crate) struct AttemptCancellationProbe<'a> {
    admission: &'a AttemptAdmission,
}

impl<'a> AttemptCancellationProbe<'a> {
    pub(crate) const fn new(admission: &'a AttemptAdmission) -> Self {
        Self { admission }
    }
}

impl CancellationProbe for AttemptCancellationProbe<'_> {
    fn is_cancelled(&self) -> bool {
        self.admission.is_cancelled()
    }
}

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
        self.admit_inner(verified_dest, None, out)
    }

    /// Admits the local `Baseline` credential into `out` only if its `credentialRev` matches
    /// `expected_credential_rev`.
    pub fn admit_auth_with_rev_into<const N: usize>(
        &self,
        verified_dest: VerifiedDestinationRef,
        expected_credential_rev: u64,
        out: &mut AuthBuffer<N>,
    ) -> Result<AdmissionRecord, NexusError> {
        self.admit_inner(verified_dest, Some(expected_credential_rev), out)
    }

    fn admit_inner<const N: usize>(
        &self,
        verified_dest: VerifiedDestinationRef,
        expected_credential_rev: Option<u64>,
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
            .admit_auth_into(&registration, verified_dest, expected_credential_rev, out)
    }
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
