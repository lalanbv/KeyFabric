use std::sync::Arc;
#[cfg(feature = "control")]
use std::sync::Mutex;

use keynexus_core::{AuthBuffer, Registration, RuntimeGate, SlotCore, VerifiedDestinationRef};
#[cfg(feature = "control")]
use keynexus_core::{ControlAdmissionContext, PoolLease};
pub use keynexus_plugin_api::{
    CancellationProbe, HostPluginAdapter, PLUGIN_API_VERSION, PluginAdmissionOutcome,
    PluginAdmissionRequest, PluginCancellationToken, PluginDescriptor, validate_plugin_boundary,
};
#[cfg(feature = "control")]
use keynexus_types::SlotStateKind;
use keynexus_types::{
    AdmissionRecord, AuthMode, BindingId, HostRunId, NexusError, RuntimeLifecycleState, SlotId,
};

#[cfg(feature = "control")]
use crate::control::{ControlRuntime, ControlRuntimeInner};
use crate::dispatch::PreparedAttempt;
use crate::routing::PreparedRouteAttempt;
use crate::runtime::LocalNexusRuntime;
use crate::subscription::SubscriptionHub;

/// Scoped RAII guard holding the host (and optional control-epoch) registrations obtained during
/// [`RequestAdmitter::admit_auth_guarded_into`] until the caller completes outbound handoff and
/// buffer cleanup (`rust-sdk.md` §KeyNexus 宿主与可选控制运行期 #5–#6, G16).
pub struct AdmittedSlotGuard {
    // 结构体与元组均按声明顺序析构：先归还派发名额，再允许控制期排空，宿主登记最后释放。
    #[cfg(feature = "control")]
    _control: Option<(PoolLease, Registration)>,
    _host_reg: Registration,
}

/// Bridges [`keynexus_core::AttemptAdmission`] cancellation state into [`CancellationProbe`] without
/// exposing `keynexus-core` internals across `keynexus-plugin-api`.
/// <summary>将原尝试的实时取消状态交给插件，不暴露核心准入对象或宿主回合句柄。</summary>
pub(crate) enum AttemptCancellationProbe<'a> {
    Dispatch(&'a PreparedAttempt),
    Route(&'a PreparedRouteAttempt),
}

impl CancellationProbe for AttemptCancellationProbe<'_> {
    /// <summary>直接复用两种发送句柄的检查，回调中发生的回合封闭也能被观察到。</summary>
    fn is_cancelled(&self) -> bool {
        match self {
            Self::Dispatch(attempt) => attempt.is_cancelled(),
            Self::Route(attempt) => attempt.is_cancelled(),
        }
    }
}

/// Capability-restricted request admission handle scoped to one slot (`rust-sdk.md`).
///
/// Allows ONLY bounded credential admission into a caller-owned [`AuthBuffer`] for both
/// `Baseline` and `Leased` slot states. Cannot mutate slot policy, read raw keys via `GetKey`,
/// approve grants, or modify host selection/routes.
///
/// Applications offering Key/model selection MUST use [`LocalNexusRuntime::prepare_selected_dispatch`]
/// / [`LocalNexusRuntime::admit_prepared_auth_into`] or [`LocalNexusRuntime::admit_route_attempt_into`]
/// rather than bypassing host selection with raw slot admission (`rust-sdk.md`).
pub struct RequestAdmitter {
    pub(crate) host_run_id: HostRunId,
    pub(crate) slot: Arc<SlotCore>,
    pub(crate) host_gate: Arc<RuntimeGate>,
    pub(crate) subscriptions: Arc<SubscriptionHub>,
    #[cfg(feature = "control")]
    pub(crate) active_control: Arc<Mutex<Option<Arc<ControlRuntimeInner>>>>,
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

    /// Admits the current credential into `out` after verifying `verified_dest`.
    ///
    /// Clears `out` on every failure path. Performs zero heap allocations on `Baseline` slots
    /// in initialized builds, and supports `Leased` slots via the active control epoch.
    pub fn admit_auth_into<const N: usize>(
        &self,
        verified_dest: VerifiedDestinationRef,
        out: &mut AuthBuffer<N>,
    ) -> Result<AdmissionRecord, NexusError> {
        self.admit_inner(verified_dest, None, out)
            .map(|(_guard, record)| record)
    }

    /// Admits the current credential into `out` only if its `credentialRev` matches
    /// `expected_credential_rev`.
    pub fn admit_auth_with_rev_into<const N: usize>(
        &self,
        verified_dest: VerifiedDestinationRef,
        expected_credential_rev: u64,
        out: &mut AuthBuffer<N>,
    ) -> Result<AdmissionRecord, NexusError> {
        self.admit_inner(verified_dest, Some(expected_credential_rev), out)
            .map(|(_guard, record)| record)
    }

    /// Admits the current credential into `out` and returns an [`AdmittedSlotGuard`] holding the
    /// host (and optional control-epoch) registrations until the caller finishes TLS handoff and
    /// clears `out` (`rust-sdk.md` #5–#6).
    pub fn admit_auth_guarded_into<const N: usize>(
        &self,
        verified_dest: VerifiedDestinationRef,
        expected_credential_rev: Option<u64>,
        out: &mut AuthBuffer<N>,
    ) -> Result<(AdmittedSlotGuard, AdmissionRecord), NexusError> {
        self.admit_inner(verified_dest, expected_credential_rev, out)
    }

    fn admit_inner<const N: usize>(
        &self,
        verified_dest: VerifiedDestinationRef,
        expected_credential_rev: Option<u64>,
        out: &mut AuthBuffer<N>,
    ) -> Result<(AdmittedSlotGuard, AdmissionRecord), NexusError> {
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

        // Fast zero-allocation path for `Baseline` / `Blocked` / `Closed`: avoid touching
        // `active_control` unless the slot actually holds a `Leased` external credential.
        let (record, observation_changed, control_guard) =
            match self.slot.admit_auth_with_observation_into(
                &registration,
                None,
                verified_dest,
                expected_credential_rev,
                out,
            ) {
                Ok((rec, obs)) => {
                    #[cfg(feature = "control")]
                    let ctrl = None;
                    #[cfg(not(feature = "control"))]
                    let ctrl = ();
                    (rec, obs, ctrl)
                }
                #[cfg(feature = "control")]
                Err(NexusError::Unavailable)
                    if self
                        .slot
                        .state_and_credential_rev()
                        .is_ok_and(|(s, _)| s == SlotStateKind::Leased) =>
                {
                    let ctrl_inner = self
                        .active_control
                        .lock()
                        .map_err(|_| NexusError::Unavailable)?
                        .clone()
                        .ok_or(NexusError::Unavailable)?;
                    let ctrl = ControlRuntime { inner: ctrl_inner };
                    let (control_runtime, control_reg, control_lease, clock_guard) =
                        ctrl.reserve_dispatch_control()?;
                    let ctx = ControlAdmissionContext {
                        control_registration: &control_reg,
                        control_runtime,
                        clock: &clock_guard,
                        required_use_grant: None,
                    };
                    let (rec, obs) = self.slot.admit_auth_with_observation_into(
                        &registration,
                        Some(ctx),
                        verified_dest,
                        expected_credential_rev,
                        out,
                    )?;
                    (rec, obs, Some((control_lease, control_reg)))
                }
                Err(err) => return Err(err),
            };

        if observation_changed {
            self.subscriptions.notify_change();
        }
        let guard = AdmittedSlotGuard {
            #[cfg(feature = "control")]
            _control: control_guard,
            _host_reg: registration,
        };
        #[cfg(not(feature = "control"))]
        let () = control_guard;
        Ok((guard, record))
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
