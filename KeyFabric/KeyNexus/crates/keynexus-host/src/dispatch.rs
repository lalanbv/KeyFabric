use std::sync::atomic::{AtomicBool, Ordering};

use keynexus_core::{ControlAdmissionContext, PoolLease, Registration};
use keynexus_types::{
    AdmissionRecord, AttemptId, BindingId, CanonicalDestination, HostRunId, ModelEntryId,
    NexusError, OperationKind, ProfileId, ProviderModelId, SettingId, SlotId,
};

use crate::control::PreparedControlAttempt;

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
    pub(crate) registration: Registration,
    pub(crate) _attempt_lease: PoolLease,
    pub(crate) control: Option<PreparedControlAttempt>,
    pub(crate) cancelled: AtomicBool,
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
    #[must_use]
    pub const fn selection_rev(&self) -> u64 {
        self.selection_rev
    }

    /// Returns the `dispatch_rev` captured at preparation time.
    #[must_use]
    pub const fn dispatch_rev(&self) -> u64 {
        self.dispatch_rev
    }

    /// Marks this attempt as cancelled so any subsequent admission or handoff is blocked.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    /// Returns true if [`Self::cancel`] has been called on this attempt.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    /// Releases any control-epoch registration and dispatch pool slot held by this attempt
    /// after authentication handoff/cleanup completes, while keeping the host registration
    /// alive for the remainder of the business response or stream (`27-runtime-lifecycle-contract.md` §3).
    pub fn release_control_resources(&mut self) {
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

impl VerifiedConnection {
    /// Constructs a verified connection token only after actual TLS chain and server-name
    /// verification has succeeded for `destination`.
    pub fn verify(
        attempt: &PreparedAttempt,
        dialed_destination: CanonicalDestination,
        verified_tls_server_name: &str,
        tls_chain_verified: bool,
    ) -> Result<Self, NexusError> {
        if !tls_chain_verified {
            return Err(NexusError::DestinationMismatch);
        }
        if dialed_destination != attempt.destination {
            return Err(NexusError::DestinationMismatch);
        }
        if !verified_tls_server_name.eq_ignore_ascii_case(attempt.destination.tls_server_name()) {
            return Err(NexusError::DestinationMismatch);
        }
        Ok(Self {
            host_run_id: attempt.host_run_id,
            attempt_id: attempt.attempt_id,
            destination: dialed_destination,
        })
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
