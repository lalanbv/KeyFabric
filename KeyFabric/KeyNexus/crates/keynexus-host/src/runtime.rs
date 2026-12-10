use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, RwLock};

use keynexus_core::{
    AuthBuffer, BoundedPool, ControlAdmissionContext, HostSlotMetadata, RevealBuffer, RuntimeGate,
    SecretInput, SlotCore, VerifiedDestinationRef,
};
use keynexus_types::{
    ApplicationId, AttemptId, DisplayLabel, EpochId, GrantId, GrantSummary, HostRunId, InstanceId,
    ModelEntryId, NexusError, OperationKind, ProfileId, ProviderModelId, RuntimeLifecycleState,
    SettingId, ShutdownDeadline, SlotAccessPolicy, SlotId, SlotSnapshot, SlotStateKind,
    VersionLabel,
};

use crate::control::{
    ControlRuntime, ControlRuntimeInner, ControlStartConfig, PreparedControlAttempt,
};
use crate::directory::{
    ModelSpec, ProfileDirectory, SelectionSnapshot, SelectionSpec, SettingSnapshot,
    resolve_current_selection,
};
use crate::dispatch::{AdmittedDispatch, PreparedAttempt, VerifiedConnection};
use crate::id_gen::IssuedIdRegistry;
use crate::subscription::{Subscription, SubscriptionHub};

/// Authoritative KeyNexus host runtime (`KF-09` local loop + optional `KF-10` control epoch).
///
/// Manages profiles, multi-config settings, explicit selection, local credential
/// slots, non-secret subscriptions, verified dispatch admission, optional external
/// control epochs, and two-phase graceful shutdown.
pub struct LocalNexusRuntime {
    host_run_id: HostRunId,
    host_meta: HostSlotMetadata,
    host_gate: Arc<RuntimeGate>,
    write_pool: Arc<BoundedPool>,
    view_pool: Arc<BoundedPool>,
    attempt_pool: Arc<BoundedPool>,
    subscriptions: Arc<SubscriptionHub>,
    issued_slot_ids: Arc<IssuedIdRegistry>,
    issued_instance_ids: IssuedIdRegistry,
    issued_epoch_ids: IssuedIdRegistry,
    issued_attempt_ids: IssuedIdRegistry,
    slots: Arc<RwLock<BTreeMap<SlotId, Arc<SlotCore>>>>,
    profiles: Arc<BTreeMap<ProfileId, Arc<ProfileDirectory>>>,
    active_control: Arc<Mutex<Option<Arc<ControlRuntimeInner>>>>,
}

impl LocalNexusRuntime {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        host_run_id: HostRunId,
        host_meta: HostSlotMetadata,
        host_gate: Arc<RuntimeGate>,
        write_pool: Arc<BoundedPool>,
        view_pool: Arc<BoundedPool>,
        attempt_pool: Arc<BoundedPool>,
        subscriptions: Arc<SubscriptionHub>,
        issued_slot_ids: Arc<IssuedIdRegistry>,
        issued_instance_ids: IssuedIdRegistry,
        issued_epoch_ids: IssuedIdRegistry,
        issued_attempt_ids: IssuedIdRegistry,
        slots: Arc<RwLock<BTreeMap<SlotId, Arc<SlotCore>>>>,
        profiles: Arc<BTreeMap<ProfileId, Arc<ProfileDirectory>>>,
    ) -> Self {
        let active_control = Arc::new(Mutex::new(None));
        drop(active_control.lock());
        Self {
            host_run_id,
            host_meta,
            host_gate,
            write_pool,
            view_pool,
            attempt_pool,
            subscriptions,
            issued_slot_ids,
            issued_instance_ids,
            issued_epoch_ids,
            issued_attempt_ids,
            slots,
            profiles,
            active_control,
        }
    }

    /// Returns this runtime's unique `hostRunId`.
    #[must_use]
    pub const fn host_run_id(&self) -> HostRunId {
        self.host_run_id
    }

    /// Returns the host application identifier.
    #[must_use]
    pub fn application_id(&self) -> &ApplicationId {
        &self.host_meta.application_id
    }

    /// Returns the optional host application version label.
    #[must_use]
    pub fn application_version(&self) -> Option<&VersionLabel> {
        self.host_meta.application_version.as_ref()
    }

    /// Returns the current lifecycle state (`Serving`, `Draining`, or `Stopped`).
    #[must_use]
    pub fn lifecycle_state(&self) -> RuntimeLifecycleState {
        self.host_gate.lifecycle_state()
    }

    /// Returns the number of currently active in-flight host registrations.
    #[must_use]
    pub fn active_registrations(&self) -> usize {
        self.host_gate.active_registrations()
    }

    /// Explicitly starts a new control epoch while this host runtime is `Serving` (`KF-10`).
    ///
    /// Rejects starting a new epoch while a previous control epoch is still `Serving` or
    /// `Draining`, or when the supplied monotonic clock fails initial verification.
    /// Does not modify any existing `Baseline` value, selection, or slot `rev`.
    pub fn start_control(&self, config: ControlStartConfig) -> Result<ControlRuntime, NexusError> {
        if self.host_gate.is_stop_requested() {
            return Err(NexusError::RuntimeStopping);
        }
        let mut active = self
            .active_control
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        if let Some(existing) = active.as_ref() {
            if !existing.control_gate.is_drained() {
                return Err(NexusError::Busy);
            }
            *active = None;
        }

        let instance_id = InstanceId::from_bytes(
            self.issued_instance_ids
                .issue()
                .map_err(|_| NexusError::LimitExceeded)?,
        );
        let epoch = EpochId::from_bytes(
            self.issued_epoch_ids
                .issue()
                .map_err(|_| NexusError::LimitExceeded)?,
        );

        let inner = ControlRuntimeInner::new(
            self.host_run_id,
            instance_id,
            epoch,
            self.host_meta.clone(),
            config,
            Arc::clone(&self.host_gate),
            Arc::clone(&self.issued_slot_ids),
            Arc::clone(&self.slots),
            Arc::clone(&self.profiles),
            Arc::clone(&self.subscriptions),
        )?;
        *active = Some(Arc::clone(&inner));
        Ok(ControlRuntime { inner })
    }

    /// Returns the currently active control runtime handle, if any.
    #[must_use]
    pub fn active_control(&self) -> Option<ControlRuntime> {
        let active = self.active_control.lock().ok()?;
        active.as_ref().map(|inner| ControlRuntime {
            inner: Arc::clone(inner),
        })
    }

    /// Gracefully stops the active control epoch without stopping the host runtime.
    ///
    /// Preserves `Baseline` values, selections, and monotonic slot `rev`, while clearing
    /// grants, external leases, pending confirmations, read approvals, and receipts.
    pub fn stop_control(&self, deadline: ShutdownDeadline) -> Result<(), NexusError> {
        let existing = {
            let guard = self
                .active_control
                .lock()
                .map_err(|_| NexusError::Unavailable)?;
            guard.clone()
        };
        let Some(control) = existing else {
            return Ok(());
        };
        control.stop(deadline)?;
        let mut guard = self
            .active_control
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        if guard
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, &control))
        {
            *guard = None;
        }
        Ok(())
    }

    /// Returns a trusted local administration handle scoped to `slot_id`.
    pub fn local_admin(&self, slot_id: SlotId) -> Result<LocalSlotAdmin, NexusError> {
        let slot = self.slot(slot_id)?;
        Ok(LocalSlotAdmin {
            host_run_id: self.host_run_id,
            slot,
            host_gate: Arc::clone(&self.host_gate),
            write_pool: Arc::clone(&self.write_pool),
            view_pool: Arc::clone(&self.view_pool),
            subscriptions: Arc::clone(&self.subscriptions),
            active_control: Arc::clone(&self.active_control),
        })
    }

    /// Returns the display label of a registered profile.
    pub fn profile_label(&self, profile_id: &ProfileId) -> Result<DisplayLabel, NexusError> {
        self.profile(profile_id)?.profile_label()
    }

    /// Returns a non-secret snapshot of one setting object.
    pub fn setting_snapshot(
        &self,
        profile_id: &ProfileId,
        setting_id: SettingId,
    ) -> Result<SettingSnapshot, NexusError> {
        self.profile(profile_id)?.setting_snapshot(setting_id)
    }

    /// Lists non-secret snapshots of all settings in `profile_id`.
    pub fn list_settings(
        &self,
        profile_id: &ProfileId,
    ) -> Result<Vec<SettingSnapshot>, NexusError> {
        self.profile(profile_id)?.list_settings()
    }

    /// Returns the current non-secret selection snapshot for `profile_id`.
    pub fn selection_snapshot(
        &self,
        profile_id: &ProfileId,
    ) -> Result<SelectionSnapshot, NexusError> {
        self.profile(profile_id)?.selection_snapshot()
    }

    /// Renames a local setting (`settingRev` advances; `dispatchRev` does not change).
    pub fn rename_setting(
        &self,
        profile_id: &ProfileId,
        setting_id: SettingId,
        if_setting_rev: u64,
        new_label: DisplayLabel,
    ) -> Result<u64, NexusError> {
        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;
        let rev = profile.rename_setting(&reg, setting_id, if_setting_rev, new_label)?;
        self.subscriptions.notify_change();
        Ok(rev)
    }

    /// Adds a model definition to a setting after validating against its approved binding.
    pub fn add_model(
        &self,
        profile_id: &ProfileId,
        setting_id: SettingId,
        if_setting_rev: u64,
        spec: ModelSpec,
    ) -> Result<(ModelEntryId, u64), NexusError> {
        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;
        let res = profile.add_model(&reg, setting_id, if_setting_rev, spec)?;
        self.subscriptions.notify_change();
        Ok(res)
    }

    /// Renames a model entry (`settingRev` advances; `dispatchRev` does not change).
    pub fn rename_model(
        &self,
        profile_id: &ProfileId,
        setting_id: SettingId,
        if_setting_rev: u64,
        model_entry_id: ModelEntryId,
        new_label: DisplayLabel,
    ) -> Result<u64, NexusError> {
        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;
        let rev =
            profile.rename_model(&reg, setting_id, if_setting_rev, model_entry_id, new_label)?;
        self.subscriptions.notify_change();
        Ok(rev)
    }

    /// Enables or disables a model entry (advances both `settingRev` and `dispatchRev`; preserves selection).
    pub fn set_model_enabled(
        &self,
        profile_id: &ProfileId,
        setting_id: SettingId,
        if_setting_rev: u64,
        model_entry_id: ModelEntryId,
        enabled: bool,
    ) -> Result<u64, NexusError> {
        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;
        let rev =
            profile.set_model_enabled(&reg, setting_id, if_setting_rev, model_entry_id, enabled)?;
        self.subscriptions.notify_change();
        Ok(rev)
    }

    /// Removes a model entry (advances `settingRev` and `dispatchRev`; preserves user selection intent).
    pub fn remove_model(
        &self,
        profile_id: &ProfileId,
        setting_id: SettingId,
        if_setting_rev: u64,
        model_entry_id: ModelEntryId,
    ) -> Result<u64, NexusError> {
        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;
        let rev = profile.remove_model(&reg, setting_id, if_setting_rev, model_entry_id)?;
        self.subscriptions.notify_change();
        Ok(rev)
    }

    /// Sets or clears an independent host-level dispatch block for `(bindingId, providerModelId, operation)`.
    pub fn set_host_model_block(
        &self,
        profile_id: &ProfileId,
        setting_id: SettingId,
        provider_model_id: ProviderModelId,
        operation: OperationKind,
        blocked: bool,
    ) -> Result<u64, NexusError> {
        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;
        let dispatch_rev = profile.set_host_model_block(
            &reg,
            setting_id,
            provider_model_id,
            operation,
            blocked,
        )?;
        self.subscriptions.notify_change();
        Ok(dispatch_rev)
    }

    /// Disables or re-enables a setting locally without altering user selection.
    pub fn set_setting_disabled(
        &self,
        profile_id: &ProfileId,
        setting_id: SettingId,
        disabled: bool,
    ) -> Result<u64, NexusError> {
        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;
        let dispatch_rev = profile.set_setting_disabled(&reg, setting_id, disabled)?;
        self.subscriptions.notify_change();
        Ok(dispatch_rev)
    }

    /// Explicitly confirms the user's active setting, model, and operation selection.
    pub fn confirm_selection(
        &self,
        expected_selection_rev: u64,
        spec: SelectionSpec,
    ) -> Result<SelectionSnapshot, NexusError> {
        let profile = self.profile(&spec.profile_id)?;
        let reg = self.host_gate.register()?;
        let snap = profile.confirm_selection(&reg, expected_selection_rev, spec)?;
        self.subscriptions.notify_change();
        Ok(snap)
    }

    /// Explicitly clears the active selection for `profile_id`.
    pub fn clear_selection(
        &self,
        profile_id: &ProfileId,
        expected_selection_rev: u64,
    ) -> Result<SelectionSnapshot, NexusError> {
        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;
        let snap = profile.clear_selection(&reg, expected_selection_rev)?;
        self.subscriptions.notify_change();
        Ok(snap)
    }

    /// Prepares a single dispatch attempt for the current selection in `profile_id`.
    ///
    /// Registers the attempt on the host gate and reserves a bounded attempt slot BEFORE any
    /// transport dial occurs. If the selected slot currently holds a `Leased` credential, also
    /// registers the attempt on the active control epoch so admission can acquire `Host -> Control`
    /// dual permits without blocking local `Baseline` paths (`27-runtime-lifecycle-contract.md`).
    pub fn prepare_selected_dispatch(
        &self,
        profile_id: &ProfileId,
    ) -> Result<PreparedAttempt, NexusError> {
        let profile = self.profile(profile_id)?;
        let registration = self.host_gate.register()?;
        let attempt_lease = self.attempt_pool.try_reserve()?;
        let resolved = profile.resolve_selected_for_prepare()?;
        let slot = self.slot(resolved.slot_id)?;
        let slot_state = slot.snapshot()?.state;

        let control = if slot_state == SlotStateKind::Leased {
            let ctrl = self.active_control().ok_or(NexusError::Unavailable)?;
            let (control_runtime, control_registration, control_attempt_lease, clock_guard) =
                ctrl.reserve_dispatch_control()?;
            Some(PreparedControlAttempt {
                control_runtime,
                control_registration,
                _control_attempt_lease: control_attempt_lease,
                clock_guard,
            })
        } else {
            None
        };

        let attempt_id = AttemptId::from_bytes(self.issued_attempt_ids.issue()?);
        Ok(PreparedAttempt {
            host_run_id: self.host_run_id,
            attempt_id,
            profile_id: profile_id.clone(),
            setting_id: resolved.setting_id,
            model_entry_id: resolved.model_entry_id,
            provider_model_id: resolved.provider_model_id,
            slot_id: resolved.slot_id,
            binding_id: resolved.binding_id,
            destination: resolved.destination,
            operation: resolved.operation,
            selection_rev: resolved.selection_rev,
            dispatch_rev: resolved.dispatch_rev,
            registration,
            _attempt_lease: attempt_lease,
            control,
            cancelled: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Authoritative admission point for a prepared dispatch attempt bound to a
    /// [`VerifiedConnection`].
    ///
    /// Acquires locks in strict `profile lock -> single slot lock -> short CommitPermit(s)`
    /// order (`Host` alone for `Baseline`, `Host -> Control` for `Leased`).
    pub fn admit_prepared_auth_into<const N: usize>(
        &self,
        attempt: &PreparedAttempt,
        verified_conn: &VerifiedConnection,
        out: &mut AuthBuffer<N>,
    ) -> Result<AdmittedDispatch, NexusError> {
        out.clear();
        if attempt.is_cancelled() {
            return Err(NexusError::Forbidden);
        }
        if attempt.host_run_id != self.host_run_id
            || verified_conn.host_run_id != self.host_run_id
            || verified_conn.attempt_id != attempt.attempt_id
        {
            return Err(NexusError::WrongTarget);
        }
        if verified_conn.destination != attempt.destination {
            return Err(NexusError::DestinationMismatch);
        }
        if !attempt.registration.belongs_to(&self.host_gate) {
            return Err(NexusError::WrongTarget);
        }

        let profile = self.profile(&attempt.profile_id)?;
        let slot = self.slot(attempt.slot_id)?;

        // Strict lock order (`12-rust-sdk.md` §6): profile lock -> single slot lock -> short permit(s).
        let profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let current = resolve_current_selection(&profile_inner)?;
        if current.selection_rev != attempt.selection_rev
            || current.setting_id != attempt.setting_id
            || current.model_entry_id != attempt.model_entry_id
            || current.operation != attempt.operation
            || current.dispatch_rev != attempt.dispatch_rev
            || current.slot_id != attempt.slot_id
            || current.binding_id != attempt.binding_id
            || current.destination != attempt.destination
        {
            return Err(NexusError::Conflict);
        }

        let verified_ref = VerifiedDestinationRef {
            host_run_id: self.host_run_id,
            slot_id: attempt.slot_id,
            binding_id: attempt.binding_id,
        };
        let admission = slot.admit_auth_into_with_control(
            &attempt.registration,
            attempt.control_admission_context(),
            verified_ref,
            None,
            out,
        )?;
        drop(profile_inner);

        Ok(AdmittedDispatch {
            admission,
            setting_id: attempt.setting_id,
            model_entry_id: attempt.model_entry_id,
            provider_model_id: attempt.provider_model_id.clone(),
            operation: attempt.operation,
            destination: attempt.destination.clone(),
        })
    }

    /// Subscribes to bounded non-secret `change_seq` watermarks for this runtime.
    pub fn subscribe(&self) -> Result<Subscription, NexusError> {
        if self.host_gate.is_stop_requested() {
            return Err(NexusError::RuntimeStopping);
        }
        self.subscriptions.subscribe()
    }

    /// Executes `f` inside a callback scope for this runtime so re-entrant calls
    /// to [`Self::stop`] fail immediately with [`NexusError::CallbackReentrancy`].
    pub fn enter_callback_scope<F, R>(&self, f: F) -> R
    where
        F: FnOnce() -> R,
    {
        self.host_gate.enter_callback_scope(f)
    }

    /// Requests graceful stop without waiting (transitions immediately to `Draining`).
    pub fn request_stop(&self) {
        self.host_gate.request_stop();
        if let Some(ctrl) = self.active_control() {
            ctrl.request_stop();
        }
        self.subscriptions.close_all();
    }

    /// Requests graceful stop, stops any active control epoch, seals the commit fence, and waits
    /// up to `deadline` for every in-flight attempt and registration to complete cleanup (`Stopped`).
    pub fn stop(&self, deadline: ShutdownDeadline) -> Result<(), NexusError> {
        if self.host_gate.is_in_callback_scope() {
            return Err(NexusError::CallbackReentrancy);
        }
        let start = std::time::Instant::now();
        self.request_stop();
        let remaining_for_ctrl = deadline.as_duration().saturating_sub(start.elapsed());
        self.stop_control(ShutdownDeadline::from_duration(remaining_for_ctrl))?;

        let remaining_for_seal = deadline.as_duration().saturating_sub(start.elapsed());
        self.host_gate
            .wait_sealed(ShutdownDeadline::from_duration(remaining_for_seal))?;
        self.subscriptions.close_all();
        let remaining = deadline.as_duration().saturating_sub(start.elapsed());
        self.host_gate
            .wait_drained(ShutdownDeadline::from_duration(remaining))?;

        // After final seal & drain, zeroize all slot secrets and grants in memory.
        let slot_list: Vec<Arc<SlotCore>> = {
            let guard = self.slots.read().map_err(|_| NexusError::Unavailable)?;
            guard.values().cloned().collect()
        };
        for slot in slot_list {
            let _ = slot.block_and_disarm();
        }
        Ok(())
    }

    fn profile(&self, profile_id: &ProfileId) -> Result<&Arc<ProfileDirectory>, NexusError> {
        self.profiles.get(profile_id).ok_or(NexusError::NotFound)
    }

    fn slot(&self, slot_id: SlotId) -> Result<Arc<SlotCore>, NexusError> {
        let guard = self.slots.read().map_err(|_| NexusError::Unavailable)?;
        guard.get(&slot_id).cloned().ok_or(NexusError::NotFound)
    }
}

/// Trusted local administration handle scoped to one slot within a [`LocalNexusRuntime`].
pub struct LocalSlotAdmin {
    host_run_id: HostRunId,
    slot: Arc<SlotCore>,
    host_gate: Arc<RuntimeGate>,
    write_pool: Arc<BoundedPool>,
    view_pool: Arc<BoundedPool>,
    subscriptions: Arc<SubscriptionHub>,
    active_control: Arc<Mutex<Option<Arc<ControlRuntimeInner>>>>,
}

impl LocalSlotAdmin {
    /// Returns the owning host runtime identifier.
    #[must_use]
    pub const fn host_run_id(&self) -> HostRunId {
        self.host_run_id
    }

    /// Returns the managed slot identifier.
    #[must_use]
    pub fn slot_id(&self) -> SlotId {
        self.slot.slot_id()
    }

    /// Sets or replaces this slot's local baseline credential (`SetLocal`).
    pub fn set_local(&self, if_rev: u64, secret: SecretInput<'_>) -> Result<u64, NexusError> {
        let reg = self.host_gate.register()?;
        let prepared = self
            .slot
            .prepare_local_set(if_rev, secret, &self.write_pool)?;
        let rev = self.slot.set_local(&reg, prepared)?;
        self.subscriptions.notify_change();
        Ok(rev)
    }

    /// Clears this slot's local baseline value or fences an already-blocked slot (`ClearLocal`).
    pub fn clear_local(&self, if_rev: u64) -> Result<u64, NexusError> {
        let reg = self.host_gate.register()?;
        let rev = self.slot.clear_local(&reg, if_rev)?;
        self.subscriptions.notify_change();
        Ok(rev)
    }

    /// Emergency stop (`BlockAndDisarm`), bypassing ordinary registration, control queues, and clocks.
    pub fn block_and_disarm(&self) -> Result<u64, NexusError> {
        let rev = self.slot.block_and_disarm()?;
        self.subscriptions.notify_change();
        Ok(rev)
    }

    /// Permanently closes this slot (`CloseSlot`).
    pub fn close_slot(&self) -> Result<(), NexusError> {
        self.slot.close_slot()?;
        self.subscriptions.notify_change();
        Ok(())
    }

    /// Atomically updates this slot's access policy (`SetAccessPolicy`).
    pub fn set_access_policy(
        &self,
        if_rev: u64,
        policy: SlotAccessPolicy,
    ) -> Result<u64, NexusError> {
        let reg = self.host_gate.register()?;
        let rev = self.slot.set_access_policy(&reg, if_rev, policy)?;
        self.subscriptions.notify_change();
        Ok(rev)
    }

    /// Updates this slot's trusted organization policy gate.
    pub fn set_organization_allows(&self, allowed: bool) -> Result<(), NexusError> {
        let reg = self.host_gate.register()?;
        self.slot.set_organization_allows(&reg, allowed)
    }

    /// Pauses temporary external credential writes without revoking grants (`PauseExternal`).
    pub fn pause_external(&self, if_rev: u64) -> Result<u64, NexusError> {
        let reg = self.host_gate.register()?;
        let rev = self.slot.pause_external(&reg, if_rev)?;
        self.subscriptions.notify_change();
        Ok(rev)
    }

    /// Enables temporary external credential writes when control is ready and policy allows (`AllowExternal`).
    pub fn allow_external(&self, if_rev: u64) -> Result<u64, NexusError> {
        let reg = self.host_gate.register()?;
        let control_ready = self
            .active_control
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .is_some_and(|ctrl| ctrl.is_ready());
        let rev = self.slot.allow_external(&reg, if_rev, control_ready)?;
        self.subscriptions.notify_change();
        Ok(rev)
    }

    /// Trusted local revocation of one grant (`RemoveGrant`), independent of control clocks.
    pub fn remove_grant(&self, expected_grant_id: GrantId) -> Result<(u64, bool), NexusError> {
        let (rev, removed) = self.slot.remove_grant(expected_grant_id)?;
        if removed {
            self.subscriptions.notify_change();
        }
        Ok((rev, removed))
    }

    /// Lists live grants on this slot for the trusted host management UI (`10-multi-control.md`).
    pub fn list_grants(&self) -> Result<Vec<GrantSummary>, NexusError> {
        let ctrl = self
            .active_control
            .lock()
            .map_err(|_| NexusError::Unavailable)?
            .clone();
        let Some(ctrl) = ctrl else {
            return Ok(Vec::new());
        };
        self.slot
            .list_grants(ctrl.control_runtime_id, &ctrl.clock_guard)
    }

    /// Sets an optional host-local UI display label for one grant (never sent on wire).
    pub fn set_grant_host_display_name(
        &self,
        grant_id: GrantId,
        display_name: Option<String>,
    ) -> Result<(), NexusError> {
        self.slot
            .set_grant_host_display_name(grant_id, display_name)
    }

    /// Trusted local viewing of the current API key into a dedicated [`RevealBuffer`].
    ///
    /// Automatically checks control epoch & clock dependency when the slot holds a `Leased` value.
    pub fn get_key_into<const N: usize>(
        &self,
        expected_credential_rev: u64,
        out: &mut RevealBuffer<N>,
    ) -> Result<usize, NexusError> {
        out.clear();
        let reg = self.host_gate.register()?;
        let state = self.slot.snapshot()?.state;
        if state == SlotStateKind::Leased {
            let ctrl_inner = self
                .active_control
                .lock()
                .map_err(|_| NexusError::Unavailable)?
                .clone()
                .ok_or(NexusError::Unavailable)?;
            let ctrl = ControlRuntime { inner: ctrl_inner };
            let (control_runtime, control_reg, clock_guard) = ctrl.register_control_op()?;
            let ctx = ControlAdmissionContext {
                control_registration: &control_reg,
                control_runtime,
                clock: &clock_guard,
            };
            self.slot.get_key_into_with_control(
                &reg,
                Some(ctx),
                &self.view_pool,
                expected_credential_rev,
                out,
            )
        } else {
            self.slot
                .get_key_into(&reg, &self.view_pool, expected_credential_rev, out)
        }
    }

    /// Returns a non-secret public snapshot of this slot.
    pub fn snapshot(&self) -> Result<SlotSnapshot, NexusError> {
        self.slot.snapshot()
    }
}
