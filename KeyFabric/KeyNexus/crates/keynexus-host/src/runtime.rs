use std::collections::BTreeMap;
use std::sync::Arc;

use keynexus_core::{
    AuthBuffer, BoundedPool, RevealBuffer, RuntimeGate, SecretInput, SlotCore,
    VerifiedDestinationRef,
};
use keynexus_types::{
    ApplicationId, AttemptId, DisplayLabel, HostRunId, ModelEntryId, NexusError, OperationKind,
    ProfileId, ProviderModelId, RuntimeLifecycleState, SettingId, ShutdownDeadline,
    SlotAccessPolicy, SlotId, SlotSnapshot, VersionLabel,
};

use crate::directory::{
    ModelSpec, ProfileDirectory, SelectionSnapshot, SelectionSpec, SettingSnapshot,
    resolve_current_selection,
};
use crate::dispatch::{AdmittedDispatch, PreparedAttempt, VerifiedConnection};
use crate::id_gen::IssuedIdRegistry;
use crate::subscription::{Subscription, SubscriptionHub};

/// Authoritative local-only KeyNexus host runtime (`KF-09`, I1 baseline).
///
/// Manages profiles, multi-config settings, explicit selection, local credential
/// slots, non-secret subscriptions, verified dispatch admission, and two-phase
/// graceful shutdown. Never enables external control listeners or IPC.
pub struct LocalNexusRuntime {
    host_run_id: HostRunId,
    application_id: ApplicationId,
    application_version: Option<VersionLabel>,
    host_gate: Arc<RuntimeGate>,
    write_pool: Arc<BoundedPool>,
    view_pool: Arc<BoundedPool>,
    attempt_pool: Arc<BoundedPool>,
    subscriptions: Arc<SubscriptionHub>,
    issued_attempt_ids: IssuedIdRegistry,
    slots: BTreeMap<SlotId, Arc<SlotCore>>,
    profiles: BTreeMap<ProfileId, Arc<ProfileDirectory>>,
}

impl LocalNexusRuntime {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        host_run_id: HostRunId,
        application_id: ApplicationId,
        application_version: Option<VersionLabel>,
        host_gate: Arc<RuntimeGate>,
        write_pool: Arc<BoundedPool>,
        view_pool: Arc<BoundedPool>,
        attempt_pool: Arc<BoundedPool>,
        subscriptions: Arc<SubscriptionHub>,
        issued_attempt_ids: IssuedIdRegistry,
        slots: BTreeMap<SlotId, Arc<SlotCore>>,
        profiles: BTreeMap<ProfileId, Arc<ProfileDirectory>>,
    ) -> Self {
        Self {
            host_run_id,
            application_id,
            application_version,
            host_gate,
            write_pool,
            view_pool,
            attempt_pool,
            subscriptions,
            issued_attempt_ids,
            slots,
            profiles,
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
        &self.application_id
    }

    /// Returns the optional host application version label.
    #[must_use]
    pub fn application_version(&self) -> Option<&VersionLabel> {
        self.application_version.as_ref()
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

    /// Returns a trusted local administration handle scoped to `slot_id`.
    pub fn local_admin(&self, slot_id: SlotId) -> Result<LocalSlotAdmin, NexusError> {
        let slot = self.slots.get(&slot_id).ok_or(NexusError::NotFound)?;
        Ok(LocalSlotAdmin {
            host_run_id: self.host_run_id,
            slot: Arc::clone(slot),
            host_gate: Arc::clone(&self.host_gate),
            write_pool: Arc::clone(&self.write_pool),
            view_pool: Arc::clone(&self.view_pool),
            subscriptions: Arc::clone(&self.subscriptions),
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
    /// Registers the attempt on the host gate and reserves a bounded attempt slot
    /// BEFORE any transport dial occurs. Fails fast when no model is selected, the
    /// setting has zero models, the model is disabled/blocked, or the runtime is stopping.
    pub fn prepare_selected_dispatch(
        &self,
        profile_id: &ProfileId,
    ) -> Result<PreparedAttempt, NexusError> {
        let profile = self.profile(profile_id)?;
        let registration = self.host_gate.register()?;
        let attempt_lease = self.attempt_pool.try_reserve()?;
        let resolved = profile.resolve_selected_for_prepare()?;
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
            cancelled: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Authoritative admission point for a prepared dispatch attempt bound to a
    /// [`VerifiedConnection`].
    ///
    /// Acquires locks in strict `profile lock -> single slot lock -> host CommitPermit`
    /// order, re-verifies exact `host_run_id`, `selection_rev`, `dispatch_rev`, setting/model
    /// validity, host blocks, and verified destination, then copies the current API key into
    /// `out`. Clears `out` on every failure path.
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
        let slot = self
            .slots
            .get(&attempt.slot_id)
            .ok_or(NexusError::NotFound)?;

        // Strict lock order (`12-rust-sdk.md` §6): profile lock -> single slot lock -> short CommitPermit.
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
        let admission = slot.admit_auth_into(&attempt.registration, verified_ref, None, out)?;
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
        self.subscriptions.close_all();
    }

    /// Requests graceful stop, seals the commit fence, and waits up to `deadline`
    /// for every in-flight attempt and registration to complete cleanup (`Stopped`).
    ///
    /// On timeout, returns [`NexusError::ShutdownTimeout`] while remaining in `Draining`
    /// so callers may retry waiting after in-flight attempts finish.
    pub fn stop(&self, deadline: ShutdownDeadline) -> Result<(), NexusError> {
        let start = std::time::Instant::now();
        self.host_gate.wait_sealed(deadline)?;
        self.subscriptions.close_all();
        let remaining = deadline.as_duration().saturating_sub(start.elapsed());
        self.host_gate
            .wait_drained(ShutdownDeadline::from_duration(remaining))?;
        // After final seal & drain, zeroize all slot secrets in memory.
        for slot in self.slots.values() {
            let _ = slot.block_and_disarm();
        }
        Ok(())
    }

    fn profile(&self, profile_id: &ProfileId) -> Result<&Arc<ProfileDirectory>, NexusError> {
        self.profiles.get(profile_id).ok_or(NexusError::NotFound)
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

    /// Emergency stop (`BlockAndDisarm`), bypassing ordinary registration and write pools.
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

    /// Pauses temporary external credential writes (`PauseExternal`).
    pub fn pause_external(&self, if_rev: u64) -> Result<u64, NexusError> {
        let reg = self.host_gate.register()?;
        let rev = self.slot.pause_external(&reg, if_rev)?;
        self.subscriptions.notify_change();
        Ok(rev)
    }

    /// Attempts to allow external credential writes (`AllowExternal`).
    ///
    /// Always returns [`NexusError::Unavailable`] in [`LocalNexusRuntime`] because
    /// external control is not enabled.
    pub fn allow_external(&self, if_rev: u64) -> Result<u64, NexusError> {
        let reg = self.host_gate.register()?;
        self.slot.allow_external(&reg, if_rev, false)
    }

    /// Trusted local viewing of the current API key into a dedicated [`RevealBuffer`].
    pub fn get_key_into<const N: usize>(
        &self,
        expected_credential_rev: u64,
        out: &mut RevealBuffer<N>,
    ) -> Result<usize, NexusError> {
        out.clear();
        let reg = self.host_gate.register()?;
        self.slot
            .get_key_into(&reg, &self.view_pool, expected_credential_rev, out)
    }

    /// Returns a non-secret public snapshot of this slot.
    pub fn snapshot(&self) -> Result<SlotSnapshot, NexusError> {
        self.slot.snapshot()
    }
}
