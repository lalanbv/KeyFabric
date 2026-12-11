use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, RwLock};

use keynexus_core::{
    AuthBuffer, BoundedPool, ControlAdmissionContext, HostSlotMetadata, RevealBuffer, RuntimeGate,
    SecretInput, SlotCore, VerifiedDestinationRef,
};
use keynexus_types::limits::{MAX_ISSUED_SLOT_IDS_PER_HOST, MAX_SLOTS_PER_HOST};
use keynexus_types::{
    ApplicationId, AttemptId, CatalogEvidence, ControlRuntimeId, DisplayLabel, EpochId, GrantId,
    GrantSummary, HostRunId, InstanceId, ModelEntryId, NexusError, OperationKind, OwnerId,
    ProfileId, ProviderBinding, ProviderModelId, RuntimeLifecycleState, SelectedSource, SettingId,
    SettingObjectAcl, SettingOwner, SettingUseAuthority, ShutdownDeadline, SlotAccessPolicy,
    SlotId, SlotSnapshot, SlotSpec, SlotStateKind, SourceIntentRecord, SwitchId, UseAuthId,
    VersionLabel,
};

use crate::builder::{LocalSettingSpec, RegisteredLocalSetting};
use crate::control::{
    ControlRuntime, ControlRuntimeInner, ControlStartConfig, PreparedControlAttempt,
};
use crate::directory::{
    ModelEntry, ModelSpec, ProfileDirectory, SelectionSnapshot, SelectionSpec, SettingEntry,
    SettingSnapshot, resolve_current_selection,
};
use crate::dispatch::{
    AdmittedDispatch, DispatchedRoute, ExistingDispatchHandle, NoAuthDispatchHandle,
    PreparedAttempt, SourceSwitchHandle, VerifiedConnection,
};
use crate::id_gen::{IssuedIdRegistry, next_unique_bytes};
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
            profiles: Arc::clone(&self.profiles),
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

    /// Returns the non-secret [`SourceIntentRecord`] for `profile_id` (`14-existing-app-integration.md`).
    pub fn source_intent_record(
        &self,
        profile_id: &ProfileId,
    ) -> Result<SourceIntentRecord, NexusError> {
        self.profile(profile_id)?.source_intent_record()
    }

    /// Returns the number of currently active dispatches tracked on `profile_id`.
    pub fn profile_in_flight_dispatches(
        &self,
        profile_id: &ProfileId,
    ) -> Result<usize, NexusError> {
        Ok(self.profile(profile_id)?.in_flight_dispatches())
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

    /// Updates a model entry's descriptive [`CatalogEvidence`] (never grants dispatch authority).
    pub fn set_model_catalog_evidence(
        &self,
        profile_id: &ProfileId,
        setting_id: SettingId,
        model_entry_id: ModelEntryId,
        evidence: CatalogEvidence,
    ) -> Result<(), NexusError> {
        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;
        profile.set_model_catalog_evidence(&reg, setting_id, model_entry_id, evidence)?;
        self.subscriptions.notify_change();
        Ok(())
    }

    /// Trusted host approval binding a setting (or external draft) to a canonical credential slot
    /// in the SAME profile with the SAME `bindingId`, attaching an explicit [`SettingUseAuthority`]
    /// (`15-visibility-getkey-sharing-hotreload.md` §使用权在发送时单独检查).
    ///
    /// Pass `grant_dependency = None` for independent local `use`, or
    /// `Some((control_runtime, grant_id))` to bind `use` to that exact grant on `source_slot_id`.
    pub fn approve_setting_binding_and_use(
        &self,
        profile_id: &ProfileId,
        setting_id: SettingId,
        binding: ProviderBinding,
        source_slot_id: SlotId,
        grant_dependency: Option<(ControlRuntimeId, GrantId)>,
    ) -> Result<(u64, SettingUseAuthority), NexusError> {
        binding.validate()?;
        let slot = self.slot(source_slot_id)?;
        if &slot.spec().profile_id != profile_id || slot.spec().binding_id != binding.binding_id {
            return Err(NexusError::WrongTarget);
        }
        let use_auth_id = UseAuthId::from_bytes(next_unique_bytes());
        let use_authority = match grant_dependency {
            None => SettingUseAuthority::IndependentLocal { use_auth_id },
            Some((control_runtime, grant_id)) => SettingUseAuthority::GrantDependent {
                use_auth_id,
                control_runtime,
                grant_id,
            },
        };
        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;
        let dispatch_rev = profile.approve_setting_binding_and_use(
            &reg,
            setting_id,
            binding,
            source_slot_id,
            use_authority,
        )?;
        self.subscriptions.notify_change();
        Ok((dispatch_rev, use_authority))
    }

    /// Revokes a setting's runtime `use` authority without touching unrelated settings or the
    /// canonical slot (`15` §撤销与移除).
    pub fn revoke_setting_use(
        &self,
        profile_id: &ProfileId,
        setting_id: SettingId,
    ) -> Result<u64, NexusError> {
        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;
        let dispatch_rev = profile.revoke_setting_use(&reg, setting_id)?;
        self.subscriptions.notify_change();
        Ok(dispatch_rev)
    }

    /// Grants, updates, or revokes a per-grant, per-object sharing ACL (`view` / `copy`) on
    /// `setting_id` inside `control_runtime` (`15` §多 KeyScout 共享与独立编辑).
    pub fn set_setting_object_acl(
        &self,
        profile_id: &ProfileId,
        control_runtime: ControlRuntimeId,
        grant_id: GrantId,
        setting_id: SettingId,
        acl: SettingObjectAcl,
    ) -> Result<(), NexusError> {
        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;
        profile.set_setting_object_acl(&reg, control_runtime, grant_id, setting_id, acl)?;
        self.subscriptions.notify_change();
        Ok(())
    }

    /// Deletes a single setting row (`17-multi-config-catalog.md` §4):
    /// blocks & removes the setting, clears its ACLs, preserves user selection intent without
    /// silently switching, and never cascades to other settings.
    pub fn delete_setting(
        &self,
        profile_id: &ProfileId,
        setting_id: SettingId,
    ) -> Result<(), NexusError> {
        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;
        profile.delete_setting(&reg, setting_id)?;
        self.subscriptions.notify_change();
        Ok(())
    }

    /// Closes a canonical credential slot with reference protection (`17-multi-config-catalog.md` §4).
    ///
    /// Returns [`NexusError::Conflict`] when `force_revoke_dependents == false` and any setting
    /// still holds an active `use` reference to `slot_id`. When `force_revoke_dependents == true`,
    /// atomically revokes and disables all dependent settings first, then closes the slot.
    pub fn close_canonical_slot(
        &self,
        profile_id: &ProfileId,
        slot_id: SlotId,
        force_revoke_dependents: bool,
    ) -> Result<usize, NexusError> {
        let slot = self.slot(slot_id)?;
        if &slot.spec().profile_id != profile_id {
            return Err(NexusError::WrongTarget);
        }
        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;
        let revoked_count =
            profile.prepare_close_canonical_slot(&reg, slot_id, force_revoke_dependents)?;
        slot.close_slot()?;
        self.subscriptions.notify_change();
        Ok(revoked_count)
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

    /// Explicitly confirms a unified [`SelectedSource`] (`Existing`, `Nexus`, or `NoAuth`)
    /// for `profile_id` when no scoped switch is active (`14-existing-app-integration.md` §2).
    pub fn confirm_source_selection(
        &self,
        profile_id: &ProfileId,
        expected_selection_rev: u64,
        source: SelectedSource,
    ) -> Result<SourceIntentRecord, NexusError> {
        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;
        let record = profile.confirm_source_selection(&reg, expected_selection_rev, source)?;
        self.subscriptions.notify_change();
        Ok(record)
    }

    /// Begins a scoped source switch on `profile_id`, immediately pausing new dispatches on
    /// THIS profile while keeping unrelated profiles open (`14-existing-app-integration.md` §4).
    ///
    /// Returns both the [`SourceSwitchHandle`] and the non-secret `PendingSwitch` [`SourceIntentRecord`]
    /// that a host may durably persist before calling [`Self::complete_source_switch`].
    pub fn begin_source_switch(
        &self,
        profile_id: &ProfileId,
        expected_selection_rev: u64,
        target: SelectedSource,
    ) -> Result<(SourceSwitchHandle, SourceIntentRecord), NexusError> {
        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;
        let switch_id = SwitchId::from_bytes(next_unique_bytes());
        let record =
            profile.begin_source_switch(&reg, expected_selection_rev, switch_id, target)?;
        self.subscriptions.notify_change();
        Ok((
            SourceSwitchHandle {
                host_run_id: self.host_run_id,
                profile_id: profile_id.clone(),
                switch_id,
            },
            record,
        ))
    }

    /// Waits up to `drain_deadline` for all in-flight dispatches on the switched profile to
    /// finish, then atomically commits the target source and opens new dispatches.
    ///
    /// Returns [`NexusError::ShutdownTimeout`] while keeping the profile in `PendingSwitch`
    /// if old legacy or managed dispatches have not drained yet.
    pub fn complete_source_switch(
        &self,
        handle: &SourceSwitchHandle,
        drain_deadline: ShutdownDeadline,
    ) -> Result<SourceIntentRecord, NexusError> {
        if handle.host_run_id != self.host_run_id {
            return Err(NexusError::WrongTarget);
        }
        let profile = self.profile(&handle.profile_id)?;
        let reg = self.host_gate.register()?;
        let record = profile.complete_source_switch(&reg, handle.switch_id, drain_deadline)?;
        self.subscriptions.notify_change();
        Ok(record)
    }

    /// Aborts an uncommitted pending source switch when the host proves original authority is intact.
    pub fn abort_source_switch_if_uncommitted(
        &self,
        handle: SourceSwitchHandle,
    ) -> Result<SourceIntentRecord, NexusError> {
        if handle.host_run_id != self.host_run_id {
            return Err(NexusError::WrongTarget);
        }
        let profile = self.profile(&handle.profile_id)?;
        let record = profile.abort_source_switch_if_uncommitted(handle.switch_id)?;
        self.subscriptions.notify_change();
        Ok(record)
    }

    /// Marks an interrupted or unknown switch outcome as `BlockedPendingConfirmation` so the
    /// profile never silently falls back to `Existing` (`14-existing-app-integration.md` §4).
    pub fn mark_source_switch_unknown(
        &self,
        handle: SourceSwitchHandle,
    ) -> Result<SourceIntentRecord, NexusError> {
        if handle.host_run_id != self.host_run_id {
            return Err(NexusError::WrongTarget);
        }
        let profile = self.profile(&handle.profile_id)?;
        let record = profile.mark_source_switch_unknown(handle.switch_id)?;
        self.subscriptions.notify_change();
        Ok(record)
    }

    /// Optional explicit adoption of a legacy `Existing` entry into a new KeyNexus local slot
    /// (`14-existing-app-integration.md` §2).
    ///
    /// Drains all in-flight dispatches on `profile_id` first; prepares the new slot with
    /// `local_secret` before publishing; atomically publishes the new setting, slot, and active
    /// `Nexus` selection. If any step fails before publication, the original `Existing` path
    /// stays untouched.
    #[allow(clippy::too_many_arguments)]
    pub fn adopt_existing_entry(
        &self,
        profile_id: &ProfileId,
        expected_selection_rev: u64,
        drain_deadline: ShutdownDeadline,
        spec: LocalSettingSpec,
        local_secret: SecretInput<'_>,
        selected_model_index: usize,
        operation: OperationKind,
    ) -> Result<(RegisteredLocalSetting, SourceIntentRecord), NexusError> {
        spec.binding.validate()?;
        spec.access_policy.validate()?;
        for model in &spec.initial_models {
            model.validate_against(&spec.binding)?;
        }
        let selected_model = spec
            .initial_models
            .get(selected_model_index)
            .ok_or(NexusError::NoModelSelected)?;
        if !spec.binding.allowed_operations.contains(operation)
            || !selected_model.operations.contains(operation)
        {
            return Err(NexusError::OperationNotAllowed);
        }

        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;

        // Prepare new slot and setting completely outside profile/slots locks.
        {
            let slots_guard = self.slots.read().map_err(|_| NexusError::Unavailable)?;
            if slots_guard.len() >= MAX_SLOTS_PER_HOST {
                return Err(NexusError::LimitExceeded);
            }
        }
        let slot_id = SlotId::from_bytes(
            self.issued_slot_ids
                .issue()
                .map_err(|_| NexusError::LimitExceeded)?,
        );
        let setting_id = SettingId::from_bytes(next_unique_bytes());
        let slot_spec = SlotSpec {
            profile_id: profile_id.clone(),
            binding_id: spec.binding.binding_id,
            provider_id: spec.binding.provider_id.clone(),
            endpoint_id: spec.binding.endpoint_id.clone(),
            slot_label: spec.slot_label,
            auth_mode: spec.binding.auth_mode,
            access_policy: spec.access_policy,
        };
        let slot = Arc::new(SlotCore::new(
            self.host_run_id,
            slot_id,
            slot_spec,
            Arc::clone(&self.host_gate),
        )?);
        let prepared_set = slot.prepare_local_set(0, local_secret, &self.write_pool)?;
        let _ = slot.set_local(&reg, prepared_set)?;

        let issued_models = IssuedIdRegistry::new(MAX_ISSUED_SLOT_IDS_PER_HOST);
        let mut model_map = BTreeMap::new();
        let mut model_entry_ids = Vec::with_capacity(spec.initial_models.len());
        for model_spec in spec.initial_models {
            let model_id = ModelEntryId::from_bytes(issued_models.issue()?);
            model_entry_ids.push(model_id);
            model_map.insert(
                model_id,
                ModelEntry {
                    model_entry_id: model_id,
                    provider_model_id: model_spec.provider_model_id,
                    label: model_spec.label,
                    operations: model_spec.operations,
                    enabled: model_spec.enabled,
                    catalog_evidence: CatalogEvidence::Unverified,
                },
            );
        }
        let selected_model_id = model_entry_ids[selected_model_index];

        // Gate and drain existing dispatches on this profile before publishing!
        let switch_id = SwitchId::from_bytes(next_unique_bytes());
        {
            let mut inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
            let _permit = reg.try_permit()?;
            if matches!(
                inner.source_state,
                keynexus_types::SourceIntentState::PendingSwitch { .. }
            ) {
                return Err(NexusError::Busy);
            }
            if inner.selection_rev != expected_selection_rev {
                return Err(NexusError::Conflict);
            }
            let prev = inner.source_state.clone();
            inner.previous_before_switch = Some(prev);
            inner.source_state = keynexus_types::SourceIntentState::PendingSwitch {
                switch_id,
                target: SelectedSource::Nexus {
                    setting_id,
                    model_entry_id: selected_model_id,
                    operation,
                },
            };
        }

        // Wait for in-flight legacy dispatches on this profile to drain.
        let until = std::time::Instant::now().checked_add(drain_deadline.as_duration());
        let mut profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
        while profile_inner.in_flight_dispatches > 0 {
            let remaining = match until {
                Some(end) => end.saturating_duration_since(std::time::Instant::now()),
                None => drain_deadline.as_duration(),
            };
            if remaining.is_zero() {
                // Uncommitted drain timeout: restore previous Existing state cleanly!
                if let Some(prev) = profile_inner.previous_before_switch.take() {
                    profile_inner.source_state = prev;
                }
                return Err(NexusError::ShutdownTimeout);
            }
            let (next_guard, timeout) = profile
                .dispatch_drained
                .wait_timeout(profile_inner, remaining)
                .map_err(|_| NexusError::Unavailable)?;
            profile_inner = next_guard;
            if timeout.timed_out() && profile_inner.in_flight_dispatches > 0 {
                if let Some(prev) = profile_inner.previous_before_switch.take() {
                    profile_inner.source_state = prev;
                }
                return Err(NexusError::ShutdownTimeout);
            }
        }

        // Publish setting, slot, and Active(Nexus) selection atomically.
        let mut slots_guard = self.slots.write().map_err(|_| NexusError::Unavailable)?;
        if slots_guard.len() >= MAX_SLOTS_PER_HOST {
            if let Some(prev) = profile_inner.previous_before_switch.take() {
                profile_inner.source_state = prev;
            }
            return Err(NexusError::LimitExceeded);
        }
        let _permit = reg.try_permit()?;
        let next_selection_rev = profile_inner
            .selection_rev
            .checked_add(1)
            .filter(|&r| r < u64::MAX)
            .ok_or(NexusError::Unavailable)?;
        profile_inner.settings.insert(
            setting_id,
            SettingEntry::new_bound(
                setting_id,
                slot_id,
                spec.binding,
                SettingOwner::LocalHost,
                spec.label,
                model_map,
                issued_models,
            ),
        );
        slots_guard.insert(slot_id, slot);
        profile_inner.selection_rev = next_selection_rev;
        profile_inner.previous_before_switch = None;
        profile_inner.source_state =
            keynexus_types::SourceIntentState::Active(SelectedSource::Nexus {
                setting_id,
                model_entry_id: selected_model_id,
                operation,
            });
        let record = SourceIntentRecord {
            profile_id: profile_id.clone(),
            selection_rev: next_selection_rev,
            state: profile_inner.source_state.clone(),
        };
        drop(slots_guard);
        drop(profile_inner);

        self.subscriptions.notify_change();
        Ok((
            RegisteredLocalSetting {
                profile_id: profile_id.clone(),
                setting_id,
                slot_id,
                model_entry_ids,
            },
            record,
        ))
    }

    /// Unified host dispatch entry (`14-existing-app-integration.md` §3).
    ///
    /// Routes strictly to the single active source (`Existing`, `Nexus`, or `NoAuth`) without
    /// ever silently falling back across sources. Rejects when the profile is in `PendingSwitch`
    /// (`Busy`) or `BlockedPendingConfirmation` (`Forbidden`).
    pub fn begin_dispatch(&self, profile_id: &ProfileId) -> Result<DispatchedRoute, NexusError> {
        let profile = self.profile(profile_id)?;
        let registration = self.host_gate.register()?;
        let (selection_rev, source, resolved, profile_dispatch) =
            profile.acquire_dispatch_source()?;
        match source {
            SelectedSource::Existing(target) => {
                Ok(DispatchedRoute::Existing(ExistingDispatchHandle {
                    host_run_id: self.host_run_id,
                    profile_id: profile_id.clone(),
                    selection_rev,
                    target,
                    _registration: registration,
                    _profile_dispatch: profile_dispatch,
                }))
            }
            SelectedSource::NoAuth(target) => Ok(DispatchedRoute::NoAuth(NoAuthDispatchHandle {
                host_run_id: self.host_run_id,
                profile_id: profile_id.clone(),
                selection_rev,
                target,
                _registration: registration,
                _profile_dispatch: profile_dispatch,
            })),
            SelectedSource::Nexus { .. } => {
                let resolved = resolved.ok_or(NexusError::NoModelSelected)?;
                let attempt = self.build_prepared_attempt(
                    profile_id,
                    registration,
                    profile_dispatch,
                    resolved,
                )?;
                Ok(DispatchedRoute::Nexus(attempt))
            }
        }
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
        let (resolved, profile_dispatch) = profile.acquire_nexus_dispatch_for_prepare()?;
        self.build_prepared_attempt(profile_id, registration, profile_dispatch, resolved)
    }

    /// Prepares a fresh retry or stream-reconnect attempt for the same logical request
    /// (`14-existing-app-integration.md` §3).
    ///
    /// Re-verifies exact original `selection_rev`, `dispatch_rev`, `setting_id`, `model_entry_id`,
    /// `slot_id`, `binding_id`, `destination`, `operation`, and `expected_credential_rev`.
    /// Refuses with [`NexusError::Conflict`] / [`NexusError::Forbidden`] if ANY changed so retries
    /// never silently replay under a rotated key, switched source, or changed binding.
    pub fn reprepare_retry(
        &self,
        prior: &PreparedAttempt,
        expected_credential_rev: u64,
    ) -> Result<PreparedAttempt, NexusError> {
        if prior.is_cancelled() {
            return Err(NexusError::Forbidden);
        }
        if prior.host_run_id != self.host_run_id {
            return Err(NexusError::WrongTarget);
        }
        let profile = self.profile(&prior.profile_id)?;
        let registration = self.host_gate.register()?;
        let (resolved, profile_dispatch) = profile.acquire_nexus_dispatch_for_prepare()?;
        if resolved.selection_rev != prior.selection_rev
            || resolved.dispatch_rev != prior.dispatch_rev
            || resolved.setting_id != prior.setting_id
            || resolved.model_entry_id != prior.model_entry_id
            || resolved.slot_id != prior.slot_id
            || resolved.binding_id != prior.binding_id
            || resolved.destination != prior.destination
            || resolved.operation != prior.operation
            || resolved.use_authority.use_auth_id() != prior.use_auth_id
        {
            return Err(NexusError::Conflict);
        }
        let slot = self.slot(resolved.slot_id)?;
        let snap = slot.snapshot()?;
        if snap.credential_rev != Some(expected_credential_rev) {
            return Err(NexusError::Conflict);
        }
        self.build_prepared_attempt(&prior.profile_id, registration, profile_dispatch, resolved)
    }

    fn build_prepared_attempt(
        &self,
        profile_id: &ProfileId,
        registration: keynexus_core::Registration,
        profile_dispatch: crate::directory::ProfileDispatchToken,
        resolved: crate::directory::ResolvedDispatch,
    ) -> Result<PreparedAttempt, NexusError> {
        let attempt_lease = self.attempt_pool.try_reserve()?;
        let slot = self.slot(resolved.slot_id)?;
        let slot_state = slot.snapshot()?.state;

        let required_use_grant = match resolved.use_authority {
            SettingUseAuthority::IndependentLocal { .. } => None,
            SettingUseAuthority::GrantDependent {
                control_runtime,
                grant_id,
                ..
            } => Some((control_runtime, grant_id)),
        };

        let control = if slot_state == SlotStateKind::Leased || required_use_grant.is_some() {
            let ctrl = self
                .active_control()
                .ok_or(if required_use_grant.is_some() {
                    NexusError::Forbidden
                } else {
                    NexusError::Unavailable
                })?;
            if let Some((expected_runtime, _)) = required_use_grant {
                if ctrl.control_runtime_id() != expected_runtime {
                    return Err(NexusError::Forbidden);
                }
            }
            let (control_runtime, control_registration, control_attempt_lease, clock_guard) =
                ctrl.reserve_dispatch_control().map_err(|err| {
                    if required_use_grant.is_some() && matches!(err, NexusError::Unavailable) {
                        NexusError::Forbidden
                    } else {
                        err
                    }
                })?;
            Some(PreparedControlAttempt {
                control_runtime,
                control_registration,
                _control_attempt_lease: control_attempt_lease,
                clock_guard,
                required_use_grant: required_use_grant.map(|(_, gid)| gid),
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
            use_auth_id: resolved.use_authority.use_auth_id(),
            registration,
            _attempt_lease: attempt_lease,
            _profile_dispatch: profile_dispatch,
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
        self.admit_prepared_auth_with_rev_into(attempt, verified_conn, None, out)
    }

    /// Authoritative admission point with an optional `expected_credential_rev` fence for
    /// same-key retries and stream reconnects (`14-existing-app-integration.md` §3).
    pub fn admit_prepared_auth_with_rev_into<const N: usize>(
        &self,
        attempt: &PreparedAttempt,
        verified_conn: &VerifiedConnection,
        expected_credential_rev: Option<u64>,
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
            || current.use_authority.use_auth_id() != attempt.use_auth_id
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
            expected_credential_rev,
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
    profiles: Arc<BTreeMap<ProfileId, Arc<ProfileDirectory>>>,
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
    ///
    /// Also cleans up per-grant pagination cursors and object ACLs in the active control epoch.
    pub fn remove_grant(&self, expected_grant_id: GrantId) -> Result<(u64, bool), NexusError> {
        let (rev, removed) = self.slot.remove_grant(expected_grant_id)?;
        if removed {
            if let Ok(guard) = self.active_control.lock() {
                if let Some(ctrl) = guard.as_ref() {
                    ctrl.clear_grant_cursors(expected_grant_id);
                    if let Some(profile) = self.profiles.get(&self.slot.spec().profile_id) {
                        profile.clear_grant_acls(ctrl.control_runtime_id, expected_grant_id);
                    }
                }
            }
            self.subscriptions.notify_change();
        }
        Ok((rev, removed))
    }

    /// Associates or updates a trusted host [`OwnerId`] on an existing grant (`15` §多 KeyScout 共享与独立编辑).
    pub fn set_grant_owner_id(
        &self,
        grant_id: GrantId,
        owner_id: Option<OwnerId>,
    ) -> Result<(), NexusError> {
        self.slot.set_grant_owner_id(grant_id, owner_id)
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
                required_use_grant: None,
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
