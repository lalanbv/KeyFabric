use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Instant;

use keynexus_core::Registration;
use keynexus_types::{
    AllowedOperations, BindingId, BlockedConfirmationReason, CanonicalDestination, DisplayLabel,
    HostRunId, ModelEntryId, NexusError, OperationKind, ProfileId, ProviderBinding,
    ProviderModelId, SelectedSource, SettingId, ShutdownDeadline, SlotId, SourceIntentRecord,
    SourceIntentState, SwitchId,
};

use crate::id_gen::IssuedIdRegistry;

/// Specification for registering or adding a model entry on a setting.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelSpec {
    pub provider_model_id: ProviderModelId,
    pub label: DisplayLabel,
    pub operations: AllowedOperations,
    pub enabled: bool,
}

impl ModelSpec {
    /// Validates that `operations` is non-empty and within `binding.allowed_operations`.
    pub fn validate_against(&self, binding: &ProviderBinding) -> Result<(), NexusError> {
        if self.operations.is_empty() {
            return Err(NexusError::InvalidArgument);
        }
        if !binding.allowed_operations.contains_all(self.operations) {
            return Err(NexusError::OperationNotAllowed);
        }
        Ok(())
    }
}

/// Non-secret snapshot of one configured model entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelEntrySnapshot {
    pub model_entry_id: ModelEntryId,
    pub provider_model_id: ProviderModelId,
    pub label: DisplayLabel,
    pub operations: AllowedOperations,
    pub enabled: bool,
    pub host_blocked_for_any_op: bool,
}

/// Non-secret snapshot of one local setting object.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SettingSnapshot {
    pub host_run_id: HostRunId,
    pub profile_id: ProfileId,
    pub setting_id: SettingId,
    pub slot_id: SlotId,
    pub binding: ProviderBinding,
    pub label: DisplayLabel,
    pub setting_rev: u64,
    pub dispatch_rev: u64,
    pub local_disabled: bool,
    pub models: Vec<ModelEntrySnapshot>,
}

/// Explicit host selection specification (`13-native-ai-onboarding.md` §7).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SelectionSpec {
    pub profile_id: ProfileId,
    pub setting_id: SettingId,
    pub model_entry_id: Option<ModelEntryId>,
    pub operation: OperationKind,
}

/// Authoritative active KeyNexus target selected by the host user.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SelectedTarget {
    pub setting_id: SettingId,
    pub model_entry_id: ModelEntryId,
    pub operation: OperationKind,
}

/// Non-secret snapshot of a profile's current user selection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SelectionSnapshot {
    pub host_run_id: HostRunId,
    pub profile_id: ProfileId,
    pub selection_rev: u64,
    pub selected: Option<SelectedTarget>,
}

#[derive(Clone)]
pub(crate) struct ModelEntry {
    pub(crate) model_entry_id: ModelEntryId,
    pub(crate) provider_model_id: ProviderModelId,
    pub(crate) label: DisplayLabel,
    pub(crate) operations: AllowedOperations,
    pub(crate) enabled: bool,
}

pub(crate) struct SettingEntry {
    pub(crate) setting_id: SettingId,
    pub(crate) slot_id: SlotId,
    pub(crate) binding: ProviderBinding,
    pub(crate) label: DisplayLabel,
    pub(crate) setting_rev: u64,
    pub(crate) dispatch_rev: u64,
    pub(crate) local_disabled: bool,
    pub(crate) models: BTreeMap<ModelEntryId, ModelEntry>,
    pub(crate) issued_models: IssuedIdRegistry,
}

#[derive(Clone, Eq, PartialEq, Hash)]
pub(crate) struct HostModelBlockKey {
    pub(crate) binding_id: BindingId,
    pub(crate) provider_model_id: ProviderModelId,
    pub(crate) operation: OperationKind,
}

/// Resolved non-secret dispatch target verified under the profile lock.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ResolvedDispatch {
    pub(crate) setting_id: SettingId,
    pub(crate) model_entry_id: ModelEntryId,
    pub(crate) provider_model_id: ProviderModelId,
    pub(crate) slot_id: SlotId,
    pub(crate) binding_id: BindingId,
    pub(crate) destination: CanonicalDestination,
    pub(crate) operation: OperationKind,
    pub(crate) selection_rev: u64,
    pub(crate) dispatch_rev: u64,
}

/// RAII token tracking one active dispatch inside a single profile so scoped source switching
/// can drain in-flight legacy or managed dispatches without blocking unrelated profiles.
pub(crate) struct ProfileDispatchToken {
    profile: Arc<ProfileDirectory>,
}

impl Drop for ProfileDispatchToken {
    fn drop(&mut self) {
        if let Ok(mut inner) = self.profile.inner.lock() {
            debug_assert!(inner.in_flight_dispatches >= 1);
            inner.in_flight_dispatches = inner.in_flight_dispatches.saturating_sub(1);
            if inner.in_flight_dispatches == 0 {
                self.profile.dispatch_drained.notify_all();
            }
        }
    }
}

pub(crate) struct ProfileInner {
    pub(crate) label: DisplayLabel,
    pub(crate) selection_rev: u64,
    pub(crate) source_state: SourceIntentState,
    pub(crate) previous_before_switch: Option<SourceIntentState>,
    pub(crate) in_flight_dispatches: usize,
    pub(crate) settings: BTreeMap<SettingId, SettingEntry>,
    /// Independent host-level dispatch blocks keyed by `(bindingId, providerModelId, operation)`.
    /// Cannot be bypassed by toggling `enabled` or deleting/re-adding the same model (`15` & G17).
    pub(crate) host_model_blocks: HashSet<HostModelBlockKey>,
}

impl ProfileInner {
    pub(crate) fn selected_nexus_target(&self) -> Option<SelectedTarget> {
        match &self.source_state {
            SourceIntentState::Active(SelectedSource::Nexus {
                setting_id,
                model_entry_id,
                operation,
            }) => Some(SelectedTarget {
                setting_id: *setting_id,
                model_entry_id: *model_entry_id,
                operation: *operation,
            }),
            _ => None,
        }
    }

    pub(crate) fn validate_source(&self, source: &SelectedSource) -> Result<(), NexusError> {
        match source {
            SelectedSource::Existing(_) | SelectedSource::NoAuth(_) => Ok(()),
            SelectedSource::Nexus {
                setting_id,
                model_entry_id,
                operation,
            } => {
                let entry = self.settings.get(setting_id).ok_or(NexusError::NotFound)?;
                if !entry.binding.allowed_operations.contains(*operation) {
                    return Err(NexusError::OperationNotAllowed);
                }
                let model = entry
                    .models
                    .get(model_entry_id)
                    .ok_or(NexusError::NoModelSelected)?;
                if !model.operations.contains(*operation) {
                    return Err(NexusError::OperationNotAllowed);
                }
                Ok(())
            }
        }
    }
}

/// Per-profile authoritative directory, source-intent state machine, and scoped drain tracker.
pub(crate) struct ProfileDirectory {
    pub(crate) host_run_id: HostRunId,
    pub(crate) profile_id: ProfileId,
    pub(crate) inner: Mutex<ProfileInner>,
    pub(crate) dispatch_drained: Condvar,
}

impl ProfileDirectory {
    pub(crate) fn new(
        host_run_id: HostRunId,
        profile_id: ProfileId,
        label: DisplayLabel,
        settings: BTreeMap<SettingId, SettingEntry>,
        initial_source_state: SourceIntentState,
    ) -> Self {
        let inner = Mutex::new(ProfileInner {
            label,
            selection_rev: 0,
            source_state: initial_source_state,
            previous_before_switch: None,
            in_flight_dispatches: 0,
            settings,
            host_model_blocks: HashSet::new(),
        });
        drop(inner.lock());
        Self {
            host_run_id,
            profile_id,
            inner,
            dispatch_drained: Condvar::new(),
        }
    }

    pub(crate) fn profile_label(&self) -> Result<DisplayLabel, NexusError> {
        let inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        Ok(inner.label.clone())
    }

    pub(crate) fn setting_snapshot(
        &self,
        setting_id: SettingId,
    ) -> Result<SettingSnapshot, NexusError> {
        let inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let entry = inner
            .settings
            .get(&setting_id)
            .ok_or(NexusError::NotFound)?;
        Ok(snapshot_setting(
            self.host_run_id,
            &self.profile_id,
            entry,
            &inner.host_model_blocks,
        ))
    }

    pub(crate) fn list_settings(&self) -> Result<Vec<SettingSnapshot>, NexusError> {
        let inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        Ok(inner
            .settings
            .values()
            .map(|entry| {
                snapshot_setting(
                    self.host_run_id,
                    &self.profile_id,
                    entry,
                    &inner.host_model_blocks,
                )
            })
            .collect())
    }

    pub(crate) fn selection_snapshot(&self) -> Result<SelectionSnapshot, NexusError> {
        let inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        Ok(SelectionSnapshot {
            host_run_id: self.host_run_id,
            profile_id: self.profile_id.clone(),
            selection_rev: inner.selection_rev,
            selected: inner.selected_nexus_target(),
        })
    }

    pub(crate) fn source_intent_record(&self) -> Result<SourceIntentRecord, NexusError> {
        let inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        Ok(SourceIntentRecord {
            profile_id: self.profile_id.clone(),
            selection_rev: inner.selection_rev,
            state: inner.source_state.clone(),
        })
    }

    pub(crate) fn in_flight_dispatches(&self) -> usize {
        self.inner
            .lock()
            .map(|i| i.in_flight_dispatches)
            .unwrap_or(0)
    }

    pub(crate) fn rename_setting(
        &self,
        reg: &Registration,
        setting_id: SettingId,
        if_setting_rev: u64,
        new_label: DisplayLabel,
    ) -> Result<u64, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = reg.try_permit()?;
        let entry = inner
            .settings
            .get_mut(&setting_id)
            .ok_or(NexusError::NotFound)?;
        if entry.setting_rev != if_setting_rev {
            return Err(NexusError::Conflict);
        }
        let next_rev = bump_rev(entry.setting_rev)?;
        entry.label = new_label;
        entry.setting_rev = next_rev;
        // Renaming a setting intentionally does NOT advance `dispatch_rev` (`15` §通知与热更新).
        Ok(next_rev)
    }

    pub(crate) fn add_model(
        &self,
        reg: &Registration,
        setting_id: SettingId,
        if_setting_rev: u64,
        spec: ModelSpec,
    ) -> Result<(ModelEntryId, u64), NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = reg.try_permit()?;
        let entry = inner
            .settings
            .get_mut(&setting_id)
            .ok_or(NexusError::NotFound)?;
        if entry.setting_rev != if_setting_rev {
            return Err(NexusError::Conflict);
        }
        spec.validate_against(&entry.binding)?;
        let model_entry_id = ModelEntryId::from_bytes(entry.issued_models.issue()?);
        let next_rev = bump_rev(entry.setting_rev)?;
        entry.models.insert(
            model_entry_id,
            ModelEntry {
                model_entry_id,
                provider_model_id: spec.provider_model_id,
                label: spec.label,
                operations: spec.operations,
                enabled: spec.enabled,
            },
        );
        entry.setting_rev = next_rev;
        Ok((model_entry_id, next_rev))
    }

    pub(crate) fn rename_model(
        &self,
        reg: &Registration,
        setting_id: SettingId,
        if_setting_rev: u64,
        model_entry_id: ModelEntryId,
        new_label: DisplayLabel,
    ) -> Result<u64, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = reg.try_permit()?;
        let entry = inner
            .settings
            .get_mut(&setting_id)
            .ok_or(NexusError::NotFound)?;
        if entry.setting_rev != if_setting_rev {
            return Err(NexusError::Conflict);
        }
        let next_rev = bump_rev(entry.setting_rev)?;
        let model = entry
            .models
            .get_mut(&model_entry_id)
            .ok_or(NexusError::NotFound)?;
        model.label = new_label;
        entry.setting_rev = next_rev;
        // Renaming a model does NOT advance `dispatch_rev`.
        Ok(next_rev)
    }

    pub(crate) fn set_model_enabled(
        &self,
        reg: &Registration,
        setting_id: SettingId,
        if_setting_rev: u64,
        model_entry_id: ModelEntryId,
        enabled: bool,
    ) -> Result<u64, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = reg.try_permit()?;
        let entry = inner
            .settings
            .get_mut(&setting_id)
            .ok_or(NexusError::NotFound)?;
        if entry.setting_rev != if_setting_rev {
            return Err(NexusError::Conflict);
        }
        let next_rev = bump_rev(entry.setting_rev)?;
        let next_dispatch = bump_rev(entry.dispatch_rev)?;
        let model = entry
            .models
            .get_mut(&model_entry_id)
            .ok_or(NexusError::NotFound)?;
        model.enabled = enabled;
        entry.setting_rev = next_rev;
        entry.dispatch_rev = next_dispatch;
        Ok(next_rev)
    }

    pub(crate) fn remove_model(
        &self,
        reg: &Registration,
        setting_id: SettingId,
        if_setting_rev: u64,
        model_entry_id: ModelEntryId,
    ) -> Result<u64, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = reg.try_permit()?;
        let entry = inner
            .settings
            .get_mut(&setting_id)
            .ok_or(NexusError::NotFound)?;
        if entry.setting_rev != if_setting_rev {
            return Err(NexusError::Conflict);
        }
        if !entry.models.contains_key(&model_entry_id) {
            return Err(NexusError::NotFound);
        }
        let next_rev = bump_rev(entry.setting_rev)?;
        let next_dispatch = bump_rev(entry.dispatch_rev)?;
        entry.models.remove(&model_entry_id);
        entry.setting_rev = next_rev;
        entry.dispatch_rev = next_dispatch;
        // Intentionally keeps `inner.source_state` untouched so user intent is never silently switched.
        Ok(next_rev)
    }

    pub(crate) fn set_host_model_block(
        &self,
        reg: &Registration,
        setting_id: SettingId,
        provider_model_id: ProviderModelId,
        operation: OperationKind,
        blocked: bool,
    ) -> Result<u64, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = reg.try_permit()?;
        let entry = inner
            .settings
            .get_mut(&setting_id)
            .ok_or(NexusError::NotFound)?;
        let next_dispatch = bump_rev(entry.dispatch_rev)?;
        let binding_id = entry.binding.binding_id;
        entry.dispatch_rev = next_dispatch;
        let key = HostModelBlockKey {
            binding_id,
            provider_model_id,
            operation,
        };
        if blocked {
            inner.host_model_blocks.insert(key);
        } else {
            inner.host_model_blocks.remove(&key);
        }
        Ok(next_dispatch)
    }

    pub(crate) fn set_setting_disabled(
        &self,
        reg: &Registration,
        setting_id: SettingId,
        disabled: bool,
    ) -> Result<u64, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = reg.try_permit()?;
        let entry = inner
            .settings
            .get_mut(&setting_id)
            .ok_or(NexusError::NotFound)?;
        let next_dispatch = bump_rev(entry.dispatch_rev)?;
        entry.local_disabled = disabled;
        entry.dispatch_rev = next_dispatch;
        Ok(next_dispatch)
    }

    pub(crate) fn confirm_selection(
        &self,
        reg: &Registration,
        expected_selection_rev: u64,
        spec: SelectionSpec,
    ) -> Result<SelectionSnapshot, NexusError> {
        if spec.profile_id != self.profile_id {
            return Err(NexusError::WrongTarget);
        }
        let model_entry_id = spec.model_entry_id.ok_or(NexusError::NoModelSelected)?;
        let source = SelectedSource::Nexus {
            setting_id: spec.setting_id,
            model_entry_id,
            operation: spec.operation,
        };
        let record = self.confirm_source_selection(reg, expected_selection_rev, source)?;
        Ok(SelectionSnapshot {
            host_run_id: self.host_run_id,
            profile_id: self.profile_id.clone(),
            selection_rev: record.selection_rev,
            selected: Some(SelectedTarget {
                setting_id: spec.setting_id,
                model_entry_id,
                operation: spec.operation,
            }),
        })
    }

    pub(crate) fn confirm_source_selection(
        &self,
        reg: &Registration,
        expected_selection_rev: u64,
        source: SelectedSource,
    ) -> Result<SourceIntentRecord, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = reg.try_permit()?;
        if matches!(inner.source_state, SourceIntentState::PendingSwitch { .. }) {
            return Err(NexusError::Busy);
        }
        if inner.selection_rev != expected_selection_rev {
            return Err(NexusError::Conflict);
        }
        inner.validate_source(&source)?;
        let next_selection_rev = bump_rev(inner.selection_rev)?;
        inner.selection_rev = next_selection_rev;
        inner.source_state = SourceIntentState::Active(source);
        inner.previous_before_switch = None;
        Ok(SourceIntentRecord {
            profile_id: self.profile_id.clone(),
            selection_rev: next_selection_rev,
            state: inner.source_state.clone(),
        })
    }

    pub(crate) fn clear_selection(
        &self,
        reg: &Registration,
        expected_selection_rev: u64,
    ) -> Result<SelectionSnapshot, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = reg.try_permit()?;
        if matches!(inner.source_state, SourceIntentState::PendingSwitch { .. }) {
            return Err(NexusError::Busy);
        }
        if inner.selection_rev != expected_selection_rev {
            return Err(NexusError::Conflict);
        }
        let next_selection_rev = bump_rev(inner.selection_rev)?;
        inner.selection_rev = next_selection_rev;
        inner.source_state = SourceIntentState::Unselected;
        inner.previous_before_switch = None;
        Ok(SelectionSnapshot {
            host_run_id: self.host_run_id,
            profile_id: self.profile_id.clone(),
            selection_rev: next_selection_rev,
            selected: None,
        })
    }

    /// Starts a scoped source switch on THIS profile (`14-existing-app-integration.md` §4).
    ///
    /// Immediately blocks new dispatches on this profile while leaving unrelated profiles open.
    pub(crate) fn begin_source_switch(
        &self,
        reg: &Registration,
        expected_selection_rev: u64,
        switch_id: SwitchId,
        target: SelectedSource,
    ) -> Result<SourceIntentRecord, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = reg.try_permit()?;
        if matches!(inner.source_state, SourceIntentState::PendingSwitch { .. }) {
            return Err(NexusError::Busy);
        }
        if inner.selection_rev != expected_selection_rev {
            return Err(NexusError::Conflict);
        }
        inner.validate_source(&target)?;
        let previous = inner.source_state.clone();
        inner.previous_before_switch = Some(previous);
        inner.source_state = SourceIntentState::PendingSwitch { switch_id, target };
        Ok(SourceIntentRecord {
            profile_id: self.profile_id.clone(),
            selection_rev: inner.selection_rev,
            state: inner.source_state.clone(),
        })
    }

    /// Waits up to `deadline` for in-flight dispatches on THIS profile to drain, then commits
    /// the pending switch atomically and advances `selection_rev`.
    pub(crate) fn complete_source_switch(
        &self,
        reg: &Registration,
        switch_id: SwitchId,
        deadline: ShutdownDeadline,
    ) -> Result<SourceIntentRecord, NexusError> {
        let until = Instant::now().checked_add(deadline.as_duration());
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;

        loop {
            match &inner.source_state {
                SourceIntentState::PendingSwitch {
                    switch_id: active_id,
                    ..
                } if *active_id == switch_id => {}
                _ => return Err(NexusError::Conflict),
            }
            if inner.in_flight_dispatches == 0 {
                break;
            }
            let remaining = match until {
                Some(end) => end.saturating_duration_since(Instant::now()),
                None => deadline.as_duration(),
            };
            if remaining.is_zero() {
                return Err(NexusError::ShutdownTimeout);
            }
            let (next_guard, timeout) = self
                .dispatch_drained
                .wait_timeout(inner, remaining)
                .map_err(|_| NexusError::Unavailable)?;
            inner = next_guard;
            if timeout.timed_out() && inner.in_flight_dispatches > 0 {
                return Err(NexusError::ShutdownTimeout);
            }
        }

        let _permit = reg.try_permit()?;
        let target = match &inner.source_state {
            SourceIntentState::PendingSwitch {
                switch_id: active_id,
                target,
            } if *active_id == switch_id => target.clone(),
            _ => return Err(NexusError::Conflict),
        };
        inner.validate_source(&target)?;
        let next_selection_rev = bump_rev(inner.selection_rev)?;
        inner.selection_rev = next_selection_rev;
        inner.source_state = SourceIntentState::Active(target);
        inner.previous_before_switch = None;
        Ok(SourceIntentRecord {
            profile_id: self.profile_id.clone(),
            selection_rev: next_selection_rev,
            state: inner.source_state.clone(),
        })
    }

    /// Aborts an uncommitted pending switch when the caller proves original authority is intact.
    pub(crate) fn abort_source_switch_if_uncommitted(
        &self,
        switch_id: SwitchId,
    ) -> Result<SourceIntentRecord, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        match &inner.source_state {
            SourceIntentState::PendingSwitch {
                switch_id: active_id,
                ..
            } if *active_id == switch_id => {}
            _ => return Err(NexusError::Conflict),
        }
        let restored = inner
            .previous_before_switch
            .take()
            .unwrap_or(SourceIntentState::Unselected);
        inner.source_state = restored;
        Ok(SourceIntentRecord {
            profile_id: self.profile_id.clone(),
            selection_rev: inner.selection_rev,
            state: inner.source_state.clone(),
        })
    }

    /// Marks an interrupted or uncertain switch as `BlockedPendingConfirmation` so the scope
    /// never silently falls back to `Existing` (`14-existing-app-integration.md` §4).
    pub(crate) fn mark_source_switch_unknown(
        &self,
        switch_id: SwitchId,
    ) -> Result<SourceIntentRecord, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let target = match &inner.source_state {
            SourceIntentState::PendingSwitch {
                switch_id: active_id,
                target,
            } if *active_id == switch_id => target.clone(),
            _ => return Err(NexusError::Conflict),
        };
        inner.previous_before_switch = None;
        inner.source_state = SourceIntentState::BlockedPendingConfirmation {
            reason: BlockedConfirmationReason::SwitchOutcomeUnknown,
            last_intended: Some(target),
        };
        Ok(SourceIntentRecord {
            profile_id: self.profile_id.clone(),
            selection_rev: inner.selection_rev,
            state: inner.source_state.clone(),
        })
    }

    /// Resolves the active source for `begin_dispatch` and increments `in_flight_dispatches`
    /// atomically under the profile lock so concurrent source switches must drain this dispatch.
    pub(crate) fn acquire_dispatch_source(
        self: &Arc<Self>,
    ) -> Result<
        (
            u64,
            SelectedSource,
            Option<ResolvedDispatch>,
            ProfileDispatchToken,
        ),
        NexusError,
    > {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let source = match &inner.source_state {
            SourceIntentState::Active(src) => src.clone(),
            SourceIntentState::PendingSwitch { .. } => return Err(NexusError::Busy),
            SourceIntentState::BlockedPendingConfirmation { .. } => {
                return Err(NexusError::Forbidden);
            }
            SourceIntentState::Unselected => return Err(NexusError::NoModelSelected),
        };
        let resolved = match &source {
            SelectedSource::Nexus { .. } => Some(resolve_current_selection(&inner)?),
            SelectedSource::Existing(_) | SelectedSource::NoAuth(_) => None,
        };
        inner.in_flight_dispatches = inner
            .in_flight_dispatches
            .checked_add(1)
            .ok_or(NexusError::CapacityExhausted)?;
        let selection_rev = inner.selection_rev;
        Ok((
            selection_rev,
            source,
            resolved,
            ProfileDispatchToken {
                profile: Arc::clone(self),
            },
        ))
    }

    pub(crate) fn acquire_nexus_dispatch_for_prepare(
        self: &Arc<Self>,
    ) -> Result<(ResolvedDispatch, ProfileDispatchToken), NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        match &inner.source_state {
            SourceIntentState::Active(SelectedSource::Nexus { .. }) => {}
            SourceIntentState::PendingSwitch { .. } => return Err(NexusError::Busy),
            SourceIntentState::BlockedPendingConfirmation { .. } => {
                return Err(NexusError::Forbidden);
            }
            SourceIntentState::Unselected
            | SourceIntentState::Active(SelectedSource::Existing(_))
            | SourceIntentState::Active(SelectedSource::NoAuth(_)) => {
                return Err(NexusError::NoModelSelected);
            }
        }
        let resolved = resolve_current_selection(&inner)?;
        inner.in_flight_dispatches = inner
            .in_flight_dispatches
            .checked_add(1)
            .ok_or(NexusError::CapacityExhausted)?;
        Ok((
            resolved,
            ProfileDispatchToken {
                profile: Arc::clone(self),
            },
        ))
    }
}

pub(crate) fn resolve_current_selection(
    inner: &ProfileInner,
) -> Result<ResolvedDispatch, NexusError> {
    let selected = inner
        .selected_nexus_target()
        .ok_or(NexusError::NoModelSelected)?;
    let entry = inner
        .settings
        .get(&selected.setting_id)
        .ok_or(NexusError::NotFound)?;
    if entry.local_disabled {
        return Err(NexusError::Forbidden);
    }
    if !entry
        .binding
        .allowed_operations
        .contains(selected.operation)
    {
        return Err(NexusError::OperationNotAllowed);
    }
    let model = entry
        .models
        .get(&selected.model_entry_id)
        .ok_or(NexusError::NoModelSelected)?;
    if !model.enabled {
        return Err(NexusError::ModelDisabled);
    }
    if !model.operations.contains(selected.operation) {
        return Err(NexusError::OperationNotAllowed);
    }
    let block_key = HostModelBlockKey {
        binding_id: entry.binding.binding_id,
        provider_model_id: model.provider_model_id.clone(),
        operation: selected.operation,
    };
    if inner.host_model_blocks.contains(&block_key) {
        return Err(NexusError::ModelDisabled);
    }
    Ok(ResolvedDispatch {
        setting_id: entry.setting_id,
        model_entry_id: model.model_entry_id,
        provider_model_id: model.provider_model_id.clone(),
        slot_id: entry.slot_id,
        binding_id: entry.binding.binding_id,
        destination: entry.binding.destination.clone(),
        operation: selected.operation,
        selection_rev: inner.selection_rev,
        dispatch_rev: entry.dispatch_rev,
    })
}

fn snapshot_setting(
    host_run_id: HostRunId,
    profile_id: &ProfileId,
    entry: &SettingEntry,
    host_blocks: &HashSet<HostModelBlockKey>,
) -> SettingSnapshot {
    let models = entry
        .models
        .values()
        .map(|model| {
            let blocked = host_blocks.iter().any(|k| {
                k.binding_id == entry.binding.binding_id
                    && k.provider_model_id == model.provider_model_id
            });
            ModelEntrySnapshot {
                model_entry_id: model.model_entry_id,
                provider_model_id: model.provider_model_id.clone(),
                label: model.label.clone(),
                operations: model.operations,
                enabled: model.enabled,
                host_blocked_for_any_op: blocked,
            }
        })
        .collect();
    SettingSnapshot {
        host_run_id,
        profile_id: profile_id.clone(),
        setting_id: entry.setting_id,
        slot_id: entry.slot_id,
        binding: entry.binding.clone(),
        label: entry.label.clone(),
        setting_rev: entry.setting_rev,
        dispatch_rev: entry.dispatch_rev,
        local_disabled: entry.local_disabled,
        models,
    }
}

fn bump_rev(current: u64) -> Result<u64, NexusError> {
    let next = current.checked_add(1).ok_or(NexusError::Unavailable)?;
    if next == u64::MAX {
        return Err(NexusError::Unavailable);
    }
    Ok(next)
}
