use std::collections::{BTreeMap, HashSet};
use std::sync::Mutex;

use keynexus_core::Registration;
use keynexus_types::{
    AllowedOperations, BindingId, CanonicalDestination, DisplayLabel, HostRunId, ModelEntryId,
    NexusError, OperationKind, ProfileId, ProviderBinding, ProviderModelId, SettingId, SlotId,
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

/// Authoritative active target selected by the host user.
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

pub(crate) struct ProfileInner {
    pub(crate) label: DisplayLabel,
    pub(crate) selection_rev: u64,
    pub(crate) selected: Option<SelectedTarget>,
    pub(crate) settings: BTreeMap<SettingId, SettingEntry>,
    /// Independent host-level dispatch blocks keyed by `(bindingId, providerModelId, operation)`.
    /// Cannot be bypassed by toggling `enabled` or deleting/re-adding the same model (`15` & G17).
    pub(crate) host_model_blocks: HashSet<HostModelBlockKey>,
}

/// Per-profile authoritative directory and selection coordinator.
pub(crate) struct ProfileDirectory {
    pub(crate) host_run_id: HostRunId,
    pub(crate) profile_id: ProfileId,
    pub(crate) inner: Mutex<ProfileInner>,
}

impl ProfileDirectory {
    pub(crate) fn new(
        host_run_id: HostRunId,
        profile_id: ProfileId,
        label: DisplayLabel,
        settings: BTreeMap<SettingId, SettingEntry>,
    ) -> Self {
        let inner = Mutex::new(ProfileInner {
            label,
            selection_rev: 0,
            selected: None,
            settings,
            host_model_blocks: HashSet::new(),
        });
        drop(inner.lock());
        Self {
            host_run_id,
            profile_id,
            inner,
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
            selected: inner.selected.clone(),
        })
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
        // Intentionally keeps `inner.selected` untouched so user intent is never silently switched.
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
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = reg.try_permit()?;
        if inner.selection_rev != expected_selection_rev {
            return Err(NexusError::Conflict);
        }
        let entry = inner
            .settings
            .get(&spec.setting_id)
            .ok_or(NexusError::NotFound)?;
        if !entry.binding.allowed_operations.contains(spec.operation) {
            return Err(NexusError::OperationNotAllowed);
        }
        let model_entry_id = spec.model_entry_id.ok_or(NexusError::NoModelSelected)?;
        let model = entry
            .models
            .get(&model_entry_id)
            .ok_or(NexusError::NoModelSelected)?;
        if !model.operations.contains(spec.operation) {
            return Err(NexusError::OperationNotAllowed);
        }
        let next_selection_rev = bump_rev(inner.selection_rev)?;
        let selected = SelectedTarget {
            setting_id: spec.setting_id,
            model_entry_id,
            operation: spec.operation,
        };
        inner.selection_rev = next_selection_rev;
        inner.selected = Some(selected.clone());
        Ok(SelectionSnapshot {
            host_run_id: self.host_run_id,
            profile_id: self.profile_id.clone(),
            selection_rev: next_selection_rev,
            selected: Some(selected),
        })
    }

    pub(crate) fn clear_selection(
        &self,
        reg: &Registration,
        expected_selection_rev: u64,
    ) -> Result<SelectionSnapshot, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = reg.try_permit()?;
        if inner.selection_rev != expected_selection_rev {
            return Err(NexusError::Conflict);
        }
        let next_selection_rev = bump_rev(inner.selection_rev)?;
        inner.selection_rev = next_selection_rev;
        inner.selected = None;
        Ok(SelectionSnapshot {
            host_run_id: self.host_run_id,
            profile_id: self.profile_id.clone(),
            selection_rev: next_selection_rev,
            selected: None,
        })
    }

    pub(crate) fn resolve_selected_for_prepare(&self) -> Result<ResolvedDispatch, NexusError> {
        let inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        resolve_current_selection(&inner)
    }
}

pub(crate) fn resolve_current_selection(
    inner: &ProfileInner,
) -> Result<ResolvedDispatch, NexusError> {
    let selected = inner.selected.as_ref().ok_or(NexusError::NoModelSelected)?;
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
