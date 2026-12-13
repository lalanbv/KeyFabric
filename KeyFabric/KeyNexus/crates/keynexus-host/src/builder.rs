use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use keynexus_core::{BoundedPool, HostSlotMetadata, RuntimeGate, SlotCore};
use keynexus_types::limits::{
    MAX_HOST_CONTROL_REGISTRATIONS, MAX_HOST_LOCAL_REGISTRATIONS, MAX_ISSUED_SLOT_IDS_PER_HOST,
    MAX_LOCAL_ATTEMPTS, MAX_LOCAL_VIEWS, MAX_LOCAL_WRITE_PREPARATIONS, MAX_SLOTS_PER_HOST,
};
#[cfg(feature = "control")]
use keynexus_types::limits::{MAX_ISSUED_EPOCH_IDS_PER_HOST, MAX_ISSUED_INSTANCE_IDS_PER_HOST};
use keynexus_types::{
    ApplicationId, BlockedConfirmationReason, CatalogEvidence, DisplayLabel, HostRunId,
    ModelEntryId, NexusError, ProfileId, ProviderBinding, SettingId, SettingOwner,
    SlotAccessPolicy, SlotId, SlotLabel, SlotSpec, SourceIntentRecord, SourceIntentState,
    VersionLabel,
};

use crate::directory::{ModelEntry, ModelSpec, ProfileDirectory, SettingEntry};
use crate::id_gen::{IssuedIdRegistry, random_id};
use crate::runtime::LocalNexusRuntime;
use crate::subscription::SubscriptionHub;

/// Specification for registering one independent local setting and its backing slot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalSettingSpec {
    pub label: DisplayLabel,
    pub slot_label: Option<SlotLabel>,
    pub binding: ProviderBinding,
    pub access_policy: SlotAccessPolicy,
    /// Zero or more initial model definitions (`17-multi-config-catalog.md`).
    pub initial_models: Vec<ModelSpec>,
}

/// Identifiers allocated for one local setting registered on [`NexusBuilder`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegisteredLocalSetting {
    pub profile_id: ProfileId,
    pub setting_id: SettingId,
    pub slot_id: SlotId,
    pub model_entry_ids: Vec<ModelEntryId>,
}

struct PendingSetting {
    setting_id: SettingId,
    slot_id: SlotId,
    spec: LocalSettingSpec,
    models: Vec<(ModelEntryId, ModelSpec)>,
}

struct PendingProfile {
    label: DisplayLabel,
    settings: Vec<PendingSetting>,
    initial_source_state: SourceIntentState,
    initial_selection_rev: u64,
}

/// Result returned by [`NexusBuilder::start_local`].
pub struct StartedLocalNexus {
    pub runtime: LocalNexusRuntime,
    pub registered_settings: Vec<RegisteredLocalSetting>,
}

/// Builder for configuring a local-only KeyNexus host runtime (`rust-sdk.md`).
///
/// Starting a runtime with [`Self::start_local`] creates no IPC endpoints,
/// control listeners, TLS server certificates, or discovery registries.
pub struct NexusBuilder {
    application_id: ApplicationId,
    display_name: Option<DisplayLabel>,
    application_version: Option<VersionLabel>,
    keynexus_sdk_version: Option<VersionLabel>,
    profiles: BTreeMap<ProfileId, PendingProfile>,
    total_slots: usize,
}

impl NexusBuilder {
    /// Creates a new builder for `application_id` in the `Created` state.
    #[must_use]
    pub fn new(application_id: ApplicationId) -> Self {
        Self {
            application_id,
            display_name: None,
            application_version: None,
            keynexus_sdk_version: None,
            profiles: BTreeMap::new(),
            total_slots: 0,
        }
    }

    /// Sets the optional public host display name included in `GetSlot` projections.
    #[must_use]
    pub fn display_name(mut self, display_name: DisplayLabel) -> Self {
        self.display_name = Some(display_name);
        self
    }

    /// Sets the optional host application version label.
    #[must_use]
    pub fn application_version(mut self, version: VersionLabel) -> Self {
        self.application_version = Some(version);
        self
    }

    /// Sets the optional KeyNexus SDK version label included in `GetSlot` projections.
    #[must_use]
    pub fn keynexus_sdk_version(mut self, version: VersionLabel) -> Self {
        self.keynexus_sdk_version = Some(version);
        self
    }

    /// Registers a named profile in this builder.
    pub fn register_profile(
        &mut self,
        profile_id: ProfileId,
        label: DisplayLabel,
    ) -> Result<ProfileId, NexusError> {
        if self.profiles.contains_key(&profile_id) {
            return Err(NexusError::AlreadyExists);
        }
        self.profiles.insert(
            profile_id.clone(),
            PendingProfile {
                label,
                settings: Vec::new(),
                initial_source_state: SourceIntentState::Unselected,
                initial_selection_rev: 0,
            },
        );
        Ok(profile_id)
    }

    /// Restores a previously persisted non-secret [`SourceIntentRecord`] for `profile_id`
    /// across a host restart (`14-existing-app-integration.md` §4).
    ///
    /// - `Active(Existing | NoAuth)` resumes directly without enabling control.
    /// - `Active(Nexus)` and `PendingSwitch` boot into `BlockedPendingConfirmation` so
    ///   managed scopes NEVER silently fall back to `Existing`.
    /// - Preserves `record.selection_rev` monotonically (rejecting `u64::MAX`).
    pub fn restore_source_intent(&mut self, record: SourceIntentRecord) -> Result<(), NexusError> {
        if record.selection_rev == u64::MAX {
            return Err(NexusError::InvalidArgument);
        }
        let profile = self
            .profiles
            .get_mut(&record.profile_id)
            .ok_or(NexusError::NotFound)?;
        profile.initial_selection_rev = record.selection_rev;
        profile.initial_source_state = record.into_post_restart_state();
        Ok(())
    }

    /// Marks `profile_id` as having a corrupted or incomplete persisted intent file so
    /// it boots into `BlockedPendingConfirmation` instead of being treated as "never enabled"
    /// (`14-existing-app-integration.md` §4).
    pub fn restore_corrupted_source_intent(
        &mut self,
        profile_id: &ProfileId,
    ) -> Result<(), NexusError> {
        let profile = self
            .profiles
            .get_mut(profile_id)
            .ok_or(NexusError::NotFound)?;
        profile.initial_source_state = SourceIntentState::BlockedPendingConfirmation {
            reason: BlockedConfirmationReason::CorruptedOrIncompleteIntent,
            last_intended: None,
        };
        Ok(())
    }

    /// Registers an independent local setting backed by its own credential slot.
    ///
    /// Allows zero or multiple initial models. No secret bytes are accepted at
    /// registration time (`rust-sdk.md`).
    pub fn register_local_setting(
        &mut self,
        profile_id: &ProfileId,
        spec: LocalSettingSpec,
    ) -> Result<RegisteredLocalSetting, NexusError> {
        let setting_id = SettingId::from_bytes(random_id()?);
        let slot_id = SlotId::from_bytes(random_id()?);
        self.register_restored_local_setting(profile_id, setting_id, slot_id, spec)
    }

    /// Registers a local setting restoring a previously persisted non-secret `(settingId, slotId)`
    /// pair across a host restart (`17-multi-config-catalog.md` §5, `G13`).
    ///
    /// The slot still starts in `Blocked` state at `rev = 0` with no active key; any saved
    /// credential must be explicitly applied or conditionally recovered via
    /// [`crate::LocalPersistenceManager`].
    pub fn register_restored_local_setting(
        &mut self,
        profile_id: &ProfileId,
        setting_id: SettingId,
        slot_id: SlotId,
        spec: LocalSettingSpec,
    ) -> Result<RegisteredLocalSetting, NexusError> {
        if self.total_slots >= MAX_SLOTS_PER_HOST {
            return Err(NexusError::CapacityExhausted);
        }
        spec.binding.validate()?;
        spec.access_policy.validate()?;
        for model in &spec.initial_models {
            model.validate_against(&spec.binding)?;
        }
        if self.profiles.values().any(|profile| {
            profile
                .settings
                .iter()
                .any(|entry| entry.setting_id == setting_id || entry.slot_id == slot_id)
        }) {
            return Err(NexusError::AlreadyExists);
        }
        let profile = self
            .profiles
            .get_mut(profile_id)
            .ok_or(NexusError::NotFound)?;

        let mut models = Vec::with_capacity(spec.initial_models.len());
        let mut model_entry_ids = Vec::with_capacity(spec.initial_models.len());
        let issued_models = IssuedIdRegistry::new(MAX_ISSUED_SLOT_IDS_PER_HOST);
        for model_spec in &spec.initial_models {
            let model_id = ModelEntryId::from_bytes(issued_models.issue()?);
            model_entry_ids.push(model_id);
            models.push((model_id, model_spec.clone()));
        }

        profile.settings.push(PendingSetting {
            setting_id,
            slot_id,
            spec,
            models,
        });
        self.total_slots += 1;

        Ok(RegisteredLocalSetting {
            profile_id: profile_id.clone(),
            setting_id,
            slot_id,
            model_entry_ids,
        })
    }

    /// Transitions through `Starting` into `Serving` with a fresh `host_run_id`.
    ///
    /// All slots start in `Blocked` state at `rev = 0` with no active keys.
    /// Re-calling `start_local` on a newly built configuration produces a distinct
    /// `HostRunId` and fresh runtime slots with no implicit key resurrection.
    pub fn start_local(self) -> Result<StartedLocalNexus, NexusError> {
        let host_run_id = HostRunId::from_bytes(random_id()?);
        let host_gate = RuntimeGate::new_partitioned(
            MAX_HOST_LOCAL_REGISTRATIONS,
            MAX_HOST_CONTROL_REGISTRATIONS,
        );
        let write_pool = BoundedPool::new(MAX_LOCAL_WRITE_PREPARATIONS);
        let view_pool = BoundedPool::new(MAX_LOCAL_VIEWS);
        let attempt_pool = BoundedPool::new(MAX_LOCAL_ATTEMPTS);
        let subscriptions = SubscriptionHub::new();
        let issued_slot_ids = Arc::new(IssuedIdRegistry::new(MAX_ISSUED_SLOT_IDS_PER_HOST));
        let issued_setting_ids = Arc::new(IssuedIdRegistry::new(MAX_ISSUED_SLOT_IDS_PER_HOST));
        #[cfg(feature = "control")]
        let issued_instance_ids = IssuedIdRegistry::new(MAX_ISSUED_INSTANCE_IDS_PER_HOST);
        #[cfg(feature = "control")]
        let issued_epoch_ids = IssuedIdRegistry::new(MAX_ISSUED_EPOCH_IDS_PER_HOST);

        let mut slots = BTreeMap::new();
        let mut slot_bindings = BTreeMap::new();
        let mut profiles = BTreeMap::new();
        let mut registered_settings = Vec::with_capacity(self.total_slots);

        for (profile_id, pending_profile) in self.profiles {
            let mut settings_map = BTreeMap::new();
            for pending in pending_profile.settings {
                issued_slot_ids.reserve_explicit(*pending.slot_id.as_bytes())?;
                issued_setting_ids.reserve_explicit(*pending.setting_id.as_bytes())?;
                slot_bindings.insert(pending.slot_id, pending.spec.binding.clone());
                let slot_spec = SlotSpec {
                    profile_id: profile_id.clone(),
                    binding_id: pending.spec.binding.binding_id,
                    provider_id: pending.spec.binding.provider_id.clone(),
                    endpoint_id: pending.spec.binding.endpoint_id.clone(),
                    slot_label: pending.spec.slot_label,
                    auth_mode: pending.spec.binding.auth_mode,
                    access_policy: pending.spec.access_policy,
                };
                let slot = Arc::new(SlotCore::new(
                    host_run_id,
                    pending.slot_id,
                    slot_spec,
                    Arc::clone(&host_gate),
                )?);
                slots.insert(pending.slot_id, slot);

                let issued_models = IssuedIdRegistry::new(MAX_ISSUED_SLOT_IDS_PER_HOST);
                let mut model_map = BTreeMap::new();
                let mut model_entry_ids = Vec::with_capacity(pending.models.len());
                for (model_id, model_spec) in pending.models {
                    issued_models.reserve_explicit(*model_id.as_bytes())?;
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

                settings_map.insert(
                    pending.setting_id,
                    SettingEntry::new_bound(
                        pending.setting_id,
                        pending.slot_id,
                        pending.spec.binding,
                        SettingOwner::LocalHost,
                        pending.spec.label,
                        model_map,
                        issued_models,
                    )?,
                );

                registered_settings.push(RegisteredLocalSetting {
                    profile_id: profile_id.clone(),
                    setting_id: pending.setting_id,
                    slot_id: pending.slot_id,
                    model_entry_ids,
                });
            }

            let dir = Arc::new(ProfileDirectory::new(
                host_run_id,
                profile_id.clone(),
                pending_profile.label,
                settings_map,
                pending_profile.initial_source_state,
                pending_profile.initial_selection_rev,
            ));
            profiles.insert(profile_id, dir);
        }

        let host_meta = HostSlotMetadata {
            application_id: self.application_id,
            display_name: self.display_name,
            application_version: self.application_version,
            keynexus_sdk_version: self.keynexus_sdk_version,
        };

        let runtime = LocalNexusRuntime::new(
            host_run_id,
            host_meta,
            host_gate,
            write_pool,
            view_pool,
            attempt_pool,
            subscriptions,
            issued_slot_ids,
            issued_setting_ids,
            #[cfg(feature = "control")]
            issued_instance_ids,
            #[cfg(feature = "control")]
            issued_epoch_ids,
            Arc::new(RwLock::new(slots)),
            Arc::new(RwLock::new(slot_bindings)),
            Arc::new(profiles),
        );

        Ok(StartedLocalNexus {
            runtime,
            registered_settings,
        })
    }
}
