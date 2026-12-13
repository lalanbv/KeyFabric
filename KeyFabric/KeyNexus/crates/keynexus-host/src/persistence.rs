use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard, Weak};

use keynexus_core::{SecretBuffer, SecretInput, SlotCore};
use keynexus_types::{
    AutoRecoveryApproval, AutoRecoveryApprovalId, BlockedConfirmationReason,
    DurableSourceSwitchOutcome, EntryRecoveryOutcome, HostRunId, NexusError,
    PERSISTENCE_SCHEMA_VERSION, PendingStorageIntent, PendingStorageOpKind, PersistedEntryState,
    PersistedMetadataRecord, PersistenceStageOutcome, ProfileId, RecoveryHoldReason,
    RunExitMarkerState, SecretRefId, SelectedSource, SettingId, ShutdownDeadline, SlotId,
    SourceIntentRecord, SourceIntentRestoreOutcome, SourceIntentState, StartupRecoveryReport,
    StorageError, StorageTaskId, VaultRecordMetadata,
};

use crate::id_gen::random_id;
use crate::runtime::LocalNexusRuntime;

/// Pluggable host secure vault interface (`18-implementation-review.md` §持久化与恢复).
///
/// Only the host writes to this vault; secret bytes are NEVER stored in [`MetadataStoreBackend`].
pub trait SecretVaultBackend: Send + Sync {
    /// Stores an immutable secret version bound to `meta`.
    /// Must not overwrite an existing reference.
    fn put_secret(
        &self,
        secret_ref: SecretRefId,
        meta: &VaultRecordMetadata,
        secret: SecretInput<'_>,
    ) -> Result<(), StorageError>;

    /// Loads `secret_ref` into `out` ONLY if stored scope metadata matches `expected_meta`.
    fn get_secret_into(
        &self,
        secret_ref: SecretRefId,
        expected_meta: &VaultRecordMetadata,
        out: &mut SecretBuffer,
    ) -> Result<(), StorageError>;

    /// Physically deletes `secret_ref` from the secure vault (idempotent if already absent).
    /// An earlier put with an unknown outcome must be settled or fenced before deletion
    /// can succeed, so no late put can recreate the deleted version.
    fn delete_secret(&self, secret_ref: SecretRefId) -> Result<(), StorageError>;
}

impl<T: SecretVaultBackend + ?Sized> SecretVaultBackend for Arc<T> {
    fn put_secret(
        &self,
        secret_ref: SecretRefId,
        meta: &VaultRecordMetadata,
        secret: SecretInput<'_>,
    ) -> Result<(), StorageError> {
        (**self).put_secret(secret_ref, meta, secret)
    }

    fn get_secret_into(
        &self,
        secret_ref: SecretRefId,
        expected_meta: &VaultRecordMetadata,
        out: &mut SecretBuffer,
    ) -> Result<(), StorageError> {
        (**self).get_secret_into(secret_ref, expected_meta, out)
    }

    fn delete_secret(&self, secret_ref: SecretRefId) -> Result<(), StorageError> {
        (**self).delete_secret(secret_ref)
    }
}

/// Pluggable transactional non-secret metadata store (`18-implementation-review.md` §持久化与恢复).
///
/// Never stores secret bytes or authorization headers.
/// An error other than `WriteOutcomeUnknown` confirms that the write did not commit.
/// A write with an unknown result must be settled or fenced before subsequent reads or
/// writes against the affected scope can succeed. A successful write must be durable.
pub trait MetadataStoreBackend: Send + Sync {
    /// Returns the persisted metadata schema version.
    fn schema_version(&self) -> Result<u32, StorageError>;

    /// Reads the durable run-exit marker (`Running` / `CleanExit` / `CorruptedOrUnknown`).
    fn read_exit_marker(&self) -> Result<Option<keynexus_types::CleanExitMarker>, StorageError>;

    /// Writes the durable run-exit marker.
    fn write_exit_marker(
        &self,
        marker: keynexus_types::CleanExitMarker,
    ) -> Result<(), StorageError>;

    /// Reads one setting's persisted metadata record.
    fn get_entry(
        &self,
        setting_id: SettingId,
    ) -> Result<Option<PersistedMetadataRecord>, StorageError>;

    /// Lists all persisted metadata records.
    fn list_entries(&self) -> Result<Vec<PersistedMetadataRecord>, StorageError>;

    /// Atomically commits one setting's metadata record.
    fn put_entry(&self, record: PersistedMetadataRecord) -> Result<(), StorageError>;

    /// Single-transaction startup transition (`18` §可选的本地自动恢复 #1):
    /// durably writes `Running` for `new_host_run_id` and, when `revoke_all_auto_recovery == true`
    /// (unclean exit or backup restore), atomically and durably revokes every stored
    /// [`AutoRecoveryApproval`] so a later clean exit cannot resurrect them.
    fn atomic_startup_transition(
        &self,
        new_host_run_id: HostRunId,
        revoke_all_auto_recovery: bool,
    ) -> Result<Vec<PersistedMetadataRecord>, StorageError>;

    /// Reads the durable non-secret mixed-source [`SourceIntentRecord`] for `profile_id`
    /// (`14-existing-app-integration.md` §4, `18-implementation-review.md` §持久化与恢复 #4).
    fn get_source_intent(
        &self,
        _profile_id: &ProfileId,
    ) -> Result<Option<SourceIntentRecord>, StorageError> {
        Err(StorageError::Unavailable)
    }

    /// Atomically persists the non-secret [`SourceIntentRecord`] for `record.profile_id`.
    fn put_source_intent(&self, _record: SourceIntentRecord) -> Result<(), StorageError> {
        Err(StorageError::Unavailable)
    }
}

impl<T: MetadataStoreBackend + ?Sized> MetadataStoreBackend for Arc<T> {
    fn schema_version(&self) -> Result<u32, StorageError> {
        (**self).schema_version()
    }

    fn read_exit_marker(&self) -> Result<Option<keynexus_types::CleanExitMarker>, StorageError> {
        (**self).read_exit_marker()
    }

    fn write_exit_marker(
        &self,
        marker: keynexus_types::CleanExitMarker,
    ) -> Result<(), StorageError> {
        (**self).write_exit_marker(marker)
    }

    fn get_entry(
        &self,
        setting_id: SettingId,
    ) -> Result<Option<PersistedMetadataRecord>, StorageError> {
        (**self).get_entry(setting_id)
    }

    fn list_entries(&self) -> Result<Vec<PersistedMetadataRecord>, StorageError> {
        (**self).list_entries()
    }

    fn put_entry(&self, record: PersistedMetadataRecord) -> Result<(), StorageError> {
        (**self).put_entry(record)
    }

    fn atomic_startup_transition(
        &self,
        new_host_run_id: HostRunId,
        revoke_all_auto_recovery: bool,
    ) -> Result<Vec<PersistedMetadataRecord>, StorageError> {
        (**self).atomic_startup_transition(new_host_run_id, revoke_all_auto_recovery)
    }

    fn get_source_intent(
        &self,
        profile_id: &ProfileId,
    ) -> Result<Option<SourceIntentRecord>, StorageError> {
        (**self).get_source_intent(profile_id)
    }

    fn put_source_intent(&self, record: SourceIntentRecord) -> Result<(), StorageError> {
        (**self).put_source_intent(record)
    }
}

/// Fault-injection controls for [`InMemoryPersistenceBackend`] (`G13`).
#[derive(Clone, Debug, Default)]
pub struct FaultInjectionConfig {
    pub next_vault_put_err: Option<StorageError>,
    pub next_vault_get_err: Option<StorageError>,
    pub next_vault_delete_err: Option<StorageError>,
    pub next_metadata_put_err: Option<StorageError>,
    pub next_startup_transition_err: Option<StorageError>,
    pub next_exit_marker_write_err: Option<StorageError>,
    pub next_source_intent_put_err: Option<StorageError>,
    pub next_source_intent_get_err: Option<StorageError>,
    pub vault_max_entries: Option<usize>,
    pub schema_version_override: Option<u32>,
}

struct StoredVaultSecret {
    meta: VaultRecordMetadata,
    secret: SecretBuffer,
}

impl Drop for StoredVaultSecret {
    fn drop(&mut self) {
        self.secret.clear();
    }
}

struct InMemoryBackendInner {
    schema_version: u32,
    exit_marker: Option<keynexus_types::CleanExitMarker>,
    vault: BTreeMap<SecretRefId, StoredVaultSecret>,
    metadata: BTreeMap<SettingId, PersistedMetadataRecord>,
    source_intents: BTreeMap<ProfileId, SourceIntentRecord>,
    faults: FaultInjectionConfig,
}

/// Reference in-memory implementation of both [`SecretVaultBackend`] and [`MetadataStoreBackend`]
/// with deterministic G13 fault injection and automatic secret zeroization on delete/drop.
pub struct InMemoryPersistenceBackend {
    inner: Mutex<InMemoryBackendInner>,
}

impl InMemoryPersistenceBackend {
    /// Creates an empty in-memory persistence backend at [`PERSISTENCE_SCHEMA_VERSION`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(InMemoryBackendInner {
                schema_version: PERSISTENCE_SCHEMA_VERSION,
                exit_marker: None,
                vault: BTreeMap::new(),
                metadata: BTreeMap::new(),
                source_intents: BTreeMap::new(),
                faults: FaultInjectionConfig::default(),
            }),
        }
    }

    /// Updates fault-injection settings for deterministic G13 testing.
    pub fn configure_faults(&self, f: impl FnOnce(&mut FaultInjectionConfig)) {
        if let Ok(mut inner) = self.inner.lock() {
            f(&mut inner.faults);
        }
    }

    /// Simulates restoring the store from a backup (`restored_from_backup = true`).
    pub fn simulate_backup_restore(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            if let Some(marker) = inner.exit_marker.as_mut() {
                marker.restored_from_backup = true;
            }
        }
    }

    /// Simulates a hard process crash (leaves exit marker as `Running`).
    pub fn simulate_crash(&self, crashed_run_id: HostRunId) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.exit_marker = Some(keynexus_types::CleanExitMarker {
                last_host_run_id: crashed_run_id,
                state: RunExitMarkerState::Running,
                restored_from_backup: false,
            });
        }
    }

    /// Returns the number of secret versions currently stored in the vault (non-secret observability).
    #[must_use]
    pub fn vault_entry_count(&self) -> usize {
        self.inner.lock().map(|i| i.vault.len()).unwrap_or(0)
    }

    /// Returns true if `secret_ref` is currently present in the vault.
    #[must_use]
    pub fn vault_contains(&self, secret_ref: SecretRefId) -> bool {
        self.inner
            .lock()
            .map(|i| i.vault.contains_key(&secret_ref))
            .unwrap_or(false)
    }
}

impl Default for InMemoryPersistenceBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl SecretVaultBackend for InMemoryPersistenceBackend {
    fn put_secret(
        &self,
        secret_ref: SecretRefId,
        meta: &VaultRecordMetadata,
        secret: SecretInput<'_>,
    ) -> Result<(), StorageError> {
        let mut inner = self.inner.lock().map_err(|_| StorageError::Unavailable)?;
        if let Some(err) = inner.faults.next_vault_put_err.take() {
            return Err(err);
        }
        if inner.vault.contains_key(&secret_ref)
            || inner
                .faults
                .vault_max_entries
                .is_some_and(|max| inner.vault.len() >= max)
        {
            return Err(StorageError::QuotaExceeded);
        }
        inner.vault.insert(
            secret_ref,
            StoredVaultSecret {
                meta: meta.clone(),
                secret: SecretBuffer::from_input(secret),
            },
        );
        Ok(())
    }

    fn get_secret_into(
        &self,
        secret_ref: SecretRefId,
        expected_meta: &VaultRecordMetadata,
        out: &mut SecretBuffer,
    ) -> Result<(), StorageError> {
        out.clear();
        let mut inner = self.inner.lock().map_err(|_| StorageError::Unavailable)?;
        if let Some(err) = inner.faults.next_vault_get_err.take() {
            return Err(err);
        }
        let stored = inner.vault.get(&secret_ref).ok_or(StorageError::NotFound)?;
        if &stored.meta != expected_meta {
            return Err(StorageError::ScopeMismatch);
        }
        out.copy_from_secret(&stored.secret);
        Ok(())
    }

    fn delete_secret(&self, secret_ref: SecretRefId) -> Result<(), StorageError> {
        let mut inner = self.inner.lock().map_err(|_| StorageError::Unavailable)?;
        if let Some(err) = inner.faults.next_vault_delete_err.take() {
            return Err(err);
        }
        if let Some(mut removed) = inner.vault.remove(&secret_ref) {
            removed.secret.clear();
        }
        Ok(())
    }
}

impl MetadataStoreBackend for InMemoryPersistenceBackend {
    fn schema_version(&self) -> Result<u32, StorageError> {
        let inner = self.inner.lock().map_err(|_| StorageError::Unavailable)?;
        Ok(inner
            .faults
            .schema_version_override
            .unwrap_or(inner.schema_version))
    }

    fn read_exit_marker(&self) -> Result<Option<keynexus_types::CleanExitMarker>, StorageError> {
        let inner = self.inner.lock().map_err(|_| StorageError::Unavailable)?;
        Ok(inner.exit_marker)
    }

    fn write_exit_marker(
        &self,
        marker: keynexus_types::CleanExitMarker,
    ) -> Result<(), StorageError> {
        let mut inner = self.inner.lock().map_err(|_| StorageError::Unavailable)?;
        if let Some(err) = inner.faults.next_exit_marker_write_err.take() {
            return Err(err);
        }
        inner.exit_marker = Some(marker);
        Ok(())
    }

    fn get_entry(
        &self,
        setting_id: SettingId,
    ) -> Result<Option<PersistedMetadataRecord>, StorageError> {
        let inner = self.inner.lock().map_err(|_| StorageError::Unavailable)?;
        Ok(inner.metadata.get(&setting_id).cloned())
    }

    fn list_entries(&self) -> Result<Vec<PersistedMetadataRecord>, StorageError> {
        let inner = self.inner.lock().map_err(|_| StorageError::Unavailable)?;
        Ok(inner.metadata.values().cloned().collect())
    }

    fn put_entry(&self, record: PersistedMetadataRecord) -> Result<(), StorageError> {
        let mut inner = self.inner.lock().map_err(|_| StorageError::Unavailable)?;
        if let Some(err) = inner.faults.next_metadata_put_err.take() {
            return Err(err);
        }
        inner.metadata.insert(record.setting_id, record);
        Ok(())
    }

    fn atomic_startup_transition(
        &self,
        new_host_run_id: HostRunId,
        revoke_all_auto_recovery: bool,
    ) -> Result<Vec<PersistedMetadataRecord>, StorageError> {
        let mut inner = self.inner.lock().map_err(|_| StorageError::Unavailable)?;
        if let Some(err) = inner.faults.next_startup_transition_err.take() {
            return Err(err);
        }
        if revoke_all_auto_recovery
            && inner.metadata.values().any(|record| {
                record.auto_recovery.is_some()
                    && record.pending_intent.is_none()
                    && record.storage_rev == u64::MAX
            })
        {
            return Err(StorageError::Unavailable);
        }
        inner.exit_marker = Some(keynexus_types::CleanExitMarker {
            last_host_run_id: new_host_run_id,
            state: RunExitMarkerState::Running,
            restored_from_backup: false,
        });
        if revoke_all_auto_recovery {
            for record in inner.metadata.values_mut() {
                if record.auto_recovery.take().is_some() && record.pending_intent.is_none() {
                    record.storage_rev += 1;
                }
            }
        }
        Ok(inner.metadata.values().cloned().collect())
    }

    fn get_source_intent(
        &self,
        profile_id: &ProfileId,
    ) -> Result<Option<SourceIntentRecord>, StorageError> {
        let mut inner = self.inner.lock().map_err(|_| StorageError::Unavailable)?;
        if let Some(err) = inner.faults.next_source_intent_get_err.take() {
            return Err(err);
        }
        Ok(inner.source_intents.get(profile_id).cloned())
    }

    fn put_source_intent(&self, record: SourceIntentRecord) -> Result<(), StorageError> {
        let mut inner = self.inner.lock().map_err(|_| StorageError::Unavailable)?;
        if let Some(err) = inner.faults.next_source_intent_put_err.take() {
            return Err(err);
        }
        inner
            .source_intents
            .insert(record.profile_id.clone(), record);
        Ok(())
    }
}

/// Optional host local-persistence & G13 recovery coordinator (`18-implementation-review.md` §持久化与恢复).
///
/// Serializes storage mutations per `settingId`, keeps all vault/metadata I/O strictly outside
/// `ProfileDirectory` and `SlotCore` locks, separates save from explicit apply, enforces
/// runtime-first disable/delete, and gates conditional auto-recovery on clean exit + mutual
/// exclusion with external credential writes. Use one coordinator as the exclusive writer of a
/// store scope. Restore that scope before serving its restored settings, and use
/// [`Self::allow_external_checked`] to enable external writes for persisted slots.
pub struct LocalPersistenceManager<V, M> {
    vault: V,
    metadata: M,
    scope: RwLock<()>,
    run_marker: Mutex<()>,
    /// Per-setting busy guard enforcing at most one in-flight storage task per setting.
    in_flight_settings: Mutex<HashSet<SettingId>>,
    /// Slots currently fenced against external credential writes because an entry on that slot
    /// holds an active auto-recovery approval or an unconfirmed revocation (`18` §可选的本地自动恢复 #2).
    recovery: Mutex<RecoveryState>,
    unconfirmed_blocks: Mutex<HashMap<SettingId, (SavedEntryBlock, SlotId)>>,
    /// Latched when `recover_on_startup` observes `restored_from_backup == true` before
    /// `atomic_startup_transition` resets the on-disk marker, so a subsequent
    /// `restore_mixed_source_intent_on_startup` still enforces `RestartRequiresConfirmation`.
    backup_restored_latched: AtomicBool,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum SavedEntryBlock {
    Disable,
    Delete,
}

#[derive(Default)]
struct RecoveryState {
    fences: BTreeMap<SettingId, RecoveryBinding>,
    unconfirmed: HashSet<SettingId>,
}

struct RecoveryBinding {
    slot: Weak<SlotCore>,
    approval_id: AutoRecoveryApprovalId,
    dispatch_rev: u64,
}

struct SettingStorageGuard<'a> {
    _scope: RwLockReadGuard<'a, ()>,
    set: &'a Mutex<HashSet<SettingId>>,
    setting_id: SettingId,
}

impl Drop for SettingStorageGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.set.lock() {
            guard.remove(&self.setting_id);
        }
    }
}

impl<V, M> LocalPersistenceManager<V, M>
where
    V: SecretVaultBackend,
    M: MetadataStoreBackend,
{
    /// Creates a new persistence coordinator wrapping pluggable vault and metadata backends.
    #[must_use]
    pub fn new(vault: V, metadata: M) -> Self {
        Self {
            vault,
            metadata,
            scope: RwLock::new(()),
            run_marker: Mutex::new(()),
            in_flight_settings: Mutex::new(HashSet::new()),
            recovery: Mutex::new(RecoveryState::default()),
            unconfirmed_blocks: Mutex::new(HashMap::new()),
            backup_restored_latched: AtomicBool::new(false),
        }
    }

    /// Provides read access to the underlying vault backend (e.g. for test assertions).
    #[must_use]
    pub fn vault(&self) -> &V {
        &self.vault
    }

    /// Provides read access to the underlying metadata backend.
    #[must_use]
    pub fn metadata(&self) -> &M {
        &self.metadata
    }

    fn acquire_setting_guard(
        &self,
        setting_id: SettingId,
    ) -> Result<SettingStorageGuard<'_>, NexusError> {
        let scope = self.scope.try_read().map_err(|_| NexusError::Busy)?;
        let mut set = self
            .in_flight_settings
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        if !set.insert(setting_id) {
            return Err(NexusError::Busy);
        }
        Ok(SettingStorageGuard {
            _scope: scope,
            set: &self.in_flight_settings,
            setting_id,
        })
    }

    fn check_schema(&self) -> Result<(), StorageError> {
        let version = self.metadata.schema_version()?;
        if version != PERSISTENCE_SCHEMA_VERSION {
            return Err(StorageError::CorruptedOrUnknownSchema);
        }
        Ok(())
    }

    fn ensure_running_marker(&self, host_run_id: HostRunId) -> Result<(), StorageError> {
        let _marker = self
            .run_marker
            .lock()
            .map_err(|_| StorageError::Unavailable)?;
        match self.metadata.read_exit_marker()? {
            Some(marker)
                if marker.last_host_run_id == host_run_id
                    && marker.state == RunExitMarkerState::Running
                    && !marker.restored_from_backup =>
            {
                Ok(())
            }
            Some(_) => Err(StorageError::LockConflict),
            None => self
                .metadata
                .write_exit_marker(keynexus_types::CleanExitMarker {
                    last_host_run_id: host_run_id,
                    state: RunExitMarkerState::Running,
                    restored_from_backup: false,
                }),
        }
    }

    fn flag_unconfirmed_recovery(&self, setting_id: SettingId) -> Result<(), StorageError> {
        self.recovery
            .lock()
            .map_err(|_| StorageError::Unavailable)?
            .unconfirmed
            .insert(setting_id);
        Ok(())
    }

    fn has_unconfirmed_recovery(&self, setting_id: SettingId) -> Result<bool, StorageError> {
        Ok(self
            .recovery
            .lock()
            .map_err(|_| StorageError::Unavailable)?
            .unconfirmed
            .contains(&setting_id))
    }

    fn track_recovery_fence(
        &self,
        slot: &Arc<SlotCore>,
        approval: AutoRecoveryApproval,
        dispatch_rev: u64,
    ) -> Result<(), NexusError> {
        let mut recovery = self.recovery.lock().map_err(|_| NexusError::Unavailable)?;
        recovery.fences.insert(
            approval.setting_id,
            RecoveryBinding {
                slot: Arc::downgrade(slot),
                approval_id: approval.approval_id,
                dispatch_rev,
            },
        );
        Ok(())
    }

    fn release_recovery_fence(&self, setting_id: SettingId) -> Result<(), StorageError> {
        let mut recovery = self
            .recovery
            .lock()
            .map_err(|_| StorageError::Unavailable)?;
        if let Some(binding) = recovery.fences.get(&setting_id) {
            if let Some(slot) = binding.slot.upgrade() {
                slot.release_auto_recovery_fence(binding.approval_id)
                    .map_err(|_| StorageError::Unavailable)?;
            }
            recovery.fences.remove(&setting_id);
        }
        recovery.unconfirmed.remove(&setting_id);
        Ok(())
    }

    fn recovery_is_current(
        &self,
        runtime: &LocalNexusRuntime,
        record: &PersistedMetadataRecord,
        approval: AutoRecoveryApproval,
    ) -> Result<bool, NexusError> {
        if !approval_matches_record(approval, record) || record.pending_intent.is_some() {
            return Ok(false);
        }
        let (slot, dispatch_rev) = {
            let recovery = self.recovery.lock().map_err(|_| NexusError::Unavailable)?;
            let Some(binding) = recovery.fences.get(&record.setting_id) else {
                return Ok(false);
            };
            let Some(slot) = binding.slot.upgrade() else {
                return Ok(false);
            };
            if binding.approval_id != approval.approval_id
                || slot.host_run_id() != runtime.host_run_id()
            {
                return Ok(false);
            }
            (slot, binding.dispatch_rev)
        };
        match runtime.with_saved_setting(record, Some(dispatch_rev), |_| {
            slot.auto_recovery_is_current(approval.approval_id)
        }) {
            Err(
                NexusError::Conflict
                | NexusError::NotFound
                | NexusError::Forbidden
                | NexusError::DestinationMismatch,
            ) => Ok(false),
            result => result,
        }
    }

    /// Saves a local host-supplied credential to the secure vault + metadata store WITHOUT
    /// applying it to the runtime slot (`SavedUnapplied`, `18` §持久化与恢复 #1).
    /// Never persists external `Leased` values and never inherits old `AutoRecoveryApproval`.
    pub fn save_local_credential(
        &self,
        runtime: &LocalNexusRuntime,
        profile_id: &ProfileId,
        setting_id: SettingId,
        secret: SecretInput<'_>,
    ) -> Result<PersistedMetadataRecord, StorageError> {
        let _registration = runtime
            .register_storage_task()
            .map_err(|_| StorageError::Unavailable)?;
        self.check_schema()?;
        let guard = self
            .acquire_setting_guard(setting_id)
            .map_err(|_| StorageError::LockConflict)?;
        self.ensure_running_marker(runtime.host_run_id())?;
        self.save_local_credential_inner(runtime, profile_id, setting_id, secret, &guard)
            .map(|(record, _)| record)
    }

    fn save_local_credential_inner(
        &self,
        runtime: &LocalNexusRuntime,
        profile_id: &ProfileId,
        setting_id: SettingId,
        secret: SecretInput<'_>,
        _guard: &SettingStorageGuard<'_>,
    ) -> Result<(PersistedMetadataRecord, u64), StorageError> {
        let snap = runtime
            .setting_snapshot(profile_id, setting_id)
            .map_err(|_| StorageError::NotFound)?;
        if snap.local_disabled || snap.use_authority.is_none() {
            return Err(StorageError::ScopeMismatch);
        }
        let slot_id = snap.slot_id.ok_or(StorageError::ScopeMismatch)?;
        let binding = snap.binding.as_ref().ok_or(StorageError::ScopeMismatch)?;

        let prev = self.metadata.get_entry(setting_id)?;
        if prev
            .as_ref()
            .is_some_and(|record| !record_matches_setting(record, &snap))
        {
            return Err(StorageError::ScopeMismatch);
        }
        if prev.as_ref().is_some_and(|record| {
            record.pending_intent.is_some()
                || !record.pending_cleanup_refs.is_empty()
                || !matches!(
                    record.state,
                    PersistedEntryState::SavedUnapplied | PersistedEntryState::SavedAndApplied
                )
        }) || self.has_unconfirmed_recovery(setting_id)?
        {
            return Err(StorageError::LockConflict);
        }
        let next_storage_rev = prev.as_ref().map_or(Ok(1), |record| {
            record
                .storage_rev
                .checked_add(1)
                .ok_or(StorageError::Unavailable)
        })?;
        let replacing_ref = prev.as_ref().and_then(|r| r.active_secret_ref);
        let new_ref = SecretRefId::from_bytes(random_id().map_err(|_| StorageError::Unavailable)?);
        let task_id =
            StorageTaskId::from_bytes(random_id().map_err(|_| StorageError::Unavailable)?);

        // Step 1: Write bounded pending intent in metadata store BEFORE vault write.
        let mut pending_rec = prev.clone().unwrap_or_else(|| PersistedMetadataRecord {
            profile_id: profile_id.clone(),
            setting_id,
            slot_id,
            binding_id: binding.binding_id,
            destination: binding.destination.clone(),
            storage_rev: 0,
            active_secret_ref: None,
            active_secret_storage_rev: None,
            state: PersistedEntryState::SavedUnapplied,
            auto_recovery: None,
            pending_cleanup_refs: Vec::new(),
            pending_intent: None,
        });
        pending_rec.pending_intent = Some(PendingStorageIntent {
            task_id,
            setting_id,
            expected_storage_rev: next_storage_rev,
            kind: PendingStorageOpKind::SaveNewVersion {
                new_secret_ref: new_ref,
                replacing_ref,
            },
            outcome_unknown: false,
        });
        self.metadata.put_entry(pending_rec.clone())?;

        // Step 2: Write immutable secret version to secure vault.
        let vault_meta = VaultRecordMetadata {
            profile_id: profile_id.clone(),
            setting_id,
            binding_id: binding.binding_id,
            destination: binding.destination.clone(),
            storage_rev: next_storage_rev,
        };
        if let Err(err) = self.vault.put_secret(new_ref, &vault_meta, secret) {
            if err == StorageError::WriteOutcomeUnknown {
                if let Some(intent) = pending_rec.pending_intent.as_mut() {
                    intent.outcome_unknown = true;
                }
                let _ = self.metadata.put_entry(pending_rec);
            } else {
                pending_rec.pending_intent = None;
                let _ = self.metadata.put_entry(pending_rec);
            }
            return Err(err);
        }

        // Step 3: Commit new pointer & bumped `storage_rev` in metadata (NEVER inherit old auto_recovery!).
        let mut cleanup_refs = pending_rec.pending_cleanup_refs;
        if let Some(old_ref) = replacing_ref {
            cleanup_refs.push(old_ref);
        }
        let mut committed = PersistedMetadataRecord {
            profile_id: profile_id.clone(),
            setting_id,
            slot_id,
            binding_id: binding.binding_id,
            destination: binding.destination.clone(),
            storage_rev: next_storage_rev,
            active_secret_ref: Some(new_ref),
            active_secret_storage_rev: Some(next_storage_rev),
            state: PersistedEntryState::SavedUnapplied,
            auto_recovery: None, // Replacement NEVER inherits prior auto-recovery approval!
            pending_cleanup_refs: cleanup_refs,
            pending_intent: None,
        };
        self.metadata.put_entry(committed.clone())?;
        self.release_recovery_fence(setting_id)?;

        // Step 4: Best-effort cleanup of replaced old secret version (if cleanup fails, keep in pending_cleanup_refs).
        if let Some(old_ref) = replacing_ref {
            if self.vault.delete_secret(old_ref).is_ok() {
                committed.pending_cleanup_refs.retain(|&r| r != old_ref);
                let _ = self.metadata.put_entry(committed.clone());
            }
        }
        Ok((committed, snap.dispatch_rev))
    }

    /// Saves a local credential durably first, then applies it to the runtime slot with `if_rev` CAS.
    ///
    /// If runtime `SetLocal` conflicts (e.g. concurrent `ClearLocal` or `BlockAndDisarm`),
    /// returns [`PersistenceStageOutcome::SavedNotApplied`] and keeps state as `SavedUnapplied`!
    pub fn save_and_apply_local_credential(
        &self,
        runtime: &LocalNexusRuntime,
        profile_id: &ProfileId,
        setting_id: SettingId,
        if_rev: u64,
        secret: SecretInput<'_>,
    ) -> Result<PersistenceStageOutcome, StorageError> {
        let registration = runtime
            .register_storage_task()
            .map_err(|_| StorageError::Unavailable)?;
        self.check_schema()?;
        let guard = self
            .acquire_setting_guard(setting_id)
            .map_err(|_| StorageError::LockConflict)?;
        self.ensure_running_marker(runtime.host_run_id())?;
        let (saved, dispatch_rev) = self.save_local_credential_inner(
            runtime,
            profile_id,
            setting_id,
            secret.reborrow(),
            &guard,
        )?;
        let secret_ref_id = saved.active_secret_ref.ok_or(StorageError::NotFound)?;
        match runtime.apply_local_saved(
            &saved,
            Some(dispatch_rev),
            if_rev,
            secret,
            None,
            &registration,
        ) {
            Ok(slot_rev) => {
                let mut applied = saved;
                applied.state = PersistedEntryState::SavedAndApplied;
                let storage_rev = applied.storage_rev;
                let _ = self.metadata.put_entry(applied);
                Ok(PersistenceStageOutcome::SavedAndApplied {
                    storage_rev,
                    slot_rev,
                    secret_ref_id,
                })
            }
            Err(err) => Ok(PersistenceStageOutcome::SavedNotApplied {
                storage_rev: saved.storage_rev,
                secret_ref_id,
                runtime_error: err,
            }),
        }
    }

    /// Explicitly applies an existing saved local version to the runtime slot without re-entering the key
    /// (`18` §持久化与恢复 #2).
    ///
    /// Refuses disabled or deleted entries, verifies exact `storage_rev` & vault binding scope
    /// outside slot locks, submits `SetLocal(if_rev, secret)`, and always clears the temporary buffer.
    pub fn apply_saved_credential(
        &self,
        runtime: &LocalNexusRuntime,
        profile_id: &ProfileId,
        setting_id: SettingId,
        expected_storage_rev: u64,
        if_rev: u64,
    ) -> Result<u64, NexusError> {
        let registration = runtime.register_storage_task()?;
        self.check_schema().map_err(|_| NexusError::Unavailable)?;
        let _guard = self.acquire_setting_guard(setting_id)?;
        self.ensure_running_marker(runtime.host_run_id())
            .map_err(|_| NexusError::Unavailable)?;

        let mut record = self
            .metadata
            .get_entry(setting_id)
            .map_err(|_| NexusError::Unavailable)?
            .ok_or(NexusError::NotFound)?;
        if record.profile_id != *profile_id {
            return Err(NexusError::WrongTarget);
        }
        match record.state {
            PersistedEntryState::Disabled
            | PersistedEntryState::DeletedPendingCleanup
            | PersistedEntryState::DeletedCleaned => return Err(NexusError::Forbidden),
            PersistedEntryState::SavedUnapplied | PersistedEntryState::SavedAndApplied => {}
        }
        if record.storage_rev != expected_storage_rev
            || record.pending_intent.is_some()
            || self
                .has_unconfirmed_recovery(setting_id)
                .map_err(|_| NexusError::Unavailable)?
        {
            return Err(NexusError::Conflict);
        }
        let secret_ref = record.active_secret_ref.ok_or(NexusError::NotFound)?;
        let secret_storage_rev = record
            .active_secret_storage_rev
            .ok_or(NexusError::NotFound)?;

        // Verify current runtime setting binding still matches the saved scope.
        let dispatch_rev = runtime.with_saved_setting(&record, None, Ok)?;

        // Load exact saved version outside all runtime locks into a zeroized SecretBuffer.
        let expected_meta = VaultRecordMetadata {
            profile_id: record.profile_id.clone(),
            setting_id,
            binding_id: record.binding_id,
            destination: record.destination.clone(),
            storage_rev: secret_storage_rev,
        };
        let mut buf = SecretBuffer::empty();
        let load_res = self
            .vault
            .get_secret_into(secret_ref, &expected_meta, &mut buf);
        if let Err(err) = load_res {
            buf.clear();
            return Err(match err {
                StorageError::ScopeMismatch => NexusError::DestinationMismatch,
                StorageError::NotFound => NexusError::NotFound,
                _ => NexusError::Unavailable,
            });
        }

        let apply_res = {
            let input = buf.as_secret_input()?;
            runtime.apply_local_saved(
                &record,
                Some(dispatch_rev),
                if_rev,
                input,
                None,
                &registration,
            )
        };
        buf.clear();

        let slot_rev = apply_res?;
        record.state = PersistedEntryState::SavedAndApplied;
        let _ = self.metadata.put_entry(record);
        Ok(slot_rev)
    }

    /// Durably disables a saved entry while preserving its saved secret reference (`18` §持久化与恢复 #3).
    ///
    /// Blocks dispatch first and retires a local value only when no other setting uses the slot.
    pub fn disable_saved_entry(
        &self,
        runtime: &LocalNexusRuntime,
        profile_id: &ProfileId,
        setting_id: SettingId,
    ) -> Result<PersistenceStageOutcome, NexusError> {
        self.block_saved_entry(runtime, profile_id, setting_id, None)
    }

    /// Explicitly re-enables a durably disabled entry as `SavedUnapplied` (never auto-activates key!).
    pub fn enable_saved_entry(
        &self,
        runtime: &LocalNexusRuntime,
        profile_id: &ProfileId,
        setting_id: SettingId,
    ) -> Result<u64, NexusError> {
        let registration = runtime.register_storage_task()?;
        let _guard = self.acquire_setting_guard(setting_id)?;
        self.check_schema().map_err(|_| NexusError::Unavailable)?;
        self.ensure_running_marker(runtime.host_run_id())
            .map_err(|_| NexusError::Unavailable)?;
        if self
            .unconfirmed_blocks
            .lock()
            .map_err(|_| NexusError::Unavailable)?
            .contains_key(&setting_id)
        {
            return Err(NexusError::Conflict);
        }
        let mut record = self
            .metadata
            .get_entry(setting_id)
            .map_err(|_| NexusError::Unavailable)?
            .ok_or(NexusError::NotFound)?;
        if record.profile_id != *profile_id {
            return Err(NexusError::WrongTarget);
        }
        let (mut dispatch_rev, blocked) = runtime.saved_setting_state(&record)?;
        if record.pending_intent.is_some() || record.auto_recovery.is_some() {
            return Err(NexusError::Conflict);
        }
        match record.state {
            PersistedEntryState::Disabled => {
                if !blocked {
                    dispatch_rev = runtime.set_saved_runtime_block(
                        &registration,
                        &record,
                        true,
                        Some(dispatch_rev),
                    )?;
                }
                record.storage_rev = record
                    .storage_rev
                    .checked_add(1)
                    .ok_or(NexusError::Unavailable)?;
                record.state = PersistedEntryState::SavedUnapplied;
                self.metadata
                    .put_entry(record.clone())
                    .map_err(|_| NexusError::Unavailable)?;
            }
            PersistedEntryState::SavedUnapplied if blocked => {}
            _ => return Err(NexusError::Conflict),
        }
        runtime.set_saved_runtime_block(&registration, &record, false, Some(dispatch_rev))?;
        Ok(record.storage_rev)
    }

    /// Durably deletes a saved entry and physically cleans up its vault secret (`18` §持久化与恢复 #3).
    ///
    /// Refuses deleting a shared canonical slot's secret unless `confirm_shared_slot_destroy == true`.
    /// Commits `DeletedPendingCleanup` BEFORE physical vault deletion so even if vault cleanup fails,
    /// the deleted entry can NEVER be loaded or reactivated!
    pub fn delete_saved_entry(
        &self,
        runtime: &LocalNexusRuntime,
        profile_id: &ProfileId,
        setting_id: SettingId,
        confirm_shared_slot_destroy: bool,
    ) -> Result<PersistenceStageOutcome, NexusError> {
        self.block_saved_entry(
            runtime,
            profile_id,
            setting_id,
            Some(confirm_shared_slot_destroy),
        )
    }

    fn block_saved_entry(
        &self,
        runtime: &LocalNexusRuntime,
        profile_id: &ProfileId,
        setting_id: SettingId,
        confirm_shared_destroy: Option<bool>,
    ) -> Result<PersistenceStageOutcome, NexusError> {
        let registration = runtime.register_storage_task()?;
        let _guard = self.acquire_setting_guard(setting_id)?;
        let snapshot = runtime.setting_snapshot(profile_id, setting_id)?;
        let slot_id = snapshot.slot_id.ok_or(NexusError::Forbidden)?;
        let operation = if confirm_shared_destroy.is_some() {
            SavedEntryBlock::Delete
        } else {
            SavedEntryBlock::Disable
        };
        {
            let pending = self
                .unconfirmed_blocks
                .lock()
                .map_err(|_| NexusError::Unavailable)?;
            if pending
                .get(&setting_id)
                .is_some_and(|existing| *existing != (operation, slot_id))
            {
                return Err(NexusError::Conflict);
            }
        }

        let mut record = match self
            .check_schema()
            .and_then(|()| self.ensure_running_marker(runtime.host_run_id()))
            .and_then(|()| self.metadata.get_entry(setting_id))
        {
            Ok(Some(record)) => record,
            Ok(None) => return Err(NexusError::NotFound),
            Err(storage_error) => {
                self.unconfirmed_blocks
                    .lock()
                    .map_err(|_| NexusError::Unavailable)?
                    .insert(setting_id, (operation, slot_id));
                if let Err(runtime_error) = runtime.block_saved_setting_snapshot(
                    &registration,
                    &snapshot,
                    confirm_shared_destroy,
                ) {
                    self.confirm_saved_block(setting_id)?;
                    return Err(runtime_error);
                }
                return Ok(
                    PersistenceStageOutcome::RuntimeBlockedDurabilityUnconfirmed { storage_error },
                );
            }
        };
        if !record_matches_setting(&record, &snapshot) {
            self.unconfirmed_blocks
                .lock()
                .map_err(|_| NexusError::Unavailable)?
                .insert(setting_id, (operation, slot_id));
            if let Err(runtime_error) = runtime.block_saved_setting_snapshot(
                &registration,
                &snapshot,
                confirm_shared_destroy,
            ) {
                self.confirm_saved_block(setting_id)?;
                return Err(runtime_error);
            }
            return Ok(
                PersistenceStageOutcome::RuntimeBlockedDurabilityUnconfirmed {
                    storage_error: StorageError::ScopeMismatch,
                },
            );
        }

        if operation == SavedEntryBlock::Disable
            && matches!(
                record.state,
                PersistedEntryState::DeletedPendingCleanup | PersistedEntryState::DeletedCleaned
            )
        {
            return Err(NexusError::Forbidden);
        }
        if record.pending_intent.is_some() && !pending_block_intent_matches(&record, operation) {
            return Err(NexusError::Conflict);
        }
        runtime.validate_saved_block(&record, &snapshot, confirm_shared_destroy)?;

        // `18-implementation-review.md` §持久化与恢复 #3:
        // Block runtime admission and retire the runtime local value FIRST so a runtime `Conflict`
        // or `RuntimeStopping` never strands an uncommitted durable `Disable`/`Delete` on disk.
        let dispatch_rev = runtime.block_saved_setting(
            &registration,
            &record,
            confirm_shared_destroy,
            Some(snapshot.dispatch_rev),
        )?;
        runtime.retire_saved_value(&registration, &record, dispatch_rev, confirm_shared_destroy)?;

        if let Err(storage_error) = self.prepare_saved_block_intent(&mut record, operation) {
            self.unconfirmed_blocks
                .lock()
                .map_err(|_| NexusError::Unavailable)?
                .insert(setting_id, (operation, slot_id));
            return Ok(
                PersistenceStageOutcome::RuntimeBlockedDurabilityUnconfirmed { storage_error },
            );
        }

        if let Err(storage_error) = self.commit_saved_block(&mut record, operation) {
            self.unconfirmed_blocks
                .lock()
                .map_err(|_| NexusError::Unavailable)?
                .insert(setting_id, (operation, slot_id));
            return Ok(
                PersistenceStageOutcome::RuntimeBlockedDurabilityUnconfirmed { storage_error },
            );
        }
        self.release_recovery_fence(setting_id)
            .map_err(|_| NexusError::Unavailable)?;
        self.confirm_saved_block(setting_id)?;
        if operation == SavedEntryBlock::Disable {
            return Ok(PersistenceStageOutcome::DurablyDisabled {
                storage_rev: record.storage_rev,
            });
        }
        Ok(self.clean_deleted_record(record))
    }

    fn confirm_saved_block(&self, setting_id: SettingId) -> Result<(), NexusError> {
        self.unconfirmed_blocks
            .lock()
            .map_err(|_| NexusError::Unavailable)?
            .remove(&setting_id);
        Ok(())
    }

    fn prepare_saved_block_intent(
        &self,
        record: &mut PersistedMetadataRecord,
        operation: SavedEntryBlock,
    ) -> Result<(), StorageError> {
        if let Some(intent) = record.pending_intent {
            if pending_block_intent_matches(record, operation) {
                return Ok(());
            }
            if intent.setting_id == record.setting_id {
                return Err(StorageError::LockConflict);
            }
            return Err(StorageError::CorruptedOrUnknownSchema);
        }
        if (operation == SavedEntryBlock::Disable
            && record.state == PersistedEntryState::Disabled
            && record.auto_recovery.is_none())
            || (operation == SavedEntryBlock::Delete
                && matches!(
                    record.state,
                    PersistedEntryState::DeletedPendingCleanup
                        | PersistedEntryState::DeletedCleaned
                ))
        {
            return Ok(());
        }
        let expected_storage_rev = record
            .storage_rev
            .checked_add(1)
            .ok_or(StorageError::Unavailable)?;
        let kind = match operation {
            SavedEntryBlock::Disable => PendingStorageOpKind::Disable,
            SavedEntryBlock::Delete => PendingStorageOpKind::Delete {
                ref_to_cleanup: record.active_secret_ref,
            },
        };
        record.auto_recovery = None;
        record.pending_intent = Some(PendingStorageIntent {
            task_id: StorageTaskId::from_bytes(random_id().map_err(|_| StorageError::Unavailable)?),
            setting_id: record.setting_id,
            expected_storage_rev,
            kind,
            outcome_unknown: false,
        });
        self.metadata.put_entry(record.clone())?;
        Ok(())
    }

    fn commit_saved_block(
        &self,
        record: &mut PersistedMetadataRecord,
        operation: SavedEntryBlock,
    ) -> Result<(), StorageError> {
        let deleted = matches!(
            record.state,
            PersistedEntryState::DeletedPendingCleanup | PersistedEntryState::DeletedCleaned
        );
        if operation == SavedEntryBlock::Delete && deleted {
            return if is_tombstone_shape(record) {
                Ok(())
            } else {
                Err(StorageError::CorruptedOrUnknownSchema)
            };
        }
        if operation == SavedEntryBlock::Disable
            && record.state == PersistedEntryState::Disabled
            && record.pending_intent.is_none()
            && record.auto_recovery.is_none()
        {
            return Ok(());
        }
        let prior = record.clone();
        let intent = record.pending_intent.ok_or(StorageError::LockConflict)?;
        if !pending_block_intent_matches(record, operation) {
            return Err(StorageError::CorruptedOrUnknownSchema);
        }
        match operation {
            SavedEntryBlock::Disable => {
                record.storage_rev = intent.expected_storage_rev;
                record.auto_recovery = None;
                record.state = PersistedEntryState::Disabled;
                record.pending_intent = None;
            }
            SavedEntryBlock::Delete => {
                let ref_to_cleanup = match intent.kind {
                    PendingStorageOpKind::Delete { ref_to_cleanup } => ref_to_cleanup,
                    _ => return Err(StorageError::CorruptedOrUnknownSchema),
                };
                record.storage_rev = intent.expected_storage_rev;
                record.active_secret_ref = None;
                record.active_secret_storage_rev = None;
                if let Some(reference) = ref_to_cleanup {
                    if !record.pending_cleanup_refs.contains(&reference) {
                        record.pending_cleanup_refs.push(reference);
                    }
                }
                record.state = PersistedEntryState::DeletedPendingCleanup;
                record.auto_recovery = None;
                record.pending_intent = Some(intent);
            }
        }
        if let Err(err) = self.metadata.put_entry(record.clone()) {
            *record = prior;
            return Err(err);
        }
        Ok(())
    }

    fn clean_deleted_record(&self, mut record: PersistedMetadataRecord) -> PersistenceStageOutcome {
        let mut remaining = Vec::new();
        let mut last_cleanup_err = None;
        let mut cleanup_outcome_unknown = false;
        for &r in &record.pending_cleanup_refs {
            if let Err(err) = self.vault.delete_secret(r) {
                cleanup_outcome_unknown |= err == StorageError::WriteOutcomeUnknown;
                remaining.push(r);
                last_cleanup_err = Some((r, err));
            }
        }
        record.pending_cleanup_refs = remaining;
        if let Some((pending_ref, cleanup_error)) = last_cleanup_err {
            if let Some(intent) = record.pending_intent.as_mut() {
                intent.outcome_unknown = cleanup_outcome_unknown;
            }
            let storage_rev = record.storage_rev;
            if let Err(storage_error) = self.metadata.put_entry(record.clone()) {
                if let Ok(mut pending) = self.unconfirmed_blocks.lock() {
                    pending.insert(record.setting_id, (SavedEntryBlock::Delete, record.slot_id));
                }
                return PersistenceStageOutcome::RuntimeBlockedDurabilityUnconfirmed {
                    storage_error,
                };
            }
            return PersistenceStageOutcome::DurablyDeletedPendingCleanup {
                storage_rev,
                pending_ref,
                cleanup_error,
            };
        }

        let storage_rev = record.storage_rev;
        record.state = PersistedEntryState::DeletedCleaned;
        record.pending_intent = None;
        if let Err(storage_error) = self.metadata.put_entry(record.clone()) {
            if let Ok(mut pending) = self.unconfirmed_blocks.lock() {
                pending.insert(record.setting_id, (SavedEntryBlock::Delete, record.slot_id));
            }
            return PersistenceStageOutcome::RuntimeBlockedDurabilityUnconfirmed { storage_error };
        }
        PersistenceStageOutcome::DurablyDeletedCleaned { storage_rev }
    }

    /// Retries physical vault deletion ONLY for references explicitly recorded in `pending_cleanup_refs`
    /// (`18` §持久化与恢复 #3: never touches active saved refs or reactivates deleted entries).
    pub fn reconcile_pending_cleanups(&self) -> Result<usize, StorageError> {
        self.check_schema()?;
        let entries = self.metadata.list_entries()?;
        let mut cleaned_count = 0usize;
        for record in entries {
            let _guard = self
                .acquire_setting_guard(record.setting_id)
                .map_err(|_| StorageError::LockConflict)?;
            let Some(mut record) = self.metadata.get_entry(record.setting_id)? else {
                continue;
            };
            let pending_save = record.pending_intent.and_then(|intent| match intent.kind {
                PendingStorageOpKind::SaveNewVersion {
                    new_secret_ref,
                    replacing_ref,
                } => Some((intent, new_secret_ref, replacing_ref)),
                _ => None,
            });
            if let Some((intent, new_ref, replacing_ref)) = pending_save {
                if intent.setting_id != record.setting_id
                    || record.storage_rev.checked_add(1) != Some(intent.expected_storage_rev)
                    || replacing_ref != record.active_secret_ref
                    || Some(new_ref) == record.active_secret_ref
                {
                    return Err(StorageError::CorruptedOrUnknownSchema);
                }
                self.vault.delete_secret(new_ref)?;
                record.pending_intent = None;
                self.metadata.put_entry(record.clone())?;
                cleaned_count += 1;
            }
            if record.pending_cleanup_refs.is_empty()
                && record.state != PersistedEntryState::DeletedPendingCleanup
            {
                continue;
            }
            let active = record.active_secret_ref;
            let mut still_pending = Vec::new();
            let mut cleanup_outcome_unknown = false;
            for &r in &record.pending_cleanup_refs {
                if Some(r) == active {
                    continue;
                }
                match self.vault.delete_secret(r) {
                    Ok(()) => cleaned_count += 1,
                    Err(err) => {
                        cleanup_outcome_unknown |= err == StorageError::WriteOutcomeUnknown;
                        still_pending.push(r);
                    }
                }
            }
            record.pending_cleanup_refs = still_pending;
            if cleanup_outcome_unknown {
                if let Some(intent) = record.pending_intent.as_mut() {
                    intent.outcome_unknown = true;
                }
            }
            if record.pending_cleanup_refs.is_empty()
                && record.state == PersistedEntryState::DeletedPendingCleanup
                && record
                    .pending_intent
                    .is_none_or(|intent| matches!(intent.kind, PendingStorageOpKind::Delete { .. }))
            {
                record.state = PersistedEntryState::DeletedCleaned;
                record.pending_intent = None;
            }
            self.metadata.put_entry(record)?;
        }
        Ok(cleaned_count)
    }

    /// Explicitly approves conditional auto-recovery for one exact applied local saved version
    /// (`18` §可选的本地自动恢复 #2, `G13`).
    ///
    /// Mutually exclusive with external credential writes (`external_writes_allowed`) and
    /// active external `Leased` values on the same slot!
    pub fn approve_auto_recovery(
        &self,
        runtime: &LocalNexusRuntime,
        profile_id: &ProfileId,
        setting_id: SettingId,
        expected_storage_rev: u64,
    ) -> Result<AutoRecoveryApproval, NexusError> {
        let registration = runtime.register_storage_task()?;
        self.check_schema().map_err(|_| NexusError::Unavailable)?;
        let _guard = self.acquire_setting_guard(setting_id)?;

        let mut record = self
            .metadata
            .get_entry(setting_id)
            .map_err(|_| NexusError::Unavailable)?
            .ok_or(NexusError::NotFound)?;
        if record.profile_id != *profile_id {
            return Err(NexusError::WrongTarget);
        }
        if record.state != PersistedEntryState::SavedAndApplied
            || record.storage_rev != expected_storage_rev
            || record.pending_intent.is_some()
            || self
                .has_unconfirmed_recovery(setting_id)
                .map_err(|_| NexusError::Unavailable)?
        {
            return Err(NexusError::Conflict);
        }
        if let Some(approval) = record.auto_recovery {
            return if self.recovery_is_current(runtime, &record, approval)? {
                Ok(approval)
            } else {
                Err(NexusError::Conflict)
            };
        }
        let secret_ref_id = record.active_secret_ref.ok_or(NexusError::NotFound)?;
        if record.active_secret_storage_rev.is_none() {
            return Err(NexusError::Conflict);
        }
        let slot = runtime.slot(record.slot_id)?;
        let approval = AutoRecoveryApproval {
            approval_id: AutoRecoveryApprovalId::from_bytes(random_id()?),
            setting_id,
            slot_id: record.slot_id,
            binding_id: record.binding_id,
            secret_ref_id,
            storage_rev: record.storage_rev,
        };
        let dispatch_rev = runtime.with_saved_setting(&record, None, |dispatch_rev| {
            slot.fence_auto_recovery(&registration, approval.approval_id, secret_ref_id)?;
            Ok(dispatch_rev)
        })?;
        self.track_recovery_fence(&slot, approval, dispatch_rev)?;
        if self.ensure_running_marker(runtime.host_run_id()).is_err() {
            self.release_recovery_fence(setting_id)
                .map_err(|_| NexusError::Unavailable)?;
            return Err(NexusError::Unavailable);
        }
        record.auto_recovery = Some(approval);
        match self.metadata.put_entry(record.clone()) {
            Ok(()) => {}
            Err(StorageError::WriteOutcomeUnknown) => {
                self.flag_unconfirmed_recovery(setting_id)
                    .map_err(|_| NexusError::Unavailable)?;
                return Err(NexusError::Unavailable);
            }
            Err(_) => {
                self.release_recovery_fence(setting_id)
                    .map_err(|_| NexusError::Unavailable)?;
                return Err(NexusError::Unavailable);
            }
        }
        if !self.recovery_is_current(runtime, &record, approval)? {
            self.revoke_recovery_record(record)
                .map_err(|_| NexusError::Unavailable)?;
            return Err(NexusError::Conflict);
        }
        Ok(approval)
    }

    /// Durably revokes an existing auto-recovery approval without deleting the saved key.
    ///
    /// If metadata write fails or is unknown, records an unconfirmed `RevokeAutoRecovery` intent
    /// that keeps external credential writes CLOSED and prevents recording `CleanExit` (`G13`)!
    pub fn revoke_auto_recovery(&self, setting_id: SettingId) -> Result<(), StorageError> {
        let _guard = self
            .acquire_setting_guard(setting_id)
            .map_err(|_| StorageError::LockConflict)?;
        let record = self
            .metadata
            .get_entry(setting_id)?
            .ok_or(StorageError::NotFound)?;
        self.revoke_recovery_record(record)
    }

    fn revoke_recovery_record(
        &self,
        mut record: PersistedMetadataRecord,
    ) -> Result<(), StorageError> {
        let setting_id = record.setting_id;
        let intent = match record.pending_intent {
            Some(intent)
                if matches!(intent.kind, PendingStorageOpKind::RevokeAutoRecovery)
                    && intent.setting_id == setting_id
                    && (Some(intent.expected_storage_rev) == record.storage_rev.checked_add(1)
                        || (intent.expected_storage_rev == record.storage_rev
                            && record.auto_recovery.is_none())) =>
            {
                intent
            }
            Some(_) => return Err(StorageError::LockConflict),
            None => {
                if record.auto_recovery.is_none() {
                    return self.release_recovery_fence(setting_id);
                }
                let intent = PendingStorageIntent {
                    task_id: StorageTaskId::from_bytes(
                        random_id().map_err(|_| StorageError::Unavailable)?,
                    ),
                    setting_id,
                    expected_storage_rev: record
                        .storage_rev
                        .checked_add(1)
                        .ok_or(StorageError::Unavailable)?,
                    kind: PendingStorageOpKind::RevokeAutoRecovery,
                    outcome_unknown: true,
                };
                self.flag_unconfirmed_recovery(setting_id)?;
                record.pending_intent = Some(intent);
                self.metadata.put_entry(record.clone())?;
                intent
            }
        };
        self.flag_unconfirmed_recovery(setting_id)?;
        record.auto_recovery = None;
        record.storage_rev = intent.expected_storage_rev;
        record.pending_intent = None;
        match self.metadata.put_entry(record.clone()) {
            Ok(()) => {
                self.release_recovery_fence(setting_id)?;
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    /// G13 mutual-exclusion wrapper around [`crate::LocalSlotAdmin::allow_external`].
    ///
    /// Refuses enabling external credential writes while any saved entry on `slot_id` holds
    /// an active [`AutoRecoveryApproval`] or an unconfirmed revocation!
    pub fn allow_external_checked(
        &self,
        runtime: &LocalNexusRuntime,
        slot_id: SlotId,
        if_rev: u64,
    ) -> Result<u64, NexusError> {
        let _registration = runtime.register_storage_task()?;
        let _scope = self.scope.try_read().map_err(|_| NexusError::Busy)?;
        self.check_schema().map_err(|_| NexusError::Unavailable)?;
        self.ensure_running_marker(runtime.host_run_id())
            .map_err(|_| NexusError::Unavailable)?;
        let entries = self
            .metadata
            .list_entries()
            .map_err(|_| NexusError::Unavailable)?;
        let has_recovery_conflict = entries.iter().any(|e| {
            e.slot_id == slot_id
                && (e.auto_recovery.is_some()
                    || e.pending_intent.is_some_and(|p| {
                        matches!(
                            p.kind,
                            PendingStorageOpKind::Disable
                                | PendingStorageOpKind::Delete { .. }
                                | PendingStorageOpKind::RevokeAutoRecovery
                        )
                    }))
        });
        let has_unconfirmed_recovery = self
            .recovery
            .lock()
            .map_err(|_| NexusError::Unavailable)?
            .unconfirmed
            .iter()
            .any(|setting_id| {
                entries
                    .iter()
                    .any(|entry| entry.setting_id == *setting_id && entry.slot_id == slot_id)
            });
        let has_unconfirmed_block = self
            .unconfirmed_blocks
            .lock()
            .map_err(|_| NexusError::Unavailable)?
            .values()
            .any(|&(_, blocked_slot)| blocked_slot == slot_id);
        if has_recovery_conflict || has_unconfirmed_recovery || has_unconfirmed_block {
            return Err(NexusError::Forbidden);
        }
        runtime.local_admin(slot_id)?.allow_external(if_rev)
    }

    /// Executes runtime `ClearLocal(if_rev)` FIRST (fencing any late apply tasks) and durably
    /// invalidates any auto-recovery approval while preserving the user's saved key in the vault!
    pub fn clear_local_and_invalidate_recovery(
        &self,
        runtime: &LocalNexusRuntime,
        profile_id: &ProfileId,
        setting_id: SettingId,
        if_rev: u64,
    ) -> Result<(u64, Result<(), StorageError>), NexusError> {
        let snap = runtime.setting_snapshot(profile_id, setting_id)?;
        let slot_id = snap.slot_id.ok_or(NexusError::Forbidden)?;
        let rev = runtime.local_admin(slot_id)?.clear_local(if_rev)?;
        let revoke_res = match self.revoke_auto_recovery(setting_id) {
            Err(StorageError::NotFound) => Ok(()),
            Err(err) => Err(err),
            Ok(()) => Ok(()),
        };
        Ok((rev, revoke_res))
    }

    /// Executes emergency `BlockAndDisarm` FIRST (bypassing queues/clocks) and durably invalidates
    /// any auto-recovery approval while preserving the user's saved key in the vault!
    pub fn block_and_disarm_and_invalidate_recovery(
        &self,
        runtime: &LocalNexusRuntime,
        profile_id: &ProfileId,
        setting_id: SettingId,
    ) -> Result<(u64, Result<(), StorageError>), NexusError> {
        let snap = runtime.setting_snapshot(profile_id, setting_id)?;
        let slot_id = snap.slot_id.ok_or(NexusError::Forbidden)?;
        let rev = runtime.local_admin(slot_id)?.block_and_disarm()?;
        let revoke_res = match self.revoke_auto_recovery(setting_id) {
            Err(StorageError::NotFound) => Ok(()),
            Err(err) => Err(err),
            Ok(()) => Ok(()),
        };
        Ok((rev, revoke_res))
    }

    /// Executes G13 startup recovery on a freshly started [`LocalNexusRuntime`]
    /// (`18` §可选的本地自动恢复 #1).
    ///
    /// - Rejects unknown metadata schemas (never auto-applies).
    /// - Verifies prior [`keynexus_types::CleanExitMarker`] (`CleanExit && !restored_from_backup`).
    /// - Atomically records `Running` for `runtime.host_run_id()` and durably revokes all old
    ///   approvals on unclean exit or backup restore BEFORE loading anything.
    /// - Auto-recovers ONLY entries whose exact approved local version passes all checks; holds
    ///   all other saved entries as `WaitingExplicitUserApply` and never loads disabled/deleted entries.
    pub fn recover_on_startup(
        &self,
        runtime: &LocalNexusRuntime,
    ) -> Result<StartupRecoveryReport, StorageError> {
        let registration = runtime
            .register_storage_task()
            .map_err(|_| StorageError::Unavailable)?;
        let _scope = self
            .scope
            .try_write()
            .map_err(|_| StorageError::LockConflict)?;
        if let Err(err) = self.check_schema() {
            let entries = self
                .metadata
                .list_entries()
                .unwrap_or_default()
                .into_iter()
                .map(|r| EntryRecoveryOutcome::WaitingExplicitUserApply {
                    setting_id: r.setting_id,
                    storage_rev: r.storage_rev,
                    reason: RecoveryHoldReason::SchemaOrMetadataCorrupted,
                })
                .collect();
            if err == StorageError::CorruptedOrUnknownSchema {
                return Ok(StartupRecoveryReport {
                    clean_previous_exit: false,
                    revoked_stale_approvals: false,
                    entries,
                });
            }
            return Err(err);
        }

        let prev_marker = self.metadata.read_exit_marker()?;
        if prev_marker.is_some_and(|marker| marker.last_host_run_id == runtime.host_run_id()) {
            return Err(StorageError::LockConflict);
        }
        let (clean_previous_exit, hold_reason) = match prev_marker {
            Some(m) if m.restored_from_backup => {
                self.backup_restored_latched.store(true, Ordering::Release);
                (false, RecoveryHoldReason::RestoredFromBackup)
            }
            Some(m) if m.state == RunExitMarkerState::CleanExit => {
                (true, RecoveryHoldReason::ManualApplyDefault)
            }
            Some(_) => (false, RecoveryHoldReason::UncleanPreviousExit),
            None => (false, RecoveryHoldReason::UncleanPreviousExit),
        };

        let revoke_all = !clean_previous_exit;
        let records = match self
            .metadata
            .atomic_startup_transition(runtime.host_run_id(), revoke_all)
        {
            Ok(recs) => recs,
            Err(_) => {
                // Startup marker write failed -> hold ALL entries blocked without auto-applying!
                let existing = self.metadata.list_entries().unwrap_or_default();
                let entries = existing
                    .into_iter()
                    .map(|r| EntryRecoveryOutcome::WaitingExplicitUserApply {
                        setting_id: r.setting_id,
                        storage_rev: r.storage_rev,
                        reason: RecoveryHoldReason::StartupMarkerWriteFailed,
                    })
                    .collect();
                return Ok(StartupRecoveryReport {
                    clean_previous_exit: false,
                    revoked_stale_approvals: false,
                    entries,
                });
            }
        };

        let mut outcomes = Vec::with_capacity(records.len());
        self.unconfirmed_blocks
            .lock()
            .map_err(|_| StorageError::Unavailable)?
            .clear();
        for record in records {
            if revoke_all {
                self.release_recovery_fence(record.setting_id)?;
            }
            let pending_block = record.pending_intent.is_some_and(|intent| {
                matches!(
                    intent.kind,
                    PendingStorageOpKind::Disable | PendingStorageOpKind::Delete { .. }
                )
            });
            if pending_block {
                let operation = match record.pending_intent.map(|intent| intent.kind) {
                    Some(PendingStorageOpKind::Disable) => SavedEntryBlock::Disable,
                    Some(PendingStorageOpKind::Delete { .. }) => SavedEntryBlock::Delete,
                    _ => unreachable!(),
                };
                if !pending_block_intent_matches(&record, operation) {
                    outcomes.push(EntryRecoveryOutcome::BlockedError {
                        setting_id: record.setting_id,
                        storage_error: Some(StorageError::CorruptedOrUnknownSchema),
                        runtime_error: None,
                    });
                    continue;
                }
                if let Err(runtime_error) =
                    runtime.set_saved_runtime_block(&registration, &record, true, None)
                {
                    outcomes.push(EntryRecoveryOutcome::BlockedError {
                        setting_id: record.setting_id,
                        storage_error: None,
                        runtime_error: Some(runtime_error),
                    });
                    continue;
                }
                let setting_id = record.setting_id;
                let expected_storage_rev = record
                    .pending_intent
                    .map_or(record.storage_rev, |intent| intent.expected_storage_rev);
                let mut recovered = record;
                if let Err(storage_error) = self.commit_saved_block(&mut recovered, operation) {
                    outcomes.push(EntryRecoveryOutcome::BlockedError {
                        setting_id,
                        storage_error: Some(storage_error),
                        runtime_error: None,
                    });
                    continue;
                }
                self.release_recovery_fence(recovered.setting_id)?;
                if operation == SavedEntryBlock::Delete {
                    outcomes.push(EntryRecoveryOutcome::DeletedIgnored {
                        setting_id,
                        storage_rev: expected_storage_rev,
                    });
                } else {
                    outcomes.push(EntryRecoveryOutcome::DisabledWaitingEnable {
                        setting_id: recovered.setting_id,
                        storage_rev: recovered.storage_rev,
                    });
                }
                continue;
            }
            if matches!(
                record.state,
                PersistedEntryState::Disabled
                    | PersistedEntryState::DeletedPendingCleanup
                    | PersistedEntryState::DeletedCleaned
            ) {
                match runtime.set_saved_runtime_block(&registration, &record, true, None) {
                    Ok(_) | Err(NexusError::NotFound) => {}
                    Err(runtime_error) => {
                        outcomes.push(EntryRecoveryOutcome::BlockedError {
                            setting_id: record.setting_id,
                            storage_error: None,
                            runtime_error: Some(runtime_error),
                        });
                        continue;
                    }
                }
            }
            match record.state {
                PersistedEntryState::Disabled => {
                    outcomes.push(EntryRecoveryOutcome::DisabledWaitingEnable {
                        setting_id: record.setting_id,
                        storage_rev: record.storage_rev,
                    });
                }
                PersistedEntryState::DeletedPendingCleanup
                | PersistedEntryState::DeletedCleaned => {
                    outcomes.push(EntryRecoveryOutcome::DeletedIgnored {
                        setting_id: record.setting_id,
                        storage_rev: record.storage_rev,
                    });
                }
                PersistedEntryState::SavedUnapplied => {
                    outcomes.push(EntryRecoveryOutcome::WaitingExplicitUserApply {
                        setting_id: record.setting_id,
                        storage_rev: record.storage_rev,
                        reason: RecoveryHoldReason::ManualApplyDefault,
                    });
                }
                PersistedEntryState::SavedAndApplied => {
                    if !clean_previous_exit {
                        outcomes.push(EntryRecoveryOutcome::WaitingExplicitUserApply {
                            setting_id: record.setting_id,
                            storage_rev: record.storage_rev,
                            reason: hold_reason,
                        });
                        continue;
                    }
                    let Some(approval) = record.auto_recovery else {
                        outcomes.push(EntryRecoveryOutcome::WaitingExplicitUserApply {
                            setting_id: record.setting_id,
                            storage_rev: record.storage_rev,
                            reason: RecoveryHoldReason::ManualApplyDefault,
                        });
                        continue;
                    };
                    let Some(active_ref) = record.active_secret_ref else {
                        outcomes.push(EntryRecoveryOutcome::WaitingExplicitUserApply {
                            setting_id: record.setting_id,
                            storage_rev: record.storage_rev,
                            reason: RecoveryHoldReason::ApprovalRevokedOrStale,
                        });
                        continue;
                    };
                    let matches_exact_version = approval_matches_record(approval, &record)
                        && record.pending_intent.is_none();
                    if !matches_exact_version {
                        outcomes.push(EntryRecoveryOutcome::WaitingExplicitUserApply {
                            setting_id: record.setting_id,
                            storage_rev: record.storage_rev,
                            reason: RecoveryHoldReason::ApprovalRevokedOrStale,
                        });
                        continue;
                    }

                    // Verify setting exists in the new runtime with identical binding and slot.
                    let dispatch_rev = match runtime.with_saved_setting(&record, None, Ok) {
                        Ok(rev) => rev,
                        Err(NexusError::DestinationMismatch) => {
                            outcomes.push(EntryRecoveryOutcome::BlockedError {
                                setting_id: record.setting_id,
                                storage_error: Some(StorageError::ScopeMismatch),
                                runtime_error: None,
                            });
                            continue;
                        }
                        Err(err) => {
                            outcomes.push(EntryRecoveryOutcome::BlockedError {
                                setting_id: record.setting_id,
                                storage_error: None,
                                runtime_error: Some(err),
                            });
                            continue;
                        }
                    };
                    let Some(secret_storage_rev) = record.active_secret_storage_rev else {
                        outcomes.push(EntryRecoveryOutcome::BlockedError {
                            setting_id: record.setting_id,
                            storage_error: Some(StorageError::CorruptedOrUnknownSchema),
                            runtime_error: None,
                        });
                        continue;
                    };

                    // Load exact secret version from vault and apply into fresh slot (`if_rev = 0`).
                    let expected_meta = VaultRecordMetadata {
                        profile_id: record.profile_id.clone(),
                        setting_id: record.setting_id,
                        binding_id: record.binding_id,
                        destination: record.destination.clone(),
                        storage_rev: secret_storage_rev,
                    };
                    let mut buf = SecretBuffer::empty();
                    if let Err(err) =
                        self.vault
                            .get_secret_into(active_ref, &expected_meta, &mut buf)
                    {
                        buf.clear();
                        outcomes.push(EntryRecoveryOutcome::BlockedError {
                            setting_id: record.setting_id,
                            storage_error: Some(err),
                            runtime_error: None,
                        });
                        continue;
                    }
                    let apply_res = buf.as_secret_input().and_then(|input| {
                        let slot = runtime.slot(record.slot_id)?;
                        let rev = runtime.apply_local_saved(
                            &record,
                            Some(dispatch_rev),
                            0,
                            input,
                            Some(approval.approval_id),
                            &registration,
                        )?;
                        self.track_recovery_fence(&slot, approval, dispatch_rev)?;
                        Ok(rev)
                    });
                    buf.clear();
                    match apply_res {
                        Ok(slot_rev) => outcomes.push(EntryRecoveryOutcome::AutoRecovered {
                            setting_id: record.setting_id,
                            slot_rev,
                            storage_rev: record.storage_rev,
                        }),
                        Err(err) => outcomes.push(EntryRecoveryOutcome::BlockedError {
                            setting_id: record.setting_id,
                            storage_error: None,
                            runtime_error: Some(err),
                        }),
                    }
                }
            }
        }

        Ok(StartupRecoveryReport {
            clean_previous_exit,
            revoked_stale_approvals: revoke_all,
            entries: outcomes,
        })
    }

    /// Gracefully stops `runtime`, verifies all recovery-affecting revocations committed,
    /// and durably writes `CleanExitMarker { state: CleanExit }` (`18` §可选的本地自动恢复 #3).
    ///
    /// Refuses recording `CleanExit` if any storage task is in flight or any `RevokeAutoRecovery`
    /// outcome remains unknown!
    pub fn mark_clean_exit(
        &self,
        runtime: &LocalNexusRuntime,
        deadline: ShutdownDeadline,
    ) -> Result<(), NexusError> {
        let _scope = self.scope.try_write().map_err(|_| NexusError::Busy)?;
        self.check_schema().map_err(|_| NexusError::Unavailable)?;
        let entries = self
            .metadata
            .list_entries()
            .map_err(|_| NexusError::Unavailable)?;
        let has_unconfirmed_write = entries
            .iter()
            .any(|entry| entry.pending_intent.is_some() && !is_confirmed_tombstone(entry));
        if has_unconfirmed_write
            || !self
                .recovery
                .lock()
                .map_err(|_| NexusError::Unavailable)?
                .unconfirmed
                .is_empty()
            || !self
                .unconfirmed_blocks
                .lock()
                .map_err(|_| NexusError::Unavailable)?
                .is_empty()
        {
            return Err(NexusError::Conflict);
        }

        if let Some(marker) = self
            .metadata
            .read_exit_marker()
            .map_err(|_| NexusError::Unavailable)?
        {
            if marker.last_host_run_id != runtime.host_run_id()
                || marker.restored_from_backup
                || marker.state == RunExitMarkerState::CorruptedOrUnknown
            {
                return Err(NexusError::Conflict);
            }
        } else if !entries.is_empty() {
            return Err(NexusError::Conflict);
        }

        runtime.stop(deadline)?;

        for record in entries {
            if let Some(approval) = record.auto_recovery {
                if !self.recovery_is_current(runtime, &record, approval)? {
                    self.revoke_recovery_record(record)
                        .map_err(|_| NexusError::Unavailable)?;
                }
            }
        }
        self.metadata
            .write_exit_marker(keynexus_types::CleanExitMarker {
                last_host_run_id: runtime.host_run_id(),
                state: RunExitMarkerState::CleanExit,
                restored_from_backup: false,
            })
            .map_err(|_| NexusError::Unavailable)?;
        Ok(())
    }

    /// Durably records a profile's current authoritative non-secret [`SourceIntentRecord`]
    /// when onboarding that profile into mixed-source management (`18-implementation-review.md` §4).
    pub fn record_initial_source_intent(
        &self,
        runtime: &LocalNexusRuntime,
        profile_id: &ProfileId,
    ) -> Result<SourceIntentRecord, NexusError> {
        let _registration = runtime.register_storage_task()?;
        let _scope = self.scope.try_read().map_err(|_| NexusError::Busy)?;
        self.check_schema().map_err(|_| NexusError::Unavailable)?;
        let record = runtime.source_intent_record(profile_id)?;
        self.metadata
            .put_source_intent(record.clone())
            .map_err(|_| NexusError::Unavailable)?;
        Ok(record)
    }

    /// Two-phase durable mixed-source switch (`14-existing-app-integration.md` §4,
    /// `18-implementation-review.md` §持久化与恢复 #4):
    ///
    /// 1. Enters `PendingSwitch` on `profile_id` (blocking new dispatches on this profile).
    /// 2. Persists the non-secret `PendingSwitch` intent off-lock:
    ///    - Definite failure (`!= WriteOutcomeUnknown`): aborts cleanly and restores previous source.
    ///    - `WriteOutcomeUnknown`: blocks profile as `SwitchOutcomeUnknown` (never falls back!).
    /// 3. Drains in-flight dispatches while KEEPING the profile paused in `PendingSwitch`.
    /// 4. Persists the finalized `Active` intent off-lock BEFORE reopening dispatches; if this
    ///    fails or is unknown, blocks the profile (`SwitchOutcomeUnknown`) so zero dispatches can
    ///    escape under unconfirmed durable intent.
    /// 5. Transitions `PendingSwitch -> Active` only after durable confirmation succeeds.
    pub fn switch_source_durably(
        &self,
        runtime: &LocalNexusRuntime,
        profile_id: &ProfileId,
        expected_selection_rev: u64,
        target: SelectedSource,
        drain_deadline: ShutdownDeadline,
    ) -> Result<DurableSourceSwitchOutcome, NexusError> {
        let _registration = runtime.register_storage_task()?;
        let _scope = self.scope.try_read().map_err(|_| NexusError::Busy)?;
        self.check_schema().map_err(|_| NexusError::Unavailable)?;

        let (handle, pending_record) =
            runtime.begin_source_switch(profile_id, expected_selection_rev, target)?;

        if let Err(storage_error) = self.metadata.put_source_intent(pending_record) {
            return match storage_error {
                StorageError::WriteOutcomeUnknown => {
                    let blocked = runtime.mark_source_switch_unknown(handle)?;
                    Ok(DurableSourceSwitchOutcome::BlockedSwitchOutcomeUnknown {
                        record: blocked,
                        storage_error,
                    })
                }
                _ => {
                    let restored_record = runtime.abort_source_switch_if_uncommitted(handle)?;
                    Ok(DurableSourceSwitchOutcome::AbortedUncommitted {
                        restored_record,
                        storage_error,
                    })
                }
            };
        }

        let proposed_committed_record =
            runtime.drain_source_switch_for_durable_commit(&handle, drain_deadline)?;

        // Persist finalized `Active` intent WHILE still paused in `PendingSwitch` so no
        // concurrent dispatch can observe the new source prior to durable confirmation.
        if let Err(storage_error) = self
            .metadata
            .put_source_intent(proposed_committed_record.clone())
        {
            let blocked = runtime.mark_source_switch_unknown(handle)?;
            return Ok(DurableSourceSwitchOutcome::BlockedSwitchOutcomeUnknown {
                record: blocked,
                storage_error,
            });
        }

        let committed_record = runtime
            .finalize_durable_source_switch(&handle, proposed_committed_record.selection_rev)?;

        Ok(DurableSourceSwitchOutcome::Committed(committed_record))
    }

    /// Restores a mixed-source profile's durable [`SourceIntentRecord`] on host startup
    /// (`14-existing-app-integration.md` §4, `18-implementation-review.md` §持久化与恢复 #4):
    ///
    /// - Missing, corrupted, or schema-mismatched record -> `BlockedPendingConfirmation(CorruptedOrIncompleteIntent)`
    ///   (never treated as "never enabled"!).
    /// - Backup-restored store (`restored_from_backup == true`) or corrupted exit marker ->
    ///   `BlockedPendingConfirmation(RestartRequiresConfirmation)` even for `Active(Existing)`.
    /// - `Active(Nexus)` / `PendingSwitch` / `BlockedPendingConfirmation` ->
    ///   `BlockedPendingConfirmation` (never silently falls back to `Existing`).
    /// - Verified, non-backup-restored `Active(Existing | NoAuth)` or `Unselected` -> resumes directly.
    pub fn restore_mixed_source_intent_on_startup(
        &self,
        runtime: &LocalNexusRuntime,
        profile_id: &ProfileId,
    ) -> Result<SourceIntentRestoreOutcome, NexusError> {
        let _registration = runtime.register_storage_task()?;
        let _scope = self.scope.try_read().map_err(|_| NexusError::Busy)?;
        let schema_ok = self
            .metadata
            .schema_version()
            .is_ok_and(|v| v == PERSISTENCE_SCHEMA_VERSION);
        if !schema_ok {
            let record = runtime.block_profile_pending_confirmation(
                profile_id,
                BlockedConfirmationReason::CorruptedOrIncompleteIntent,
            )?;
            return Ok(SourceIntentRestoreOutcome::BlockedPendingConfirmation {
                record,
                reason: BlockedConfirmationReason::CorruptedOrIncompleteIntent,
            });
        }

        let marker_opt = match self.metadata.read_exit_marker() {
            Ok(marker) => marker,
            Err(_) => {
                let record = runtime.block_profile_pending_confirmation(
                    profile_id,
                    BlockedConfirmationReason::CorruptedOrIncompleteIntent,
                )?;
                return Ok(SourceIntentRestoreOutcome::BlockedPendingConfirmation {
                    record,
                    reason: BlockedConfirmationReason::CorruptedOrIncompleteIntent,
                });
            }
        };
        let backup_or_corrupt_marker = self.backup_restored_latched.load(Ordering::Acquire)
            || marker_opt.is_some_and(|m| {
                m.restored_from_backup || m.state == RunExitMarkerState::CorruptedOrUnknown
            });

        let saved_opt = match self.metadata.get_source_intent(profile_id) {
            Ok(Some(rec)) if rec.profile_id == *profile_id && rec.selection_rev < u64::MAX => {
                Some(rec)
            }
            Ok(Some(_)) | Ok(None) | Err(_) => None,
        };
        let Some(saved) = saved_opt else {
            let record = runtime.block_profile_pending_confirmation(
                profile_id,
                BlockedConfirmationReason::CorruptedOrIncompleteIntent,
            )?;
            return Ok(SourceIntentRestoreOutcome::BlockedPendingConfirmation {
                record,
                reason: BlockedConfirmationReason::CorruptedOrIncompleteIntent,
            });
        };

        let saved_rev = saved.selection_rev;
        let post_state = if backup_or_corrupt_marker {
            let last_intended = match saved.state {
                SourceIntentState::Active(src) => Some(src),
                SourceIntentState::PendingSwitch { target, .. } => Some(target),
                SourceIntentState::BlockedPendingConfirmation { last_intended, .. } => {
                    last_intended
                }
                SourceIntentState::Unselected => None,
            };
            SourceIntentState::BlockedPendingConfirmation {
                reason: BlockedConfirmationReason::RestartRequiresConfirmation,
                last_intended,
            }
        } else {
            saved.into_post_restart_state()
        };

        let applied = runtime.apply_restored_source_intent(profile_id, post_state, saved_rev)?;
        match &applied.state {
            SourceIntentState::BlockedPendingConfirmation { reason, .. } => {
                Ok(SourceIntentRestoreOutcome::BlockedPendingConfirmation {
                    reason: *reason,
                    record: applied,
                })
            }
            _ => Ok(SourceIntentRestoreOutcome::Resumed(applied)),
        }
    }
}

fn record_matches_setting(
    record: &PersistedMetadataRecord,
    setting: &crate::SettingSnapshot,
) -> bool {
    record.profile_id == setting.profile_id
        && record.setting_id == setting.setting_id
        && setting.slot_id == Some(record.slot_id)
        && setting.binding.as_ref().is_some_and(|binding| {
            binding.binding_id == record.binding_id && binding.destination == record.destination
        })
}

fn is_confirmed_tombstone(record: &PersistedMetadataRecord) -> bool {
    is_tombstone_shape(record)
}

fn is_tombstone_shape(record: &PersistedMetadataRecord) -> bool {
    record.active_secret_ref.is_none()
        && record.active_secret_storage_rev.is_none()
        && record.auto_recovery.is_none()
        && match record.state {
            PersistedEntryState::DeletedCleaned => {
                record.pending_intent.is_none() && record.pending_cleanup_refs.is_empty()
            }
            PersistedEntryState::DeletedPendingCleanup => {
                record.pending_intent.is_some_and(|intent| {
                    intent.setting_id == record.setting_id
                        && intent.expected_storage_rev == record.storage_rev
                        && matches!(intent.kind, PendingStorageOpKind::Delete { .. })
                })
            }
            _ => false,
        }
}

fn pending_block_intent_matches(
    record: &PersistedMetadataRecord,
    operation: SavedEntryBlock,
) -> bool {
    let Some(intent) = record.pending_intent else {
        return false;
    };
    if intent.setting_id != record.setting_id {
        return false;
    }
    match (operation, intent.kind) {
        (SavedEntryBlock::Disable, PendingStorageOpKind::Disable) => {
            Some(intent.expected_storage_rev) == record.storage_rev.checked_add(1)
                || (record.state == PersistedEntryState::Disabled
                    && intent.expected_storage_rev == record.storage_rev)
        }
        (SavedEntryBlock::Delete, PendingStorageOpKind::Delete { ref_to_cleanup }) => {
            let precommit = Some(intent.expected_storage_rev) == record.storage_rev.checked_add(1)
                && ref_to_cleanup == record.active_secret_ref;
            let postcommit = is_tombstone_shape(record)
                && intent.expected_storage_rev == record.storage_rev
                && ref_to_cleanup
                    .is_none_or(|reference| record.pending_cleanup_refs.contains(&reference));
            precommit || postcommit
        }
        _ => false,
    }
}

fn approval_matches_record(
    approval: AutoRecoveryApproval,
    record: &PersistedMetadataRecord,
) -> bool {
    record.state == PersistedEntryState::SavedAndApplied
        && record.active_secret_storage_rev.is_some()
        && approval.setting_id == record.setting_id
        && approval.slot_id == record.slot_id
        && approval.binding_id == record.binding_id
        && Some(approval.secret_ref_id) == record.active_secret_ref
        && approval.storage_rev == record.storage_rev
}
