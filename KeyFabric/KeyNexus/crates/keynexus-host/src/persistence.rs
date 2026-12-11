use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex};

use keynexus_core::{SecretBuffer, SecretInput};
use keynexus_types::{
    AutoRecoveryApproval, AutoRecoveryApprovalId, EntryRecoveryOutcome, HostRunId, NexusError,
    PERSISTENCE_SCHEMA_VERSION, PendingStorageIntent, PendingStorageOpKind, PersistedEntryState,
    PersistedMetadataRecord, PersistenceStageOutcome, ProfileId, RecoveryHoldReason,
    RunExitMarkerState, SecretRefId, SettingId, ShutdownDeadline, SlotId, SlotStateKind,
    StartupRecoveryReport, StorageError, StorageTaskId, VaultRecordMetadata,
};

use crate::id_gen::next_unique_bytes;
use crate::runtime::LocalNexusRuntime;

/// Pluggable host secure vault interface (`18-implementation-review.md` §持久化与恢复).
///
/// Only the host writes to this vault; secret bytes are NEVER stored in [`MetadataStoreBackend`].
pub trait SecretVaultBackend: Send + Sync {
    /// Stores an immutable secret version bound to `meta`.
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
        if let Some(max) = inner.faults.vault_max_entries {
            if !inner.vault.contains_key(&secret_ref) && inner.vault.len() >= max {
                return Err(StorageError::QuotaExceeded);
            }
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
        inner.exit_marker = Some(keynexus_types::CleanExitMarker {
            last_host_run_id: new_host_run_id,
            state: RunExitMarkerState::Running,
            restored_from_backup: false,
        });
        if revoke_all_auto_recovery {
            for rec in inner.metadata.values_mut() {
                if rec.auto_recovery.is_some() {
                    rec.auto_recovery = None;
                    rec.storage_rev = rec.storage_rev.saturating_add(1);
                }
            }
        }
        Ok(inner.metadata.values().cloned().collect())
    }
}

/// Optional host local-persistence & G13 recovery coordinator (`18-implementation-review.md` §持久化与恢复).
///
/// Serializes storage mutations per `settingId`, keeps all vault/metadata I/O strictly outside
/// `ProfileDirectory` and `SlotCore` locks, separates save from explicit apply, enforces
/// runtime-first disable/delete, and gates conditional auto-recovery on clean exit + mutual
/// exclusion with external credential writes.
pub struct LocalPersistenceManager<V, M> {
    vault: V,
    metadata: M,
    /// Per-setting busy guard enforcing at most one in-flight storage task per setting.
    in_flight_settings: Mutex<HashSet<SettingId>>,
    /// Slots currently fenced against external credential writes because an entry on that slot
    /// holds an active auto-recovery approval or an unconfirmed revocation (`18` §可选的本地自动恢复 #2).
    recovery_fenced_slots: Mutex<HashSet<SlotId>>,
}

struct SettingStorageGuard<'a> {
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
            in_flight_settings: Mutex::new(HashSet::new()),
            recovery_fenced_slots: Mutex::new(HashSet::new()),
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
        let mut set = self
            .in_flight_settings
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        if !set.insert(setting_id) {
            return Err(NexusError::Busy);
        }
        Ok(SettingStorageGuard {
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

    fn refresh_slot_recovery_fence(&self, slot_id: SlotId) {
        if let Ok(entries) = self.metadata.list_entries() {
            let needs_fence = entries.iter().any(|e| {
                e.slot_id == slot_id
                    && (e.auto_recovery.is_some()
                        || e.pending_intent.is_some_and(|p| {
                            matches!(p.kind, PendingStorageOpKind::RevokeAutoRecovery)
                        }))
            });
            if let Ok(mut fenced) = self.recovery_fenced_slots.lock() {
                if needs_fence {
                    fenced.insert(slot_id);
                } else {
                    fenced.remove(&slot_id);
                }
            }
        }
    }

    /// Saves a local host-supplied credential to the secure vault + metadata store WITHOUT
    /// applying it to the runtime slot (`SavedUnapplied`, `18` §持久化与恢复 #1).
    ///
    /// Never persists external `Leased` values and never inherits old `AutoRecoveryApproval`.
    pub fn save_local_credential(
        &self,
        runtime: &LocalNexusRuntime,
        profile_id: &ProfileId,
        setting_id: SettingId,
        secret: SecretInput<'_>,
    ) -> Result<PersistedMetadataRecord, StorageError> {
        self.check_schema()?;
        let _guard = self
            .acquire_setting_guard(setting_id)
            .map_err(|_| StorageError::LockConflict)?;

        let snap = runtime
            .setting_snapshot(profile_id, setting_id)
            .map_err(|_| StorageError::NotFound)?;
        let slot_id = snap.slot_id.ok_or(StorageError::ScopeMismatch)?;
        let binding = snap.binding.ok_or(StorageError::ScopeMismatch)?;

        let prev = self.metadata.get_entry(setting_id)?;
        let next_storage_rev = prev.as_ref().map_or(1, |r| r.storage_rev.saturating_add(1));
        let replacing_ref = prev.as_ref().and_then(|r| r.active_secret_ref);
        let new_ref = SecretRefId::from_bytes(next_unique_bytes());
        let task_id = StorageTaskId::from_bytes(next_unique_bytes());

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
            destination: binding.destination,
            storage_rev: next_storage_rev,
            active_secret_ref: Some(new_ref),
            active_secret_storage_rev: Some(next_storage_rev),
            state: PersistedEntryState::SavedUnapplied,
            auto_recovery: None, // Replacement NEVER inherits prior auto-recovery approval!
            pending_cleanup_refs: cleanup_refs,
            pending_intent: None,
        };
        if let Err(err) = self.metadata.put_entry(committed.clone()) {
            // Metadata commit failed after vault write -> keep old record + track orphaned ref if possible.
            if err != StorageError::WriteOutcomeUnknown {
                let _ = self.vault.delete_secret(new_ref);
            }
            return Err(err);
        }
        self.refresh_slot_recovery_fence(slot_id);

        // Step 4: Best-effort cleanup of replaced old secret version (if cleanup fails, keep in pending_cleanup_refs).
        if let Some(old_ref) = replacing_ref {
            if self.vault.delete_secret(old_ref).is_ok() {
                committed.pending_cleanup_refs.retain(|&r| r != old_ref);
                let _ = self.metadata.put_entry(committed.clone());
            }
        }
        Ok(committed)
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
        let saved =
            self.save_local_credential(runtime, profile_id, setting_id, secret.reborrow())?;
        let secret_ref_id = saved.active_secret_ref.ok_or(StorageError::NotFound)?;
        let admin = match runtime.local_admin(saved.slot_id) {
            Ok(a) => a,
            Err(err) => {
                return Ok(PersistenceStageOutcome::SavedNotApplied {
                    storage_rev: saved.storage_rev,
                    secret_ref_id,
                    runtime_error: err,
                });
            }
        };
        match admin.set_local(if_rev, secret) {
            Ok(slot_rev) => {
                let mut applied = saved;
                applied.state = PersistedEntryState::SavedAndApplied;
                let _ = self.metadata.put_entry(applied.clone());
                Ok(PersistenceStageOutcome::SavedAndApplied {
                    storage_rev: applied.storage_rev,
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
        match record.state {
            PersistedEntryState::Disabled
            | PersistedEntryState::DeletedPendingCleanup
            | PersistedEntryState::DeletedCleaned => return Err(NexusError::Forbidden),
            PersistedEntryState::SavedUnapplied | PersistedEntryState::SavedAndApplied => {}
        }
        if record.storage_rev != expected_storage_rev {
            return Err(NexusError::Conflict);
        }
        let secret_ref = record.active_secret_ref.ok_or(NexusError::NotFound)?;
        let secret_storage_rev = record
            .active_secret_storage_rev
            .ok_or(NexusError::NotFound)?;

        // Verify current runtime setting binding still matches the saved scope.
        let snap = runtime.setting_snapshot(profile_id, setting_id)?;
        if snap.local_disabled {
            return Err(NexusError::Forbidden);
        }
        let binding = snap.binding.ok_or(NexusError::Forbidden)?;
        if snap.slot_id != Some(record.slot_id)
            || binding.binding_id != record.binding_id
            || binding.destination != record.destination
        {
            return Err(NexusError::DestinationMismatch);
        }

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
            let admin = runtime.local_admin(record.slot_id)?;
            admin.set_local(if_rev, input)
        };
        buf.clear();

        let slot_rev = apply_res?;
        record.state = PersistedEntryState::SavedAndApplied;
        let _ = self.metadata.put_entry(record);
        Ok(slot_rev)
    }

    /// Durably disables a saved entry while preserving its saved secret reference (`18` §持久化与恢复 #3).
    ///
    /// Always blocks runtime dispatch and clears active local value FIRST (advancing `rev` & `dispatchRev`
    /// to fence any late apply tasks) before committing durable metadata!
    pub fn disable_saved_entry(
        &self,
        runtime: &LocalNexusRuntime,
        profile_id: &ProfileId,
        setting_id: SettingId,
    ) -> Result<PersistenceStageOutcome, NexusError> {
        let _guard = self.acquire_setting_guard(setting_id)?;

        // Step 1: Block runtime FIRST so late apply tasks and new dispatches are immediately fenced.
        let snap = runtime.setting_snapshot(profile_id, setting_id)?;
        let _ = runtime.set_setting_disabled(profile_id, setting_id, true)?;
        if let Some(slot_id) = snap.slot_id {
            // Clear active local value only if no other active setting shares this canonical slot.
            let shared_count = runtime
                .list_settings(profile_id)?
                .into_iter()
                .filter(|s| {
                    s.slot_id == Some(slot_id) && s.setting_id != setting_id && !s.local_disabled
                })
                .count();
            if shared_count == 0 {
                let admin = runtime.local_admin(slot_id)?;
                let cur_rev = admin.snapshot()?.rev;
                let _ = admin.clear_local(cur_rev);
            }
        }

        // Step 2: Commit durable Disabled state and revoke any auto-recovery approval.
        let mut record = match self.metadata.get_entry(setting_id) {
            Ok(Some(r)) => r,
            Ok(None) => return Err(NexusError::NotFound),
            Err(storage_error) => {
                return Ok(
                    PersistenceStageOutcome::RuntimeBlockedDurabilityUnconfirmed { storage_error },
                );
            }
        };
        record.storage_rev = record.storage_rev.saturating_add(1);
        record.state = PersistedEntryState::Disabled;
        record.auto_recovery = None;
        record.pending_intent = None;
        if let Err(storage_error) = self.metadata.put_entry(record.clone()) {
            return Ok(
                PersistenceStageOutcome::RuntimeBlockedDurabilityUnconfirmed { storage_error },
            );
        }
        self.refresh_slot_recovery_fence(record.slot_id);
        Ok(PersistenceStageOutcome::DurablyDisabled {
            storage_rev: record.storage_rev,
        })
    }

    /// Explicitly re-enables a durably disabled entry as `SavedUnapplied` (never auto-activates key!).
    pub fn enable_saved_entry(
        &self,
        runtime: &LocalNexusRuntime,
        profile_id: &ProfileId,
        setting_id: SettingId,
    ) -> Result<u64, NexusError> {
        let _guard = self.acquire_setting_guard(setting_id)?;
        let mut record = self
            .metadata
            .get_entry(setting_id)
            .map_err(|_| NexusError::Unavailable)?
            .ok_or(NexusError::NotFound)?;
        if record.state != PersistedEntryState::Disabled {
            return Err(NexusError::Conflict);
        }
        record.storage_rev = record.storage_rev.saturating_add(1);
        record.state = PersistedEntryState::SavedUnapplied;
        record.auto_recovery = None;
        self.metadata
            .put_entry(record.clone())
            .map_err(|_| NexusError::Unavailable)?;
        let _ = runtime.set_setting_disabled(profile_id, setting_id, false)?;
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
        let _guard = self.acquire_setting_guard(setting_id)?;
        let snap = runtime.setting_snapshot(profile_id, setting_id)?;
        if let Some(slot_id) = snap.slot_id {
            let shared_dependents = runtime
                .list_settings(profile_id)?
                .into_iter()
                .filter(|s| {
                    s.slot_id == Some(slot_id)
                        && s.setting_id != setting_id
                        && s.use_authority.is_some()
                })
                .count();
            if shared_dependents > 0 && !confirm_shared_slot_destroy {
                return Err(NexusError::Conflict);
            }
        }

        // Step 1: Block runtime first (`rev` / `dispatchRev` bumped to fence late apply).
        let _ = runtime.set_setting_disabled(profile_id, setting_id, true)?;
        if let Some(slot_id) = snap.slot_id {
            let admin = runtime.local_admin(slot_id)?;
            let cur_rev = admin.snapshot()?.rev;
            let _ = admin.clear_local(cur_rev);
        }

        // Step 2: Durably commit `DeletedPendingCleanup` (refusing all future loads immediately).
        let mut record = match self.metadata.get_entry(setting_id) {
            Ok(Some(r)) => r,
            Ok(None) => return Err(NexusError::NotFound),
            Err(storage_error) => {
                return Ok(
                    PersistenceStageOutcome::RuntimeBlockedDurabilityUnconfirmed { storage_error },
                );
            }
        };
        let ref_to_clean = record.active_secret_ref.take();
        record.active_secret_storage_rev = None;
        if let Some(r) = ref_to_clean {
            if !record.pending_cleanup_refs.contains(&r) {
                record.pending_cleanup_refs.push(r);
            }
        }
        record.storage_rev = record.storage_rev.saturating_add(1);
        record.state = PersistedEntryState::DeletedPendingCleanup;
        record.auto_recovery = None;
        record.pending_intent = Some(PendingStorageIntent {
            task_id: StorageTaskId::from_bytes(next_unique_bytes()),
            setting_id,
            expected_storage_rev: record.storage_rev,
            kind: PendingStorageOpKind::Delete {
                ref_to_cleanup: ref_to_clean,
            },
            outcome_unknown: false,
        });
        if let Err(storage_error) = self.metadata.put_entry(record.clone()) {
            return Ok(
                PersistenceStageOutcome::RuntimeBlockedDurabilityUnconfirmed { storage_error },
            );
        }
        self.refresh_slot_recovery_fence(record.slot_id);

        // Step 3: Physically delete pending secret ref(s) from vault.
        let mut remaining = Vec::new();
        let mut last_cleanup_err = None;
        for &r in &record.pending_cleanup_refs {
            if let Err(err) = self.vault.delete_secret(r) {
                remaining.push(r);
                last_cleanup_err = Some((r, err));
            }
        }
        record.pending_cleanup_refs = remaining;
        if let Some((pending_ref, cleanup_error)) = last_cleanup_err {
            if let Some(intent) = record.pending_intent.as_mut() {
                intent.outcome_unknown = cleanup_error == StorageError::WriteOutcomeUnknown;
            }
            let _ = self.metadata.put_entry(record.clone());
            return Ok(PersistenceStageOutcome::DurablyDeletedPendingCleanup {
                storage_rev: record.storage_rev,
                pending_ref,
                cleanup_error,
            });
        }

        record.state = PersistedEntryState::DeletedCleaned;
        record.pending_intent = None;
        let _ = self.metadata.put_entry(record.clone());
        Ok(PersistenceStageOutcome::DurablyDeletedCleaned {
            storage_rev: record.storage_rev,
        })
    }

    /// Retries physical vault deletion ONLY for references explicitly recorded in `pending_cleanup_refs`
    /// (`18` §持久化与恢复 #3: never touches active saved refs or reactivates deleted entries).
    pub fn reconcile_pending_cleanups(&self) -> Result<usize, StorageError> {
        let entries = self.metadata.list_entries()?;
        let mut cleaned_count = 0usize;
        for mut record in entries {
            if record.pending_cleanup_refs.is_empty() {
                continue;
            }
            let active = record.active_secret_ref;
            let mut still_pending = Vec::new();
            for &r in &record.pending_cleanup_refs {
                if Some(r) == active {
                    continue;
                }
                if self.vault.delete_secret(r).is_ok() {
                    cleaned_count += 1;
                } else {
                    still_pending.push(r);
                }
            }
            record.pending_cleanup_refs = still_pending;
            if record.pending_cleanup_refs.is_empty()
                && record.state == PersistedEntryState::DeletedPendingCleanup
            {
                record.state = PersistedEntryState::DeletedCleaned;
                record.pending_intent = None;
            }
            let _ = self.metadata.put_entry(record);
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
        {
            return Err(NexusError::Conflict);
        }
        let secret_ref_id = record.active_secret_ref.ok_or(NexusError::NotFound)?;

        // Mutual exclusion with external credential writes & active external leases (`G13`)!
        let slot_snap = runtime.local_admin(record.slot_id)?.snapshot()?;
        if slot_snap.state != SlotStateKind::Baseline || slot_snap.external_writes_allowed {
            return Err(NexusError::Forbidden);
        }

        // Fence slot against enabling external writes while auto-recovery is approved or transitioning.
        if let Ok(mut fenced) = self.recovery_fenced_slots.lock() {
            fenced.insert(record.slot_id);
        }

        let approval = AutoRecoveryApproval {
            approval_id: AutoRecoveryApprovalId::from_bytes(next_unique_bytes()),
            setting_id,
            slot_id: record.slot_id,
            binding_id: record.binding_id,
            secret_ref_id,
            storage_rev: record.storage_rev,
        };
        record.auto_recovery = Some(approval);
        if let Err(_err) = self.metadata.put_entry(record.clone()) {
            self.refresh_slot_recovery_fence(record.slot_id);
            return Err(NexusError::Unavailable);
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
        let mut record = self
            .metadata
            .get_entry(setting_id)?
            .ok_or(StorageError::NotFound)?;
        let slot_id = record.slot_id;
        record.auto_recovery = None;
        record.storage_rev = record.storage_rev.saturating_add(1);
        record.pending_intent = None;
        match self.metadata.put_entry(record.clone()) {
            Ok(()) => {
                self.refresh_slot_recovery_fence(slot_id);
                Ok(())
            }
            Err(err) => {
                // Keep slot fenced against external writes and clean exit until revocation is confirmed!
                if let Ok(mut fenced) = self.recovery_fenced_slots.lock() {
                    fenced.insert(slot_id);
                }
                record.pending_intent = Some(PendingStorageIntent {
                    task_id: StorageTaskId::from_bytes(next_unique_bytes()),
                    setting_id,
                    expected_storage_rev: record.storage_rev,
                    kind: PendingStorageOpKind::RevokeAutoRecovery,
                    outcome_unknown: true,
                });
                let _ = self.metadata.put_entry(record);
                Err(err)
            }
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
        if self
            .recovery_fenced_slots
            .lock()
            .map_err(|_| NexusError::Unavailable)?
            .contains(&slot_id)
        {
            return Err(NexusError::Forbidden);
        }
        let entries = self
            .metadata
            .list_entries()
            .map_err(|_| NexusError::Unavailable)?;
        let has_recovery_conflict = entries.iter().any(|e| {
            e.slot_id == slot_id
                && (e.auto_recovery.is_some()
                    || e.pending_intent.is_some_and(|p| {
                        matches!(p.kind, PendingStorageOpKind::RevokeAutoRecovery)
                    }))
        });
        if has_recovery_conflict {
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
        let revoke_res = match self.metadata.get_entry(setting_id) {
            Ok(Some(rec)) if rec.auto_recovery.is_some() => self.revoke_auto_recovery(setting_id),
            Ok(_) => Ok(()),
            Err(err) => Err(err),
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
        let revoke_res = match self.metadata.get_entry(setting_id) {
            Ok(Some(rec)) if rec.auto_recovery.is_some() => self.revoke_auto_recovery(setting_id),
            Ok(_) => Ok(()),
            Err(err) => Err(err),
        };
        Ok((rev, revoke_res))
    }

    /// Executes G13 startup recovery on a freshly started [`LocalNexusRuntime`]
    /// (`18` §可选的本地自动恢复 #1).
    ///
    /// - Rejects unknown metadata schemas (never auto-applies).
    /// - Verifies prior [`CleanExitMarker`] (`CleanExit && !restored_from_backup`).
    /// - Atomically records `Running` for `runtime.host_run_id()` and durably revokes all old
    ///   approvals on unclean exit or backup restore BEFORE loading anything.
    /// - Auto-recovers ONLY entries whose exact approved local version passes all checks; holds
    ///   all other saved entries as `WaitingExplicitUserApply` and never loads disabled/deleted entries.
    pub fn recover_on_startup(
        &self,
        runtime: &LocalNexusRuntime,
    ) -> Result<StartupRecoveryReport, StorageError> {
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
        let (clean_previous_exit, hold_reason) = match prev_marker {
            Some(m) if m.restored_from_backup => (false, RecoveryHoldReason::RestoredFromBackup),
            Some(m) if m.state == RunExitMarkerState::CleanExit => {
                (true, RecoveryHoldReason::ManualApplyDefault)
            }
            Some(_) => (false, RecoveryHoldReason::UncleanPreviousExit),
            None => (true, RecoveryHoldReason::ManualApplyDefault),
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
        for record in records {
            self.refresh_slot_recovery_fence(record.slot_id);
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
                    let matches_exact_version = approval.setting_id == record.setting_id
                        && approval.slot_id == record.slot_id
                        && approval.binding_id == record.binding_id
                        && approval.secret_ref_id == active_ref
                        && approval.storage_rev == record.storage_rev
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
                    let snap = match runtime.setting_snapshot(&record.profile_id, record.setting_id)
                    {
                        Ok(s) => s,
                        Err(err) => {
                            outcomes.push(EntryRecoveryOutcome::BlockedError {
                                setting_id: record.setting_id,
                                storage_error: None,
                                runtime_error: Some(err),
                            });
                            continue;
                        }
                    };
                    let binding_ok = snap.slot_id == Some(record.slot_id)
                        && snap.binding.as_ref().is_some_and(|b| {
                            b.binding_id == record.binding_id && b.destination == record.destination
                        });
                    if !binding_ok {
                        outcomes.push(EntryRecoveryOutcome::BlockedError {
                            setting_id: record.setting_id,
                            storage_error: Some(StorageError::ScopeMismatch),
                            runtime_error: None,
                        });
                        continue;
                    }

                    // Load exact secret version from vault and apply into fresh slot (`if_rev = 0`).
                    let secret_storage_rev = record
                        .active_secret_storage_rev
                        .unwrap_or(record.storage_rev);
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
                    let apply_res = buf
                        .as_secret_input()
                        .and_then(|input| runtime.local_admin(record.slot_id)?.set_local(0, input));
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
        let has_in_flight = !self
            .in_flight_settings
            .lock()
            .map_err(|_| NexusError::Unavailable)?
            .is_empty();
        if has_in_flight {
            return Err(NexusError::Busy);
        }
        let entries = self
            .metadata
            .list_entries()
            .map_err(|_| NexusError::Unavailable)?;
        let has_unconfirmed_revocation = entries.iter().any(|e| {
            e.pending_intent
                .is_some_and(|p| matches!(p.kind, PendingStorageOpKind::RevokeAutoRecovery))
        });
        if has_unconfirmed_revocation {
            return Err(NexusError::Conflict);
        }

        runtime.stop(deadline)?;

        self.metadata
            .write_exit_marker(keynexus_types::CleanExitMarker {
                last_host_run_id: runtime.host_run_id(),
                state: RunExitMarkerState::CleanExit,
                restored_from_backup: false,
            })
            .map_err(|_| NexusError::Unavailable)?;
        Ok(())
    }
}
