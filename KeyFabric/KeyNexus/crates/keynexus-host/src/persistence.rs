use std::collections::{BTreeMap, HashMap, HashSet};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard, TryLockError, Weak};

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
    /// <remarks>只有旧写入不能再生效、删除已终结且按精确引用确认不存在，才返回 `Ok(())`。
    /// 单次查无记录不证明操作终结；任一结果未确认时，宿主仍持有原清理待办。</remarks>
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
    /// <remarks>支持混合来源的后端必须在提交完整退场的同一事务中核对整个存储范围。存在切换待办、结果未知或不完整的来源意图（含配置错配或选择版本为 u64::MAX）时返回 LockConflict，并保留原标记；不能只检查本次加载的配置。</remarks>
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
    /// <remarks>同时支持混合来源的后端必须在同一事务中保留各配置的待确认状态。上次退场不可信时，不保留可直接恢复派发的终态，包括本次未加载的配置。</remarks>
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
        if marker.state == RunExitMarkerState::CleanExit
            && inner.source_intents.iter().any(|(profile, record)| {
                !valid_source_identity_and_revision(profile, record)
                    || unresolved_source_reason(&record.state).is_some()
            })
        {
            return Err(StorageError::LockConflict);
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
        // 原标记只能读取一次，未在本次运行中打开的配置也必须保留待确认状态。
        // 全部前置检查通过后，与新运行标记一起提交，后续正常退场不能替用户重新确认。
        let force_confirmation = inner.exit_marker.is_some_and(requires_source_confirmation);
        if !inner.exit_marker.is_some_and(is_clean_source_exit) {
            for record in inner.source_intents.values_mut() {
                if source_needs_restart_block(&record.state, force_confirmation) {
                    let previous =
                        std::mem::replace(&mut record.state, SourceIntentState::Unselected);
                    record.state = require_source_reconfirmation(previous);
                }
            }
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
    /// <summary>存储范围只允许一项清理作业。额度忙时保留耐久待办，禁止占用运行态锁等待。</summary>
    cleanup: Mutex<()>,
    /// Per-setting busy guard enforcing at most one in-flight storage task per setting.
    in_flight_settings: Mutex<HashSet<SettingId>>,
    /// Slots currently fenced against external credential writes because an entry on that slot
    /// holds an active auto-recovery approval or an unconfirmed revocation (`18` §可选的本地自动恢复 #2).
    recovery: Mutex<RecoveryState>,
    unconfirmed_blocks: Mutex<HashMap<SettingId, UnconfirmedBlock>>,
    /// <summary>在启动事务覆盖上次运行标记前记录核对状态。证据只适用于当前宿主运行。</summary>
    source_startup: Mutex<Option<(HostRunId, SourceStartupStatus)>>,
    /// <summary>按配置和宿主运行保留来源写入结论。未决状态阻断退场，耐久终态阻止同一代重复执行启动恢复。</summary>
    source_writes: Mutex<HashMap<ProfileId, SourceWriteStatus>>,
}

/// <summary>区分未确认的启动事务、必须重新确认的来源和能够验证上次完整退场的运行。</summary>
#[derive(Clone, Copy, Eq, PartialEq)]
enum SourceStartupStatus {
    Unconfirmed,
    ReconfirmationRequired,
    CleanPreviousExit,
}

/// <summary>首次初始化可重试明确未提交的写入；显式恢复失败时保持原有阻断。</summary>
enum SourceStartupTransition {
    Initialize,
    Recover(Option<keynexus_types::CleanExitMarker>),
}

/// <summary>区分本协调器暂时忙碌和后端无法确认当前运行。</summary>
enum RunningMarkerError {
    InProgress,
    Storage(StorageError),
}

/// <summary>运行态写入证据不跨宿主代际；跨代有效的未决记录留在存储中。</summary>
#[derive(Clone, Copy, Eq, PartialEq)]
enum SourceWriteStatus {
    Unconfirmed(HostRunId),
    Confirmed(HostRunId),
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum SavedEntryBlock {
    Disable,
    Delete,
}

/// <summary>仅保留原操作与非秘密范围。重用协调器时，相同设置标识不足以证明是原来的绑定。</summary>
struct UnconfirmedBlock {
    operation: SavedEntryBlock,
    target: Option<SavedBlockTarget>,
    slot_id: SlotId,
    profile_id: ProfileId,
    binding_id: keynexus_types::BindingId,
    destination: keynexus_types::CanonicalDestination,
}

/// <summary>已生成待办时保留原任务与非秘密引用。元数据版本与不可变的密钥写入版本分别核对。</summary>
#[derive(Clone, Copy)]
struct SavedBlockTarget {
    task_id: StorageTaskId,
    expected_rev: u64,
    secret_ref: Option<SecretRefId>,
    secret_rev: Option<u64>,
    had_approval: bool,
    /// <summary>仅在密钥库确认精确引用删除后设置，不从后端清单缩短推断。</summary>
    cleanup_confirmed: bool,
}

impl SavedBlockTarget {
    /// <summary>只接受原待办或对应终态。删除清理可缩短清单，但不能换成另一引用。</summary>
    fn matches_result(&self, record: &PersistedMetadataRecord) -> bool {
        if let Some(intent) = record.pending_intent {
            if intent.task_id != self.task_id || intent.expected_storage_rev != self.expected_rev {
                return false;
            }
        } else if record.storage_rev != self.expected_rev {
            return false;
        }
        match record.state {
            PersistedEntryState::DeletedCleaned => {
                (self.secret_ref.is_none() || self.cleanup_confirmed)
                    && is_confirmed_tombstone(record)
            }
            PersistedEntryState::DeletedPendingCleanup => {
                is_confirmed_tombstone(record)
                    && match record.pending_intent.map(|intent| intent.kind) {
                        Some(PendingStorageOpKind::Delete { ref_to_cleanup }) => {
                            ref_to_cleanup == self.secret_ref
                                || (self.cleanup_confirmed
                                    && ref_to_cleanup.is_none()
                                    && self.secret_ref.is_some_and(|reference| {
                                        !record.pending_cleanup_refs.contains(&reference)
                                    }))
                        }
                        _ => false,
                    }
            }
            _ => self.matches_secret(record),
        }
    }

    /// <summary>未提交待办可由用户显式重试。启动事务撤销原批准时，只有元数据版本会前进一步。</summary>
    fn can_retry(&self, record: &PersistedMetadataRecord, operation: SavedEntryBlock) -> bool {
        if record.pending_intent.is_some()
            || matches!(
                record.state,
                PersistedEntryState::DeletedPendingCleanup | PersistedEntryState::DeletedCleaned
            )
            || (operation == SavedEntryBlock::Disable
                && record.state == PersistedEntryState::Disabled)
        {
            return record.auto_recovery.is_none() && self.matches_result(record);
        }
        self.matches_secret(record)
            && (record.storage_rev.checked_add(1) == Some(self.expected_rev)
                || (self.had_approval
                    && record.auto_recovery.is_none()
                    && record.storage_rev == self.expected_rev))
    }

    /// <summary>停用及未提交的删除都保留原引用与写入版本。</summary>
    fn matches_secret(&self, record: &PersistedMetadataRecord) -> bool {
        record.active_secret_ref == self.secret_ref
            && record.active_secret_storage_rev == self.secret_rev
    }
}

impl UnconfirmedBlock {
    /// <summary>设置标识由表键核对。重试和新运行阻断还须指向原配置、槽和目的地。</summary>
    fn matches_setting(&self, setting: &crate::SettingSnapshot) -> bool {
        self.profile_id == setting.profile_id
            && setting.slot_id == Some(self.slot_id)
            && setting.binding.as_ref().is_some_and(|binding| {
                self.binding_id == binding.binding_id && self.destination == binding.destination
            })
    }

    /// <summary>只认领原操作对应的待办或终态。记录结构和提交结果由后续恢复流程核验。</summary>
    fn matches_record(
        &self,
        record: &PersistedMetadataRecord,
        pending: Option<SavedEntryBlock>,
    ) -> bool {
        self.profile_id == record.profile_id
            && self.slot_id == record.slot_id
            && self.binding_id == record.binding_id
            && self.destination == record.destination
            && record.auto_recovery.is_none()
            && self
                .target
                .is_none_or(|target| target.matches_result(record))
            && match pending {
                Some(operation) => operation == self.operation,
                None => match self.operation {
                    SavedEntryBlock::Disable => {
                        record.state == PersistedEntryState::Disabled
                            && record.pending_intent.is_none()
                    }
                    SavedEntryBlock::Delete => is_confirmed_tombstone(record),
                },
            }
    }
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

/// <summary>一次回收的确认数和最后一个尚待处理的引用。失败时保留准确的存储阶段。</summary>
#[derive(Default)]
struct CleanupProgress {
    cleaned: usize,
    failure: Option<(SecretRefId, StorageError)>,
}

/// <summary>仅返回中断保存所预留的新引用。原引用始终由当前记录持有。</summary>
fn pending_save_ref(record: &PersistedMetadataRecord) -> Option<SecretRefId> {
    match record.pending_intent?.kind {
        PendingStorageOpKind::SaveNewVersion { new_secret_ref, .. } => Some(new_secret_ref),
        _ => None,
    }
}

/// <summary>撤销待办仅能接续当前版本，或确认本版本已撤销的批准。重试与清理共用同一条件。</summary>
/// <remarks>只有保存状态可以承载撤销待办。停用和删除有独立的终态，不能由撤销覆盖。</remarks>
fn pending_revocation_matches(
    record: &PersistedMetadataRecord,
    intent: PendingStorageIntent,
) -> bool {
    matches!(intent.kind, PendingStorageOpKind::RevokeAutoRecovery)
        && intent.setting_id == record.setting_id
        && matches!(
            record.state,
            PersistedEntryState::SavedUnapplied | PersistedEntryState::SavedAndApplied
        )
        && (record.storage_rev.checked_add(1) == Some(intent.expected_storage_rev)
            || (record.storage_rev == intent.expected_storage_rev
                && record.auto_recovery.is_none()))
}

/// <summary>核对待办归属、版本及删除终态。不能将未经提交的删除意图当作清理凭据。</summary>
fn validate_storage_intent(record: &PersistedMetadataRecord) -> Result<(), StorageError> {
    if matches!(
        record.state,
        PersistedEntryState::DeletedPendingCleanup | PersistedEntryState::DeletedCleaned
    ) {
        return is_confirmed_tombstone(record)
            .then_some(())
            .ok_or(StorageError::CorruptedOrUnknownSchema);
    }
    let Some(intent) = record.pending_intent else {
        return Ok(());
    };
    let valid = match intent.kind {
        // 新保存必须接续同一条目的现用版本，且上一次替换的清理已经完成。
        PendingStorageOpKind::SaveNewVersion {
            new_secret_ref,
            replacing_ref,
        } => {
            intent.setting_id == record.setting_id
                && record.storage_rev.checked_add(1) == Some(intent.expected_storage_rev)
                && replacing_ref == record.active_secret_ref
                && Some(new_secret_ref) != replacing_ref
                && record.pending_cleanup_refs.is_empty()
                && matches!(
                    record.state,
                    PersistedEntryState::SavedUnapplied | PersistedEntryState::SavedAndApplied
                )
        }
        PendingStorageOpKind::Delete { .. } => {
            pending_block_intent_matches(record, SavedEntryBlock::Delete)
        }
        PendingStorageOpKind::Disable => {
            pending_block_intent_matches(record, SavedEntryBlock::Disable)
        }
        PendingStorageOpKind::RevokeAutoRecovery => pending_revocation_matches(record, intent),
    };
    valid
        .then_some(())
        .ok_or(StorageError::CorruptedOrUnknownSchema)
}

/// <summary>同一份范围快照中每个设置只能有一条权威记录，不能按遍历顺序选择版本。</summary>
fn snapshot_settings(
    entries: &[PersistedMetadataRecord],
) -> Result<HashSet<SettingId>, StorageError> {
    let mut settings = HashSet::new();
    settings
        .try_reserve(entries.len())
        .map_err(|_| StorageError::QuotaExceeded)?;
    for record in entries {
        if !settings.insert(record.setting_id) {
            return Err(StorageError::CorruptedOrUnknownSchema);
        }
    }
    Ok(settings)
}

/// <summary>即时清理不能假设同级待办与现用指针一致。新旧引用和待删引用都可能尚未核实。</summary>
fn intent_claims_candidate(
    record: &PersistedMetadataRecord,
    candidates: &HashSet<SecretRefId>,
) -> bool {
    match record.pending_intent.map(|intent| intent.kind) {
        Some(PendingStorageOpKind::SaveNewVersion {
            new_secret_ref,
            replacing_ref,
        }) => {
            candidates.contains(&new_secret_ref)
                || replacing_ref.is_some_and(|id| candidates.contains(&id))
        }
        Some(PendingStorageOpKind::Delete { ref_to_cleanup }) => {
            ref_to_cleanup.is_some_and(|id| candidates.contains(&id))
        }
        _ => false,
    }
}

/// <summary>在非秘密元数据快照中核对每个待回收引用只能归属一个条目的一种用途。</summary>
/// <remarks>即时清理只为当前条目建索引。批量重试在第一笔删除前核对整个范围。</remarks>
fn validate_cleanup_refs(
    entries: &[PersistedMetadataRecord],
    selected: Option<&PersistedMetadataRecord>,
) -> Result<(), StorageError> {
    let mut candidates = HashSet::new();
    for record in selected.map_or(entries, std::slice::from_ref) {
        validate_storage_intent(record)?;
        let pending = pending_save_ref(record);
        candidates
            .try_reserve(record.pending_cleanup_refs.len() + usize::from(pending.is_some()))
            .map_err(|_| StorageError::QuotaExceeded)?;
        for reference in record.pending_cleanup_refs.iter().copied().chain(pending) {
            if !candidates.insert(reference) {
                return Err(StorageError::CorruptedOrUnknownSchema);
            }
        }
    }
    let mut matched = selected.is_none();
    for record in entries {
        if record
            .active_secret_ref
            .is_some_and(|id| candidates.contains(&id))
            || record
                .auto_recovery
                .is_some_and(|approval| candidates.contains(&approval.secret_ref_id))
        {
            return Err(StorageError::CorruptedOrUnknownSchema);
        }
        let Some(expected) = selected else {
            continue;
        };
        if expected.setting_id == record.setting_id {
            if matched || record != expected {
                return Err(StorageError::LockConflict);
            }
            matched = true;
        } else if intent_claims_candidate(record, &candidates)
            || record
                .pending_cleanup_refs
                .iter()
                .any(|id| candidates.contains(id))
        {
            return Err(StorageError::CorruptedOrUnknownSchema);
        }
    }
    if !matched {
        return Err(StorageError::LockConflict);
    }
    Ok(())
}

/// <summary>按字段顺序先释放条目，再释放范围读锁，防止退场越过仍有写入权的操作。</summary>
struct SettingStorageGuard<'a> {
    _setting: SettingReservation<'a>,
    _scope: RwLockReadGuard<'a, ()>,
}

/// <summary>独占一个设置的存储修改权。批量清理在同一范围读锁下逐个取得、归还。</summary>
struct SettingReservation<'a> {
    set: &'a Mutex<HashSet<SettingId>>,
    setting_id: SettingId,
}

impl Drop for SettingReservation<'_> {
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
            cleanup: Mutex::new(()),
            in_flight_settings: Mutex::new(HashSet::new()),
            recovery: Mutex::new(RecoveryState::default()),
            unconfirmed_blocks: Mutex::new(HashMap::new()),
            source_startup: Mutex::new(None),
            source_writes: Mutex::new(HashMap::new()),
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

    /// <summary>单条目操作的写入权随存储范围一起归还。先释放条目，再允许启动或退场。</summary>
    /// <remarks>首次后端调用前取得。即使只是读取元数据版本，后端也可能同步重入协调器。</remarks>
    fn acquire_setting_guard(
        &self,
        setting_id: SettingId,
    ) -> Result<SettingStorageGuard<'_>, NexusError> {
        let scope = self.scope.try_read().map_err(|_| NexusError::Busy)?;
        Ok(SettingStorageGuard {
            _setting: self.reserve_setting(setting_id, &scope)?,
            _scope: scope,
        })
    }

    /// <summary>调用者已持有范围读锁。批量清理在条目之间沿用同一把读锁，避免重入取锁。</summary>
    fn reserve_setting(
        &self,
        setting_id: SettingId,
        _scope: &RwLockReadGuard<'_, ()>,
    ) -> Result<SettingReservation<'_>, NexusError> {
        let mut set = self
            .in_flight_settings
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        if !set.insert(setting_id) {
            return Err(NexusError::Busy);
        }
        Ok(SettingReservation {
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

    /// <summary>按请求核对配置和已预留的设置，不能用后端返回的同级记录选择操作目标。</summary>
    fn saved_entry_for(
        &self,
        profile_id: &ProfileId,
        setting_id: SettingId,
    ) -> Result<PersistedMetadataRecord, NexusError> {
        let record = self
            .metadata
            .get_entry(setting_id)
            .map_err(|_| NexusError::Unavailable)?
            .ok_or(NexusError::NotFound)?;
        if record.setting_id != setting_id || record.profile_id != *profile_id {
            return Err(NexusError::WrongTarget);
        }
        Ok(record)
    }

    /// <summary>保存项接口沿用存储错误，运行标记核对重入时返回锁冲突。</summary>
    fn ensure_running_marker(&self, host_run_id: HostRunId) -> Result<(), StorageError> {
        self.check_running_marker(host_run_id)
            .map_err(|error| match error {
                RunningMarkerError::InProgress => StorageError::LockConflict,
                RunningMarkerError::Storage(error) => error,
            })
    }

    /// <summary>来源接口将协调器内部竞争报告为可重试的 Busy，陈旧标记和后端失败仍拒绝写入。</summary>
    fn ensure_source_running_marker(&self, host_run_id: HostRunId) -> Result<(), NexusError> {
        self.check_running_marker(host_run_id)
            .map_err(|error| match error {
                RunningMarkerError::InProgress => NexusError::Busy,
                RunningMarkerError::Storage(_) => NexusError::Unavailable,
            })
    }

    /// <summary>串行核对并初始化运行标记；同步重入或其他任务核对时不等待。</summary>
    /// <remarks>缺少既有标记时，必须在建立本次运行标记的同一事务中阻断可恢复的旧意图。</remarks>
    fn check_running_marker(&self, host_run_id: HostRunId) -> Result<(), RunningMarkerError> {
        // 此锁只占用名额，不保存业务状态。展开后仍须核对独立的启动证据和后端标记，
        // 中断的启动事务保留 Unconfirmed，不能靠重新取得名额放行。
        let _marker = match self.run_marker.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::WouldBlock) => return Err(RunningMarkerError::InProgress),
            Err(TryLockError::Poisoned(error)) => error.into_inner(),
        };
        // 启动事务失败或回执丢失时，本次运行已标为 Unconfirmed；即使后端读到 Running 标记，
        // 也不得放行该保存范围的读写、应用或来源切换。
        let startup = self
            .source_startup_status(host_run_id)
            .map_err(RunningMarkerError::Storage)?;
        if startup == Some(SourceStartupStatus::Unconfirmed) {
            return Err(RunningMarkerError::Storage(StorageError::LockConflict));
        }
        match self
            .metadata
            .read_exit_marker()
            .map_err(RunningMarkerError::Storage)?
        {
            Some(marker)
                if marker.last_host_run_id == host_run_id
                    && marker.state == RunExitMarkerState::Running
                    && !marker.restored_from_backup =>
            {
                Ok(())
            }
            None if startup.is_none() => self
                .start_run(host_run_id, SourceStartupTransition::Initialize)
                .map(|_| ())
                .map_err(RunningMarkerError::Storage),
            _ => Err(RunningMarkerError::Storage(StorageError::LockConflict)),
        }
    }

    /// <summary>启动、首次写入和空库退场共用同一事务边界。调用方已持有标记名额或范围写锁。</summary>
    /// <remarks>不持证据锁调用后端；只有确认提交且快照唯一才发布本代证据。无旧标记时不得恢复旧选择。
    /// 事务成功后发现快照矛盾时保留未确认状态，不能按明确未提交处理。</remarks>
    fn start_run(
        &self,
        run: HostRunId,
        transition: SourceStartupTransition,
    ) -> Result<(Vec<PersistedMetadataRecord>, HashSet<SettingId>), StorageError> {
        let clean = match transition {
            SourceStartupTransition::Initialize => false,
            SourceStartupTransition::Recover(previous) => {
                previous.is_some_and(is_clean_source_exit)
            }
        };
        let prior = self
            .source_startup
            .lock()
            .map_err(|_| StorageError::Unavailable)?
            .replace((run, SourceStartupStatus::Unconfirmed));
        let result = self.metadata.atomic_startup_transition(run, !clean);
        let settings = match &result {
            Ok(records) => snapshot_settings(records)?,
            Err(_) => HashSet::new(),
        };
        let mut status = self
            .source_startup
            .lock()
            .map_err(|_| StorageError::Unavailable)?;
        match &result {
            Ok(_) => {
                let confirmed = if clean {
                    SourceStartupStatus::CleanPreviousExit
                } else {
                    SourceStartupStatus::ReconfirmationRequired
                };
                *status = Some((run, confirmed));
            }
            // 明确未提交时可重试空库初始化；不能用后续一次失败消除旧的未决状态。
            Err(StorageError::WriteOutcomeUnknown) => {}
            Err(_) if matches!(transition, SourceStartupTransition::Initialize) => *status = prior,
            Err(_) => {}
        }
        result.map(|records| (records, settings))
    }

    /// <summary>只读取与本次宿主运行匹配的启动证据，不沿用协调器此前运行的结果。</summary>
    fn source_startup_status(
        &self,
        host_run_id: HostRunId,
    ) -> Result<Option<SourceStartupStatus>, StorageError> {
        Ok(self
            .source_startup
            .lock()
            .map_err(|_| StorageError::Unavailable)?
            .filter(|(run_id, _)| *run_id == host_run_id)
            .map(|(_, status)| status))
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

    /// <summary>即使新目录复用标识且后端也换了记录，仍须先确认原停用或删除，才能保存、应用或批准。</summary>
    fn has_unconfirmed_block(&self, setting_id: SettingId) -> Result<bool, StorageError> {
        Ok(self
            .unconfirmed_blocks
            .lock()
            .map_err(|_| StorageError::Unavailable)?
            .contains_key(&setting_id))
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
        if approved_secret_revision(approval, record).is_none() {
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
        let guard = self
            .acquire_setting_guard(setting_id)
            .map_err(|_| StorageError::LockConflict)?;
        self.check_schema()?;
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
            || self.has_unconfirmed_block(setting_id)?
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
        match self.metadata.put_entry(committed.clone()) {
            Ok(()) => {}
            Err(StorageError::WriteOutcomeUnknown) => {
                // 替换带有自动恢复批准的条目时若提交回执丢失，批准可能已被覆盖也可能仍有效；
                // 保持失败闭合并阻止退场与重批，直至显式撤销或重启核对。
                if prev.as_ref().is_some_and(|r| r.auto_recovery.is_some()) {
                    self.flag_unconfirmed_recovery(setting_id)?;
                }
                return Err(StorageError::WriteOutcomeUnknown);
            }
            Err(err) => return Err(err),
        }
        self.release_recovery_fence(setting_id)?;

        // Step 4: Best-effort cleanup of replaced old secret version (if cleanup fails, keep in pending_cleanup_refs).
        if replacing_ref.is_some() {
            // 新版本已确认保存。清理结果没有得到确认时，返回上一步已提交的完整待办。
            let _ = self.cleanup_after_commit(&mut committed);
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
        let guard = self
            .acquire_setting_guard(setting_id)
            .map_err(|_| StorageError::LockConflict)?;
        self.check_schema()?;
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
                let storage_rev = saved.storage_rev;
                self.record_applied_version(saved);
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

    /// <summary>运行应用已完成。若清理回执曾丢失，仅在后端确认原版本后更新状态，保留其最新清单。</summary>
    fn record_applied_version(&self, mut record: PersistedMetadataRecord) {
        if record.state == PersistedEntryState::SavedAndApplied {
            return;
        }
        if !record.pending_cleanup_refs.is_empty() {
            let Ok(Some(current)) = self.metadata.get_entry(record.setting_id) else {
                return;
            };
            // 同条目仍持有写入权。这里仅允许已确认的清理缩短待办，不能覆盖其它状态变化。
            if current.pending_cleanup_refs.is_empty() {
                record.pending_cleanup_refs.clear();
            }
            if current != record {
                return;
            }
        }
        record.state = PersistedEntryState::SavedAndApplied;
        let _ = self.metadata.put_entry(record);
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
        let _guard = self.acquire_setting_guard(setting_id)?;
        self.check_schema().map_err(|_| NexusError::Unavailable)?;
        self.ensure_running_marker(runtime.host_run_id())
            .map_err(|_| NexusError::Unavailable)?;

        let record = self.saved_entry_for(profile_id, setting_id)?;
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
        let secret_storage_rev = secret_storage_revision(&record)?;

        // Verify current runtime setting binding still matches the saved scope.
        let dispatch_rev = runtime.with_saved_setting(&record, None, Ok)?;
        // 保留原有的版本、范围和运行态拒绝顺序，在读取安全存储前拦住复用标识的新记录。
        if self
            .has_unconfirmed_block(setting_id)
            .map_err(|_| NexusError::Unavailable)?
        {
            return Err(NexusError::Forbidden);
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
        self.record_applied_version(record);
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
            .has_unconfirmed_block(setting_id)
            .map_err(|_| NexusError::Unavailable)?
        {
            return Err(NexusError::Conflict);
        }
        let mut record = self.saved_entry_for(profile_id, setting_id)?;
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
        // 阻断前确保失败时能够登记完整范围。无绑定的条目不能进入持久化流程。
        if snapshot.binding.is_none() {
            return Err(NexusError::Forbidden);
        }
        let operation = if confirm_shared_destroy.is_some() {
            SavedEntryBlock::Delete
        } else {
            SavedEntryBlock::Disable
        };
        let target = {
            let pending = self
                .unconfirmed_blocks
                .lock()
                .map_err(|_| NexusError::Unavailable)?;
            match pending.get(&setting_id) {
                Some(existing)
                    if existing.operation == operation && existing.matches_setting(&snapshot) =>
                {
                    existing.target
                }
                Some(_) => return Err(NexusError::Conflict),
                None => None,
            }
        };

        let mut record = match self
            .check_schema()
            .and_then(|()| self.ensure_running_marker(runtime.host_run_id()))
            .and_then(|()| self.metadata.get_entry(setting_id))
        {
            Ok(Some(record)) => record,
            Ok(None) => return Err(NexusError::NotFound),
            Err(storage_error) => {
                runtime.block_saved_setting_snapshot(
                    &registration,
                    &snapshot,
                    confirm_shared_destroy,
                )?;
                self.remember_saved_block(snapshot, operation, slot_id, None)?;
                return Ok(
                    PersistenceStageOutcome::RuntimeBlockedDurabilityUnconfirmed { storage_error },
                );
            }
        };
        if !record_matches_setting(&record, &snapshot) {
            runtime.block_saved_setting_snapshot(
                &registration,
                &snapshot,
                confirm_shared_destroy,
            )?;
            self.remember_saved_block(snapshot, operation, slot_id, None)?;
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
        if target.is_some_and(|target| !target.can_retry(&record, operation)) {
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

        // 两阶段都可能丢失回执。提交失败时记录仍保留原待办及其精确目标版本。
        let had_approval = record.auto_recovery.is_some();
        if let Err(storage_error) = self
            .prepare_saved_block_intent(&mut record, operation)
            .and_then(|()| self.commit_saved_block(&mut record, operation))
        {
            self.remember_saved_block(
                snapshot,
                operation,
                slot_id,
                record.pending_intent.map(|intent| SavedBlockTarget {
                    task_id: intent.task_id,
                    expected_rev: intent.expected_storage_rev,
                    secret_ref: record.active_secret_ref,
                    secret_rev: record.active_secret_storage_rev,
                    had_approval,
                    cleanup_confirmed: false,
                }),
            )?;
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

    /// <summary>仅在失败路径移入已有快照的范围字段，不复制字符串或保存整份运行快照。</summary>
    fn remember_saved_block(
        &self,
        snapshot: crate::SettingSnapshot,
        operation: SavedEntryBlock,
        slot_id: SlotId,
        target: Option<SavedBlockTarget>,
    ) -> Result<(), NexusError> {
        let binding = snapshot.binding.ok_or(NexusError::Forbidden)?;
        self.unconfirmed_blocks
            .lock()
            .map_err(|_| NexusError::Unavailable)?
            .entry(snapshot.setting_id)
            // 后续读取失败不能抹掉已知的目标版本。
            .and_modify(|block| {
                block.target = target.or(block.target);
            })
            .or_insert_with(|| UnconfirmedBlock {
                operation,
                target,
                slot_id,
                profile_id: snapshot.profile_id,
                binding_id: binding.binding_id,
                destination: binding.destination,
            });
        Ok(())
    }

    fn confirm_saved_block(&self, setting_id: SettingId) -> Result<(), NexusError> {
        self.unconfirmed_blocks
            .lock()
            .map_err(|_| NexusError::Unavailable)?
            .remove(&setting_id);
        Ok(())
    }

    /// <summary>登记未决或不可核实的来源，阻止该配置确认前记录完整退场。</summary>
    fn flag_unconfirmed_source(
        &self,
        profile_id: &ProfileId,
        host_run_id: HostRunId,
    ) -> Result<(), StorageError> {
        self.source_writes
            .lock()
            .map_err(|_| StorageError::Unavailable)?
            .insert(
                profile_id.clone(),
                SourceWriteStatus::Unconfirmed(host_run_id),
            );
        Ok(())
    }

    /// <summary>终态耐久提交后解除退场阻断，后续启动恢复不得覆盖该代明确选择。</summary>
    fn confirm_source_write(
        &self,
        profile_id: &ProfileId,
        host_run_id: HostRunId,
    ) -> Result<(), StorageError> {
        self.source_writes
            .lock()
            .map_err(|_| StorageError::Unavailable)?
            .insert(
                profile_id.clone(),
                SourceWriteStatus::Confirmed(host_run_id),
            );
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
            if !is_confirmed_tombstone(record) {
                return Err(StorageError::CorruptedOrUnknownSchema);
            }
            // 兼容旧版空保存项留下的空清单，先确认终态再报告已清理。
            if record.state == PersistedEntryState::DeletedPendingCleanup
                && record.pending_cleanup_refs.is_empty()
            {
                self.cleanup_verified_refs(record)?;
            }
            return Ok(());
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
                record.auto_recovery = None;
                // 首次保存失败后可能只剩空记录。没有待清理引用时一次提交即可完成删除。
                if record.pending_cleanup_refs.is_empty() {
                    record.state = PersistedEntryState::DeletedCleaned;
                    record.pending_intent = None;
                } else {
                    record.state = PersistedEntryState::DeletedPendingCleanup;
                    record.pending_intent = Some(intent);
                }
            }
        }
        if let Err(err) = self.metadata.put_entry(record.clone()) {
            *record = prior;
            return Err(err);
        }
        Ok(())
    }

    /// <summary>已确认删除的条目始终拒绝加载。后续错误只影响待回收引用及清理回执。</summary>
    fn clean_deleted_record(&self, mut record: PersistedMetadataRecord) -> PersistenceStageOutcome {
        let storage_rev = record.storage_rev;
        let Some(&first) = record.pending_cleanup_refs.first() else {
            return PersistenceStageOutcome::DurablyDeletedCleaned { storage_rev };
        };
        let failure = match self.cleanup_after_commit(&mut record) {
            Ok(progress) => progress.failure,
            // 回执未确认时按上一次已知的删除标记报告，后续重读再决定是否需要重试。
            Err(error) => Some((first, error)),
        };
        match failure {
            Some((pending_ref, cleanup_error)) => {
                PersistenceStageOutcome::DurablyDeletedPendingCleanup {
                    storage_rev,
                    pending_ref,
                    cleanup_error,
                }
            }
            None => PersistenceStageOutcome::DurablyDeletedCleaned { storage_rev },
        }
    }

    /// <summary>保存或删除已提交后，在条目写入权内核对后端记录及引用归属，再清理旧版本。</summary>
    fn cleanup_after_commit(
        &self,
        record: &mut PersistedMetadataRecord,
    ) -> Result<CleanupProgress, StorageError> {
        let _cleanup = self
            .cleanup
            .try_lock()
            .map_err(|_| StorageError::LockConflict)?;
        validate_cleanup_refs(&self.metadata.list_entries()?, Some(record))?;
        self.check_cleanup_blocks(record)?;
        self.cleanup_verified_refs(record)
    }

    /// <summary>在条目写入权内核对运行阻断。旧保存待办和同级清单都不能回收未决操作保护的引用。</summary>
    /// <remarks>仅返回本次可确认的原删除引用。离开表锁后才能调用后端。</remarks>
    fn check_cleanup_blocks(
        &self,
        record: &PersistedMetadataRecord,
    ) -> Result<Option<SecretRefId>, StorageError> {
        let blocks = self
            .unconfirmed_blocks
            .lock()
            .map_err(|_| StorageError::Unavailable)?;
        if blocks.is_empty() {
            return Ok(None);
        }
        let mut original = None;
        for (&id, block) in blocks.iter() {
            if id == record.setting_id {
                if record.state == PersistedEntryState::DeletedPendingCleanup {
                    if !block.matches_record(record, Some(SavedEntryBlock::Delete)) {
                        return Err(StorageError::LockConflict);
                    }
                    original = block.target.and_then(|target| target.secret_ref);
                } else if block.target.is_some() {
                    // 有明确任务时先由原操作结算，不能让其他种类的待办消耗证据。
                    return Err(StorageError::LockConflict);
                }
            } else if let Some(reference) = block.target.and_then(|target| target.secret_ref) {
                if pending_save_ref(record) == Some(reference)
                    || record.pending_cleanup_refs.contains(&reference)
                {
                    return Err(StorageError::LockConflict);
                }
            }
        }
        Ok(original)
    }

    /// <summary>只处理核对过的待办。元数据写入成功后才向调用方发布缩短的清单和确认数。</summary>
    fn cleanup_verified_refs(
        &self,
        record: &mut PersistedMetadataRecord,
    ) -> Result<CleanupProgress, StorageError> {
        let mut next = record.clone();
        let progress = self.cleanup_into_snapshot(&mut next);
        if next != *record {
            self.metadata.put_entry(next.clone())?;
            *record = next;
        }
        Ok(progress)
    }

    /// <summary>执行物理清理并就地更新私有快照。调用方须在写回确认后才能发布清单和计数。</summary>
    fn cleanup_into_snapshot(&self, next: &mut PersistedMetadataRecord) -> CleanupProgress {
        let mut progress = CleanupProgress::default();
        let mut outcome_unknown = false;
        next.pending_cleanup_refs
            .retain(|&reference| match self.vault.delete_secret(reference) {
                Ok(()) => {
                    progress.cleaned += 1;
                    false
                }
                Err(error) => {
                    outcome_unknown |= error == StorageError::WriteOutcomeUnknown;
                    progress.failure = Some((reference, error));
                    true
                }
            });
        if next.state == PersistedEntryState::DeletedPendingCleanup {
            if next.pending_cleanup_refs.is_empty() {
                next.state = PersistedEntryState::DeletedCleaned;
                next.pending_intent = None;
            } else if let Some(intent) = &mut next.pending_intent {
                // 替换留下的旧版本可能比删除时的当前版本更晚清完。两处记录必须同批更新，
                // 否则重启会把已经清理的引用当作缺失的待办，误报元数据损坏。
                if let PendingStorageOpKind::Delete { ref_to_cleanup } = &mut intent.kind {
                    if ref_to_cleanup.is_some_and(|id| !next.pending_cleanup_refs.contains(&id)) {
                        *ref_to_cleanup = None;
                    }
                }
                // 后续一次明确失败不能证明上一次未确认的删除已经终结。
                intent.outcome_unknown |= outcome_unknown;
            }
        }
        progress
    }

    /// Retries physical vault deletion ONLY for references explicitly recorded in `pending_cleanup_refs` or a pending save
    /// (`18` §持久化与恢复 #3: never touches active saved refs or reactivates deleted entries).
    /// <summary>返回已确认清理的待办数，重试不推进存储版本。普通清理失败保留待办，零项不表示全部完成。</summary>
    /// <remarks>异常引用返回 `CorruptedOrUnknownSchema`。作业忙或快照过期返回 `LockConflict`，请重新读取后重试。</remarks>
    pub fn reconcile_pending_cleanups(&self) -> Result<usize, StorageError> {
        // 从版本检查和清单读取开始保护整个作业。退场不得在后端读取中途写入完成标记。
        let scope = self
            .scope
            .try_read()
            .map_err(|_| StorageError::LockConflict)?;
        let _cleanup = self
            .cleanup
            .try_lock()
            .map_err(|_| StorageError::LockConflict)?;
        self.check_schema()?;
        let entries = self.metadata.list_entries()?;
        // 严格递增已证明设置唯一。后端无需保证顺序，遇到相等或逆序仍核对整批。
        if !entries.is_sorted_by(|a, b| a.setting_id < b.setting_id) {
            snapshot_settings(&entries)?;
        }
        validate_cleanup_refs(&entries, None)?;
        let mut cleaned_count = 0usize;
        for mut record in entries {
            let pending_save = pending_save_ref(&record);
            if pending_save.is_none()
                && record.pending_cleanup_refs.is_empty()
                && record.state != PersistedEntryState::DeletedPendingCleanup
            {
                continue;
            }
            let setting_id = record.setting_id;
            let _guard = self
                .reserve_setting(setting_id, &scope)
                .map_err(|_| StorageError::LockConflict)?;
            // 取得条目写入权后重新读取，拒绝处理已被替换的待办。保留原记录判断是否需要写回。
            let current = self
                .metadata
                .get_entry(setting_id)?
                .ok_or(StorageError::LockConflict)?;
            if current != record {
                return Err(StorageError::LockConflict);
            }
            // 收尾会抹去删除任务标识，空清单也是如此。条目写入权挡住同项重试，
            // 先按启动恢复的规则核对原操作，再释放表锁调用后端。清理不结算运行阻断。
            let original = self.check_cleanup_blocks(&record)?;
            // 批量快照归本次调用所有，可在核实后直接改写。未收到确认时由下次重读决定进度。
            let cleaned = if let Some(new_ref) = pending_save {
                self.vault.delete_secret(new_ref)?;
                record.pending_intent = None;
                1
            } else {
                self.cleanup_into_snapshot(&mut record).cleaned
            };
            if let Some(reference) = original {
                // 只有本次确实收到精确删除确认才保留证据。即使随后写回丢失回执，
                // 原任务仍可重读部分清单；旧清单则可按幂等接口再次清理。
                if current.pending_cleanup_refs.contains(&reference)
                    && !record.pending_cleanup_refs.contains(&reference)
                {
                    let mut blocks = self
                        .unconfirmed_blocks
                        .lock()
                        .map_err(|_| StorageError::Unavailable)?;
                    let target = blocks
                        .get_mut(&setting_id)
                        .and_then(|block| block.target.as_mut())
                        .ok_or(StorageError::LockConflict)?;
                    target.cleanup_confirmed = true;
                }
            }
            let settled = record.auto_recovery.is_none() && record.pending_intent.is_none();
            if record != current {
                self.metadata.put_entry(record)?;
            }
            cleaned_count += cleaned;
            if settled && !self.has_unconfirmed_recovery(setting_id)? {
                self.release_recovery_fence(setting_id)?;
            }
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
        let _guard = self.acquire_setting_guard(setting_id)?;
        self.check_schema().map_err(|_| NexusError::Unavailable)?;
        self.ensure_running_marker(runtime.host_run_id())
            .map_err(|_| NexusError::Unavailable)?;

        let mut record = self.saved_entry_for(profile_id, setting_id)?;
        if record.state != PersistedEntryState::SavedAndApplied
            || record.storage_rev != expected_storage_rev
            || record.pending_intent.is_some()
            || self
                .has_unconfirmed_recovery(setting_id)
                .map_err(|_| NexusError::Unavailable)?
            || self
                .has_unconfirmed_block(setting_id)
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
        if secret_storage_revision(&record).is_err() {
            return Err(NexusError::Conflict);
        }
        // 已确认当前记录无有效批准、无待办且无未确认撤销，先清理可能残留的旧运行期屏障。
        self.release_recovery_fence(setting_id)
            .map_err(|_| NexusError::Unavailable)?;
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
        // 条目预留持续到本次批准结束。写入前登记一次，撤销时按原批准标识释放屏障。
        self.track_recovery_fence(&slot, approval, dispatch_rev)?;
        record.auto_recovery = Some(approval);
        match self.metadata.put_entry(record.clone()) {
            Ok(()) => {}
            Err(StorageError::WriteOutcomeUnknown) => {
                // 回执丢失时批准可能已经耐久提交。保留恢复屏障与撤销未确认状态，
                // 禁止再次批准或完整退场，直到显式撤销把未知结果收尾。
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
    /// <remarks>未知元数据版本不允许发起耐久撤销。清空和急停的运行阻断不受此检查限制。</remarks>
    /// <remarks>本运行期已登记的批准在读取元数据前即标为撤销未确认，直至确认撤销才允许完整退场。</remarks>
    pub fn revoke_auto_recovery(&self, setting_id: SettingId) -> Result<(), StorageError> {
        self.revoke_if_saved(setting_id)?
            .ok_or(StorageError::NotFound)
    }

    /// <summary>仅在没有恢复屏障且后端明确返回空记录时返回空值。后端错误不能当作从未保存。</summary>
    fn revoke_if_saved(&self, setting_id: SettingId) -> Result<Option<()>, StorageError> {
        let _guard = self
            .acquire_setting_guard(setting_id)
            .map_err(|_| StorageError::LockConflict)?;
        let unconfirmed = {
            let mut recovery = self
                .recovery
                .lock()
                .map_err(|_| StorageError::Unavailable)?;
            if recovery.fences.contains_key(&setting_id) {
                recovery.unconfirmed.insert(setting_id);
            }
            recovery.unconfirmed.contains(&setting_id)
        };
        self.check_schema()?;
        let Some(record) = self.metadata.get_entry(setting_id)? else {
            if unconfirmed {
                return Err(StorageError::LockConflict);
            }
            return Ok(None);
        };
        if record.setting_id != setting_id {
            return Err(StorageError::ScopeMismatch);
        }
        self.revoke_recovery_record(record).map(Some)
    }

    fn revoke_recovery_record(
        &self,
        mut record: PersistedMetadataRecord,
    ) -> Result<(), StorageError> {
        let setting_id = record.setting_id;
        let intent = match record.pending_intent {
            Some(intent) if pending_revocation_matches(&record, intent) => intent,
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
                // 首次登记与重启、显式重试使用同一条件，避免持久化无法收尾的待办。
                if !pending_revocation_matches(&record, intent) {
                    return Err(StorageError::CorruptedOrUnknownSchema);
                }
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
            .any(|block| block.slot_id == slot_id);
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
        let revoke_res = self.revoke_if_saved(setting_id).map(|_| ());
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
        let revoke_res = self.revoke_if_saved(setting_id).map(|_| ());
        Ok((rev, revoke_res))
    }

    /// <summary>重用协调器时先恢复未确认的停用与删除阻断，逐项核对耐久证据。</summary>
    /// <remarks>启动快照遗漏未决设置时报告该项 NotFound，仍须显式重试。只在旧运行退出后复用协调器。</remarks>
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
        // 独占范围内先按旧运行留下的可信范围阻断新设置。即使后端漏项或启动失败，也不能重新放行。
        // 不在表锁内访问后端；未登记的设置保留原证据，不能据此确认停用或删除。
        // 仅在目录复用旧标识且范围改变时分配。不能把旧操作施加到新绑定，也不能因此跳过同批其他阻断。
        let mut mismatched = HashSet::new();
        let has_blocks = {
            let blocks = self
                .unconfirmed_blocks
                .lock()
                .map_err(|_| StorageError::Unavailable)?;
            for (&setting_id, block) in blocks.iter() {
                let snapshot = match runtime.setting_snapshot(&block.profile_id, setting_id) {
                    Ok(snapshot) => snapshot,
                    Err(NexusError::NotFound) => continue,
                    Err(_) => return Err(StorageError::Unavailable),
                };
                if !block.matches_setting(&snapshot) {
                    mismatched
                        .try_reserve(1)
                        .map_err(|_| StorageError::QuotaExceeded)?;
                    mismatched.insert(setting_id);
                    continue;
                }
                if !snapshot.local_disabled {
                    runtime
                        .block_saved_setting_snapshot(&registration, &snapshot, None)
                        .map_err(|_| StorageError::Unavailable)?;
                }
            }
            !blocks.is_empty()
        };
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
        if prev_marker.is_some_and(|marker| marker.last_host_run_id == runtime.host_run_id())
            || matches!(
                self.source_startup_status(runtime.host_run_id())?,
                Some(
                    SourceStartupStatus::CleanPreviousExit
                        | SourceStartupStatus::ReconfirmationRequired
                )
            )
        {
            return Err(StorageError::LockConflict);
        }
        let (clean_previous_exit, hold_reason) = match prev_marker {
            Some(m) if m.restored_from_backup => (false, RecoveryHoldReason::RestoredFromBackup),
            Some(m) if m.state == RunExitMarkerState::CleanExit => {
                (true, RecoveryHoldReason::ManualApplyDefault)
            }
            Some(_) => (false, RecoveryHoldReason::UncleanPreviousExit),
            None => (false, RecoveryHoldReason::UncleanPreviousExit),
        };

        let revoke_all = !clean_previous_exit;
        let (records, settings) = match self.start_run(
            runtime.host_run_id(),
            SourceStartupTransition::Recover(prev_marker),
        ) {
            Ok(recs) => recs,
            Err(error) => {
                // Startup marker write failed -> hold ALL entries blocked without auto-applying!
                let reason = if error == StorageError::CorruptedOrUnknownSchema {
                    RecoveryHoldReason::SchemaOrMetadataCorrupted
                } else {
                    RecoveryHoldReason::StartupMarkerWriteFailed
                };
                let existing = self.metadata.list_entries().unwrap_or_default();
                let entries = existing
                    .into_iter()
                    .map(|r| EntryRecoveryOutcome::WaitingExplicitUserApply {
                        setting_id: r.setting_id,
                        storage_rev: r.storage_rev,
                        reason,
                    })
                    .collect();
                return Ok(StartupRecoveryReport {
                    clean_previous_exit: false,
                    revoked_stale_approvals: false,
                    entries,
                });
            }
        };

        // 复用协调器时，只有本次启动事务确认成功后才可以登记本次运行的证据。
        self.source_writes
            .lock()
            .map_err(|_| StorageError::Unavailable)?
            .retain(|_, status| match status {
                SourceWriteStatus::Confirmed(run_id) | SourceWriteStatus::Unconfirmed(run_id) => {
                    *run_id == runtime.host_run_id()
                }
            });
        let mut outcomes = Vec::with_capacity(records.len());
        if has_blocks {
            // 复用启动事务的唯一性索引。漏报的设置也要出现在报告中，不能把空快照当作已结算。
            let blocks = self
                .unconfirmed_blocks
                .lock()
                .map_err(|_| StorageError::Unavailable)?;
            for &setting_id in blocks.keys() {
                if !settings.contains(&setting_id) {
                    outcomes.push(EntryRecoveryOutcome::BlockedError {
                        setting_id,
                        storage_error: Some(StorageError::NotFound),
                        runtime_error: None,
                    });
                }
            }
        }
        drop(settings);
        for record in records {
            if revoke_all {
                self.release_recovery_fence(record.setting_id)?;
            }
            let pending_block = match record.pending_intent.map(|intent| intent.kind) {
                Some(PendingStorageOpKind::Disable) => Some(SavedEntryBlock::Disable),
                Some(PendingStorageOpKind::Delete { .. }) => Some(SavedEntryBlock::Delete),
                _ => None,
            };
            // 范围写锁保证此轮核对和结算之间不会插入新的阻断。普通启动不逐条获取表锁。
            let settle = if has_blocks {
                let blocks = self
                    .unconfirmed_blocks
                    .lock()
                    .map_err(|_| StorageError::Unavailable)?;
                if let Some(block) = blocks.get(&record.setting_id) {
                    // 即使旧记录正好有相符的待办，目录已换范围时也不能重放或确认。
                    let conflict = if mismatched.contains(&record.setting_id) {
                        Some(StorageError::ScopeMismatch)
                    } else if !block.matches_record(&record, pending_block) {
                        Some(StorageError::LockConflict)
                    } else {
                        None
                    };
                    if let Some(error) = conflict {
                        outcomes.push(EntryRecoveryOutcome::BlockedError {
                            setting_id: record.setting_id,
                            storage_error: Some(error),
                            runtime_error: None,
                        });
                        continue;
                    }
                    true
                } else {
                    false
                }
            } else {
                false
            };
            if pending_block.is_some()
                || matches!(
                    record.state,
                    PersistedEntryState::Disabled
                        | PersistedEntryState::DeletedPendingCleanup
                        | PersistedEntryState::DeletedCleaned
                )
            {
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
            if let Err(storage_error) = validate_storage_intent(&record) {
                outcomes.push(EntryRecoveryOutcome::BlockedError {
                    setting_id: record.setting_id,
                    storage_error: Some(storage_error),
                    runtime_error: None,
                });
                continue;
            }
            if let Some(operation) = pending_block {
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
                if settle {
                    self.confirm_saved_block(setting_id)
                        .map_err(|_| StorageError::Unavailable)?;
                }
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
            if settle {
                self.confirm_saved_block(record.setting_id)
                    .map_err(|_| StorageError::Unavailable)?;
            }
            // <summary>先落实已提交的停用或删除，再核对撤销待办。矛盾记录不能跳过运行阻断。</summary>
            if let Some(intent) = record
                .pending_intent
                .filter(|intent| intent.kind == PendingStorageOpKind::RevokeAutoRecovery)
            {
                let setting_id = record.setting_id;
                outcomes.push(match self.revoke_recovery_record(record) {
                    Ok(()) => EntryRecoveryOutcome::WaitingExplicitUserApply {
                        setting_id,
                        storage_rev: intent.expected_storage_rev,
                        reason: RecoveryHoldReason::ApprovalRevokedOrStale,
                    },
                    Err(error) => EntryRecoveryOutcome::BlockedError {
                        setting_id,
                        storage_error: Some(error),
                        runtime_error: None,
                    },
                });
                continue;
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
                    let Some(secret_storage_rev) = approved_secret_revision(approval, &record)
                    else {
                        outcomes.push(EntryRecoveryOutcome::WaitingExplicitUserApply {
                            setting_id: record.setting_id,
                            storage_rev: record.storage_rev,
                            reason: RecoveryHoldReason::ApprovalRevokedOrStale,
                        });
                        continue;
                    };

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

    /// <summary>停止前核对快照完整性。只能遗留已确认的物理清理，不能漏掉需要在排空后复核的批准。</summary>
    fn check_exit_snapshot(&self, entries: &[PersistedMetadataRecord]) -> Result<(), NexusError> {
        let snapshot_error = |error| match error {
            StorageError::QuotaExceeded => NexusError::Unavailable,
            _ => NexusError::Conflict,
        };
        let settings = snapshot_settings(entries).map_err(snapshot_error)?;
        validate_cleanup_refs(entries, None).map_err(snapshot_error)?;
        if entries.iter().any(|entry| {
            entry.pending_intent.is_some()
                && entry.state != PersistedEntryState::DeletedPendingCleanup
        }) {
            return Err(NexusError::Conflict);
        }
        let recovery = self.recovery.lock().map_err(|_| NexusError::Unavailable)?;
        if !recovery.unconfirmed.is_empty()
            || recovery
                .fences
                .keys()
                .any(|setting| !settings.contains(setting))
        {
            return Err(NexusError::Conflict);
        }
        Ok(())
    }

    /// Gracefully stops `runtime`, verifies all recovery-affecting revocations committed,
    /// and durably writes `CleanExitMarker { state: CleanExit }` (`18` §可选的本地自动恢复 #3).
    ///
    /// Refuses recording `CleanExit` if the startup transition is unconfirmed, any storage task is
    /// in flight, any `RevokeAutoRecovery` outcome remains unknown, or a mixed-source intent remains
    /// unresolved.
    /// <remarks>后端最后核对持久范围，即使返回冲突也可能已经完成运行态关停。重新启动并核对未决记录后才能再次记录完整退场。</remarks>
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
        self.check_exit_snapshot(&entries)?;
        let startup = self
            .source_startup_status(runtime.host_run_id())
            .map_err(|_| NexusError::Unavailable)?;
        if startup == Some(SourceStartupStatus::Unconfirmed)
            || !self
                .unconfirmed_blocks
                .lock()
                .map_err(|_| NexusError::Unavailable)?
                .is_empty()
            || self
                .source_writes
                .lock()
                .map_err(|_| NexusError::Unavailable)?
                .values()
                .any(|status| *status == SourceWriteStatus::Unconfirmed(runtime.host_run_id()))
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
        } else {
            if startup.is_some() || !entries.is_empty() {
                return Err(NexusError::Conflict);
            }
            self.start_run(runtime.host_run_id(), SourceStartupTransition::Initialize)
                .map_err(|_| NexusError::Unavailable)?;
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
            .map_err(|error| match error {
                StorageError::LockConflict => NexusError::Conflict,
                _ => NexusError::Unavailable,
            })?;
        Ok(())
    }

    /// <summary>来源后端展开时先阻断退场和当前配置，再继续传播原异常。</summary>
    /// <remarks>展开边界只含存储调用。预留、任务登记和范围读锁留在外层，
    /// 不在异常路径重读、补写或假定提交失败。正常返回仍按后端的提交语义处理。</remarks>
    fn source_io<T, E>(
        &self,
        profile_id: &ProfileId,
        host_run_id: HostRunId,
        operation: impl FnOnce() -> Result<T, E>,
        block: impl FnOnce() -> Result<SourceIntentRecord, NexusError>,
    ) -> Result<T, E> {
        match catch_unwind(AssertUnwindSafe(operation)) {
            Ok(result) => result,
            Err(payload) => {
                // 来源状态锁失效本身就会拒绝完整退场，仍须独立尝试阻断派发。
                let _ = self.flag_unconfirmed_source(profile_id, host_run_id);
                let _ = block();
                resume_unwind(payload);
            }
        }
    }

    /// Durably records a profile's current authoritative non-secret [`SourceIntentRecord`]
    /// when onboarding that profile into mixed-source management (`18-implementation-review.md` §4).
    /// <remarks>同一配置的切换或恢复已在进行时返回 Busy，后端写入结束前不接受新的选择。</remarks>
    pub fn record_initial_source_intent(
        &self,
        runtime: &LocalNexusRuntime,
        profile_id: &ProfileId,
    ) -> Result<SourceIntentRecord, NexusError> {
        let _registration = runtime.register_storage_task()?;
        let _scope = self.scope.try_read().map_err(|_| NexusError::Busy)?;
        let snapshot = runtime.reserve_source_snapshot(profile_id)?;
        let host_run_id = runtime.host_run_id();
        let block =
            || snapshot.block_unconfirmed(BlockedConfirmationReason::CorruptedOrIncompleteIntent);
        self.source_io(
            profile_id,
            host_run_id,
            || {
                self.check_schema().map_err(|_| NexusError::Unavailable)?;
                self.ensure_source_running_marker(host_run_id)
            },
            block,
        )?;
        let record = runtime.source_intent_record(profile_id)?;
        if unresolved_source_reason(&record.state).is_some() {
            snapshot.set_write_required(true)?;
            self.flag_unconfirmed_source(profile_id, host_run_id)
                .map_err(|_| NexusError::Unavailable)?;
        }
        let initial = record.clone();
        if let Err(storage_error) = self.source_io(
            profile_id,
            host_run_id,
            || self.metadata.put_source_intent(initial),
            block,
        ) {
            if storage_error == StorageError::WriteOutcomeUnknown {
                self.flag_unconfirmed_source(profile_id, host_run_id)
                    .map_err(|_| NexusError::Unavailable)?;
                block()?;
            }
            return Err(NexusError::Unavailable);
        }
        if matches!(
            record.state,
            SourceIntentState::Active(_) | SourceIntentState::Unselected
        ) {
            self.confirm_source_write(profile_id, host_run_id)
                .map_err(|_| NexusError::Unavailable)?;
            snapshot.set_write_required(false)?;
        }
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
    ///
    /// <remarks>待办确认后排空超时或目标失效，保留原错误并阻断当前配置。旧派发排空后可按当前选择版本明确重试。</remarks>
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
        let host_run_id = runtime.host_run_id();
        self.check_schema().map_err(|_| NexusError::Unavailable)?;
        self.ensure_source_running_marker(host_run_id)?;

        let (handle, pending_record) =
            runtime.begin_source_switch(profile_id, expected_selection_rev, target)?;

        if let Err(storage_error) = self.source_io(
            profile_id,
            host_run_id,
            || self.metadata.put_source_intent(pending_record),
            || runtime.hold_interrupted_switch(handle.clone(), None, true),
        ) {
            return match storage_error {
                StorageError::WriteOutcomeUnknown => {
                    self.flag_unconfirmed_source(profile_id, host_run_id)
                        .map_err(|_| NexusError::Unavailable)?;
                    let blocked = runtime.hold_interrupted_switch(handle, None, true)?;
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

        self.flag_unconfirmed_source(profile_id, host_run_id)
            .map_err(|_| NexusError::Unavailable)?;
        let proposed_committed_record =
            match runtime.drain_source_switch_for_durable_commit(&handle, drain_deadline) {
                Ok(proposed) => proposed,
                Err(error) => {
                    // 高层接口没有交还句柄。待办已持久化，不允许回到旧来源，也不能留下无法继续的切换。
                    runtime.hold_interrupted_switch(handle, None, true)?;
                    return Err(error);
                }
            };

        // Persist finalized `Active` intent WHILE still paused in `PendingSwitch` so no
        // concurrent dispatch can observe the new source prior to durable confirmation.
        let rev = proposed_committed_record.selection_rev;
        if let Err(storage_error) = self.source_io(
            profile_id,
            host_run_id,
            || self.metadata.put_source_intent(proposed_committed_record),
            || runtime.hold_interrupted_switch(handle.clone(), Some(rev), true),
        ) {
            // 终态回执丢失时该版本可能已写入。保留其编号以免下次提交复用，仍报告结果未知。
            let reserved_rev = (storage_error == StorageError::WriteOutcomeUnknown).then_some(rev);
            let blocked = runtime.hold_interrupted_switch(handle, reserved_rev, true)?;
            return Ok(DurableSourceSwitchOutcome::BlockedSwitchOutcomeUnknown {
                record: blocked,
                storage_error,
            });
        }
        // 仍在待切换态时结算本轮标记；发布后订阅或审计可启动下一轮。范围读锁始终挡住完整退场。
        let publication = self
            .confirm_source_write(profile_id, host_run_id)
            .map_err(|_| NexusError::Unavailable)
            .and_then(|()| runtime.finalize_durable_source_switch(&handle, rev));
        match publication {
            Ok(committed) => Ok(DurableSourceSwitchOutcome::Committed(committed)),
            Err(error) => {
                // 终态已确认，但锁外写入期间目标可能失效。保留该选择版本，等待新的明确决定；
                // 未完成明确重试前，不记录完整退场。
                let blocked_exit = self.flag_unconfirmed_source(profile_id, host_run_id);
                runtime.hold_interrupted_switch(handle, Some(rev), true)?;
                blocked_exit.map_err(|_| NexusError::Unavailable)?;
                Err(error)
            }
        }
    }

    /// Restores a mixed-source profile's durable [`SourceIntentRecord`] on host startup
    /// (`14-existing-app-integration.md` §4, `18-implementation-review.md` §持久化与恢复 #4):
    ///
    /// - Missing, corrupted, or schema-mismatched record -> `BlockedPendingConfirmation(CorruptedOrIncompleteIntent)`
    ///   (never treated as "never enabled"!).
    /// - Backup-restored store (`restored_from_backup == true`) or corrupted exit marker ->
    ///   `BlockedPendingConfirmation(RestartRequiresConfirmation)` even for `Active(Existing)`;
    ///   an existing unresolved intent retains its specific blocking reason.
    /// - `Active(Nexus)` / `PendingSwitch` / `BlockedPendingConfirmation` ->
    ///   `BlockedPendingConfirmation` (never silently falls back to `Existing`).
    /// - `Active(Existing | NoAuth)` resumes only after [`Self::recover_on_startup`]
    ///   verifies the previous clean exit and durably establishes the current `Running` marker.
    ///   `Unselected` does not open dispatch.
    ///
    /// <remarks>本次运行中已耐久确认的配置返回 Conflict；启动恢复不能替换当代用户选择。</remarks>
    pub fn restore_mixed_source_intent_on_startup(
        &self,
        runtime: &LocalNexusRuntime,
        profile_id: &ProfileId,
    ) -> Result<SourceIntentRestoreOutcome, NexusError> {
        let _registration = runtime.register_storage_task()?;
        let _scope = self.scope.try_read().map_err(|_| NexusError::Busy)?;
        let snapshot = runtime.reserve_source_snapshot(profile_id)?;
        let host_run_id = runtime.host_run_id();
        if self
            .source_writes
            .lock()
            .map_err(|_| NexusError::Unavailable)?
            .get(profile_id)
            == Some(&SourceWriteStatus::Confirmed(host_run_id))
        {
            return Err(NexusError::Conflict);
        }
        let reason = BlockedConfirmationReason::CorruptedOrIncompleteIntent;
        let block = || snapshot.block_unconfirmed(reason);
        let invalid = || {
            self.flag_unconfirmed_source(profile_id, host_run_id)
                .map_err(|_| NexusError::Unavailable)?;
            let record = block()?;
            Ok(SourceIntentRestoreOutcome::BlockedPendingConfirmation { record, reason })
        };
        let Ok(marker) = self.source_io(
            profile_id,
            host_run_id,
            || {
                self.check_schema()
                    .and_then(|()| self.metadata.read_exit_marker())
            },
            block,
        ) else {
            return invalid();
        };
        let startup = self
            .source_startup_status(host_run_id)
            .map_err(|_| NexusError::Unavailable)?;
        // 旧完整退场标记不能用于派发；必须证明当前运行已消费该标记并耐久写入 Running。
        let current_marker = marker.is_some_and(|marker| {
            marker.last_host_run_id == host_run_id
                && marker.state == RunExitMarkerState::Running
                && !marker.restored_from_backup
        });
        let clean_exit_verified =
            current_marker && startup == Some(SourceStartupStatus::CleanPreviousExit);
        let force_confirmation = marker.is_some_and(requires_source_confirmation);
        let Ok(Some(saved)) = self.source_io(
            profile_id,
            host_run_id,
            || self.metadata.get_source_intent(profile_id),
            block,
        ) else {
            return invalid();
        };
        if !valid_source_identity_and_revision(profile_id, &saved) {
            return invalid();
        }
        let unresolved_reason = unresolved_source_reason(&saved.state);
        if unresolved_reason.is_some() {
            snapshot.set_write_required(true)?;
            self.flag_unconfirmed_source(profile_id, host_run_id)
                .map_err(|_| NexusError::Unavailable)?;
        }

        let saved_rev = saved.selection_rev;
        let post_state = if !clean_exit_verified
            && source_needs_restart_block(&saved.state, force_confirmation)
        {
            require_source_reconfirmation(saved.state)
        } else {
            saved.into_post_restart_state()
        };

        let reconfirm_loaded_choice =
            force_confirmation || !clean_exit_verified && (startup.is_some() || !current_marker);
        let applied = match snapshot.apply(post_state, saved_rev) {
            // 存储可能早于宿主已加载的选择。保留较新的目标与版本，仍须执行本次启动的确认要求。
            Err(NexusError::Conflict) if reconfirm_loaded_choice => snapshot.block(
                unresolved_reason.unwrap_or(BlockedConfirmationReason::RestartRequiresConfirmation),
            )?,
            result => result?,
        };
        if unresolved_reason.is_none() && unresolved_source_reason(&applied.state).is_some() {
            snapshot.set_write_required(true)?;
            self.flag_unconfirmed_source(profile_id, host_run_id)
                .map_err(|_| NexusError::Unavailable)?;
        }
        let outcome = match &applied.state {
            SourceIntentState::BlockedPendingConfirmation { reason, .. } => {
                SourceIntentRestoreOutcome::BlockedPendingConfirmation {
                    reason: *reason,
                    record: applied,
                }
            }
            _ => SourceIntentRestoreOutcome::Resumed(applied),
        };
        Ok(outcome)
    }
}

/// <summary>启动恢复与完整退场共同核对存储键和选择版本。即使尚未选择来源，也不能认可耗尽的版本。</summary>
fn valid_source_identity_and_revision(profile: &ProfileId, record: &SourceIntentRecord) -> bool {
    record.profile_id == *profile && record.selection_rev != u64::MAX
}

/// <summary>备份或损坏标记要求逐配置重新确认，不影响未决切换的原始证据。</summary>
fn requires_source_confirmation(marker: keynexus_types::CleanExitMarker) -> bool {
    marker.restored_from_backup || marker.state == RunExitMarkerState::CorruptedOrUnknown
}

/// <summary>只有未还原的完整退场标记可以作为恢复派发的起点。</summary>
fn is_clean_source_exit(marker: keynexus_types::CleanExitMarker) -> bool {
    marker.state == RunExitMarkerState::CleanExit && !marker.restored_from_backup
}

/// <summary>异常退场阻断可恢复派发的终态。备份或损坏标记也阻断未选择状态，但保留已有待办和原因。</summary>
fn source_needs_restart_block(state: &SourceIntentState, force_confirmation: bool) -> bool {
    match state {
        SourceIntentState::Active(SelectedSource::Existing(_) | SelectedSource::NoAuth(_)) => true,
        SourceIntentState::Active(SelectedSource::Nexus { .. }) | SourceIntentState::Unselected => {
            force_confirmation
        }
        SourceIntentState::PendingSwitch { .. }
        | SourceIntentState::BlockedPendingConfirmation { .. } => false,
    }
}

/// <summary>区别未解决的耐久意图与安全的重启阻断，只有前者禁止记录完整退场。</summary>
fn unresolved_source_reason(state: &SourceIntentState) -> Option<BlockedConfirmationReason> {
    match state {
        SourceIntentState::PendingSwitch { .. } => {
            Some(BlockedConfirmationReason::SwitchOutcomeUnknown)
        }
        SourceIntentState::BlockedPendingConfirmation {
            reason:
                reason @ (BlockedConfirmationReason::SwitchOutcomeUnknown
                | BlockedConfirmationReason::CorruptedOrIncompleteIntent),
            ..
        } => Some(*reason),
        _ => None,
    }
}

/// <summary>保留原有目标供用户核对，禁止在未确认前自动派发。重复恢复不丢失上次目标。</summary>
fn require_source_reconfirmation(state: SourceIntentState) -> SourceIntentState {
    let last_intended = match state {
        SourceIntentState::Active(source)
        | SourceIntentState::PendingSwitch { target: source, .. } => Some(source),
        SourceIntentState::BlockedPendingConfirmation { last_intended, .. } => last_intended,
        SourceIntentState::Unselected => None,
    };
    SourceIntentState::BlockedPendingConfirmation {
        reason: BlockedConfirmationReason::RestartRequiresConfirmation,
        last_intended,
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

/// <summary>启动、清理及退场共用删除确认条件。意图仍指向某一版本时，该版本必须在同一条目的清单中。</summary>
fn is_confirmed_tombstone(record: &PersistedMetadataRecord) -> bool {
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
                        && matches!(intent.kind, PendingStorageOpKind::Delete { ref_to_cleanup }
                            if ref_to_cleanup.is_none_or(|id| record.pending_cleanup_refs.contains(&id)))
                })
            }
            _ => false,
        }
}

/// <summary>提交前核对下一代与现用引用。提交后只接受已经确认的删除标记。</summary>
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
            if matches!(
                record.state,
                PersistedEntryState::DeletedPendingCleanup | PersistedEntryState::DeletedCleaned
            ) {
                return is_confirmed_tombstone(record);
            }
            Some(intent.expected_storage_rev) == record.storage_rev.checked_add(1)
                && ref_to_cleanup == record.active_secret_ref
        }
        _ => false,
    }
}

/// <summary>原写入版本从 1 起算，停用、启用和撤销批准只推进元数据版本。</summary>
/// <remarks>读取前先排除不可能的版本；安全存储仍须按原版本核对完整绑定。</remarks>
fn secret_storage_revision(record: &PersistedMetadataRecord) -> Result<u64, NexusError> {
    let revision = record
        .active_secret_storage_rev
        .ok_or(NexusError::NotFound)?;
    if revision == 0 || revision > record.storage_rev {
        return Err(NexusError::DestinationMismatch);
    }
    Ok(revision)
}

/// <summary>复用批准、启动恢复与完整退场均须核对当前批准，再取原写入版本。</summary>
fn approved_secret_revision(
    approval: AutoRecoveryApproval,
    record: &PersistedMetadataRecord,
) -> Option<u64> {
    if record.state != PersistedEntryState::SavedAndApplied
        || record.pending_intent.is_some()
        || approval.setting_id != record.setting_id
        || approval.slot_id != record.slot_id
        || approval.binding_id != record.binding_id
        || Some(approval.secret_ref_id) != record.active_secret_ref
        || approval.storage_rev != record.storage_rev
    {
        return None;
    }
    secret_storage_revision(record).ok()
}
