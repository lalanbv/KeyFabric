#![forbid(unsafe_code)]

//! G13 本地保存与清理的分阶段故障测试。默认构建与控制构建共用同一组断言。

use std::sync::{Arc, Mutex};

use keynexus_core::{SecretBuffer, SecretInput};
use keynexus_host::{
    InMemoryPersistenceBackend, LocalNexusRuntime, LocalPersistenceManager, LocalSettingSpec,
    MetadataStoreBackend, NexusBuilder, SecretVaultBackend,
};
use keynexus_types::{
    AllowedOperations, ApplicationId, AuthMode, BindingId, CanonicalDestination, CleanExitMarker,
    DisplayLabel, EndpointId, EntryRecoveryOutcome, HostRunId, NexusError, OperationKind,
    PendingStorageIntent, PendingStorageOpKind, PersistedEntryState, PersistedMetadataRecord,
    PersistenceStageOutcome, ProfileId, ProviderBinding, ProviderId, RecoveryHoldReason,
    SecretRefId, SettingId, ShutdownDeadline, SlotAccessPolicy, SlotId, StorageError,
    StorageTaskId, VaultRecordMetadata,
};

/// <summary>按写入次数模拟提交前失败和已提交但丢失确认。只在测试侧跟踪写入位置。</summary>
struct Store {
    backend: Arc<InMemoryPersistenceBackend>,
    fault: Mutex<Option<(usize, bool)>>,
    next_lookup: Mutex<Option<SettingId>>,
    extra_snapshot_entry: Mutex<Option<PersistedMetadataRecord>>,
    omitted_entry: Mutex<Option<SettingId>>,
    hide_marker: Mutex<bool>,
    lose_startup_ack: Mutex<bool>,
    lose_exit_ack: Mutex<bool>,
    after_schema_read: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    after_list: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    after_marker_read: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl Store {
    /// <summary>从下一笔开始计数，仅使指定的元数据写入失败一次。</summary>
    fn interrupt_write(&self, nth: usize, after_commit: bool) {
        *self.fault.lock().unwrap() = Some((nth, after_commit));
    }

    /// <summary>仅污染下一份快照，不改动后端权威记录。</summary>
    fn snapshot(&self, mut entries: Vec<PersistedMetadataRecord>) -> Vec<PersistedMetadataRecord> {
        if let Some(omitted) = self.omitted_entry.lock().unwrap().take() {
            entries.retain(|entry| entry.setting_id != omitted);
        }
        if let Some(extra) = self.extra_snapshot_entry.lock().unwrap().take() {
            entries.push(extra);
        }
        entries
    }
}

impl MetadataStoreBackend for Store {
    /// <summary>在选中的提交点注入错误，已生效的结果由后续读取确认。</summary>
    fn put_entry(&self, record: PersistedMetadataRecord) -> Result<(), StorageError> {
        let mut fault = self.fault.lock().unwrap();
        if let Some((remaining, after_commit)) = *fault {
            if remaining == 1 {
                *fault = None;
                if after_commit {
                    self.backend.put_entry(record)?;
                    return Err(StorageError::WriteOutcomeUnknown);
                }
                return Err(StorageError::Unavailable);
            }
            *fault = Some((remaining - 1, after_commit));
        }
        self.backend.put_entry(record)
    }

    /// <summary>沿用参考后端的元数据版本。</summary>
    fn schema_version(&self) -> Result<u32, StorageError> {
        let version = self.backend.schema_version()?;
        let hook = self.after_schema_read.lock().unwrap().take();
        if let Some(hook) = hook {
            hook();
        }
        Ok(version)
    }

    /// <summary>读取原退场标记。</summary>
    fn read_exit_marker(&self) -> Result<Option<CleanExitMarker>, StorageError> {
        if *self.hide_marker.lock().unwrap() {
            return Ok(None);
        }
        let marker = self.backend.read_exit_marker()?;
        let hook = self.after_marker_read.lock().unwrap().take();
        if let Some(hook) = hook {
            hook();
        }
        Ok(marker)
    }

    /// <summary>按原后端的事务语义提交标记，按需丢弃成功回执。</summary>
    fn write_exit_marker(&self, marker: CleanExitMarker) -> Result<(), StorageError> {
        self.backend.write_exit_marker(marker)?;
        if std::mem::take(&mut *self.lose_exit_ack.lock().unwrap()) {
            return Err(StorageError::WriteOutcomeUnknown);
        }
        Ok(())
    }

    /// <summary>读取当前条目，不使用测试侧缓存。只对下一次查询模拟索引错位，随后恢复按原标识读取。</summary>
    fn get_entry(&self, id: SettingId) -> Result<Option<PersistedMetadataRecord>, StorageError> {
        let lookup = self.next_lookup.lock().unwrap().take().unwrap_or(id);
        self.backend.get_entry(lookup)
    }

    /// <summary>列出同一存储范围的记录。</summary>
    fn list_entries(&self) -> Result<Vec<PersistedMetadataRecord>, StorageError> {
        let entries = self.snapshot(self.backend.list_entries()?);
        // 在拍摄快照与取得条目写入权之间执行一次同步交错，不持有测试锁。
        let hook = self.after_list.lock().unwrap().take();
        if let Some(hook) = hook {
            hook();
        }
        Ok(entries)
    }

    /// <summary>重启时保留后端的原子处理，按需丢弃启动事务的成功回执。</summary>
    fn atomic_startup_transition(
        &self,
        run: HostRunId,
        revoke: bool,
    ) -> Result<Vec<PersistedMetadataRecord>, StorageError> {
        let records = self.backend.atomic_startup_transition(run, revoke)?;
        if std::mem::take(&mut *self.lose_startup_ack.lock().unwrap()) {
            return Err(StorageError::WriteOutcomeUnknown);
        }
        Ok(self.snapshot(records))
    }
}

type Manager = LocalPersistenceManager<Arc<InMemoryPersistenceBackend>, Store>;

const DEFERRED_SECRET: &[u8] = b"synthetic-deferred-replacement";

/// <summary>独立假密钥库服务的操作进度，不随宿主协调器重建而重置。</summary>
enum VaultPhase {
    AwaitingWrite,
    WriteInFlight(SecretRefId, VaultRecordMetadata),
    Written(SecretRefId),
    DeleteUnconfirmed(SecretRefId),
    DeleteConfirmed(SecretRefId),
}

/// <summary>由测试推进迟到写入及删除确认，不依赖线程调度、系统密钥库或真实凭证。</summary>
struct DeferredVault {
    backend: Arc<InMemoryPersistenceBackend>,
    phase: Mutex<VaultPhase>,
}

impl DeferredVault {
    /// <summary>让已经交接的合成写入生效，保留其原始绑定和版本。</summary>
    fn finish_write(&self) {
        let mut phase = self.phase.lock().unwrap();
        let VaultPhase::WriteInFlight(reference, metadata) = &*phase else {
            panic!("应当有尚未终结的合成写入");
        };
        self.backend
            .put_secret(
                *reference,
                metadata,
                SecretInput::from_bytes(DEFERRED_SECRET).unwrap(),
            )
            .unwrap();
        *phase = VaultPhase::Written(*reference);
    }

    /// <summary>模拟收到删除终结证据，并在同一范围确认精确引用已经不存在。</summary>
    fn confirm_delete(&self) {
        let mut phase = self.phase.lock().unwrap();
        let VaultPhase::DeleteUnconfirmed(reference) = *phase else {
            panic!("应当有尚未确认的删除");
        };
        assert!(!self.backend.vault_contains(reference));
        *phase = VaultPhase::DeleteConfirmed(reference);
    }
}

impl SecretVaultBackend for DeferredVault {
    /// <summary>接收一个预设合成写入，只登记引用和绑定，不立即发布。</summary>
    fn put_secret(
        &self,
        reference: SecretRefId,
        metadata: &VaultRecordMetadata,
        _secret: SecretInput<'_>,
    ) -> Result<(), StorageError> {
        let mut phase = self.phase.lock().unwrap();
        assert!(matches!(*phase, VaultPhase::AwaitingWrite));
        *phase = VaultPhase::WriteInFlight(reference, metadata.clone());
        Err(StorageError::WriteOutcomeUnknown)
    }

    /// <summary>精确查询只看已提交的值，不证明此前的写入已终结。</summary>
    fn get_secret_into(
        &self,
        reference: SecretRefId,
        metadata: &VaultRecordMetadata,
        out: &mut SecretBuffer,
    ) -> Result<(), StorageError> {
        self.backend.get_secret_into(reference, metadata, out)
    }

    /// <summary>只处理原待办引用；旧写仍在途或删除未获确认时不返回成功。</summary>
    fn delete_secret(&self, reference: SecretRefId) -> Result<(), StorageError> {
        let mut phase = self.phase.lock().unwrap();
        match *phase {
            VaultPhase::WriteInFlight(pending, _) | VaultPhase::DeleteUnconfirmed(pending) => {
                assert_eq!(reference, pending);
                Err(StorageError::WriteOutcomeUnknown)
            }
            VaultPhase::Written(pending) => {
                assert_eq!(reference, pending);
                self.backend.delete_secret(reference)?;
                *phase = VaultPhase::DeleteUnconfirmed(reference);
                Err(StorageError::WriteOutcomeUnknown)
            }
            VaultPhase::DeleteConfirmed(pending) => {
                assert_eq!(reference, pending);
                Ok(())
            }
            VaultPhase::AwaitingWrite => panic!("没有收到待清理的合成写入"),
        }
    }
}

/// <summary>建立使用独立引用的两个条目。重建时沿用目录身份，不继承运行状态。</summary>
fn runtime() -> (LocalNexusRuntime, ProfileId, [SettingId; 2]) {
    runtime_with_first(Some((1, 1, DESTINATION)))
}

const DESTINATION: &str = "https://cleanup.example.test/v1";

/// <summary>重建时可更换首项的槽、绑定或目的地，也可不登记首项。同级条目始终保持原范围。</summary>
fn runtime_with_first(
    first: Option<(u8, u8, &str)>,
) -> (LocalNexusRuntime, ProfileId, [SettingId; 2]) {
    let mut builder = NexusBuilder::new(ApplicationId::new("com.example.cleanup").unwrap());
    let profile = builder
        .register_profile(
            ProfileId::new("local").unwrap(),
            DisplayLabel::new("Local").unwrap(),
        )
        .unwrap();
    let ids = [
        SettingId::from_bytes([1; 16]),
        SettingId::from_bytes([2; 16]),
    ];
    for (id, spec) in [(ids[0], first), (ids[1], Some((2, 2, DESTINATION)))] {
        let Some((index, binding, destination)) = spec else {
            continue;
        };
        builder
            .register_restored_local_setting(
                &profile,
                id,
                SlotId::from_bytes([index; 16]),
                LocalSettingSpec {
                    label: DisplayLabel::new(format!("Local {index}")).unwrap(),
                    slot_label: None,
                    binding: ProviderBinding {
                        binding_id: BindingId::from_bytes([binding; 16]),
                        provider_id: ProviderId::new("test").unwrap(),
                        endpoint_id: EndpointId::new("local").unwrap(),
                        destination: CanonicalDestination::parse_https(destination).unwrap(),
                        auth_mode: AuthMode::ApiKey,
                        allowed_operations: AllowedOperations::single(
                            OperationKind::OpenAiResponses,
                        ),
                    },
                    access_policy: SlotAccessPolicy::private(),
                    initial_models: Vec::new(),
                },
            )
            .unwrap();
    }
    (builder.start_local().unwrap().runtime, profile, ids)
}

/// <summary>每次创建新的协调器，重启测试只保留后端已提交的状态。</summary>
fn manager(backend: &Arc<InMemoryPersistenceBackend>) -> Manager {
    manager_with_vault(backend, Arc::clone(backend))
}

/// <summary>复用同一持久元数据，在重启前后按需连接可控的假密钥库。</summary>
fn manager_with_vault<V: SecretVaultBackend>(
    backend: &Arc<InMemoryPersistenceBackend>,
    vault: V,
) -> LocalPersistenceManager<V, Store> {
    LocalPersistenceManager::new(
        vault,
        Store {
            backend: Arc::clone(backend),
            fault: Mutex::new(None),
            next_lookup: Mutex::new(None),
            extra_snapshot_entry: Mutex::new(None),
            omitted_entry: Mutex::new(None),
            hide_marker: Mutex::new(false),
            lose_startup_ack: Mutex::new(false),
            lose_exit_ack: Mutex::new(false),
            after_schema_read: Mutex::new(None),
            after_list: Mutex::new(None),
            after_marker_read: Mutex::new(None),
        },
    )
}

/// <summary>每次保存一个独立的合成版本，不自动应用。</summary>
fn save(
    store: &Manager,
    host: &LocalNexusRuntime,
    profile: &ProfileId,
    id: SettingId,
) -> PersistedMetadataRecord {
    store
        .save_local_credential(
            host,
            profile,
            id,
            SecretInput::from_bytes(b"synthetic-local-version").unwrap(),
        )
        .unwrap()
}

/// <summary>相同配置和版本不代表同一设置。保留下一次读取故障，证明错位时未读取安全存储。</summary>
#[test]
fn lookup_apply_rejects_another_setting_before_loading() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [setting, other]) = runtime();
    save(&store, &host, &profile, setting);
    let sibling = save(&store, &host, &profile, other);
    backend.configure_faults(|faults| faults.next_vault_get_err = Some(StorageError::Unavailable));
    *store.metadata().next_lookup.lock().unwrap() = Some(other);
    assert_eq!(
        store.apply_saved_credential(&host, &profile, setting, 1, 0),
        Err(NexusError::WrongTarget)
    );
    assert_eq!(
        store.apply_saved_credential(&host, &profile, setting, 1, 0),
        Err(NexusError::Unavailable)
    );
    assert_eq!(
        store.apply_saved_credential(&host, &profile, setting, 1, 0),
        Ok(1)
    );
    assert_eq!(backend.get_entry(other).unwrap(), Some(sibling));
}

/// <summary>错位的已停用记录不得解除同级设置的运行阻断，也不能推进其存储版本。</summary>
#[test]
fn lookup_enable_preserves_disabled_sibling() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [setting, other]) = runtime();
    for id in [setting, other] {
        save(&store, &host, &profile, id);
        store.disable_saved_entry(&host, &profile, id).unwrap();
    }
    let sibling = backend.get_entry(other).unwrap();
    *store.metadata().next_lookup.lock().unwrap() = Some(other);
    assert_eq!(
        store.enable_saved_entry(&host, &profile, setting),
        Err(NexusError::WrongTarget)
    );
    assert_eq!(store.enable_saved_entry(&host, &profile, setting), Ok(3));
    assert!(
        host.setting_snapshot(&profile, other)
            .unwrap()
            .local_disabled
    );
    assert_eq!(backend.get_entry(other).unwrap(), sibling);
}

/// <summary>另一设置即使已有有效批准也不能用来回答本条目的批准请求。</summary>
#[test]
fn lookup_approval_never_reuses_sibling_approval() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [setting, other]) = runtime();
    for id in [setting, other] {
        save(&store, &host, &profile, id);
        store
            .apply_saved_credential(&host, &profile, id, 1, 0)
            .unwrap();
    }
    let sibling = store
        .approve_auto_recovery(&host, &profile, other, 1)
        .unwrap();
    *store.metadata().next_lookup.lock().unwrap() = Some(other);
    assert_eq!(
        store.approve_auto_recovery(&host, &profile, setting, 1),
        Err(NexusError::WrongTarget)
    );
    let own = store
        .approve_auto_recovery(&host, &profile, setting, 1)
        .unwrap();
    assert_eq!(own.setting_id, setting);
    assert_ne!(own.approval_id, sibling.approval_id);
}

/// <summary>撤销只可改变已预留的条目。核对失败保留本条目的退场屏障，允许重新读取后重试。</summary>
#[test]
fn lookup_revoke_never_writes_sibling_record() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [setting, other]) = runtime();
    for id in [setting, other] {
        save(&store, &host, &profile, id);
        store
            .apply_saved_credential(&host, &profile, id, 1, 0)
            .unwrap();
        store.approve_auto_recovery(&host, &profile, id, 1).unwrap();
    }
    let sibling = backend.get_entry(other).unwrap();
    *store.metadata().next_lookup.lock().unwrap() = Some(other);
    assert_eq!(
        store.revoke_auto_recovery(setting),
        Err(StorageError::ScopeMismatch)
    );
    assert_eq!(
        store.mark_clean_exit(&host, ShutdownDeadline::from_millis(500)),
        Err(NexusError::Conflict)
    );
    store.revoke_auto_recovery(setting).unwrap();
    assert_eq!(backend.get_entry(other).unwrap(), sibling);
    assert_eq!(backend.get_entry(setting).unwrap().unwrap().storage_rev, 2);
    store
        .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>运行值先阻断；已登记批准的记录暂时缺失不能按从未保存报告成功。</summary>
#[test]
fn lookup_missing_fenced_entry_keeps_invalidation_unconfirmed() {
    for emergency in [false, true] {
        let backend = Arc::new(InMemoryPersistenceBackend::new());
        let store = manager(&backend);
        let (host, profile, [setting, absent]) = runtime();
        let saved = save(&store, &host, &profile, setting);
        store
            .apply_saved_credential(&host, &profile, setting, 1, 0)
            .unwrap();
        store
            .approve_auto_recovery(&host, &profile, setting, 1)
            .unwrap();
        *store.metadata().next_lookup.lock().unwrap() = Some(absent);
        let (_, durable) = if emergency {
            store.block_and_disarm_and_invalidate_recovery(&host, &profile, setting)
        } else {
            store.clear_local_and_invalidate_recovery(&host, &profile, setting, 1)
        }
        .unwrap();
        assert_eq!(durable, Err(StorageError::LockConflict));
        assert_eq!(
            host.local_admin(saved.slot_id)
                .unwrap()
                .snapshot()
                .unwrap()
                .state,
            keynexus_types::SlotStateKind::Blocked
        );
        assert_eq!(
            store.mark_clean_exit(&host, ShutdownDeadline::from_millis(500)),
            Err(NexusError::Conflict)
        );
        store.revoke_auto_recovery(setting).unwrap();
        assert_eq!(
            store.revoke_auto_recovery(absent),
            Err(StorageError::NotFound)
        );
        let (_, durable) = store
            .block_and_disarm_and_invalidate_recovery(&host, &profile, absent)
            .unwrap();
        assert_eq!(durable, Ok(()));
        store
            .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
            .unwrap();
    }
}

/// <summary>停用待办或终态回执丢失时，保持运行阻断，核实后只停用一次。</summary>
#[test]
fn lost_disable_ack_keeps_runtime_blocked_until_confirmed() {
    for write in [1, 2] {
        let backend = Arc::new(InMemoryPersistenceBackend::new());
        let store = manager(&backend);
        let (host, profile, [setting, _]) = runtime();
        let saved = save(&store, &host, &profile, setting);
        let reference = saved.active_secret_ref.unwrap();
        assert_eq!(
            store.apply_saved_credential(&host, &profile, setting, 1, 0),
            Ok(1)
        );
        store.metadata().interrupt_write(write, true);
        assert_eq!(
            store.disable_saved_entry(&host, &profile, setting),
            Ok(
                PersistenceStageOutcome::RuntimeBlockedDurabilityUnconfirmed {
                    storage_error: StorageError::WriteOutcomeUnknown,
                }
            )
        );
        let persisted = backend.get_entry(setting).unwrap().unwrap();
        assert_eq!(persisted.active_secret_ref, Some(reference));
        if write == 1 {
            let intent = persisted.pending_intent.unwrap();
            assert_eq!(intent.kind, PendingStorageOpKind::Disable);
            assert_eq!(intent.expected_storage_rev, 2);
            assert_eq!(persisted.storage_rev, 1);
        } else {
            assert_eq!(persisted.state, PersistedEntryState::Disabled);
            assert_eq!(persisted.storage_rev, 2);
            assert!(persisted.pending_intent.is_none());
        }
        assert!(
            host.setting_snapshot(&profile, setting)
                .unwrap()
                .local_disabled
        );
        let admin = host.local_admin(saved.slot_id).unwrap();
        assert_eq!(
            admin.snapshot().unwrap().state,
            keynexus_types::SlotStateKind::Blocked
        );
        let marker = backend.read_exit_marker().unwrap();
        assert_eq!(
            store.enable_saved_entry(&host, &profile, setting),
            Err(NexusError::Conflict)
        );
        assert_eq!(
            store.mark_clean_exit(&host, ShutdownDeadline::from_millis(500)),
            Err(NexusError::Conflict)
        );
        assert_eq!(backend.read_exit_marker().unwrap(), marker);
        assert_eq!(
            store.disable_saved_entry(&host, &profile, setting),
            Ok(PersistenceStageOutcome::DurablyDisabled { storage_rev: 2 })
        );
        assert_eq!(store.enable_saved_entry(&host, &profile, setting), Ok(3));
        assert!(backend.vault_contains(reference));
        let blocked = admin.snapshot().unwrap();
        assert_eq!(blocked.state, keynexus_types::SlotStateKind::Blocked);
        assert_eq!(
            store.apply_saved_credential(&host, &profile, setting, 3, blocked.rev),
            Ok(blocked.rev + 1)
        );
        store
            .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
            .unwrap();
    }
}

/// <summary>删除待办或标记回执丢失时，不读取保存值，也不提前回收密钥库引用。</summary>
#[test]
fn lost_delete_ack_requires_confirmation_before_cleanup() {
    for write in [1, 2] {
        let backend = Arc::new(InMemoryPersistenceBackend::new());
        let store = manager(&backend);
        let (host, profile, [setting, other]) = runtime();
        let saved = save(&store, &host, &profile, setting);
        let reference = saved.active_secret_ref.unwrap();
        let sibling = save(&store, &host, &profile, other);
        let sibling_ref = sibling.active_secret_ref.unwrap();
        assert_eq!(
            store.apply_saved_credential(&host, &profile, setting, 1, 0),
            Ok(1)
        );
        store.metadata().interrupt_write(write, true);
        assert_eq!(
            store.delete_saved_entry(&host, &profile, setting, false),
            Ok(
                PersistenceStageOutcome::RuntimeBlockedDurabilityUnconfirmed {
                    storage_error: StorageError::WriteOutcomeUnknown,
                }
            )
        );
        let persisted = backend.get_entry(setting).unwrap().unwrap();
        let intent = persisted.pending_intent.unwrap();
        assert_eq!(intent.expected_storage_rev, 2);
        assert_eq!(
            intent.kind,
            PendingStorageOpKind::Delete {
                ref_to_cleanup: Some(reference),
            }
        );
        if write == 1 {
            assert_eq!(persisted.active_secret_ref, Some(reference));
            assert_eq!(persisted.storage_rev, 1);
        } else {
            assert_eq!(persisted.state, PersistedEntryState::DeletedPendingCleanup);
            assert_eq!(persisted.storage_rev, 2);
            assert_eq!(persisted.active_secret_ref, None);
            assert_eq!(persisted.pending_cleanup_refs, [reference]);
        }
        assert!(backend.vault_contains(reference));
        let snapshot = host.local_admin(saved.slot_id).unwrap().snapshot().unwrap();
        assert_eq!(snapshot.state, keynexus_types::SlotStateKind::Blocked);
        assert_eq!(
            store.apply_saved_credential(
                &host,
                &profile,
                setting,
                persisted.storage_rev,
                snapshot.rev
            ),
            Err(if write == 1 {
                NexusError::Conflict
            } else {
                NexusError::Forbidden
            })
        );
        let marker = backend.read_exit_marker().unwrap();
        assert_eq!(
            store.mark_clean_exit(&host, ShutdownDeadline::from_millis(500)),
            Err(NexusError::Conflict)
        );
        assert_eq!(backend.read_exit_marker().unwrap(), marker);
        assert_eq!(
            store.delete_saved_entry(&host, &profile, setting, false),
            Ok(PersistenceStageOutcome::DurablyDeletedCleaned { storage_rev: 2 })
        );
        assert_eq!(store.reconcile_pending_cleanups(), Ok(0));
        assert!(!backend.vault_contains(reference));
        assert!(backend.vault_contains(sibling_ref));
        assert_eq!(backend.get_entry(other).unwrap(), Some(sibling));
        store
            .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
            .unwrap();
    }
}

/// <summary>删除标记丢回执后，批量清理不能用不符的任务抹掉仍可供重试和启动核对的证据。</summary>
#[test]
fn batch_cleanup_checks_unconfirmed_delete_before_removing_evidence() {
    for mismatch in [
        "task",
        "revision",
        "reference",
        "profile",
        "slot",
        "binding",
        "destination",
        "empty",
        "missing",
    ] {
        let backend = Arc::new(InMemoryPersistenceBackend::new());
        let store = manager(&backend);
        let (host, profile, [setting, _]) = runtime();
        let saved = save(&store, &host, &profile, setting);
        let reference = saved.active_secret_ref.unwrap();
        let delete = || store.delete_saved_entry(&host, &profile, setting, false);
        store.metadata().interrupt_write(2, true);
        assert_eq!(
            delete(),
            Ok(
                PersistenceStageOutcome::RuntimeBlockedDurabilityUnconfirmed {
                    storage_error: StorageError::WriteOutcomeUnknown,
                }
            )
        );
        let original = backend.get_entry(setting).unwrap().unwrap();
        let mut changed = original.clone();
        let intent = changed.pending_intent.as_mut().unwrap();
        // 各自仍是结构有效的删除记录，清单和按设置重读也完全一致。
        match mismatch {
            "missing" => {
                // 只移除原引用，保留正确的任务、版本和范围。
                intent.kind = PendingStorageOpKind::Delete {
                    ref_to_cleanup: None,
                };
                changed.pending_cleanup_refs.clear();
            }
            "task" | "empty" => {
                let alternate = StorageTaskId::from_bytes([7; 16]);
                intent.task_id = if intent.task_id == alternate {
                    StorageTaskId::from_bytes([8; 16])
                } else {
                    alternate
                };
                if mismatch == "empty" {
                    intent.kind = PendingStorageOpKind::Delete {
                        ref_to_cleanup: None,
                    };
                    changed.pending_cleanup_refs.clear();
                }
            }
            "revision" => {
                changed.storage_rev += 1;
                intent.expected_storage_rev = changed.storage_rev;
            }
            "reference" => {
                let mut alternate = SecretRefId::from_bytes([7; 16]);
                if alternate == reference {
                    alternate = SecretRefId::from_bytes([8; 16]);
                }
                intent.kind = PendingStorageOpKind::Delete {
                    ref_to_cleanup: Some(alternate),
                };
                changed.pending_cleanup_refs.push(alternate);
            }
            "profile" => changed.profile_id = ProfileId::new("other").unwrap(),
            "slot" => changed.slot_id = SlotId::from_bytes([2; 16]),
            "binding" => changed.binding_id = BindingId::from_bytes([2; 16]),
            "destination" => {
                changed.destination =
                    CanonicalDestination::parse_https("https://other.example.test/v1").unwrap()
            }
            _ => unreachable!(),
        }
        backend.put_entry(changed.clone()).unwrap();
        // 保留一次性故障，确保不匹配时连第一笔物理删除也没有发出。
        backend.configure_faults(|f| f.next_vault_delete_err = Some(StorageError::Unavailable));
        assert_eq!(
            store.reconcile_pending_cleanups(),
            Err(StorageError::LockConflict),
            "{mismatch}"
        );
        assert_eq!(backend.get_entry(setting).unwrap(), Some(changed));
        assert!(backend.vault_contains(reference));
        if mismatch == "missing" {
            assert_eq!(delete(), Err(NexusError::Conflict));
            let mut terminal = original.clone();
            terminal.state = PersistedEntryState::DeletedCleaned;
            terminal.pending_intent = None;
            terminal.pending_cleanup_refs.clear();
            backend.put_entry(terminal).unwrap();
            assert_eq!(delete(), Err(NexusError::Conflict));
            assert!(backend.vault_contains(reference));
        }
        let exit = || store.mark_clean_exit(&host, ShutdownDeadline::from_millis(500));
        assert_eq!(exit(), Err(NexusError::Conflict));

        backend.put_entry(original.clone()).unwrap();
        assert_eq!(store.reconcile_pending_cleanups(), Ok(0));
        assert_eq!(backend.get_entry(setting).unwrap(), Some(original));
        assert!(backend.vault_contains(reference));
        assert_eq!(store.reconcile_pending_cleanups(), Ok(1));
        assert!(!backend.vault_contains(reference));
        assert_eq!(store.reconcile_pending_cleanups(), Ok(0));
        // 物理回收不代替运行期操作结算。
        assert_eq!(exit(), Err(NexusError::Conflict));
        assert_eq!(
            delete(),
            Ok(PersistenceStageOutcome::DurablyDeletedCleaned { storage_rev: 2 })
        );
        exit().unwrap();
    }
}

/// <summary>即使沿用停用任务的标识、版本及原引用，也不能授权清理另一种操作的删除标记。</summary>
#[test]
fn batch_cleanup_cannot_turn_unconfirmed_disable_into_delete() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [setting, _]) = runtime();
    let saved = save(&store, &host, &profile, setting);
    let reference = saved.active_secret_ref.unwrap();
    store.metadata().interrupt_write(1, true);
    let disable = || store.disable_saved_entry(&host, &profile, setting);
    assert_eq!(
        disable(),
        Ok(
            PersistenceStageOutcome::RuntimeBlockedDurabilityUnconfirmed {
                storage_error: StorageError::WriteOutcomeUnknown,
            }
        )
    );
    let pending = backend.get_entry(setting).unwrap().unwrap();
    let mut deleted = pending.clone();
    let intent = deleted.pending_intent.as_mut().unwrap();
    intent.kind = PendingStorageOpKind::Delete {
        ref_to_cleanup: Some(reference),
    };
    deleted.state = PersistedEntryState::DeletedPendingCleanup;
    deleted.storage_rev = intent.expected_storage_rev;
    deleted.active_secret_ref = None;
    deleted.active_secret_storage_rev = None;
    deleted.pending_cleanup_refs.push(reference);
    backend.put_entry(deleted.clone()).unwrap();
    assert_eq!(
        store.reconcile_pending_cleanups(),
        Err(StorageError::LockConflict)
    );
    assert_eq!(backend.get_entry(setting).unwrap(), Some(deleted));
    assert!(backend.vault_contains(reference));
    backend.put_entry(pending).unwrap();
    assert_eq!(
        disable(),
        Ok(PersistenceStageOutcome::DurablyDisabled { storage_rev: 2 })
    );
    assert!(backend.vault_contains(reference));
    store
        .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>启用写入明确失败或丢失确认时，本次调用不解除运行阻断；重试不重复推进版本。</summary>
#[test]
fn enable_write_failure_keeps_block_and_retries_same_revision() {
    for after_commit in [false, true] {
        let backend = Arc::new(InMemoryPersistenceBackend::new());
        let store = manager(&backend);
        let (host, profile, [setting, _]) = runtime();
        let saved = save(&store, &host, &profile, setting);
        store.disable_saved_entry(&host, &profile, setting).unwrap();
        let blocked = host.setting_snapshot(&profile, setting).unwrap();
        let admin = host.local_admin(saved.slot_id).unwrap();
        let slot = admin.snapshot().unwrap();
        store.metadata().interrupt_write(1, after_commit);

        assert_eq!(
            store.enable_saved_entry(&host, &profile, setting),
            Err(NexusError::Unavailable)
        );
        assert_eq!(host.setting_snapshot(&profile, setting).unwrap(), blocked);
        assert_eq!(admin.snapshot().unwrap(), slot);
        let durable = backend.get_entry(setting).unwrap().unwrap();
        assert_eq!(durable.storage_rev, if after_commit { 3 } else { 2 });
        assert_eq!(durable.active_secret_storage_rev, Some(1));
        assert_eq!(durable.active_secret_ref, saved.active_secret_ref);

        assert_eq!(store.enable_saved_entry(&host, &profile, setting), Ok(3));
        assert_eq!(admin.snapshot().unwrap(), slot);
        assert_eq!(
            store.apply_saved_credential(&host, &profile, setting, 3, slot.rev),
            Ok(slot.rev + 1)
        );
        store
            .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
            .unwrap();
    }
}

/// <summary>显式加载区分引用不存在、绑定不符和后端不可用，失败不改变运行或保存状态。</summary>
#[test]
fn vault_read_errors_leave_explicit_apply_retryable() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [setting, _]) = runtime();
    let saved = save(&store, &host, &profile, setting);
    let admin = host.local_admin(saved.slot_id).unwrap();
    let before = admin.snapshot().unwrap();

    for (fault, expected) in [
        (StorageError::NotFound, NexusError::NotFound),
        (StorageError::ScopeMismatch, NexusError::DestinationMismatch),
        (StorageError::Unavailable, NexusError::Unavailable),
    ] {
        backend.configure_faults(|faults| faults.next_vault_get_err = Some(fault));
        assert_eq!(
            store.apply_saved_credential(&host, &profile, setting, 1, before.rev),
            Err(expected)
        );
        assert_eq!(admin.snapshot().unwrap(), before);
        assert_eq!(backend.get_entry(setting).unwrap().as_ref(), Some(&saved));
        assert_eq!(host.active_registrations(), 0);
    }

    assert_eq!(
        store.apply_saved_credential(&host, &profile, setting, 1, before.rev),
        Ok(before.rev + 1)
    );
    store
        .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>替换旧版本和删除当前版本同时待清理。只剩旧版本时重启也能识别删除终态。</summary>
#[test]
fn partially_cleaned_delete_is_recoverable_after_restart() {
    for retry_first in [false, true] {
        let backend = Arc::new(InMemoryPersistenceBackend::new());
        let store = manager(&backend);
        let (host, profile, [id, _]) = runtime();
        let old = save(&store, &host, &profile, id).active_secret_ref.unwrap();
        let fail_one = || {
            backend.configure_faults(|f| {
                f.next_vault_delete_err = Some(StorageError::WriteOutcomeUnknown);
            })
        };
        fail_one();
        let new = save(&store, &host, &profile, id);
        assert_eq!(new.pending_cleanup_refs, [old]);
        if retry_first {
            // 模拟已写删除标记、尚未发起任一物理删除时中断。
            let mut record = new.clone();
            record.state = PersistedEntryState::DeletedPendingCleanup;
            record.storage_rev += 1;
            record
                .pending_cleanup_refs
                .push(record.active_secret_ref.take().unwrap());
            record.active_secret_storage_rev = None;
            record.pending_intent = Some(PendingStorageIntent {
                task_id: StorageTaskId::from_bytes([9; 16]),
                setting_id: id,
                expected_storage_rev: record.storage_rev,
                kind: PendingStorageOpKind::Delete {
                    ref_to_cleanup: new.active_secret_ref,
                },
                outcome_unknown: false,
            });
            backend.put_entry(record).unwrap();
            fail_one();
            assert_eq!(store.reconcile_pending_cleanups(), Ok(1));
        } else {
            fail_one();
            assert_eq!(
                store.delete_saved_entry(&host, &profile, id, false),
                Ok(PersistenceStageOutcome::DurablyDeletedPendingCleanup {
                    storage_rev: 3,
                    pending_ref: old,
                    cleanup_error: StorageError::WriteOutcomeUnknown,
                })
            );
        }
        let pending = backend.get_entry(id).unwrap().unwrap();
        assert_eq!(pending.pending_cleanup_refs, [old]);
        assert!(pending.pending_intent.unwrap().outcome_unknown);
        assert!(!backend.vault_contains(new.active_secret_ref.unwrap()));
        assert!(backend.vault_contains(old));
        store
            .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
            .unwrap();
        drop(store);
        let restarted = manager(&backend);
        let (fresh, _, _) = runtime();
        let report = restarted.recover_on_startup(&fresh).unwrap();
        assert_eq!(
            report.entries,
            [EntryRecoveryOutcome::DeletedIgnored {
                setting_id: id,
                storage_rev: 3
            }]
        );
        assert_eq!(
            restarted.apply_saved_credential(&fresh, &profile, id, 3, 0),
            Err(NexusError::Forbidden)
        );
        assert_eq!(restarted.reconcile_pending_cleanups(), Ok(1));
        assert_eq!(restarted.reconcile_pending_cleanups(), Ok(0));
        assert_eq!(backend.vault_entry_count(), 0);
        assert_eq!(
            backend.get_entry(id).unwrap().unwrap().state,
            PersistedEntryState::DeletedCleaned
        );
        restarted
            .mark_clean_exit(&fresh, ShutdownDeadline::from_millis(500))
            .unwrap();
    }
}

/// <summary>删除标记已确认时，清理回执失败不能把已提交的删除降为未确认或永久阻止退出。</summary>
#[test]
fn cleanup_ack_failure_preserves_durable_deletion() {
    for after_commit in [false, true] {
        let backend = Arc::new(InMemoryPersistenceBackend::new());
        let store = manager(&backend);
        let (host, profile, [id, _]) = runtime();
        let reference = save(&store, &host, &profile, id).active_secret_ref.unwrap();
        // 依次写入删除意图、删除标记和物理清理结果。
        store.metadata().interrupt_write(3, after_commit);
        let error = if after_commit {
            StorageError::WriteOutcomeUnknown
        } else {
            StorageError::Unavailable
        };
        assert_eq!(
            store.delete_saved_entry(&host, &profile, id, false),
            Ok(PersistenceStageOutcome::DurablyDeletedPendingCleanup {
                storage_rev: 2,
                pending_ref: reference,
                cleanup_error: error,
            })
        );
        assert_eq!(backend.vault_entry_count(), 0);
        assert_eq!(
            store.apply_saved_credential(&host, &profile, id, 1, 0),
            Err(NexusError::Forbidden)
        );
        assert_eq!(
            store.reconcile_pending_cleanups(),
            Ok(usize::from(!after_commit))
        );
        assert_eq!(store.reconcile_pending_cleanups(), Ok(0));
        store
            .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
            .unwrap();
    }
}

/// <summary>清理元数据写入失败后，返回最近确认的保存记录，重试不改动新版本。</summary>
#[test]
fn replacement_does_not_report_unconfirmed_cleanup() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [id, _]) = runtime();
    let old = save(&store, &host, &profile, id).active_secret_ref.unwrap();
    store.metadata().interrupt_write(3, false);
    let new = save(&store, &host, &profile, id);
    assert_eq!(new, backend.get_entry(id).unwrap().unwrap());
    assert_eq!(new.pending_cleanup_refs, [old]);
    assert!(!backend.vault_contains(old));
    assert_eq!(store.reconcile_pending_cleanups(), Ok(1));
    assert!(backend.vault_contains(new.active_secret_ref.unwrap()));
    assert_eq!(
        store.apply_saved_credential(&host, &profile, id, 2, 0),
        Ok(1)
    );
    store
        .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>模拟完整退场后读到矛盾记录。只阻断本条目，保留原始证据，修复后允许退场。</summary>
fn assert_replay_rejected(blocked: bool, corrupt: impl FnOnce(&mut PersistedMetadataRecord)) {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [setting, sibling]) = runtime();
    let saved = save(&store, &host, &profile, setting);
    store
        .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
        .unwrap();
    let mut invalid = saved.clone();
    corrupt(&mut invalid);
    backend.put_entry(invalid.clone()).unwrap();

    let restarted = manager(&backend);
    let (fresh, _, _) = runtime();
    let report = restarted.recover_on_startup(&fresh).unwrap();
    assert_eq!(
        report.entries,
        [EntryRecoveryOutcome::BlockedError {
            setting_id: setting,
            storage_error: Some(StorageError::CorruptedOrUnknownSchema),
            runtime_error: None,
        }]
    );
    assert_eq!(
        fresh
            .setting_snapshot(&profile, setting)
            .unwrap()
            .local_disabled,
        blocked
    );
    assert!(
        !fresh
            .setting_snapshot(&profile, sibling)
            .unwrap()
            .local_disabled
    );
    assert_eq!(
        restarted.mark_clean_exit(&fresh, ShutdownDeadline::from_millis(500)),
        Err(NexusError::Conflict)
    );
    assert_eq!(backend.get_entry(setting).unwrap(), Some(invalid));
    assert!(backend.vault_contains(saved.active_secret_ref.unwrap()));
    backend.put_entry(saved).unwrap();
    restarted
        .mark_clean_exit(&fresh, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>构造属于原条目、预期为下一版本的中断操作。</summary>
fn next_intent(
    record: &PersistedMetadataRecord,
    kind: PendingStorageOpKind,
) -> PendingStorageIntent {
    PendingStorageIntent {
        task_id: StorageTaskId::from_bytes([61; 16]),
        setting_id: record.setting_id,
        expected_storage_rev: record.storage_rev + 1,
        kind,
        outcome_unknown: true,
    }
}

/// <summary>下一版停用待办不能把已删除的条目降为可重新启用的停用状态。</summary>
#[test]
fn replay_disable_cannot_replace_deletion() {
    for state in [
        PersistedEntryState::DeletedPendingCleanup,
        PersistedEntryState::DeletedCleaned,
    ] {
        assert_replay_rejected(true, |record| {
            record.state = state;
            record.active_secret_ref = None;
            record.active_secret_storage_rev = None;
            record.pending_intent = Some(next_intent(record, PendingStorageOpKind::Disable));
        });
    }
}

/// <summary>待清理的删除缺少对应意图时，即使清单非空也不能当作确认删除。</summary>
#[test]
fn replay_pending_deletion_requires_its_intent() {
    assert_replay_rejected(true, |record| {
        record.state = PersistedEntryState::DeletedPendingCleanup;
        record
            .pending_cleanup_refs
            .push(record.active_secret_ref.take().unwrap());
        record.active_secret_storage_rev = None;
    });
}

/// <summary>已清理终态不能再持有现用引用、原写入版本或未清理引用。</summary>
#[test]
fn replay_cleaned_deletion_rejects_residual_references() {
    assert_replay_rejected(true, |record| {
        record.state = PersistedEntryState::DeletedCleaned;
    });
    assert_replay_rejected(true, |record| {
        record.state = PersistedEntryState::DeletedCleaned;
        record
            .pending_cleanup_refs
            .push(record.active_secret_ref.take().unwrap());
        record.active_secret_storage_rev = None;
    });
}

/// <summary>重启和清理都必须核对被替换的旧引用，新引用不能复用旧引用。</summary>
#[test]
fn replay_save_requires_distinct_and_exact_references() {
    for same in [false, true] {
        assert_replay_rejected(false, |record| {
            let kind = PendingStorageOpKind::SaveNewVersion {
                new_secret_ref: if same {
                    record.active_secret_ref.unwrap()
                } else {
                    SecretRefId::from_bytes([59; 16])
                },
                replacing_ref: if same { record.active_secret_ref } else { None },
            };
            record.pending_intent = Some(next_intent(record, kind));
        });
    }
}

/// <summary>停用或删除的版本不符时不提交终态，但仍阻断被操作的原设置。</summary>
#[test]
fn replay_stale_block_intent_keeps_runtime_closed() {
    for delete in [false, true] {
        assert_replay_rejected(true, |record| {
            let kind = if delete {
                PendingStorageOpKind::Delete {
                    ref_to_cleanup: record.active_secret_ref,
                }
            } else {
                PendingStorageOpKind::Disable
            };
            let mut intent = next_intent(record, kind);
            intent.expected_storage_rev = record.storage_rev;
            record.pending_intent = Some(intent);
        });
    }
}

/// <summary>旧版在空删除标记提交后中断，启动和批量重试都应收尾，不能推进版本或捏造清理数。</summary>
#[test]
fn legacy_empty_deletion_finishes_without_touching_other_entries() {
    for restart in [true, false] {
        let backend = Arc::new(InMemoryPersistenceBackend::new());
        let store = manager(&backend);
        let (host, profile, [id, other]) = runtime();
        let active = save(&store, &host, &profile, other)
            .active_secret_ref
            .unwrap();
        backend.configure_faults(|f| {
            f.next_vault_put_err = Some(StorageError::QuotaExceeded);
        });
        assert_eq!(
            store.save_local_credential(
                &host,
                &profile,
                id,
                SecretInput::from_bytes(b"synthetic-full").unwrap()
            ),
            Err(StorageError::QuotaExceeded)
        );
        let mut empty = backend.get_entry(id).unwrap().unwrap();
        empty.storage_rev += 1;
        empty.state = PersistedEntryState::DeletedPendingCleanup;
        empty.pending_intent = Some(PendingStorageIntent {
            task_id: StorageTaskId::from_bytes([7; 16]),
            setting_id: id,
            expected_storage_rev: empty.storage_rev,
            kind: PendingStorageOpKind::Delete {
                ref_to_cleanup: None,
            },
            outcome_unknown: false,
        });
        backend.put_entry(empty).unwrap();
        if restart {
            host.stop(ShutdownDeadline::from_millis(500)).unwrap();
            let restarted = manager(&backend);
            let (fresh, _, _) = runtime();
            let report = restarted.recover_on_startup(&fresh).unwrap();
            assert!(
                report
                    .entries
                    .contains(&EntryRecoveryOutcome::DeletedIgnored {
                        setting_id: id,
                        storage_rev: 1,
                    })
            );
            restarted
                .mark_clean_exit(&fresh, ShutdownDeadline::from_millis(500))
                .unwrap();
        } else {
            assert_eq!(store.reconcile_pending_cleanups(), Ok(0));
            store
                .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
                .unwrap();
        }
        let cleaned = backend.get_entry(id).unwrap().unwrap();
        assert_eq!(cleaned.storage_rev, 1);
        assert_eq!(cleaned.state, PersistedEntryState::DeletedCleaned);
        assert!(cleaned.pending_intent.is_none());
        assert!(backend.vault_contains(active));
    }
}

/// <summary>一个旧引用同时出现在两个清单或同一清单两次时，整批拒绝，不能按遍历顺序先删一份。</summary>
#[test]
fn duplicate_cleanup_claims_are_rejected_before_the_first_delete() {
    for same_entry in [true, false] {
        let backend = Arc::new(InMemoryPersistenceBackend::new());
        let store = manager(&backend);
        let (host, profile, [id, other]) = runtime();
        let old = save(&store, &host, &profile, id).active_secret_ref.unwrap();
        backend.configure_faults(|f| {
            f.next_vault_delete_err = Some(StorageError::Unavailable);
        });
        let replaced = save(&store, &host, &profile, id);
        let mut duplicate = if same_entry {
            replaced
        } else {
            save(&store, &host, &profile, other)
        };
        duplicate.pending_cleanup_refs.push(old);
        backend.put_entry(duplicate).unwrap();
        assert_eq!(
            store.reconcile_pending_cleanups(),
            Err(StorageError::CorruptedOrUnknownSchema)
        );
        assert!(backend.vault_contains(old));
        host.stop(ShutdownDeadline::from_millis(500)).unwrap();
    }
}

/// <summary>删除意图与待办清单矛盾时不能依据其中一方推断应回收的版本，也不得写入完整退场标记。</summary>
#[test]
fn inconsistent_delete_intent_does_not_authorize_cleanup() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [id, other]) = runtime();
    let original = save(&store, &host, &profile, id).active_secret_ref.unwrap();
    let sibling = save(&store, &host, &profile, other);
    backend.configure_faults(|f| {
        f.next_vault_delete_err = Some(StorageError::Unavailable);
    });
    store
        .delete_saved_entry(&host, &profile, id, false)
        .unwrap();
    let mut record = backend.get_entry(id).unwrap().unwrap();
    record.pending_intent.as_mut().unwrap().kind = PendingStorageOpKind::Delete {
        ref_to_cleanup: sibling.active_secret_ref,
    };
    backend.put_entry(record.clone()).unwrap();
    assert_eq!(
        store.reconcile_pending_cleanups(),
        Err(StorageError::CorruptedOrUnknownSchema)
    );
    assert_eq!(backend.get_entry(id).unwrap().unwrap(), record);
    assert!(backend.vault_contains(original));
    assert!(backend.vault_contains(sibling.active_secret_ref.unwrap()));
    assert_eq!(
        store.mark_clean_exit(&host, ShutdownDeadline::from_millis(500)),
        Err(NexusError::Conflict)
    );
    host.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>清理回执已经提交但应答丢失时，应用状态的写入不能重新挂回已确认清理的引用。</summary>
#[test]
fn apply_after_lost_cleanup_ack_does_not_restore_retired_work() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [id, _]) = runtime();
    let old = save(&store, &host, &profile, id).active_secret_ref.unwrap();
    store.metadata().interrupt_write(3, true);
    let outcome = store
        .save_and_apply_local_credential(
            &host,
            &profile,
            id,
            0,
            SecretInput::from_bytes(b"synthetic-applied").unwrap(),
        )
        .unwrap();
    assert!(matches!(
        outcome,
        PersistenceStageOutcome::SavedAndApplied {
            storage_rev: 2,
            slot_rev: 1,
            ..
        }
    ));
    let applied = backend.get_entry(id).unwrap().unwrap();
    assert_eq!(applied.state, PersistedEntryState::SavedAndApplied);
    assert!(!backend.vault_contains(old));
    assert!(applied.pending_cleanup_refs.is_empty());
    assert_eq!(store.reconcile_pending_cleanups(), Ok(0));
    assert_eq!(save(&store, &host, &profile, id).storage_rev, 3);
    store
        .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>不一致的清理记录不能删除同一条目或其他条目仍在使用的版本。</summary>
#[test]
fn cleanup_rejects_references_still_in_use() {
    for own in [true, false] {
        let backend = Arc::new(InMemoryPersistenceBackend::new());
        let store = manager(&backend);
        let (host, profile, [id, other]) = runtime();
        let mut record = save(&store, &host, &profile, id);
        let sibling = save(&store, &host, &profile, other);
        let live = if own {
            record.active_secret_ref
        } else {
            sibling.active_secret_ref
        }
        .unwrap();
        record.pending_cleanup_refs.push(live);
        backend.put_entry(record.clone()).unwrap();
        assert_eq!(
            store.reconcile_pending_cleanups(),
            Err(StorageError::CorruptedOrUnknownSchema)
        );
        assert_eq!(backend.get_entry(id).unwrap().unwrap(), record);
        assert!(backend.vault_contains(live));
        assert_eq!(backend.vault_entry_count(), 2);
        host.stop(ShutdownDeadline::from_millis(500)).unwrap();
    }
}

/// <summary>提交新指针前失败保留旧版本，提交后丢失确认则保留新版本。重试前以耐久记录为准。</summary>
#[test]
fn interrupted_replacement_cleans_only_the_unpublished_or_retired_version() {
    for after_commit in [false, true] {
        let backend = Arc::new(InMemoryPersistenceBackend::new());
        let store = manager(&backend);
        let (host, profile, [id, _]) = runtime();
        let old = save(&store, &host, &profile, id).active_secret_ref.unwrap();
        store.metadata().interrupt_write(2, after_commit);
        let error = store
            .save_local_credential(
                &host,
                &profile,
                id,
                SecretInput::from_bytes(b"synthetic-replacement").unwrap(),
            )
            .unwrap_err();
        let pending = backend.get_entry(id).unwrap().unwrap();
        assert_eq!(backend.vault_entry_count(), 2);
        if after_commit {
            assert_eq!(error, StorageError::WriteOutcomeUnknown);
            assert_eq!(pending.storage_rev, 2);
            assert_ne!(pending.active_secret_ref, Some(old));
            assert_eq!(pending.pending_cleanup_refs, [old]);
        } else {
            assert_eq!(error, StorageError::Unavailable);
            assert_eq!(pending.storage_rev, 1);
            assert_eq!(pending.active_secret_ref, Some(old));
            assert!(pending.pending_intent.is_some());
            assert_eq!(
                store.mark_clean_exit(&host, ShutdownDeadline::from_millis(500)),
                Err(NexusError::Conflict)
            );
        }
        // 物理清理已完成但写回待办失败，第二次回收在同一引用上幂等完成。
        store.metadata().interrupt_write(1, false);
        assert_eq!(
            store.reconcile_pending_cleanups(),
            Err(StorageError::Unavailable)
        );
        assert_eq!(backend.get_entry(id).unwrap().unwrap(), pending);
        assert_eq!(store.reconcile_pending_cleanups(), Ok(1));
        assert_eq!(store.reconcile_pending_cleanups(), Ok(0));
        assert_eq!(backend.vault_entry_count(), 1);
        assert!(backend.vault_contains(pending.active_secret_ref.unwrap()));
        assert_eq!(
            store.apply_saved_credential(&host, &profile, id, pending.storage_rev, 0),
            Ok(1)
        );
        store
            .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
            .unwrap();
    }
}

/// <summary>首次写入超额时可能留下空记录。删除空记录只应提交意图和最终状态。</summary>
#[test]
fn deleting_an_empty_save_after_quota_failure_needs_no_cleanup_receipt() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [id, _]) = runtime();
    backend.configure_faults(|f| {
        f.vault_max_entries = Some(0);
    });
    assert_eq!(
        store.save_local_credential(
            &host,
            &profile,
            id,
            SecretInput::from_bytes(b"synthetic-full").unwrap()
        ),
        Err(StorageError::QuotaExceeded)
    );
    store.metadata().interrupt_write(3, false);
    assert_eq!(
        store.delete_saved_entry(&host, &profile, id, false),
        Ok(PersistenceStageOutcome::DurablyDeletedCleaned { storage_rev: 1 })
    );
    assert_eq!(
        backend.get_entry(id).unwrap().unwrap().state,
        PersistedEntryState::DeletedCleaned
    );
    assert_eq!(store.reconcile_pending_cleanups(), Ok(0));
    store
        .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>清理结果未知后又遇到存储离线，不能因此声称原操作已经得到确认。</summary>
#[test]
fn unknown_cleanup_is_preserved_until_confirmed() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [id, _]) = runtime();
    let saved = save(&store, &host, &profile, id);
    backend.configure_faults(|f| {
        f.next_vault_delete_err = Some(StorageError::WriteOutcomeUnknown);
    });
    store
        .delete_saved_entry(&host, &profile, id, false)
        .unwrap();
    backend.configure_faults(|f| {
        f.next_vault_delete_err = Some(StorageError::Unavailable);
    });
    assert_eq!(store.reconcile_pending_cleanups(), Ok(0));
    let pending = backend.get_entry(id).unwrap().unwrap();
    assert!(pending.pending_intent.unwrap().outcome_unknown);
    assert_eq!(
        pending.pending_cleanup_refs,
        [saved.active_secret_ref.unwrap()]
    );
    assert_eq!(store.reconcile_pending_cleanups(), Ok(1));
    assert_eq!(backend.vault_entry_count(), 0);
    store
        .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>宿主重开后，即使暂时查不到引用，也必须保留原待办直至旧写终结且删除得到确认。</summary>
#[test]
fn late_vault_write_after_restart_keeps_intent_until_delete_is_confirmed() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let vault = Arc::new(DeferredVault {
        backend: Arc::clone(&backend),
        phase: Mutex::new(VaultPhase::AwaitingWrite),
    });
    let (host, profile, [id, _]) = runtime();
    let original = save(&manager(&backend), &host, &profile, id);
    let store = manager_with_vault(&backend, Arc::clone(&vault));
    assert_eq!(
        store.save_local_credential(
            &host,
            &profile,
            id,
            SecretInput::from_bytes(DEFERRED_SECRET).unwrap(),
        ),
        Err(StorageError::WriteOutcomeUnknown)
    );
    drop(store);
    host.stop(ShutdownDeadline::from_millis(500)).unwrap();

    let pending = backend.get_entry(id).unwrap().unwrap();
    let intent = pending.pending_intent.unwrap();
    let PendingStorageOpKind::SaveNewVersion { new_secret_ref, .. } = intent.kind else {
        panic!("应当保留原保存待办");
    };
    assert!(intent.outcome_unknown);
    assert_eq!(pending.active_secret_ref, original.active_secret_ref);
    assert_eq!(pending.storage_rev, original.storage_rev);

    let (fresh, _, _) = runtime();
    let restarted = manager_with_vault(&backend, Arc::clone(&vault));
    assert!(
        !restarted
            .recover_on_startup(&fresh)
            .unwrap()
            .clean_previous_exit
    );
    let expected = VaultRecordMetadata {
        profile_id: profile.clone(),
        setting_id: id,
        binding_id: pending.binding_id,
        destination: pending.destination.clone(),
        storage_rev: intent.expected_storage_rev,
    };
    assert_eq!(
        vault.get_secret_into(new_secret_ref, &expected, &mut SecretBuffer::empty()),
        Err(StorageError::NotFound)
    );
    assert_eq!(
        restarted.reconcile_pending_cleanups(),
        Err(StorageError::WriteOutcomeUnknown)
    );
    assert_eq!(backend.get_entry(id).unwrap().as_ref(), Some(&pending));
    assert_eq!(
        restarted.apply_saved_credential(&fresh, &profile, id, original.storage_rev, 0),
        Err(NexusError::Conflict)
    );
    assert_eq!(
        restarted.mark_clean_exit(&fresh, ShutdownDeadline::from_millis(500)),
        Err(NexusError::Conflict)
    );

    vault.finish_write();
    assert!(backend.vault_contains(new_secret_ref));
    assert_eq!(
        restarted.reconcile_pending_cleanups(),
        Err(StorageError::WriteOutcomeUnknown)
    );
    assert!(!backend.vault_contains(new_secret_ref));
    assert_eq!(
        restarted.reconcile_pending_cleanups(),
        Err(StorageError::WriteOutcomeUnknown)
    );
    assert_eq!(backend.get_entry(id).unwrap().as_ref(), Some(&pending));

    vault.confirm_delete();
    assert_eq!(restarted.reconcile_pending_cleanups(), Ok(1));
    assert_eq!(restarted.reconcile_pending_cleanups(), Ok(0));
    assert_eq!(backend.get_entry(id).unwrap(), Some(original.clone()));
    assert!(backend.vault_contains(original.active_secret_ref.unwrap()));
    assert_eq!(
        restarted.apply_saved_credential(&fresh, &profile, id, original.storage_rev, 0),
        Ok(1)
    );
    restarted
        .mark_clean_exit(&fresh, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>即时删除遇到其他条目的有效引用时保留清单，既不能越界清理，也不能让已删除项重新应用。</summary>
#[test]
fn inline_cleanup_checks_other_entries_before_deleting_any_version() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [id, other]) = runtime();
    let mut record = save(&store, &host, &profile, id);
    let sibling = save(&store, &host, &profile, other);
    let live = sibling.active_secret_ref.unwrap();
    record.pending_cleanup_refs.push(live);
    backend.put_entry(record).unwrap();
    assert_eq!(
        store.delete_saved_entry(&host, &profile, id, false),
        Ok(PersistenceStageOutcome::DurablyDeletedPendingCleanup {
            storage_rev: 2,
            pending_ref: live,
            cleanup_error: StorageError::CorruptedOrUnknownSchema,
        })
    );
    assert_eq!(backend.vault_entry_count(), 2);
    assert_eq!(
        store.apply_saved_credential(&host, &profile, id, 1, 0),
        Err(NexusError::Forbidden)
    );
    assert_eq!(
        store.apply_saved_credential(&host, &profile, other, 1, 0),
        Ok(1)
    );
    host.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>同级设置仍声明待删引用时，只确认删除标记。修复冲突后应只回收该引用一次。</summary>
fn assert_inline_claim_retained(conflict: impl FnOnce(&mut PersistedMetadataRecord, SecretRefId)) {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [setting, other]) = runtime();
    let reference = save(&store, &host, &profile, setting)
        .active_secret_ref
        .unwrap();
    let sibling = save(&store, &host, &profile, other);
    let mut invalid = sibling.clone();
    conflict(&mut invalid, reference);
    backend.put_entry(invalid).unwrap();
    assert_eq!(
        store.delete_saved_entry(&host, &profile, setting, false),
        Ok(PersistenceStageOutcome::DurablyDeletedPendingCleanup {
            storage_rev: 2,
            pending_ref: reference,
            cleanup_error: StorageError::CorruptedOrUnknownSchema,
        })
    );
    assert_eq!(
        store.reconcile_pending_cleanups(),
        Err(StorageError::CorruptedOrUnknownSchema)
    );
    assert!(backend.vault_contains(reference));
    backend.put_entry(sibling.clone()).unwrap();
    assert_eq!(store.reconcile_pending_cleanups(), Ok(1));
    assert_eq!(store.reconcile_pending_cleanups(), Ok(0));
    assert!(!backend.vault_contains(reference));
    assert!(backend.vault_contains(sibling.active_secret_ref.unwrap()));
    store
        .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>批准引用和现用指针不同，不能只看现用指针就判定可删。</summary>
#[test]
fn claim_inline_respects_sibling_approval_reference() {
    assert_inline_claim_retained(|record, reference| {
        record.state = PersistedEntryState::SavedAndApplied;
        record.auto_recovery = Some(keynexus_types::AutoRecoveryApproval {
            approval_id: keynexus_types::AutoRecoveryApprovalId::from_bytes([62; 16]),
            setting_id: record.setting_id,
            slot_id: record.slot_id,
            binding_id: record.binding_id,
            secret_ref_id: reference,
            storage_rev: record.storage_rev,
        });
    });
}

/// <summary>另一个中断保存的旧引用尚未核实，不能由本次删除裁定其归属。</summary>
#[test]
fn claim_inline_respects_sibling_replacement_reference() {
    assert_inline_claim_retained(|record, reference| {
        record.pending_intent = Some(next_intent(
            record,
            PendingStorageOpKind::SaveNewVersion {
                new_secret_ref: SecretRefId::from_bytes([63; 16]),
                replacing_ref: Some(reference),
            },
        ));
    });
}

/// <summary>同级删除待办引用未出现在其清单中时，仍须保留有争议的版本。</summary>
#[test]
fn claim_inline_respects_sibling_deletion_reference() {
    assert_inline_claim_retained(|record, reference| {
        record.pending_intent = Some(next_intent(
            record,
            PendingStorageOpKind::Delete {
                ref_to_cleanup: Some(reference),
            },
        ));
    });
}

/// <summary>批量清理不能回收尚被本条目旧批准引用的退役版本。</summary>
#[test]
fn claim_batch_preserves_version_in_stale_approval() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [setting, _]) = runtime();
    save(&store, &host, &profile, setting);
    store
        .apply_saved_credential(&host, &profile, setting, 1, 0)
        .unwrap();
    let approval = store
        .approve_auto_recovery(&host, &profile, setting, 1)
        .unwrap();
    backend
        .configure_faults(|faults| faults.next_vault_delete_err = Some(StorageError::Unavailable));
    let replacement = save(&store, &host, &profile, setting);
    let mut stale = replacement.clone();
    stale.auto_recovery = Some(approval);
    backend.put_entry(stale).unwrap();
    assert_eq!(
        store.reconcile_pending_cleanups(),
        Err(StorageError::CorruptedOrUnknownSchema)
    );
    assert!(backend.vault_contains(approval.secret_ref_id));
    backend.put_entry(replacement.clone()).unwrap();
    assert_eq!(store.reconcile_pending_cleanups(), Ok(1));
    assert!(backend.vault_contains(replacement.active_secret_ref.unwrap()));
    store
        .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>同一设置出现多个版本时，批量清理不能先处理排在前面的合法待办。</summary>
#[test]
fn claim_batch_rejects_duplicate_setting_before_first_delete() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [setting, other]) = runtime();
    let old = save(&store, &host, &profile, setting)
        .active_secret_ref
        .unwrap();
    backend
        .configure_faults(|faults| faults.next_vault_delete_err = Some(StorageError::Unavailable));
    save(&store, &host, &profile, setting);
    let mut duplicate = save(&store, &host, &profile, other);
    duplicate.storage_rev += 1;
    *store.metadata().extra_snapshot_entry.lock().unwrap() = Some(duplicate);
    assert_eq!(
        store.reconcile_pending_cleanups(),
        Err(StorageError::CorruptedOrUnknownSchema)
    );
    assert!(backend.vault_contains(old));
    assert_eq!(store.reconcile_pending_cleanups(), Ok(1));
    assert!(!backend.vault_contains(old));
    store
        .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>拍摄清单快照期间占用唯一清理额度，并与启动、完整退场互斥。重入不等待自身。</summary>
#[test]
fn cleanup_reservation_covers_listing_and_prevents_reentrant_exit() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = Arc::new(manager(&backend));
    let (host, profile, [id, _]) = runtime();
    let host = Arc::new(host);
    save(&store, &host, &profile, id);
    let nested = Arc::downgrade(&store);
    let running = Arc::clone(&host);
    *store.metadata().after_list.lock().unwrap() = Some(Box::new(move || {
        let nested = nested.upgrade().unwrap();
        assert_eq!(
            nested.reconcile_pending_cleanups(),
            Err(StorageError::LockConflict)
        );
        let (fresh, _, _) = runtime();
        assert_eq!(
            nested.recover_on_startup(&fresh),
            Err(StorageError::LockConflict)
        );
        fresh.stop(ShutdownDeadline::from_millis(500)).unwrap();
        assert_eq!(
            nested.mark_clean_exit(&running, ShutdownDeadline::from_millis(1)),
            Err(NexusError::Busy)
        );
        // 新版本可正常保存，当前没有清理额度时保留旧引用供下次重试。
        let replacement = save(&nested, &running, &profile, id);
        assert_eq!(replacement.pending_cleanup_refs.len(), 1);
    }));
    assert_eq!(store.reconcile_pending_cleanups(), Ok(0));
    assert_eq!(backend.vault_entry_count(), 2);
    assert_eq!(store.reconcile_pending_cleanups(), Ok(1));
    assert_eq!(backend.vault_entry_count(), 1);
    store
        .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>读取运行标记时重入保存另一个条目应立即背压，不得自锁或留下半笔写入。</summary>
#[test]
fn reentrant_save_during_run_marker_read_returns_lock_conflict() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = Arc::new(manager(&backend));
    let (host, profile, [first, second]) = runtime();
    let host = Arc::new(host);
    let nested = Arc::downgrade(&store);
    let running = Arc::clone(&host);
    let nested_profile = profile.clone();
    *store.metadata().after_marker_read.lock().unwrap() = Some(Box::new(move || {
        let nested = nested.upgrade().unwrap();
        assert_eq!(
            nested.save_local_credential(
                &running,
                &nested_profile,
                second,
                SecretInput::from_bytes(b"synthetic-reentrant-version").unwrap(),
            ),
            Err(StorageError::LockConflict)
        );
        assert_eq!(nested.vault().vault_entry_count(), 0);
        assert!(nested.metadata().backend.list_entries().unwrap().is_empty());
        assert_eq!(nested.metadata().backend.read_exit_marker().unwrap(), None);
        assert_eq!(running.active_registrations(), 1);
    }));

    let original = save(&store, &host, &profile, first);
    assert_eq!(original.storage_rev, 1);
    assert_eq!(backend.vault_entry_count(), 1);
    let marker = backend.read_exit_marker().unwrap().unwrap();
    assert_eq!(marker.last_host_run_id, host.host_run_id());
    assert_eq!(marker.state, keynexus_types::RunExitMarkerState::Running);
    let retried = save(&store, &host, &profile, second);
    assert_eq!(retried.storage_rev, 1);
    assert_ne!(retried.active_secret_ref, original.active_secret_ref);
    assert_eq!(backend.get_entry(first).unwrap(), Some(original));
    assert_eq!(backend.get_entry(second).unwrap(), Some(retried));
    assert_eq!(backend.read_exit_marker().unwrap(), Some(marker));
    assert_eq!(backend.vault_entry_count(), 2);
    assert_eq!(host.active_registrations(), 0);
    store
        .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>首次读取元数据版本时，同条目不能重入，启动与完整退场也不能越过存储范围预留。</summary>
#[test]
fn schema_read_holds_setting_and_scope_reservations() {
    type Operation = fn(&Manager, &LocalNexusRuntime, &ProfileId, SettingId);
    let operations: [(&str, bool, Operation); 4] = [
        ("保存", false, |store, host, profile, setting| {
            assert_eq!(save(store, host, profile, setting).storage_rev, 2);
        }),
        ("保存并应用", false, |store, host, profile, setting| {
            let outcome = store
                .save_and_apply_local_credential(
                    host,
                    profile,
                    setting,
                    0,
                    SecretInput::from_bytes(DEFERRED_SECRET).unwrap(),
                )
                .unwrap();
            assert!(matches!(
                outcome,
                PersistenceStageOutcome::SavedAndApplied { storage_rev: 2, .. }
            ));
        }),
        ("应用", false, |store, host, profile, setting| {
            assert_eq!(
                store.apply_saved_credential(host, profile, setting, 1, 0),
                Ok(1)
            );
        }),
        ("批准恢复", true, |store, host, profile, setting| {
            let approval = store
                .approve_auto_recovery(host, profile, setting, 1)
                .unwrap();
            assert_eq!(approval.storage_rev, 1);
        }),
    ];
    for (label, requires_applied, operation) in operations {
        let backend = Arc::new(InMemoryPersistenceBackend::new());
        let store = Arc::new(manager(&backend));
        let (host, profile, [setting, _]) = runtime();
        let host = Arc::new(host);
        save(&store, &host, &profile, setting);
        if requires_applied {
            assert_eq!(
                store.apply_saved_credential(&host, &profile, setting, 1, 0),
                Ok(1)
            );
        }
        let original = backend.get_entry(setting).unwrap();
        let marker = backend.read_exit_marker().unwrap();
        let nested = Arc::downgrade(&store);
        let running = Arc::clone(&host);
        let nested_profile = profile.clone();
        *store.metadata().after_schema_read.lock().unwrap() = Some(Box::new(move || {
            let nested = nested.upgrade().unwrap();
            assert_eq!(
                nested.mark_clean_exit(&running, ShutdownDeadline::from_millis(1)),
                Err(NexusError::Busy),
                "{label}未保护存储范围"
            );
            let (fresh, _, _) = runtime();
            assert_eq!(
                nested.recover_on_startup(&fresh),
                Err(StorageError::LockConflict)
            );
            fresh.stop(ShutdownDeadline::from_millis(500)).unwrap();
            assert_eq!(
                nested.save_local_credential(
                    &running,
                    &nested_profile,
                    setting,
                    SecretInput::from_bytes(DEFERRED_SECRET).unwrap(),
                ),
                Err(StorageError::LockConflict),
                "{label}未保护条目"
            );
            assert_eq!(running.active_registrations(), 1);
            assert_eq!(
                nested.metadata().backend.read_exit_marker().unwrap(),
                marker
            );
            assert_eq!(
                nested.metadata().backend.get_entry(setting).unwrap(),
                original
            );
            assert_eq!(nested.vault().vault_entry_count(), 1);
        }));

        operation(&store, &host, &profile, setting);
        assert_eq!(host.active_registrations(), 0);
        store
            .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
            .unwrap();
    }
}

/// <summary>拒绝未知元数据版本后归还预留；校正后可按原条目重新保存。</summary>
#[test]
fn invalid_schema_releases_setting_and_scope_reservations() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [setting, _]) = runtime();
    backend.configure_faults(|faults| faults.schema_version_override = Some(u32::MAX));
    assert_eq!(
        store.save_local_credential(
            &host,
            &profile,
            setting,
            SecretInput::from_bytes(DEFERRED_SECRET).unwrap(),
        ),
        Err(StorageError::CorruptedOrUnknownSchema)
    );
    assert_eq!(host.active_registrations(), 0);
    assert_eq!(backend.get_entry(setting).unwrap(), None);
    assert_eq!(backend.read_exit_marker().unwrap(), None);
    assert_eq!(backend.vault_entry_count(), 0);
    backend.configure_faults(|faults| faults.schema_version_override = None);
    assert_eq!(save(&store, &host, &profile, setting).storage_rev, 1);
    store
        .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>直接撤销、清空和急停均不写未知格式，后两者仍立即阻断运行值。</summary>
#[test]
fn revoke_recovery_preserves_unknown_schema_and_allows_retry() {
    type Revoke =
        fn(&Manager, &LocalNexusRuntime, &ProfileId, SettingId) -> Result<(), StorageError>;
    let operations: [(bool, Revoke); 3] = [
        (false, |store, _, _, setting| {
            store.revoke_auto_recovery(setting)
        }),
        (true, |store, host, profile, setting| {
            store
                .clear_local_and_invalidate_recovery(host, profile, setting, 1)
                .unwrap()
                .1
        }),
        (true, |store, host, profile, setting| {
            store
                .block_and_disarm_and_invalidate_recovery(host, profile, setting)
                .unwrap()
                .1
        }),
    ];
    for (blocks_runtime, revoke) in operations {
        let backend = Arc::new(InMemoryPersistenceBackend::new());
        let store = manager(&backend);
        let (host, profile, [setting, _]) = runtime();
        let saved = save(&store, &host, &profile, setting);
        assert_eq!(
            store.apply_saved_credential(&host, &profile, setting, 1, 0),
            Ok(1)
        );
        let approval = store
            .approve_auto_recovery(&host, &profile, setting, 1)
            .unwrap();
        let original = backend.get_entry(setting).unwrap().unwrap();
        let admin = host.local_admin(saved.slot_id).unwrap();
        let before = admin.snapshot().unwrap();
        backend.configure_faults(|faults| faults.schema_version_override = Some(u32::MAX));
        assert_eq!(
            revoke(&store, &host, &profile, setting),
            Err(StorageError::CorruptedOrUnknownSchema)
        );
        assert_eq!(backend.get_entry(setting).unwrap(), Some(original));
        assert!(backend.vault_contains(approval.secret_ref_id));
        if blocks_runtime {
            assert_eq!(
                admin.snapshot().unwrap().state,
                keynexus_types::SlotStateKind::Blocked
            );
        } else {
            assert_eq!(admin.snapshot().unwrap(), before);
        }
        backend.configure_faults(|faults| faults.schema_version_override = None);
        let marker = backend.read_exit_marker().unwrap();
        assert_eq!(
            store.mark_clean_exit(&host, ShutdownDeadline::from_millis(500)),
            Err(NexusError::Conflict)
        );
        assert_eq!(backend.read_exit_marker().unwrap(), marker);
        assert_eq!(
            store.approve_auto_recovery(&host, &profile, setting, 1),
            Err(NexusError::Conflict)
        );
        store.revoke_auto_recovery(setting).unwrap();
        let revoked = backend.get_entry(setting).unwrap().unwrap();
        assert_eq!(revoked.storage_rev, 2);
        assert!(revoked.auto_recovery.is_none());
        assert!(revoked.pending_intent.is_none());
        assert_eq!(revoked.active_secret_ref, saved.active_secret_ref);
        assert_eq!(backend.vault_entry_count(), 1);
        store
            .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
            .unwrap();
        let (next_host, _, _) = runtime();
        let recovery = store.recover_on_startup(&next_host).unwrap();
        assert!(recovery.clean_previous_exit);
        assert!(matches!(
            recovery.entries.as_slice(),
            [EntryRecoveryOutcome::WaitingExplicitUserApply { .. }]
        ));
        assert_eq!(
            next_host
                .local_admin(saved.slot_id)
                .unwrap()
                .snapshot()
                .unwrap()
                .state,
            keynexus_types::SlotStateKind::Blocked
        );
        next_host.stop(ShutdownDeadline::from_millis(500)).unwrap();
    }
}

/// <summary>条目没有恢复批准时，版本检查失败不应凭空登记未确认撤销。</summary>
#[test]
fn rejected_revocation_without_approval_does_not_block_clean_exit() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [setting, _]) = runtime();
    let saved = save(&store, &host, &profile, setting);
    backend.configure_faults(|faults| faults.schema_version_override = Some(u32::MAX));
    assert_eq!(
        store.revoke_auto_recovery(setting),
        Err(StorageError::CorruptedOrUnknownSchema)
    );
    backend.configure_faults(|faults| faults.schema_version_override = None);
    store
        .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
        .unwrap();
    assert_eq!(backend.get_entry(setting).unwrap(), Some(saved));
}

/// <summary>未重试撤销就停止时，重建协调器按非正常退场处理，不恢复原批准。</summary>
#[test]
fn rejected_revocation_without_retry_cannot_restore_the_previous_approval() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [setting, _]) = runtime();
    let saved = save(&store, &host, &profile, setting);
    store
        .apply_saved_credential(&host, &profile, setting, 1, 0)
        .unwrap();
    let approval = store
        .approve_auto_recovery(&host, &profile, setting, 1)
        .unwrap();
    backend.configure_faults(|faults| faults.schema_version_override = Some(u32::MAX));
    assert_eq!(
        store.revoke_auto_recovery(setting),
        Err(StorageError::CorruptedOrUnknownSchema)
    );
    backend.configure_faults(|faults| faults.schema_version_override = None);
    assert_eq!(
        store.mark_clean_exit(&host, ShutdownDeadline::from_millis(500)),
        Err(NexusError::Conflict)
    );
    host.stop(ShutdownDeadline::from_millis(500)).unwrap();
    drop(store);

    let (fresh, _, _) = runtime();
    let restarted = manager(&backend);
    let report = restarted.recover_on_startup(&fresh).unwrap();
    assert!(matches!(
        report.entries.as_slice(),
        [EntryRecoveryOutcome::WaitingExplicitUserApply {
            reason: RecoveryHoldReason::UncleanPreviousExit,
            ..
        }]
    ));
    assert!(!report.clean_previous_exit);
    assert_eq!(
        fresh
            .local_admin(saved.slot_id)
            .unwrap()
            .snapshot()
            .unwrap()
            .state,
        keynexus_types::SlotStateKind::Blocked
    );
    let record = backend.get_entry(setting).unwrap().unwrap();
    assert!(record.auto_recovery.is_none());
    assert_eq!(record.active_secret_ref, saved.active_secret_ref);
    assert!(backend.vault_contains(approval.secret_ref_id));
    restarted
        .mark_clean_exit(&fresh, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>批准回执丢失时保留撤销未确认状态，重试撤销后才允许完整退场。</summary>
#[test]
fn unknown_approval_write_requires_revocation_before_clean_exit() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [setting, _]) = runtime();
    let saved = save(&store, &host, &profile, setting);
    store
        .apply_saved_credential(&host, &profile, setting, 1, 0)
        .unwrap();
    store.metadata().interrupt_write(1, true);
    assert_eq!(
        store.approve_auto_recovery(&host, &profile, setting, 1),
        Err(NexusError::Unavailable)
    );
    let committed = backend.get_entry(setting).unwrap().unwrap();
    let approval = committed.auto_recovery.unwrap();
    assert!(backend.vault_contains(approval.secret_ref_id));
    assert_eq!(
        store.approve_auto_recovery(&host, &profile, setting, 1),
        Err(NexusError::Conflict)
    );
    assert_eq!(
        store.mark_clean_exit(&host, ShutdownDeadline::from_millis(500)),
        Err(NexusError::Conflict)
    );
    store.revoke_auto_recovery(setting).unwrap();
    let revoked = backend.get_entry(setting).unwrap().unwrap();
    assert_eq!(revoked.storage_rev, 2);
    assert!(revoked.auto_recovery.is_none());
    assert!(revoked.pending_intent.is_none());
    assert_eq!(revoked.active_secret_ref, saved.active_secret_ref);
    // 重新批准必须能取得新屏障，避免只验证元数据清空而漏掉槽位仍被旧批准占用。
    let renewed = store
        .approve_auto_recovery(&host, &profile, setting, revoked.storage_rev)
        .unwrap();
    assert_ne!(renewed.approval_id, approval.approval_id);
    assert_eq!(renewed.secret_ref_id, approval.secret_ref_id);
    store.revoke_auto_recovery(setting).unwrap();
    store
        .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>后端未提交批准时，区分已知失败与结果未知，核实无批准后可按原版本重试。</summary>
#[test]
fn uncommitted_approval_write_only_needs_revocation_for_unknown_outcome() {
    for fault in [StorageError::Unavailable, StorageError::WriteOutcomeUnknown] {
        let backend = Arc::new(InMemoryPersistenceBackend::new());
        let store = manager(&backend);
        let (host, profile, [setting, _]) = runtime();
        save(&store, &host, &profile, setting);
        store
            .apply_saved_credential(&host, &profile, setting, 1, 0)
            .unwrap();
        let applied = backend.get_entry(setting).unwrap().unwrap();
        backend.configure_faults(|faults| faults.next_metadata_put_err = Some(fault));
        assert_eq!(
            store.approve_auto_recovery(&host, &profile, setting, 1),
            Err(NexusError::Unavailable)
        );
        if fault == StorageError::WriteOutcomeUnknown {
            // 即使读到的记录不含批准，仍须由撤销流程核实并释放本次屏障。
            assert_eq!(
                store.approve_auto_recovery(&host, &profile, setting, 1),
                Err(NexusError::Conflict)
            );
            assert_eq!(
                store.mark_clean_exit(&host, ShutdownDeadline::from_millis(500)),
                Err(NexusError::Conflict)
            );
            store.revoke_auto_recovery(setting).unwrap();
        }
        assert_eq!(backend.get_entry(setting).unwrap(), Some(applied));
        let approval = store
            .approve_auto_recovery(&host, &profile, setting, 1)
            .unwrap();
        assert_eq!(approval.storage_rev, 1);
        store.revoke_auto_recovery(setting).unwrap();
        store
            .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
            .unwrap();
    }
}

/// <summary>撤销待办或终态已提交但回执丢失时，须核实后才释放旧批准的屏障。</summary>
#[test]
fn lost_revocation_ack_requires_explicit_retry_before_reapproval() {
    for write in [1, 2] {
        let backend = Arc::new(InMemoryPersistenceBackend::new());
        let store = manager(&backend);
        let (host, profile, [setting, _]) = runtime();
        let saved = save(&store, &host, &profile, setting);
        store
            .apply_saved_credential(&host, &profile, setting, 1, 0)
            .unwrap();
        let approval = store
            .approve_auto_recovery(&host, &profile, setting, 1)
            .unwrap();
        store.metadata().interrupt_write(write, true);

        assert_eq!(
            store.revoke_auto_recovery(setting),
            Err(StorageError::WriteOutcomeUnknown)
        );
        let record = backend.get_entry(setting).unwrap().unwrap();
        if write == 1 {
            assert_eq!(record.auto_recovery, Some(approval));
            let intent = record.pending_intent.unwrap();
            assert_eq!(intent.kind, PendingStorageOpKind::RevokeAutoRecovery);
            assert_eq!(intent.expected_storage_rev, 2);
        } else {
            assert!(record.auto_recovery.is_none());
            assert!(record.pending_intent.is_none());
            assert_eq!(record.storage_rev, 2);
        }
        let marker = backend.read_exit_marker().unwrap();
        assert_eq!(
            store.approve_auto_recovery(&host, &profile, setting, record.storage_rev),
            Err(NexusError::Conflict)
        );
        assert_eq!(
            store.allow_external_checked(&host, saved.slot_id, 1),
            Err(NexusError::Forbidden)
        );
        assert_eq!(
            store.mark_clean_exit(&host, ShutdownDeadline::from_millis(500)),
            Err(NexusError::Conflict)
        );
        assert_eq!(backend.read_exit_marker().unwrap(), marker);

        store.revoke_auto_recovery(setting).unwrap();
        let renewed = store
            .approve_auto_recovery(&host, &profile, setting, 2)
            .unwrap();
        assert_ne!(renewed.approval_id, approval.approval_id);
        assert_eq!(renewed.secret_ref_id, approval.secret_ref_id);
        assert!(backend.vault_contains(renewed.secret_ref_id));
        store
            .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
            .unwrap();
    }
}

/// <summary>批准写入已提交但回执丢失后崩溃，重启必须撤销旧批准并等待显式应用。</summary>
#[test]
fn unknown_approval_write_never_restores_the_old_approval_after_crash() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [setting, _]) = runtime();
    let saved = save(&store, &host, &profile, setting);
    store
        .apply_saved_credential(&host, &profile, setting, 1, 0)
        .unwrap();
    store.metadata().interrupt_write(1, true);
    assert_eq!(
        store.approve_auto_recovery(&host, &profile, setting, 1),
        Err(NexusError::Unavailable)
    );
    let committed = backend.get_entry(setting).unwrap().unwrap();
    let approval = committed.auto_recovery.unwrap();
    backend.simulate_crash(host.host_run_id());
    host.stop(ShutdownDeadline::from_millis(500)).unwrap();
    drop(store);

    let restarted = manager(&backend);
    let (fresh, _, _) = runtime();
    let report = restarted.recover_on_startup(&fresh).unwrap();
    assert!(report.revoked_stale_approvals);
    assert!(!report.clean_previous_exit);
    assert!(matches!(
        report.entries.as_slice(),
        [EntryRecoveryOutcome::WaitingExplicitUserApply {
            reason: RecoveryHoldReason::UncleanPreviousExit,
            ..
        }]
    ));
    let record = backend.get_entry(setting).unwrap().unwrap();
    assert_eq!(record.storage_rev, 2);
    assert!(record.auto_recovery.is_none());
    assert_eq!(record.active_secret_ref, saved.active_secret_ref);
    assert!(backend.vault_contains(approval.secret_ref_id));
    restarted
        .mark_clean_exit(&fresh, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>保留一次完整退场的非秘密记录。原批准和引用均有效，不用损坏数据替代备份恢复。</summary>
fn approved_backup(
    backend: &Arc<InMemoryPersistenceBackend>,
) -> (PersistedMetadataRecord, CleanExitMarker) {
    let store = manager(backend);
    let (host, profile, [setting, _]) = runtime();
    let saved = save(&store, &host, &profile, setting);
    store
        .apply_saved_credential(&host, &profile, setting, saved.storage_rev, 0)
        .unwrap();
    let approval = store
        .approve_auto_recovery(&host, &profile, setting, saved.storage_rev)
        .unwrap();
    store
        .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
        .unwrap();
    let record = backend.get_entry(setting).unwrap().unwrap();
    let marker = backend.read_exit_marker().unwrap().unwrap();
    assert_eq!(record.auto_recovery, Some(approval));
    assert_eq!(marker.state, keynexus_types::RunExitMarkerState::CleanExit);
    assert!(!marker.restored_from_backup);
    (record, marker)
}

/// <summary>已知备份恢复时撤销已提交但回执丢失，后续异常及正常重启均不能复活原批准。</summary>
#[test]
fn known_backup_revocation_survives_lost_startup_ack_and_clean_restart() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let (mut expected, _) = approved_backup(&backend);
    let setting = expected.setting_id;
    let deadline = ShutdownDeadline::from_millis(500);
    backend.simulate_backup_restore();
    backend.configure_faults(|faults| faults.next_vault_get_err = Some(StorageError::Unavailable));
    let (first, _, _) = runtime();
    let restored = manager(&backend);
    *restored.metadata().lose_startup_ack.lock().unwrap() = true;
    let report = restored.recover_on_startup(&first).unwrap();
    assert!(!report.clean_previous_exit);
    assert!(!report.revoked_stale_approvals);
    expected.storage_rev += 1;
    expected.auto_recovery = None;
    assert_eq!(
        report.entries,
        [EntryRecoveryOutcome::WaitingExplicitUserApply {
            setting_id: setting,
            storage_rev: expected.storage_rev,
            reason: RecoveryHoldReason::StartupMarkerWriteFailed,
        }]
    );
    let blocked = first
        .local_admin(expected.slot_id)
        .unwrap()
        .snapshot()
        .unwrap();
    assert_eq!(blocked.state, keynexus_types::SlotStateKind::Blocked);
    assert_eq!(blocked.rev, 0);
    assert_eq!(
        backend.get_entry(setting).unwrap().as_ref(),
        Some(&expected)
    );
    let running = backend.read_exit_marker().unwrap().unwrap();
    assert_eq!(running.state, keynexus_types::RunExitMarkerState::Running);
    assert_eq!(running.last_host_run_id, first.host_run_id());
    assert!(!running.restored_from_backup);
    assert_eq!(
        restored.mark_clean_exit(&first, deadline),
        Err(NexusError::Conflict)
    );
    assert_eq!(backend.read_exit_marker().unwrap(), Some(running));
    first.stop(deadline).unwrap();

    for (clean, reason) in [
        (false, RecoveryHoldReason::UncleanPreviousExit),
        (true, RecoveryHoldReason::ManualApplyDefault),
    ] {
        let (host, profile, _) = runtime();
        let store = manager(&backend);
        let report = store.recover_on_startup(&host).unwrap();
        assert_eq!(report.clean_previous_exit, clean);
        assert_eq!(
            report.entries,
            [EntryRecoveryOutcome::WaitingExplicitUserApply {
                setting_id: setting,
                storage_rev: expected.storage_rev,
                reason,
            }]
        );
        assert_eq!(
            backend.get_entry(setting).unwrap().as_ref(),
            Some(&expected)
        );
        let admin = host.local_admin(expected.slot_id).unwrap();
        let before = admin.snapshot().unwrap();
        assert_eq!(before.state, keynexus_types::SlotStateKind::Blocked);
        assert_eq!(before.rev, 0);
        if clean {
            // 只有本次显式应用才应消耗预留故障，证明三次启动都没有尝试读取。
            let apply =
                || store.apply_saved_credential(&host, &profile, setting, expected.storage_rev, 0);
            assert_eq!(apply(), Err(NexusError::Unavailable));
            assert_eq!(admin.snapshot().unwrap(), before);
            assert_eq!(apply(), Ok(1));
            let applied = backend.get_entry(setting).unwrap().unwrap();
            assert!(applied.auto_recovery.is_none());
            assert_eq!(applied.active_secret_ref, expected.active_secret_ref);
        }
        store.mark_clean_exit(&host, deadline).unwrap();
    }
}

/// <summary>仅恢复旧元数据后，即使同一设置另有较新版本，也不得自动替用或回收它。</summary>
#[test]
fn known_backup_missing_original_reference_preserves_newer_version() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let (old, marker) = approved_backup(&backend);
    let setting = old.setting_id;
    let deadline = ShutdownDeadline::from_millis(500);
    let (current, profile, _) = runtime();
    let store = manager(&backend);
    let report = store.recover_on_startup(&current).unwrap();
    assert_eq!(
        report.entries,
        [EntryRecoveryOutcome::AutoRecovered {
            setting_id: setting,
            slot_rev: 1,
            storage_rev: old.storage_rev,
        }]
    );
    let replacement = save(&store, &current, &profile, setting);
    store.mark_clean_exit(&current, deadline).unwrap();
    let latest = replacement.active_secret_ref.unwrap();
    assert_ne!(Some(latest), old.active_secret_ref);
    assert!(!backend.vault_contains(old.active_secret_ref.unwrap()));
    assert!(backend.vault_contains(latest));

    // 重放原记录和原完整退场标记，保留更新后的假密钥库。恢复信号来自后端，不靠版本猜测。
    let metadata = Arc::new(InMemoryPersistenceBackend::new());
    metadata.put_entry(old.clone()).unwrap();
    metadata.write_exit_marker(marker).unwrap();
    metadata.simulate_backup_restore();
    let restored = manager_with_vault(&metadata, Arc::clone(&backend));
    let (fresh, _, _) = runtime();
    let report = restored.recover_on_startup(&fresh).unwrap();
    assert!(!report.clean_previous_exit);
    assert!(report.revoked_stale_approvals);
    assert_eq!(
        report.entries,
        [EntryRecoveryOutcome::WaitingExplicitUserApply {
            setting_id: setting,
            storage_rev: old.storage_rev + 1,
            reason: RecoveryHoldReason::RestoredFromBackup,
        }]
    );
    let retired = metadata.get_entry(setting).unwrap().unwrap();
    assert!(retired.auto_recovery.is_none());
    // 元数据版本恰好相同，仍须按原不可变版本和精确引用读取。
    assert_eq!(retired.storage_rev, replacement.storage_rev);
    assert_eq!(retired.active_secret_ref, old.active_secret_ref);
    assert_eq!(
        retired.active_secret_storage_rev,
        old.active_secret_storage_rev
    );
    assert_ne!(
        retired.active_secret_storage_rev,
        replacement.active_secret_storage_rev
    );
    assert_eq!(
        restored.apply_saved_credential(&fresh, &profile, setting, retired.storage_rev, 0),
        Err(NexusError::NotFound)
    );
    let snapshot = fresh.local_admin(old.slot_id).unwrap().snapshot().unwrap();
    assert_eq!(snapshot.state, keynexus_types::SlotStateKind::Blocked);
    assert_eq!(snapshot.rev, 0);
    assert_eq!(restored.reconcile_pending_cleanups(), Ok(0));
    restored.mark_clean_exit(&fresh, deadline).unwrap();
    assert_eq!(metadata.get_entry(setting).unwrap(), Some(retired));
    assert_eq!(backend.get_entry(setting).unwrap(), Some(replacement));
    assert_eq!(backend.vault_entry_count(), 1);
    assert!(backend.vault_contains(latest));
}

/// <summary>启动事务已经写入本代标记但回执丢失，不得恢复或记录本代完整退场。</summary>
#[test]
fn lost_startup_ack_cannot_be_replaced_by_reading_the_new_marker() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [setting, _]) = runtime();
    let saved = save(&store, &host, &profile, setting);
    store
        .apply_saved_credential(&host, &profile, setting, 1, 0)
        .unwrap();
    let approval = store
        .approve_auto_recovery(&host, &profile, setting, 1)
        .unwrap();
    store
        .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
        .unwrap();

    let restarted = manager(&backend);
    let (fresh, _, _) = runtime();
    *restarted.metadata().lose_startup_ack.lock().unwrap() = true;
    let report = restarted.recover_on_startup(&fresh).unwrap();
    assert!(!report.clean_previous_exit);
    assert_eq!(
        report.entries,
        [EntryRecoveryOutcome::WaitingExplicitUserApply {
            setting_id: setting,
            storage_rev: 1,
            reason: RecoveryHoldReason::StartupMarkerWriteFailed,
        }]
    );
    let marker = backend.read_exit_marker().unwrap().unwrap();
    assert_eq!(marker.last_host_run_id, fresh.host_run_id());
    assert_eq!(marker.state, keynexus_types::RunExitMarkerState::Running);
    assert_eq!(
        backend.get_entry(setting).unwrap().unwrap().auto_recovery,
        Some(approval)
    );
    let snapshot = fresh
        .local_admin(saved.slot_id)
        .unwrap()
        .snapshot()
        .unwrap();
    assert_eq!(snapshot.state, keynexus_types::SlotStateKind::Blocked);
    assert_eq!(snapshot.rev, 0);
    assert_eq!(
        restarted.recover_on_startup(&fresh),
        Err(StorageError::LockConflict)
    );
    assert_eq!(
        restarted.mark_clean_exit(&fresh, ShutdownDeadline::from_millis(500)),
        Err(NexusError::Conflict)
    );
    assert_eq!(backend.read_exit_marker().unwrap(), Some(marker));
    fresh.stop(ShutdownDeadline::from_millis(500)).unwrap();

    let (next, _, _) = runtime();
    let next_store = manager(&backend);
    let report = next_store.recover_on_startup(&next).unwrap();
    assert!(!report.clean_previous_exit);
    assert!(report.revoked_stale_approvals);
    assert_eq!(
        report.entries,
        [EntryRecoveryOutcome::WaitingExplicitUserApply {
            setting_id: setting,
            storage_rev: 2,
            reason: RecoveryHoldReason::UncleanPreviousExit,
        }]
    );
    assert!(backend.vault_contains(approval.secret_ref_id));
    next_store
        .mark_clean_exit(&next, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>退场错误不报告成功。重启按持久化标记判断，不按上一进程收到的回执判断。</summary>
#[test]
fn restart_distinguishes_uncommitted_exit_from_committed_exit_without_ack() {
    for after_commit in [false, true] {
        let backend = Arc::new(InMemoryPersistenceBackend::new());
        let store = manager(&backend);
        let (host, profile, [setting, _]) = runtime();
        let saved = save(&store, &host, &profile, setting);
        store
            .apply_saved_credential(&host, &profile, setting, 1, 0)
            .unwrap();
        let approval = store
            .approve_auto_recovery(&host, &profile, setting, 1)
            .unwrap();
        if after_commit {
            *store.metadata().lose_exit_ack.lock().unwrap() = true;
        } else {
            backend.configure_faults(|faults| {
                faults.next_exit_marker_write_err = Some(StorageError::Unavailable);
            });
        }
        assert_eq!(
            store.mark_clean_exit(&host, ShutdownDeadline::from_millis(500)),
            Err(NexusError::Unavailable)
        );
        assert_eq!(
            store.apply_saved_credential(&host, &profile, setting, 1, 1),
            Err(NexusError::RuntimeStopping)
        );
        let marker = backend.read_exit_marker().unwrap().unwrap();
        assert_eq!(marker.last_host_run_id, host.host_run_id());
        let expected = if after_commit {
            assert_eq!(marker.state, keynexus_types::RunExitMarkerState::CleanExit);
            EntryRecoveryOutcome::AutoRecovered {
                setting_id: setting,
                slot_rev: 1,
                storage_rev: 1,
            }
        } else {
            assert_eq!(marker.state, keynexus_types::RunExitMarkerState::Running);
            EntryRecoveryOutcome::WaitingExplicitUserApply {
                setting_id: setting,
                storage_rev: 2,
                reason: RecoveryHoldReason::UncleanPreviousExit,
            }
        };
        let (fresh, _, _) = runtime();
        let restarted = manager(&backend);
        let report = restarted.recover_on_startup(&fresh).unwrap();
        assert_eq!(report.clean_previous_exit, after_commit);
        assert_eq!(report.revoked_stale_approvals, !after_commit);
        assert_eq!(report.entries, [expected]);
        assert_eq!(
            backend.get_entry(setting).unwrap().unwrap().auto_recovery,
            after_commit.then_some(approval)
        );
        assert!(backend.vault_contains(saved.active_secret_ref.unwrap()));
        restarted
            .mark_clean_exit(&fresh, ShutdownDeadline::from_millis(500))
            .unwrap();
    }
}

/// <summary>错误的密钥库引用不会恢复到本条目，也不会阻断同一存储范围内的正确条目。</summary>
#[test]
fn startup_wrong_vault_scope_does_not_block_sibling_recovery() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [setting, sibling]) = runtime();
    let saved = save(&store, &host, &profile, setting);
    let other = save(&store, &host, &profile, sibling);
    for id in [setting, sibling] {
        store
            .apply_saved_credential(&host, &profile, id, 1, 0)
            .unwrap();
        store.approve_auto_recovery(&host, &profile, id, 1).unwrap();
    }
    store
        .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
        .unwrap();
    let mut record = backend.get_entry(setting).unwrap().unwrap();
    record.active_secret_ref = other.active_secret_ref;
    record.auto_recovery.as_mut().unwrap().secret_ref_id = other.active_secret_ref.unwrap();
    backend.put_entry(record.clone()).unwrap();

    let (fresh, _, _) = runtime();
    let restarted = manager(&backend);
    let report = restarted.recover_on_startup(&fresh).unwrap();
    assert!(report.clean_previous_exit);
    assert_eq!(report.entries.len(), 2);
    assert!(
        report
            .entries
            .contains(&EntryRecoveryOutcome::BlockedError {
                setting_id: setting,
                storage_error: Some(StorageError::ScopeMismatch),
                runtime_error: None,
            })
    );
    assert!(
        report
            .entries
            .contains(&EntryRecoveryOutcome::AutoRecovered {
                setting_id: sibling,
                slot_rev: 1,
                storage_rev: 1,
            })
    );
    let blocked = fresh
        .local_admin(saved.slot_id)
        .unwrap()
        .snapshot()
        .unwrap();
    assert_eq!(blocked.state, keynexus_types::SlotStateKind::Blocked);
    assert_eq!(blocked.rev, 0);
    assert_eq!(backend.get_entry(setting).unwrap(), Some(record));
    assert_eq!(backend.vault_entry_count(), 2);
    restarted
        .mark_clean_exit(&fresh, ShutdownDeadline::from_millis(500))
        .unwrap();
    assert!(
        backend
            .get_entry(setting)
            .unwrap()
            .unwrap()
            .auto_recovery
            .is_none()
    );
    assert_eq!(backend.vault_entry_count(), 2);
}

/// <summary>异常退场后的撤销批次遇到版本耗尽时，不得部分提交批准撤销或新运行标记。</summary>
#[test]
fn startup_revocation_version_exhaustion_leaves_entire_transaction_unchanged() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [setting, sibling]) = runtime();
    let saved = save(&store, &host, &profile, setting);
    let other = save(&store, &host, &profile, sibling);
    for id in [setting, sibling] {
        store
            .apply_saved_credential(&host, &profile, id, 1, 0)
            .unwrap();
        store.approve_auto_recovery(&host, &profile, id, 1).unwrap();
    }
    let original = backend.get_entry(setting).unwrap().unwrap();
    let unaffected = backend.get_entry(sibling).unwrap().unwrap();
    let mut exhausted = original.clone();
    exhausted.storage_rev = u64::MAX;
    exhausted.auto_recovery.as_mut().unwrap().storage_rev = u64::MAX;
    backend.put_entry(exhausted.clone()).unwrap();
    let previous_marker = backend.read_exit_marker().unwrap();
    host.stop(ShutdownDeadline::from_millis(500)).unwrap();

    let (fresh, _, _) = runtime();
    let restarted = manager(&backend);
    let report = restarted.recover_on_startup(&fresh).unwrap();
    assert!(!report.clean_previous_exit);
    assert!(!report.revoked_stale_approvals);
    assert_eq!(report.entries.len(), 2);
    for (id, slot, storage_rev) in [
        (setting, saved.slot_id, u64::MAX),
        (sibling, other.slot_id, 1),
    ] {
        assert!(
            report
                .entries
                .contains(&EntryRecoveryOutcome::WaitingExplicitUserApply {
                    setting_id: id,
                    storage_rev,
                    reason: RecoveryHoldReason::StartupMarkerWriteFailed,
                })
        );
        assert_eq!(fresh.local_admin(slot).unwrap().snapshot().unwrap().rev, 0);
    }
    assert_eq!(backend.read_exit_marker().unwrap(), previous_marker);
    assert_eq!(backend.get_entry(setting).unwrap(), Some(exhausted));
    assert_eq!(backend.get_entry(sibling).unwrap(), Some(unaffected));
    assert_eq!(
        restarted.mark_clean_exit(&fresh, ShutdownDeadline::from_millis(500)),
        Err(NexusError::Conflict)
    );

    backend.put_entry(original).unwrap();
    let report = restarted.recover_on_startup(&fresh).unwrap();
    assert!(report.revoked_stale_approvals);
    for id in [setting, sibling] {
        let record = backend.get_entry(id).unwrap().unwrap();
        assert!(record.auto_recovery.is_none());
        assert_eq!(record.storage_rev, 2);
    }
    assert_eq!(backend.vault_entry_count(), 2);
    restarted
        .mark_clean_exit(&fresh, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>重启只在精确撤销终态提交后解除阻断，不自动应用或删除原保存引用。</summary>
#[test]
fn startup_finishes_only_confirmed_pending_recovery_revocations() {
    for failure in [
        None,
        Some(StorageError::Unavailable),
        Some(StorageError::WriteOutcomeUnknown),
        Some(StorageError::CorruptedOrUnknownSchema),
    ] {
        let backend = Arc::new(InMemoryPersistenceBackend::new());
        let store = manager(&backend);
        let (host, profile, [setting, _]) = runtime();
        let saved = save(&store, &host, &profile, setting);
        assert_eq!(
            store.apply_saved_credential(&host, &profile, setting, 1, 0),
            Ok(1)
        );
        store
            .approve_auto_recovery(&host, &profile, setting, 1)
            .unwrap();
        store.metadata().interrupt_write(2, false);
        assert_eq!(
            store.revoke_auto_recovery(setting),
            Err(StorageError::Unavailable)
        );
        let mut pending = backend.get_entry(setting).unwrap().unwrap();
        let original_intent = pending.pending_intent.unwrap();
        assert_eq!(
            original_intent.kind,
            PendingStorageOpKind::RevokeAutoRecovery
        );
        assert_eq!(original_intent.expected_storage_rev, 2);
        host.stop(ShutdownDeadline::from_millis(500)).unwrap();

        let restarted = manager(&backend);
        let (fresh, _, _) = runtime();
        if failure == Some(StorageError::CorruptedOrUnknownSchema) {
            pending
                .pending_intent
                .as_mut()
                .unwrap()
                .expected_storage_rev = 3;
            backend.put_entry(pending.clone()).unwrap();
        } else if failure.is_some() {
            restarted
                .metadata()
                .interrupt_write(1, failure == Some(StorageError::WriteOutcomeUnknown));
        }
        let expected = match failure {
            None => EntryRecoveryOutcome::WaitingExplicitUserApply {
                setting_id: setting,
                storage_rev: 2,
                reason: RecoveryHoldReason::ApprovalRevokedOrStale,
            },
            storage_error => EntryRecoveryOutcome::BlockedError {
                setting_id: setting,
                storage_error,
                runtime_error: None,
            },
        };
        let report = restarted.recover_on_startup(&fresh).unwrap();
        assert!(!report.clean_previous_exit);
        assert_eq!(report.entries, [expected]);
        let admin = fresh.local_admin(saved.slot_id).unwrap();
        assert_eq!(
            admin.snapshot().unwrap().state,
            keynexus_types::SlotStateKind::Blocked
        );
        if failure.is_some() {
            let mut observed = backend.get_entry(setting).unwrap().unwrap();
            if failure == Some(StorageError::WriteOutcomeUnknown) {
                assert!(observed.pending_intent.is_none());
                assert_eq!(observed.storage_rev, 2);
            } else {
                assert_eq!(observed.pending_intent, pending.pending_intent);
                assert_eq!(observed.storage_rev, 1);
            }
            assert!(observed.auto_recovery.is_none());
            assert_eq!(
                restarted.apply_saved_credential(
                    &fresh,
                    &profile,
                    setting,
                    observed.storage_rev,
                    0
                ),
                Err(NexusError::Conflict)
            );
            assert_eq!(
                restarted.mark_clean_exit(&fresh, ShutdownDeadline::from_millis(500)),
                Err(NexusError::Conflict)
            );
            if failure == Some(StorageError::CorruptedOrUnknownSchema) {
                observed.pending_intent = Some(original_intent);
                backend.put_entry(observed).unwrap();
            }
            restarted.revoke_auto_recovery(setting).unwrap();
        }

        let revoked = backend.get_entry(setting).unwrap().unwrap();
        assert_eq!(revoked.storage_rev, 2);
        assert!(revoked.pending_intent.is_none());
        assert!(revoked.auto_recovery.is_none());
        assert_eq!(revoked.active_secret_ref, saved.active_secret_ref);
        assert_eq!(backend.vault_entry_count(), 1);
        assert_eq!(
            restarted.apply_saved_credential(&fresh, &profile, setting, 2, 0),
            Ok(1)
        );
        restarted
            .mark_clean_exit(&fresh, ShutdownDeadline::from_millis(500))
            .unwrap();
    }
}

/// <summary>启动拒绝的停用或删除记录不能通过显式重试消除矛盾的撤销待办。</summary>
#[test]
fn inconsistent_revocation_cannot_be_retried_after_restart() {
    for state in [
        PersistedEntryState::Disabled,
        PersistedEntryState::DeletedPendingCleanup,
        PersistedEntryState::DeletedCleaned,
    ] {
        let backend = Arc::new(InMemoryPersistenceBackend::new());
        let store = manager(&backend);
        let (host, profile, [setting, _]) = runtime();
        let saved = save(&store, &host, &profile, setting);
        store
            .apply_saved_credential(&host, &profile, setting, 1, 0)
            .unwrap();
        store
            .approve_auto_recovery(&host, &profile, setting, 1)
            .unwrap();
        let approved = backend.get_entry(setting).unwrap().unwrap();
        let mut invalid = approved.clone();
        invalid.state = state;
        backend.put_entry(invalid.clone()).unwrap();
        assert_eq!(
            store.revoke_auto_recovery(setting),
            Err(StorageError::CorruptedOrUnknownSchema)
        );
        assert_eq!(backend.get_entry(setting).unwrap().unwrap(), invalid);
        backend.put_entry(approved).unwrap();
        store.metadata().interrupt_write(2, false);
        assert_eq!(
            store.revoke_auto_recovery(setting),
            Err(StorageError::Unavailable)
        );
        host.stop(ShutdownDeadline::from_millis(500)).unwrap();
        drop(store);
        let mut inconsistent = backend.get_entry(setting).unwrap().unwrap();
        inconsistent.state = state;
        let original_intent = inconsistent.pending_intent.unwrap();
        backend.put_entry(inconsistent).unwrap();
        let restarted = manager(&backend);
        let (fresh, _, [_, sibling]) = runtime();
        let report = restarted.recover_on_startup(&fresh).unwrap();
        assert_eq!(
            report.entries,
            [EntryRecoveryOutcome::BlockedError {
                setting_id: setting,
                storage_error: Some(StorageError::CorruptedOrUnknownSchema),
                runtime_error: None,
            }]
        );
        let blocked = fresh.setting_snapshot(&profile, setting).unwrap();
        let unaffected = fresh.setting_snapshot(&profile, sibling).unwrap();
        assert!(blocked.local_disabled);
        assert!(!unaffected.local_disabled);
        let mut pending = backend.get_entry(setting).unwrap().unwrap();
        assert_eq!(pending.state, state);
        assert_eq!(pending.pending_intent, Some(original_intent));
        assert_eq!(pending.storage_rev, 1);
        assert_eq!(pending.active_secret_ref, saved.active_secret_ref);
        assert_eq!(
            restarted.revoke_auto_recovery(setting),
            Err(StorageError::LockConflict)
        );
        assert_eq!(backend.get_entry(setting).unwrap().unwrap(), pending);
        assert_eq!(
            restarted.mark_clean_exit(&fresh, ShutdownDeadline::from_millis(500)),
            Err(NexusError::Conflict)
        );
        pending.state = PersistedEntryState::SavedAndApplied;
        backend.put_entry(pending).unwrap();
        restarted.revoke_auto_recovery(setting).unwrap();
        let confirmed = backend.get_entry(setting).unwrap().unwrap();
        assert_eq!(confirmed.storage_rev, 2);
        assert!(confirmed.pending_intent.is_none());
        assert_eq!(confirmed.active_secret_ref, saved.active_secret_ref);
        assert!(backend.vault_contains(saved.active_secret_ref.unwrap()));
        restarted
            .mark_clean_exit(&fresh, ShutdownDeadline::from_millis(500))
            .unwrap();
    }
}

/// <summary>撤销待办与停用状态矛盾时，批量清理必须在删除第一个退役引用前停止。</summary>
#[test]
fn inconsistent_revocation_stops_cleanup_before_deletion() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [setting, _]) = runtime();
    let old = save(&store, &host, &profile, setting)
        .active_secret_ref
        .unwrap();
    backend.configure_faults(|faults| {
        faults.next_vault_delete_err = Some(StorageError::Unavailable);
    });
    let saved = save(&store, &host, &profile, setting);
    assert_eq!(saved.pending_cleanup_refs, [old]);
    let mut inconsistent = saved.clone();
    inconsistent.state = PersistedEntryState::Disabled;
    inconsistent.pending_intent = Some(PendingStorageIntent {
        task_id: StorageTaskId::from_bytes([8; 16]),
        setting_id: setting,
        expected_storage_rev: saved.storage_rev,
        kind: PendingStorageOpKind::RevokeAutoRecovery,
        outcome_unknown: true,
    });
    backend.put_entry(inconsistent.clone()).unwrap();
    assert_eq!(
        store.reconcile_pending_cleanups(),
        Err(StorageError::CorruptedOrUnknownSchema)
    );
    assert_eq!(backend.get_entry(setting).unwrap().unwrap(), inconsistent);
    assert!(backend.vault_contains(old));
    inconsistent.state = saved.state;
    backend.put_entry(inconsistent).unwrap();
    store.revoke_auto_recovery(setting).unwrap();
    assert_eq!(store.reconcile_pending_cleanups(), Ok(1));
    assert!(!backend.vault_contains(old));
    assert!(backend.vault_contains(saved.active_secret_ref.unwrap()));
    let confirmed = backend.get_entry(setting).unwrap().unwrap();
    assert_eq!(confirmed.storage_rev, saved.storage_rev);
    assert!(confirmed.pending_intent.is_none());
    assert!(confirmed.pending_cleanup_refs.is_empty());
    store
        .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>中断保存的待办必须和原记录精确对应。核验失败时新旧版本都保留，修复后只清理未发布版本。</summary>
#[test]
fn interrupted_save_requires_the_original_setting_and_revision() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [id, other]) = runtime();
    let old = save(&store, &host, &profile, id).active_secret_ref.unwrap();
    store.metadata().interrupt_write(2, false);
    assert_eq!(
        store.save_local_credential(
            &host,
            &profile,
            id,
            SecretInput::from_bytes(b"synthetic-pending").unwrap()
        ),
        Err(StorageError::Unavailable)
    );
    let pending = backend.get_entry(id).unwrap().unwrap();
    let intent = pending.pending_intent.unwrap();
    let PendingStorageOpKind::SaveNewVersion { new_secret_ref, .. } = intent.kind else {
        panic!("应当保留保存待办");
    };
    for invalid in [
        PendingStorageIntent {
            setting_id: other,
            ..intent
        },
        PendingStorageIntent {
            expected_storage_rev: pending.storage_rev,
            ..intent
        },
        PendingStorageIntent {
            kind: PendingStorageOpKind::SaveNewVersion {
                new_secret_ref,
                replacing_ref: None,
            },
            ..intent
        },
    ] {
        let mut record = pending.clone();
        record.pending_intent = Some(invalid);
        backend.put_entry(record).unwrap();
        assert_eq!(
            store.reconcile_pending_cleanups(),
            Err(StorageError::CorruptedOrUnknownSchema)
        );
        assert!(backend.vault_contains(old));
        assert!(backend.vault_contains(new_secret_ref));
    }
    backend.put_entry(pending).unwrap();
    assert_eq!(store.reconcile_pending_cleanups(), Ok(1));
    assert!(backend.vault_contains(old));
    assert!(!backend.vault_contains(new_secret_ref));
    store
        .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>设置唯一性须在首笔删除前确认。相邻及隔项重复均拒绝，合法逆序仍可清理。</summary>
#[test]
fn batch_cleanup_checks_all_settings_before_deleting_in_snapshot_order() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [first, second]) = runtime();
    let old = save(&store, &host, &profile, first)
        .active_secret_ref
        .unwrap();
    let sibling = save(&store, &host, &profile, second);
    backend.configure_faults(|f| f.next_vault_delete_err = Some(StorageError::Unavailable));
    let pending = save(&store, &host, &profile, first);
    assert_eq!(pending.pending_cleanup_refs, [old]);

    // 清单按设置递增。追加的记录没有待办，让重复设置成为唯一的拒绝原因。
    for duplicate in [second, first] {
        let mut extra = sibling.clone();
        extra.setting_id = duplicate;
        *store.metadata().extra_snapshot_entry.lock().unwrap() = Some(extra);
        assert_eq!(
            store.reconcile_pending_cleanups(),
            Err(StorageError::CorruptedOrUnknownSchema)
        );
        assert!(backend.vault_contains(old));
        assert_eq!(backend.get_entry(first).unwrap().as_ref(), Some(&pending));
    }

    // 只改变这一份清单的次序。后端逐项重读仍返回同一份权威内容。
    *store.metadata().omitted_entry.lock().unwrap() = Some(first);
    *store.metadata().extra_snapshot_entry.lock().unwrap() = Some(pending.clone());
    assert_eq!(store.reconcile_pending_cleanups(), Ok(1));
    assert!(!backend.vault_contains(old));
    let mut cleaned = pending;
    cleaned.pending_cleanup_refs.clear();
    assert_eq!(backend.get_entry(first).unwrap(), Some(cleaned));
    assert_eq!(backend.get_entry(second).unwrap(), Some(sibling));
    assert_eq!(store.reconcile_pending_cleanups(), Ok(0));
    store
        .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>批量清理没有进展时不写回。写回失败或回执丢失时按原删除版本重读再结算。</summary>
#[test]
fn batch_cleanup_writes_only_changed_records_and_retries_the_same_revision() {
    for committed in [false, true] {
        let backend = Arc::new(InMemoryPersistenceBackend::new());
        let store = manager(&backend);
        let (host, profile, [id, _]) = runtime();
        let reference = save(&store, &host, &profile, id).active_secret_ref.unwrap();
        backend.configure_faults(|f| f.next_vault_delete_err = Some(StorageError::Unavailable));
        store
            .delete_saved_entry(&host, &profile, id, false)
            .unwrap();
        let pending = backend.get_entry(id).unwrap().unwrap();
        assert_eq!(pending.pending_cleanup_refs, [reference]);
        assert_eq!(pending.storage_rev, 2);

        // 本轮删除明确失败，没有状态变化。下一次写入故障应保留到确实要收尾时。
        store.metadata().interrupt_write(1, committed);
        backend.configure_faults(|f| f.next_vault_delete_err = Some(StorageError::Unavailable));
        assert_eq!(store.reconcile_pending_cleanups(), Ok(0));
        assert!(backend.vault_contains(reference));
        assert_eq!(backend.get_entry(id).unwrap().as_ref(), Some(&pending));
        let error = if committed {
            StorageError::WriteOutcomeUnknown
        } else {
            StorageError::Unavailable
        };
        assert_eq!(store.reconcile_pending_cleanups(), Err(error));
        assert!(!backend.vault_contains(reference));
        let mut cleaned = pending.clone();
        cleaned.pending_cleanup_refs.clear();
        cleaned.pending_intent = None;
        cleaned.state = PersistedEntryState::DeletedCleaned;
        assert_eq!(
            backend.get_entry(id).unwrap().as_ref(),
            Some(if committed { &cleaned } else { &pending })
        );
        assert_eq!(
            store.reconcile_pending_cleanups(),
            Ok(usize::from(!committed))
        );
        assert_eq!(backend.get_entry(id).unwrap(), Some(cleaned));
        assert_eq!(store.reconcile_pending_cleanups(), Ok(0));
        store
            .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
            .unwrap();
    }
}

/// <summary>快照中的保存待办已经终结时，迟到的清理不能回收刚发布的有效版本。</summary>
#[test]
fn stale_cleanup_snapshot_never_deletes_the_published_reference() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [id, _]) = runtime();
    let original = save(&store, &host, &profile, id);
    store.metadata().interrupt_write(2, false);
    assert_eq!(
        store.save_local_credential(
            &host,
            &profile,
            id,
            SecretInput::from_bytes(b"synthetic-late-save").unwrap()
        ),
        Err(StorageError::Unavailable)
    );
    let mut record = backend.get_entry(id).unwrap().unwrap();
    let Some(PendingStorageIntent {
        kind: PendingStorageOpKind::SaveNewVersion { new_secret_ref, .. },
        ..
    }) = record.pending_intent.take()
    else {
        panic!("应当保留保存待办");
    };
    record
        .pending_cleanup_refs
        .push(original.active_secret_ref.unwrap());
    record.active_secret_ref = Some(new_secret_ref);
    record.storage_rev += 1;
    record.active_secret_storage_rev = Some(record.storage_rev);
    let actual = Arc::clone(&backend);
    *store.metadata().after_list.lock().unwrap() = Some(Box::new(move || {
        actual.put_entry(record).unwrap();
    }));
    assert_eq!(
        store.reconcile_pending_cleanups(),
        Err(StorageError::LockConflict)
    );
    assert_eq!(backend.vault_entry_count(), 2);
    assert_eq!(store.reconcile_pending_cleanups(), Ok(1));
    assert!(backend.vault_contains(new_secret_ref));
    assert_eq!(
        store.apply_saved_credential(&host, &profile, id, 2, 0),
        Ok(1)
    );
    store
        .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>启动事务回传重复设置时不能选择第一条批准加载，也不能仅凭可读的运行标记继续写入。</summary>
#[test]
fn scope_duplicate_startup_record_holds_recovery_before_loading() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [setting, _]) = runtime();
    let saved = save(&store, &host, &profile, setting);
    store
        .apply_saved_credential(&host, &profile, setting, 1, 0)
        .unwrap();
    store
        .approve_auto_recovery(&host, &profile, setting, 1)
        .unwrap();
    store
        .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
        .unwrap();

    let restarted = manager(&backend);
    let (fresh, _, _) = runtime();
    *restarted.metadata().extra_snapshot_entry.lock().unwrap() = Some(saved.clone());
    let report = restarted.recover_on_startup(&fresh).unwrap();
    assert!(!report.clean_previous_exit);
    assert_eq!(
        report.entries,
        [EntryRecoveryOutcome::WaitingExplicitUserApply {
            setting_id: setting,
            storage_rev: 1,
            reason: RecoveryHoldReason::SchemaOrMetadataCorrupted,
        }]
    );
    assert_eq!(
        fresh
            .local_admin(saved.slot_id)
            .unwrap()
            .snapshot()
            .unwrap()
            .rev,
        0
    );
    assert_eq!(
        restarted.apply_saved_credential(&fresh, &profile, setting, 1, 0),
        Err(NexusError::Unavailable)
    );
    assert_eq!(
        restarted.mark_clean_exit(&fresh, ShutdownDeadline::from_millis(500)),
        Err(NexusError::Conflict)
    );
    fresh.stop(ShutdownDeadline::from_millis(500)).unwrap();
    let (next, _, _) = runtime();
    let report = manager(&backend).recover_on_startup(&next).unwrap();
    assert!(report.revoked_stale_approvals);
    assert!(
        backend
            .get_entry(setting)
            .unwrap()
            .unwrap()
            .auto_recovery
            .is_none()
    );
    next.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>退场快照中的重复设置必须在请求宿主停止前拒绝，重新取样后仍可继续工作。</summary>
#[test]
fn scope_duplicate_exit_record_rejects_before_stop() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [setting, _]) = runtime();
    let saved = save(&store, &host, &profile, setting);
    *store.metadata().extra_snapshot_entry.lock().unwrap() = Some(saved);
    let marker = backend.read_exit_marker().unwrap();
    assert_eq!(
        store.mark_clean_exit(&host, ShutdownDeadline::from_millis(500)),
        Err(NexusError::Conflict)
    );
    assert_eq!(backend.read_exit_marker().unwrap(), marker);
    assert_eq!(
        store.apply_saved_credential(&host, &profile, setting, 1, 0),
        Ok(1)
    );
    store
        .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>运行值已被清空时，漏列受保护条目不能绕开最后一次批准有效性核对。</summary>
#[test]
fn scope_exit_requires_every_tracked_approval_record() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [setting, _]) = runtime();
    let saved = save(&store, &host, &profile, setting);
    store
        .apply_saved_credential(&host, &profile, setting, 1, 0)
        .unwrap();
    store
        .approve_auto_recovery(&host, &profile, setting, 1)
        .unwrap();
    host.local_admin(saved.slot_id)
        .unwrap()
        .clear_local(1)
        .unwrap();
    *store.metadata().omitted_entry.lock().unwrap() = Some(setting);
    let marker = backend.read_exit_marker().unwrap();
    assert_eq!(
        store.mark_clean_exit(&host, ShutdownDeadline::from_millis(500)),
        Err(NexusError::Conflict)
    );
    assert_eq!(backend.read_exit_marker().unwrap(), marker);
    store
        .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
        .unwrap();
    let revoked = backend.get_entry(setting).unwrap().unwrap();
    assert!(revoked.auto_recovery.is_none());
    assert_eq!(revoked.storage_rev, 2);
    assert!(backend.vault_contains(saved.active_secret_ref.unwrap()));
}

/// <summary>已提交的删除可带普通待清理项退场，但与现用引用冲突的清单不能作为完整退场依据。</summary>
#[test]
fn scope_exit_distinguishes_ambiguous_and_retired_references() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [setting, other]) = runtime();
    save(&store, &host, &profile, setting);
    let sibling = save(&store, &host, &profile, other);
    backend
        .configure_faults(|faults| faults.next_vault_delete_err = Some(StorageError::Unavailable));
    store
        .delete_saved_entry(&host, &profile, setting, false)
        .unwrap();
    let deleted = backend.get_entry(setting).unwrap().unwrap();
    let mut invalid = deleted.clone();
    invalid
        .pending_cleanup_refs
        .push(sibling.active_secret_ref.unwrap());
    backend.put_entry(invalid).unwrap();
    assert_eq!(
        store.mark_clean_exit(&host, ShutdownDeadline::from_millis(500)),
        Err(NexusError::Conflict)
    );
    backend.put_entry(deleted).unwrap();
    store
        .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
        .unwrap();
    assert_eq!(backend.vault_entry_count(), 2);
}

/// <summary>本代已完成启动后，标记消失不能视为空库首次初始化，写入和空库退场均须拒绝。</summary>
#[test]
fn scope_missing_running_marker_never_initializes_twice() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [setting, _]) = runtime();
    store.recover_on_startup(&host).unwrap();
    let marker = backend.read_exit_marker().unwrap();
    *store.metadata().hide_marker.lock().unwrap() = true;
    assert_eq!(
        store.recover_on_startup(&host),
        Err(StorageError::LockConflict)
    );
    assert_eq!(
        store.save_local_credential(
            &host,
            &profile,
            setting,
            SecretInput::from_bytes(b"synthetic-no-marker").unwrap()
        ),
        Err(StorageError::LockConflict)
    );
    assert_eq!(
        store.mark_clean_exit(&host, ShutdownDeadline::from_millis(500)),
        Err(NexusError::Conflict)
    );
    assert_eq!(backend.read_exit_marker().unwrap(), marker);
    assert_eq!(backend.vault_entry_count(), 0);
    *store.metadata().hide_marker.lock().unwrap() = false;
    assert_eq!(save(&store, &host, &profile, setting).storage_rev, 1);
    store
        .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>启动标记写入回执丢失后，同一运行的读写、应用、批准与外部放行都必须失败闭合。</summary>
#[test]
fn lost_startup_ack_blocks_subsequent_storage_operations_on_same_run() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [setting, _]) = runtime();
    let saved = save(&store, &host, &profile, setting);
    store
        .apply_saved_credential(&host, &profile, setting, 1, 0)
        .unwrap();
    store
        .approve_auto_recovery(&host, &profile, setting, 1)
        .unwrap();
    store
        .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
        .unwrap();

    let restarted = manager(&backend);
    let (fresh, profile, _) = runtime();
    *restarted.metadata().lose_startup_ack.lock().unwrap() = true;
    let report = restarted.recover_on_startup(&fresh).unwrap();
    assert_eq!(
        report.entries,
        [EntryRecoveryOutcome::WaitingExplicitUserApply {
            setting_id: setting,
            storage_rev: 1,
            reason: RecoveryHoldReason::StartupMarkerWriteFailed,
        }]
    );
    assert_eq!(
        restarted.apply_saved_credential(&fresh, &profile, setting, 1, 0),
        Err(NexusError::Unavailable)
    );
    assert_eq!(
        restarted.save_local_credential(
            &fresh,
            &profile,
            setting,
            SecretInput::from_bytes(b"synthetic-blocked-after-lost-ack").unwrap(),
        ),
        Err(StorageError::LockConflict)
    );
    assert_eq!(
        restarted.approve_auto_recovery(&fresh, &profile, setting, 1),
        Err(NexusError::Unavailable)
    );
    assert_eq!(
        restarted.allow_external_checked(&fresh, saved.slot_id, 0),
        Err(NexusError::Unavailable)
    );
    fresh.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>覆盖已批准条目的保存提交回执丢失后，先阻断退场与重批，经显式撤销后可清理并重新批准。</summary>
#[test]
fn unknown_save_commit_over_approved_entry_blocks_until_revoked_then_unwedges() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [setting, _]) = runtime();
    let saved = save(&store, &host, &profile, setting);
    store
        .apply_saved_credential(&host, &profile, setting, 1, 0)
        .unwrap();
    store
        .approve_auto_recovery(&host, &profile, setting, 1)
        .unwrap();

    // 第 2 次写元数据（提交新版本 rev=2）落盘但回执丢失。
    store.metadata().interrupt_write(2, true);
    assert_eq!(
        store.save_local_credential(
            &host,
            &profile,
            setting,
            SecretInput::from_bytes(b"synthetic-key-v2-lost-ack").unwrap(),
        ),
        Err(StorageError::WriteOutcomeUnknown)
    );
    assert_eq!(
        store.mark_clean_exit(&host, ShutdownDeadline::from_millis(500)),
        Err(NexusError::Conflict)
    );
    assert_eq!(
        store.allow_external_checked(&host, saved.slot_id, 1),
        Err(NexusError::Forbidden)
    );
    assert_eq!(
        store.apply_saved_credential(&host, &profile, setting, 2, 1),
        Err(NexusError::Conflict)
    );
    assert_eq!(
        store.approve_auto_recovery(&host, &profile, setting, 2),
        Err(NexusError::Conflict)
    );

    // 显式撤销确认磁盘上无有效批准后，释放残留屏障，随后清理旧密文、应用并重新批准新版本。
    store.revoke_auto_recovery(setting).unwrap();
    assert_eq!(store.reconcile_pending_cleanups(), Ok(1));
    assert_eq!(
        store.apply_saved_credential(&host, &profile, setting, 2, 1),
        Ok(2)
    );
    let approved_v2 = store
        .approve_auto_recovery(&host, &profile, setting, 2)
        .unwrap();
    assert_eq!(approved_v2.storage_rev, 2);
    store
        .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>启动恢复对损坏的停用/删除待办仍落实运行阻断，并允许忽略新运行期未登记的已删条目。</summary>
#[test]
fn startup_recovery_blocks_corrupted_block_intent_and_ignores_unregistered_deleted_setting() {
    // 场景 A：已停用记录携带损坏的 Disable 待办，重启后仍必须阻断运行期设置。
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [setting, sibling]) = runtime();
    let _ = save(&store, &host, &profile, setting);
    store.disable_saved_entry(&host, &profile, setting).unwrap();
    store
        .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
        .unwrap();

    let mut corrupted = backend.get_entry(setting).unwrap().unwrap();
    corrupted.pending_intent = Some(PendingStorageIntent {
        task_id: keynexus_types::StorageTaskId::from_bytes([0x55; 16]),
        setting_id: setting,
        expected_storage_rev: corrupted.storage_rev + 99,
        kind: PendingStorageOpKind::Disable,
        outcome_unknown: true,
    });
    backend.put_entry(corrupted).unwrap();

    let restarted = manager(&backend);
    let (fresh, _, _) = runtime();
    let report = restarted.recover_on_startup(&fresh).unwrap();
    assert_eq!(
        report.entries,
        [EntryRecoveryOutcome::BlockedError {
            setting_id: setting,
            storage_error: Some(StorageError::CorruptedOrUnknownSchema),
            runtime_error: None,
        }]
    );
    assert!(
        fresh
            .setting_snapshot(&profile, setting)
            .unwrap()
            .local_disabled
    );
    assert!(
        !fresh
            .setting_snapshot(&profile, sibling)
            .unwrap()
            .local_disabled
    );
    fresh.stop(ShutdownDeadline::from_millis(500)).unwrap();

    // 场景 B：删除待清理记录在重启后的新运行期未再登记该设置，应报告 DeletedIgnored 而非 NotFound 失败。
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [setting, _]) = runtime();
    let _ = save(&store, &host, &profile, setting);
    backend.configure_faults(|f| f.next_vault_delete_err = Some(StorageError::Unavailable));
    assert!(matches!(
        store.delete_saved_entry(&host, &profile, setting, false),
        Ok(PersistenceStageOutcome::DurablyDeletedPendingCleanup { .. })
    ));
    store
        .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
        .unwrap();

    let restarted = manager(&backend);
    let mut builder = NexusBuilder::new(ApplicationId::new("com.example.cleanup").unwrap());
    builder
        .register_profile(profile.clone(), DisplayLabel::new("Local").unwrap())
        .unwrap();
    let empty_runtime = builder.start_local().unwrap().runtime;
    let report = restarted.recover_on_startup(&empty_runtime).unwrap();
    assert!(matches!(
        report.entries.as_slice(),
        [EntryRecoveryOutcome::DeletedIgnored { setting_id, .. }] if *setting_id == setting
    ));
    empty_runtime
        .stop(ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>未确认删除重试在运行期校验失败时，不得清除已有的未确认阻断记录。</summary>
#[test]
fn failed_retry_of_unconfirmed_delete_preserves_block_fence() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [setting, _]) = runtime();
    let host = Arc::new(host);
    let _ = save(&store, &host, &profile, setting);

    backend.configure_faults(|f| f.schema_version_override = Some(999));
    assert!(matches!(
        store.delete_saved_entry(&host, &profile, setting, false),
        Ok(PersistenceStageOutcome::RuntimeBlockedDurabilityUnconfirmed { .. })
    ));

    // 在重试检查 schema 之后移除运行期设置，使 block_saved_setting_snapshot 返回 NotFound；
    // 原有未确认阻断记录必须保留，继续阻断完整退场。
    let host_ref = Arc::clone(&host);
    let profile_ref = profile.clone();
    *store.metadata().after_schema_read.lock().unwrap() = Some(Box::new(move || {
        let _ = host_ref.delete_setting(&profile_ref, setting);
    }));
    assert_eq!(
        store.delete_saved_entry(&host, &profile, setting, false),
        Err(NexusError::NotFound)
    );
    backend.configure_faults(|f| f.schema_version_override = None);
    assert_eq!(
        store.mark_clean_exit(&host, ShutdownDeadline::from_millis(500)),
        Err(NexusError::Conflict)
    );
    host.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>待办写入前失败。重用协调器时，无论启动快照有无原记录，都要保留阻断，直到显式重试。</summary>
#[test]
fn incomplete_startup_snapshot_preserves_unconfirmed_saved_block() {
    for omit in [true, false] {
        let backend = Arc::new(InMemoryPersistenceBackend::new());
        let store = manager(&backend);
        let (host, profile, [setting, other]) = runtime();
        let saved = save(&store, &host, &profile, setting);
        let sibling = save(&store, &host, &profile, other);
        store.metadata().interrupt_write(1, false);
        assert_eq!(
            store.disable_saved_entry(&host, &profile, setting),
            Ok(
                PersistenceStageOutcome::RuntimeBlockedDurabilityUnconfirmed {
                    storage_error: StorageError::Unavailable,
                }
            )
        );
        host.stop(ShutdownDeadline::from_millis(500)).unwrap();
        if omit {
            *store.metadata().omitted_entry.lock().unwrap() = Some(setting);
        }
        let (next, _, _) = runtime();
        let report = store.recover_on_startup(&next).unwrap();
        let expected = if omit {
            StorageError::NotFound
        } else {
            StorageError::LockConflict
        };
        assert!(
            report
                .entries
                .contains(&EntryRecoveryOutcome::BlockedError {
                    setting_id: setting,
                    storage_error: Some(expected),
                    runtime_error: None,
                })
        );
        let marker = backend.read_exit_marker().unwrap();
        assert_eq!(
            store.mark_clean_exit(&next, ShutdownDeadline::from_millis(500)),
            Err(NexusError::Conflict)
        );
        assert_eq!(backend.read_exit_marker().unwrap(), marker);
        assert!(
            next.setting_snapshot(&profile, setting)
                .unwrap()
                .local_disabled
        );
        assert!(
            !next
                .setting_snapshot(&profile, other)
                .unwrap()
                .local_disabled
        );
        assert_eq!(backend.get_entry(other).unwrap(), Some(sibling));
        assert_eq!(backend.get_entry(setting).unwrap(), Some(saved.clone()));
        assert_eq!(
            store.allow_external_checked(&next, saved.slot_id, 0),
            Err(NexusError::Forbidden)
        );
        assert!(
            store
                .apply_saved_credential(&next, &profile, setting, 1, 0)
                .is_err()
        );
        assert_eq!(
            store.disable_saved_entry(&next, &profile, setting),
            Ok(PersistenceStageOutcome::DurablyDisabled { storage_rev: 2 })
        );
        store
            .mark_clean_exit(&next, ShutdownDeadline::from_millis(500))
            .unwrap();
    }
}

/// <summary>待办或终态已经提交但回执丢失时，重启只结算相符的停用或删除，不重复推进版本。</summary>
#[test]
fn startup_settles_matching_disable_and_delete_after_lost_ack() {
    for delete in [false, true] {
        for write in [1, 2] {
            let backend = Arc::new(InMemoryPersistenceBackend::new());
            let store = manager(&backend);
            let (host, profile, [setting, _]) = runtime();
            save(&store, &host, &profile, setting);
            store.metadata().interrupt_write(write, true);
            let outcome = if delete {
                store.delete_saved_entry(&host, &profile, setting, false)
            } else {
                store.disable_saved_entry(&host, &profile, setting)
            };
            assert_eq!(
                outcome,
                Ok(
                    PersistenceStageOutcome::RuntimeBlockedDurabilityUnconfirmed {
                        storage_error: StorageError::WriteOutcomeUnknown,
                    }
                )
            );
            host.stop(ShutdownDeadline::from_millis(500)).unwrap();
            let (next, _, _) = runtime();
            store.recover_on_startup(&next).unwrap();
            assert!(
                next.setting_snapshot(&profile, setting)
                    .unwrap()
                    .local_disabled
            );
            let record = backend.get_entry(setting).unwrap().unwrap();
            assert_eq!(record.storage_rev, 2);
            if delete {
                assert!(matches!(
                    record.state,
                    PersistedEntryState::DeletedPendingCleanup
                        | PersistedEntryState::DeletedCleaned
                ));
            } else {
                assert_eq!(record.state, PersistedEntryState::Disabled);
            }
            store
                .mark_clean_exit(&next, ShutdownDeadline::from_millis(500))
                .unwrap();
        }
    }
}

/// <summary>启动和显式重试都必须保留原待办的身份。冲突期间不能改写记录、清理引用或确认完整退场。</summary>
#[test]
fn startup_and_retry_require_the_original_saved_block_target() {
    for (delete, write, mismatch) in [
        (false, 2, "revision"),
        (true, 2, "revision"),
        (false, 1, "task"),
        (true, 1, "task"),
        (true, 2, "task"),
        (false, 2, "reference"),
        (true, 1, "reference"),
        (true, 2, "reference"),
        (false, 1, "secret_revision"),
    ] {
        let backend = Arc::new(InMemoryPersistenceBackend::new());
        let store = manager(&backend);
        let (host, profile, [setting, other]) = runtime();
        let original = save(&store, &host, &profile, setting);
        let sibling = save(&store, &host, &profile, other);
        let block = |runtime: &LocalNexusRuntime| {
            if delete {
                store.delete_saved_entry(runtime, &profile, setting, false)
            } else {
                store.disable_saved_entry(runtime, &profile, setting)
            }
        };
        store.metadata().interrupt_write(write, true);
        assert_eq!(
            block(&host),
            Ok(
                PersistenceStageOutcome::RuntimeBlockedDurabilityUnconfirmed {
                    storage_error: StorageError::WriteOutcomeUnknown,
                }
            )
        );
        host.stop(ShutdownDeadline::from_millis(500)).unwrap();
        let confirmed = backend.get_entry(setting).unwrap().unwrap();
        let mut changed = confirmed.clone();
        match mismatch {
            "revision" => {
                changed.storage_rev -= 1;
                if let Some(intent) = &mut changed.pending_intent {
                    intent.expected_storage_rev = changed.storage_rev;
                }
            }
            "task" => {
                let intent = changed.pending_intent.as_mut().unwrap();
                let alternate = StorageTaskId::from_bytes([7; 16]);
                intent.task_id = if intent.task_id == alternate {
                    StorageTaskId::from_bytes([8; 16])
                } else {
                    alternate
                };
            }
            "reference" => {
                if delete {
                    changed.pending_intent.as_mut().unwrap().kind = PendingStorageOpKind::Delete {
                        ref_to_cleanup: sibling.active_secret_ref,
                    };
                }
                if delete && write == 2 {
                    changed.pending_cleanup_refs = vec![sibling.active_secret_ref.unwrap()];
                } else {
                    changed.active_secret_ref = sibling.active_secret_ref;
                }
            }
            "secret_revision" => changed.active_secret_storage_rev = None,
            _ => unreachable!(),
        }
        backend.put_entry(changed.clone()).unwrap();
        let (next, _, _) = runtime();
        let report = store.recover_on_startup(&next).unwrap();
        assert!(
            report
                .entries
                .contains(&EntryRecoveryOutcome::BlockedError {
                    setting_id: setting,
                    storage_error: Some(StorageError::LockConflict),
                    runtime_error: None,
                }),
            "启动误认 {mismatch}，删除={delete}，写入={write}"
        );
        assert_eq!(
            block(&next),
            Err(NexusError::Conflict),
            "重试误认 {mismatch}，删除={delete}，写入={write}"
        );
        assert_eq!(backend.get_entry(setting).unwrap(), Some(changed));
        assert!(backend.vault_contains(original.active_secret_ref.unwrap()));
        assert_eq!(
            store.allow_external_checked(&next, original.slot_id, 0),
            Err(NexusError::Forbidden)
        );
        assert_eq!(
            store.mark_clean_exit(&next, ShutdownDeadline::from_millis(500)),
            Err(NexusError::Conflict)
        );
        backend.put_entry(confirmed).unwrap();
        let expected = if delete {
            PersistenceStageOutcome::DurablyDeletedCleaned { storage_rev: 2 }
        } else {
            PersistenceStageOutcome::DurablyDisabled { storage_rev: 2 }
        };
        assert_eq!(block(&next), Ok(expected));
        assert_eq!(
            backend.vault_contains(original.active_secret_ref.unwrap()),
            !delete
        );
        assert!(backend.vault_contains(sibling.active_secret_ref.unwrap()));
        assert_eq!(backend.get_entry(other).unwrap(), Some(sibling));
        store
            .mark_clean_exit(&next, ShutdownDeadline::from_millis(500))
            .unwrap();
    }
}

/// <summary>启动撤销旧批准只更新元数据，不能把撤销当作停用。原引用仍可显式停用，替换的引用不行。</summary>
#[test]
fn startup_revocation_allows_retry_only_for_the_original_saved_version() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [setting, other]) = runtime();
    let saved = save(&store, &host, &profile, setting);
    let sibling = save(&store, &host, &profile, other);
    store
        .apply_saved_credential(&host, &profile, setting, 1, 0)
        .unwrap();
    store
        .approve_auto_recovery(&host, &profile, setting, 1)
        .unwrap();
    store.metadata().interrupt_write(1, false);
    assert_eq!(
        store.disable_saved_entry(&host, &profile, setting),
        Ok(
            PersistenceStageOutcome::RuntimeBlockedDurabilityUnconfirmed {
                storage_error: StorageError::Unavailable,
            }
        )
    );
    host.stop(ShutdownDeadline::from_millis(500)).unwrap();
    let (next, _, _) = runtime();
    let report = store.recover_on_startup(&next).unwrap();
    assert!(report.revoked_stale_approvals);
    let revoked = backend.get_entry(setting).unwrap().unwrap();
    assert_eq!(revoked.storage_rev, 2);
    assert!(revoked.auto_recovery.is_none());
    assert_eq!(revoked.active_secret_ref, saved.active_secret_ref);
    assert_eq!(
        revoked.active_secret_storage_rev,
        saved.active_secret_storage_rev
    );
    // 引用和密钥写入版本仍相同。撤销批准只能解释一次元数据推进。
    let mut advanced = revoked.clone();
    advanced.storage_rev += 1;
    backend.put_entry(advanced.clone()).unwrap();
    assert_eq!(
        store.disable_saved_entry(&next, &profile, setting),
        Err(NexusError::Conflict)
    );
    assert_eq!(backend.get_entry(setting).unwrap(), Some(advanced));
    let mut replaced = revoked.clone();
    replaced.active_secret_ref = sibling.active_secret_ref;
    backend.put_entry(replaced).unwrap();
    assert_eq!(
        store.disable_saved_entry(&next, &profile, setting),
        Err(NexusError::Conflict)
    );
    assert_eq!(
        store.mark_clean_exit(&next, ShutdownDeadline::from_millis(500)),
        Err(NexusError::Conflict)
    );
    backend.put_entry(revoked).unwrap();
    assert_eq!(
        store.disable_saved_entry(&next, &profile, setting),
        Ok(PersistenceStageOutcome::DurablyDisabled { storage_rev: 3 })
    );
    store
        .mark_clean_exit(&next, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>旧版本、错误绑定或不同操作的终态都不能结算原请求。同批已核实的另一项可正常启用。</summary>
#[test]
fn startup_settles_only_the_matching_block_in_a_mixed_snapshot() {
    for mismatch in ["version", "binding", "operation"] {
        let backend = Arc::new(InMemoryPersistenceBackend::new());
        let store = manager(&backend);
        let (host, profile, [setting, other]) = runtime();
        for id in [setting, other] {
            save(&store, &host, &profile, id);
            store.metadata().interrupt_write(2, true);
            assert!(matches!(
                store.disable_saved_entry(&host, &profile, id),
                Ok(
                    PersistenceStageOutcome::RuntimeBlockedDurabilityUnconfirmed {
                        storage_error: StorageError::WriteOutcomeUnknown,
                    }
                )
            ));
        }
        host.stop(ShutdownDeadline::from_millis(500)).unwrap();
        let mut changed = backend.get_entry(setting).unwrap().unwrap();
        match mismatch {
            "version" => changed.storage_rev -= 1,
            "binding" => changed.binding_id = BindingId::from_bytes([9; 16]),
            "operation" => {
                changed.state = PersistedEntryState::DeletedCleaned;
                changed.active_secret_ref = None;
                changed.active_secret_storage_rev = None;
            }
            _ => unreachable!(),
        }
        *store.metadata().omitted_entry.lock().unwrap() = Some(setting);
        *store.metadata().extra_snapshot_entry.lock().unwrap() = Some(changed);
        let (next, _, _) = runtime();
        let report = store.recover_on_startup(&next).unwrap();
        assert!(
            report
                .entries
                .contains(&EntryRecoveryOutcome::BlockedError {
                    setting_id: setting,
                    storage_error: Some(StorageError::LockConflict),
                    runtime_error: None,
                })
        );
        assert_eq!(store.enable_saved_entry(&next, &profile, other), Ok(3));
        assert_eq!(
            store.enable_saved_entry(&next, &profile, setting),
            Err(NexusError::Conflict)
        );
        assert_eq!(
            store.mark_clean_exit(&next, ShutdownDeadline::from_millis(500)),
            Err(NexusError::Conflict)
        );
        assert_eq!(
            store.disable_saved_entry(&next, &profile, setting),
            Ok(PersistenceStageOutcome::DurablyDisabled { storage_rev: 2 })
        );
        store
            .mark_clean_exit(&next, ShutdownDeadline::from_millis(500))
            .unwrap();
    }
}

/// <summary>目录替换或移除原设置后，旧阻断不能迁移到新范围，也不能阻止独立条目完成恢复。</summary>
#[test]
fn startup_isolates_changed_or_missing_runtime_scope_until_original_returns() {
    for first in [
        Some((1, 9, DESTINATION)),
        Some((1, 1, "https://different.example.test/v1")),
        Some((9, 1, DESTINATION)),
        None,
    ] {
        let backend = Arc::new(InMemoryPersistenceBackend::new());
        let store = manager(&backend);
        let (host, profile, [setting, other]) = runtime();
        let saved = save(&store, &host, &profile, setting);
        save(&store, &host, &profile, other);
        store.metadata().interrupt_write(1, false);
        assert_eq!(
            store.disable_saved_entry(&host, &profile, setting),
            Ok(
                PersistenceStageOutcome::RuntimeBlockedDurabilityUnconfirmed {
                    storage_error: StorageError::Unavailable,
                }
            )
        );
        store.metadata().interrupt_write(1, true);
        assert_eq!(
            store.disable_saved_entry(&host, &profile, other),
            Ok(
                PersistenceStageOutcome::RuntimeBlockedDurabilityUnconfirmed {
                    storage_error: StorageError::WriteOutcomeUnknown,
                }
            )
        );
        host.stop(ShutdownDeadline::from_millis(500)).unwrap();

        let (next, _, _) = runtime_with_first(first);
        let report = store.recover_on_startup(&next).unwrap();
        let (reason, retry) = if first.is_some() {
            assert!(
                !next
                    .setting_snapshot(&profile, setting)
                    .unwrap()
                    .local_disabled
            );
            (StorageError::ScopeMismatch, NexusError::Conflict)
        } else {
            (StorageError::LockConflict, NexusError::NotFound)
        };
        assert_eq!(report.entries.len(), 2);
        assert!(
            report
                .entries
                .contains(&EntryRecoveryOutcome::BlockedError {
                    setting_id: setting,
                    storage_error: Some(reason),
                    runtime_error: None,
                })
        );
        assert!(
            report
                .entries
                .contains(&EntryRecoveryOutcome::DisabledWaitingEnable {
                    setting_id: other,
                    storage_rev: 2,
                })
        );
        assert_eq!(store.enable_saved_entry(&next, &profile, other), Ok(3));
        assert_eq!(
            store.disable_saved_entry(&next, &profile, setting),
            Err(retry)
        );
        assert_eq!(backend.get_entry(setting).unwrap(), Some(saved.clone()));
        assert_eq!(
            store.allow_external_checked(&next, saved.slot_id, 0),
            Err(NexusError::Forbidden)
        );
        assert_eq!(
            store.mark_clean_exit(&next, ShutdownDeadline::from_millis(500)),
            Err(NexusError::Conflict)
        );
        next.stop(ShutdownDeadline::from_millis(500)).unwrap();

        let (restored, _, _) = runtime();
        let report = store.recover_on_startup(&restored).unwrap();
        assert!(
            report
                .entries
                .contains(&EntryRecoveryOutcome::BlockedError {
                    setting_id: setting,
                    storage_error: Some(StorageError::LockConflict),
                    runtime_error: None,
                })
        );
        assert!(
            restored
                .setting_snapshot(&profile, setting)
                .unwrap()
                .local_disabled
        );
        assert_eq!(
            store.disable_saved_entry(&restored, &profile, setting),
            Ok(PersistenceStageOutcome::DurablyDisabled { storage_rev: 2 })
        );
        store
            .mark_clean_exit(&restored, ShutdownDeadline::from_millis(500))
            .unwrap();
    }
}

/// <summary>首次写入丢回执，重试又读不到格式。再次重试仍须核对首次任务，不能认领另一份待办。</summary>
#[test]
fn startup_preserves_known_task_across_failed_schema_retry() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [setting, _]) = runtime();
    let saved = save(&store, &host, &profile, setting);
    let delete =
        |runtime: &LocalNexusRuntime| store.delete_saved_entry(runtime, &profile, setting, false);
    store.metadata().interrupt_write(1, true);
    assert_eq!(
        delete(&host),
        Ok(
            PersistenceStageOutcome::RuntimeBlockedDurabilityUnconfirmed {
                storage_error: StorageError::WriteOutcomeUnknown,
            }
        )
    );
    let original = backend.get_entry(setting).unwrap().unwrap();
    backend.configure_faults(|faults| faults.schema_version_override = Some(u32::MAX));
    assert_eq!(
        delete(&host),
        Ok(
            PersistenceStageOutcome::RuntimeBlockedDurabilityUnconfirmed {
                storage_error: StorageError::CorruptedOrUnknownSchema,
            }
        )
    );
    backend.configure_faults(|faults| faults.schema_version_override = None);
    host.stop(ShutdownDeadline::from_millis(500)).unwrap();

    let mut changed = original.clone();
    let intent = changed.pending_intent.as_mut().unwrap();
    let alternate = StorageTaskId::from_bytes([7; 16]);
    intent.task_id = if intent.task_id == alternate {
        StorageTaskId::from_bytes([8; 16])
    } else {
        alternate
    };
    backend.put_entry(changed.clone()).unwrap();
    let (next, _, _) = runtime();
    let report = store.recover_on_startup(&next).unwrap();
    assert_eq!(
        report.entries,
        [EntryRecoveryOutcome::BlockedError {
            setting_id: setting,
            storage_error: Some(StorageError::LockConflict),
            runtime_error: None,
        }]
    );
    assert_eq!(delete(&next), Err(NexusError::Conflict));
    assert_eq!(backend.get_entry(setting).unwrap(), Some(changed));
    assert!(backend.vault_contains(saved.active_secret_ref.unwrap()));
    assert_eq!(
        store.mark_clean_exit(&next, ShutdownDeadline::from_millis(500)),
        Err(NexusError::Conflict)
    );
    backend.put_entry(original).unwrap();
    assert_eq!(
        delete(&next),
        Ok(PersistenceStageOutcome::DurablyDeletedCleaned { storage_rev: 2 })
    );
    assert!(!backend.vault_contains(saved.active_secret_ref.unwrap()));
    store
        .mark_clean_exit(&next, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>原待办仍在也不得跨绑定结算。即使记录随后被换成新范围，保存、应用和批准也不得绕过未决阻断。</summary>
#[test]
fn startup_changed_scope_cannot_settle_or_replace_a_pending_delete() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [setting, _]) = runtime();
    let saved = save(&store, &host, &profile, setting);
    store.metadata().interrupt_write(1, true);
    assert_eq!(
        store.delete_saved_entry(&host, &profile, setting, false),
        Ok(
            PersistenceStageOutcome::RuntimeBlockedDurabilityUnconfirmed {
                storage_error: StorageError::WriteOutcomeUnknown,
            }
        )
    );
    host.stop(ShutdownDeadline::from_millis(500)).unwrap();
    let pending = backend.get_entry(setting).unwrap().unwrap();
    let (next, _, _) = runtime_with_first(Some((1, 9, DESTINATION)));
    let report = store.recover_on_startup(&next).unwrap();
    assert_eq!(
        report.entries,
        [EntryRecoveryOutcome::BlockedError {
            setting_id: setting,
            storage_error: Some(StorageError::ScopeMismatch),
            runtime_error: None,
        }]
    );
    assert_eq!(backend.get_entry(setting).unwrap(), Some(pending.clone()));

    let mut replacement = saved.clone();
    replacement.binding_id = BindingId::from_bytes([9; 16]);
    replacement.state = PersistedEntryState::SavedAndApplied;
    backend.put_entry(replacement.clone()).unwrap();
    assert_eq!(
        store.save_local_credential(
            &next,
            &profile,
            setting,
            SecretInput::from_bytes(b"synthetic-new").unwrap()
        ),
        Err(StorageError::LockConflict)
    );
    assert_eq!(
        store.apply_saved_credential(&next, &profile, setting, 1, 0),
        Err(NexusError::Forbidden)
    );
    assert_eq!(
        store.approve_auto_recovery(&next, &profile, setting, 1),
        Err(NexusError::Conflict)
    );
    assert_eq!(
        store.delete_saved_entry(&next, &profile, setting, false),
        Err(NexusError::Conflict)
    );
    assert_eq!(backend.get_entry(setting).unwrap(), Some(replacement));
    assert!(backend.vault_contains(saved.active_secret_ref.unwrap()));
    assert_eq!(
        store.mark_clean_exit(&next, ShutdownDeadline::from_millis(500)),
        Err(NexusError::Conflict)
    );
    next.stop(ShutdownDeadline::from_millis(500)).unwrap();

    backend.put_entry(pending).unwrap();
    let (restored, _, _) = runtime();
    let report = store.recover_on_startup(&restored).unwrap();
    assert_eq!(
        report.entries,
        [EntryRecoveryOutcome::DeletedIgnored {
            setting_id: setting,
            storage_rev: 2
        }]
    );
    store
        .mark_clean_exit(&restored, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>首次保存的旧待办即使在两次读取中一致，也不能覆盖协调器仍掌握的停用证据。</summary>
#[test]
fn batch_cleanup_rejects_stale_save_during_disable() {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let store = manager(&backend);
    let (host, profile, [setting, _]) = runtime();
    let mut stale = save(&store, &host, &profile, setting);
    let reference = stale.active_secret_ref.take().unwrap();
    stale.active_secret_storage_rev = None;
    stale.storage_rev = 0;
    stale.pending_intent = Some(PendingStorageIntent {
        task_id: StorageTaskId::from_bytes([1; 16]),
        setting_id: setting,
        expected_storage_rev: 1,
        kind: PendingStorageOpKind::SaveNewVersion {
            new_secret_ref: reference,
            replacing_ref: None,
        },
        outcome_unknown: false,
    });
    store.metadata().interrupt_write(1, true);
    let disable = || store.disable_saved_entry(&host, &profile, setting);
    assert!(matches!(
        disable(),
        Ok(PersistenceStageOutcome::RuntimeBlockedDurabilityUnconfirmed { .. })
    ));
    let pending = backend.get_entry(setting).unwrap().unwrap();
    backend.put_entry(stale.clone()).unwrap();
    assert_eq!(
        store.reconcile_pending_cleanups(),
        Err(StorageError::LockConflict)
    );
    assert!(backend.vault_contains(reference));
    assert_eq!(backend.get_entry(setting).unwrap(), Some(stale));
    // 原设置在快照中遗漏时，同级清单也不能取得该引用的删除权。
    backend.put_entry(pending.clone()).unwrap();
    let sibling = save(&store, &host, &profile, SettingId::from_bytes([2; 16]));
    let mut changed = sibling.clone();
    changed.pending_cleanup_refs.push(reference);
    backend.put_entry(changed).unwrap();
    *store.metadata().omitted_entry.lock().unwrap() = Some(setting);
    assert_eq!(
        store.reconcile_pending_cleanups(),
        Err(StorageError::LockConflict)
    );
    assert!(backend.vault_contains(reference));
    backend.put_entry(sibling).unwrap();
    assert_eq!(
        disable(),
        Ok(PersistenceStageOutcome::DurablyDisabled { storage_rev: 2 })
    );
    assert!(backend.vault_contains(reference));
    store
        .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>同一删除任务中，原引用确实删完后允许只重试更早的退役版本，包括清单写入丢回执。</summary>
#[test]
fn batch_cleanup_keeps_confirmed_partial_progress_after_lost_ack() {
    for lose_ack in [false, true] {
        let backend = Arc::new(InMemoryPersistenceBackend::new());
        let store = manager(&backend);
        let (host, profile, [setting, _]) = runtime();
        let first = save(&store, &host, &profile, setting)
            .active_secret_ref
            .unwrap();
        let fail_first = || {
            backend.configure_faults(|f| f.next_vault_delete_err = Some(StorageError::Unavailable))
        };
        fail_first();
        let second = save(&store, &host, &profile, setting)
            .active_secret_ref
            .unwrap();
        store.metadata().interrupt_write(2, true);
        let delete = || store.delete_saved_entry(&host, &profile, setting, false);
        assert!(matches!(
            delete(),
            Ok(PersistenceStageOutcome::RuntimeBlockedDurabilityUnconfirmed { .. })
        ));
        fail_first();
        if lose_ack {
            store.metadata().interrupt_write(1, true);
            assert_eq!(
                store.reconcile_pending_cleanups(),
                Err(StorageError::WriteOutcomeUnknown)
            );
        } else {
            assert_eq!(store.reconcile_pending_cleanups(), Ok(1));
        }
        assert!(backend.vault_contains(first));
        assert!(!backend.vault_contains(second));
        assert_eq!(store.reconcile_pending_cleanups(), Ok(1));
        assert!(!backend.vault_contains(first));
        assert_eq!(
            delete(),
            Ok(PersistenceStageOutcome::DurablyDeletedCleaned { storage_rev: 3 })
        );
        store
            .mark_clean_exit(&host, ShutdownDeadline::from_millis(500))
            .unwrap();
    }
}
