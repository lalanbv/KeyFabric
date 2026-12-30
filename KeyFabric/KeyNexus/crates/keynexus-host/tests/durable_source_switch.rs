#![forbid(unsafe_code)]

//! KF-13 / G13 混合来源切换。同步模拟存储交错，使用合成配置，不访问真实上游。

#[path = "support/egress.rs"]
mod egress;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use keynexus_core::{AuthBuffer, SecretInput};
use keynexus_host::{
    DispatchedRoute, HostAuditSink, InMemoryPersistenceBackend, LocalNexusRuntime,
    LocalPersistenceManager, LocalSettingSpec, MetadataStoreBackend, ModelSpec, NexusBuilder,
    RegisteredLocalSetting, VerifiedConnection, compile_route_projection,
};
use keynexus_types::EgressNetworkPolicy;
use keynexus_types::limits::MAX_API_KEY_LEN;
use keynexus_types::{
    AllowedOperations, ApplicationId, AuthMode, BindingId, BlockedConfirmationReason,
    CanonicalDestination, CleanExitMarker, DisplayLabel, DurableSourceSwitchOutcome, EndpointId,
    ExistingEntryId, ExistingTarget, HostRunId, NexusError, NoAuthTarget, OperationKind,
    PersistedMetadataRecord, ProfileId, ProviderBinding, ProviderId, ProviderModelId,
    RunExitMarkerState, SelectedSource, SettingId, ShutdownDeadline, SlotAccessPolicy,
    SourceIntentRecord, SourceIntentRestoreOutcome, SourceIntentState, StorageError,
};
use keynexus_types::{
    HostAuditAction, HostAuditEvent, IntegrationLevel, RouteAdapterId, RouteAliasDef,
    RouteAliasTarget, RouteDraft, RouteId, RouteLeafTarget, RouteMode, VersionLabel,
};

const OP: OperationKind = OperationKind::OpenAiResponses;

/// <summary>使用同一套两个配置模拟跨宿主重启。两个配置可以独立切换。</summary>
fn host() -> (
    Arc<LocalNexusRuntime>,
    ProfileId,
    ProfileId,
    RegisteredLocalSetting,
) {
    let mut builder = NexusBuilder::new(ApplicationId::new("com.example.sources").unwrap());
    let mut register = |name: &str| {
        builder
            .register_profile(
                ProfileId::new(name).unwrap(),
                DisplayLabel::new(name).unwrap(),
            )
            .unwrap()
    };
    let work = register("work");
    let other = register("other");
    let reg = builder
        .register_local_setting(
            &work,
            LocalSettingSpec {
                label: DisplayLabel::new("Managed").unwrap(),
                slot_label: None,
                binding: ProviderBinding {
                    binding_id: BindingId::from_bytes([9; 16]),
                    provider_id: ProviderId::new("local").unwrap(),
                    endpoint_id: EndpointId::new("model").unwrap(),
                    destination: CanonicalDestination::parse_https(
                        "https://source.example.test/v1",
                    )
                    .unwrap(),
                    auth_mode: AuthMode::ApiKey,
                    allowed_operations: AllowedOperations::single(OP),
                },
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("model-a").unwrap(),
                    label: DisplayLabel::new("A").unwrap(),
                    operations: AllowedOperations::single(OP),
                    enabled: true,
                }],
            },
        )
        .unwrap();
    (
        Arc::new(builder.start_local().unwrap().runtime),
        work,
        other,
        reg,
    )
}

/// <summary>原有路径仅保留非秘密引用。</summary>
fn legacy() -> SelectedSource {
    SelectedSource::Existing(ExistingTarget {
        existing_id: ExistingEntryId::new("original").unwrap(),
        provider_model_id: None,
        operation: OP,
    })
}

/// <summary>可独立确认的无钥目标。</summary>
fn local() -> SelectedSource {
    SelectedSource::NoAuth(NoAuthTarget::loopback_http("http://127.0.0.1:8000/v1", OP).unwrap())
}

/// <summary>使用已登记的精确设置和模型标识。</summary>
fn managed(reg: &RegisteredLocalSetting) -> SelectedSource {
    SelectedSource::Nexus {
        setting_id: reg.setting_id,
        model_entry_id: reg.model_entry_ids[0],
        operation: OP,
    }
}

/// <summary>在后端写入前同步改变运行条件，区分待办和终态两次写入。</summary>
#[derive(Default)]
struct Store {
    backend: Arc<InMemoryPersistenceBackend>,
    before_schema_read: Mutex<Option<ReadHook>>,
    before_source_read: Mutex<Option<ReadHook>>,
    before_marker_read: Mutex<Option<ReadHook>>,
    before_write: Mutex<Option<WriteHook>>,
    fail_next_put: std::sync::atomic::AtomicBool,
    lose_startup_ack: std::sync::atomic::AtomicBool,
}

type ReadHook = Box<dyn FnOnce() + Send>;
type WriteHook = Box<dyn FnOnce(&SourceIntentRecord) + Send>;
type Manager = LocalPersistenceManager<Arc<InMemoryPersistenceBackend>, Arc<Store>>;
type AuditHook = Box<dyn FnOnce(&HostAuditEvent) + Send>;

/// <summary>在终态发布后的审计回调中启动下一次切换，确定性复现连续切换交错。</summary>
struct SwitchAuditHook(Mutex<Option<AuditHook>>);

impl HostAuditSink for SwitchAuditHook {
    /// <summary>只模拟回调，不提供审计持久性。</summary>
    fn is_durable(&self) -> bool {
        false
    }

    /// <summary>只调用一次测试钩子，先释放锁再执行回调。</summary>
    fn record(&self, event: &HostAuditEvent) -> Result<(), NexusError> {
        if event.action == HostAuditAction::SourceSwitch {
            let hook = self.0.lock().unwrap().take();
            if let Some(hook) = hook {
                hook(event);
            }
        }
        Ok(())
    }
}

/// <summary>测试只写非秘密意图，安全库存储始终为空。</summary>
fn manager(store: &Arc<Store>) -> Arc<Manager> {
    Arc::new(LocalPersistenceManager::new(
        Arc::clone(&store.backend),
        Arc::clone(store),
    ))
}

impl Store {
    /// <summary>先归还钩子锁再模拟读取中断，后续重试仍能读取真实的测试记录。</summary>
    fn before_read(slot: &Mutex<Option<ReadHook>>) {
        let hook = slot.lock().unwrap().take();
        if let Some(hook) = hook {
            hook();
        }
    }

    /// <summary>只拦截下一次写入，调用钩子前归还锁，允许被测代码同步重入。</summary>
    fn on_write(&self, hook: impl FnOnce(&SourceIntentRecord) + Send + 'static) {
        *self.before_write.lock().unwrap() = Some(Box::new(hook));
    }
}

impl MetadataStoreBackend for Store {
    /// <summary>沿用参考后端结构版本。</summary>
    fn schema_version(&self) -> Result<u32, StorageError> {
        Self::before_read(&self.before_schema_read);
        self.backend.schema_version()
    }
    /// <summary>读取原退场标记，可在协调器持有标记锁时模拟重入。</summary>
    fn read_exit_marker(&self) -> Result<Option<CleanExitMarker>, StorageError> {
        Self::before_read(&self.before_marker_read);
        self.backend.read_exit_marker()
    }
    /// <summary>保留参考后端的退场语义。</summary>
    fn write_exit_marker(&self, marker: CleanExitMarker) -> Result<(), StorageError> {
        self.backend.write_exit_marker(marker)
    }
    /// <summary>读取指定条目。</summary>
    fn get_entry(&self, id: SettingId) -> Result<Option<PersistedMetadataRecord>, StorageError> {
        self.backend.get_entry(id)
    }
    /// <summary>返回当前非秘密清单。</summary>
    fn list_entries(&self) -> Result<Vec<PersistedMetadataRecord>, StorageError> {
        self.backend.list_entries()
    }
    /// <summary>委托参考后端原子提交。</summary>
    fn put_entry(&self, record: PersistedMetadataRecord) -> Result<(), StorageError> {
        self.backend.put_entry(record)
    }
    /// <summary>模拟启动时替换上次运行标记，也可在事务提交后丢失回执。</summary>
    fn atomic_startup_transition(
        &self,
        run: HostRunId,
        revoke: bool,
    ) -> Result<Vec<PersistedMetadataRecord>, StorageError> {
        let records = self.backend.atomic_startup_transition(run, revoke)?;
        if self.lose_startup_ack.swap(false, Ordering::SeqCst) {
            return Err(StorageError::WriteOutcomeUnknown);
        }
        Ok(records)
    }
    /// <summary>重读实际提交的来源记录。</summary>
    fn get_source_intent(
        &self,
        profile: &ProfileId,
    ) -> Result<Option<SourceIntentRecord>, StorageError> {
        Self::before_read(&self.before_source_read);
        self.backend.get_source_intent(profile)
    }
    /// <summary>在指定的持久化阶段注入一次交错。</summary>
    fn put_source_intent(&self, record: SourceIntentRecord) -> Result<(), StorageError> {
        let hook = self.before_write.lock().unwrap().take();
        if let Some(hook) = hook {
            hook(&record);
        }
        if self.fail_next_put.swap(false, Ordering::SeqCst) {
            // 模拟原子写入已经提交，调用端只收到结果未知。
            self.backend.put_source_intent(record)?;
            return Err(StorageError::WriteOutcomeUnknown);
        }
        self.backend.put_source_intent(record)
    }
}

/// <summary>另一配置正在核对运行标记时只返回可重试的忙碌，不改变选择或持久化记录。</summary>
#[test]
fn source_operations_can_retry_after_run_marker_contention() {
    let store = Arc::new(Store::default());
    let mgr = manager(&store);
    let (rt, work, other, _) = host();
    let original = rt.confirm_source_selection(&other, 0, legacy()).unwrap();
    let nested_mgr = Arc::downgrade(&mgr);
    let running = Arc::clone(&rt);
    let nested_profile = other.clone();
    let expected = original.clone();
    *store.before_marker_read.lock().unwrap() = Some(Box::new(move || {
        let mgr = nested_mgr.upgrade().unwrap();
        assert_eq!(
            mgr.record_initial_source_intent(&running, &nested_profile),
            Err(NexusError::Busy)
        );
        assert_eq!(
            mgr.switch_source_durably(
                &running,
                &nested_profile,
                expected.selection_rev,
                local(),
                ShutdownDeadline::from_millis(0)
            ),
            Err(NexusError::Busy)
        );
        assert_eq!(
            running.source_intent_record(&nested_profile).unwrap(),
            expected
        );
        assert_eq!(
            mgr.metadata().get_source_intent(&nested_profile).unwrap(),
            None
        );
        drop(running.begin_dispatch(&nested_profile).unwrap());
    }));

    mgr.record_initial_source_intent(&rt, &work).unwrap();
    assert_eq!(
        mgr.record_initial_source_intent(&rt, &other),
        Ok(original.clone())
    );
    assert!(matches!(
        mgr.switch_source_durably(
            &rt,
            &other,
            original.selection_rev,
            local(),
            ShutdownDeadline::from_millis(50)
        ),
        Ok(DurableSourceSwitchOutcome::Committed(record)) if record.selection_rev == original.selection_rev + 1
    ));
    mgr.mark_clean_exit(&rt, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>切换失败保留用户目标，旧来源和新来源均不得接收新派发。</summary>
fn assert_held(runtime: &LocalNexusRuntime, profile: &ProfileId, target: SelectedSource, rev: u64) {
    let current = runtime.source_intent_record(profile).unwrap();
    assert_eq!(
        current.state,
        SourceIntentState::BlockedPendingConfirmation {
            reason: BlockedConfirmationReason::SwitchOutcomeUnknown,
            last_intended: Some(target),
        }
    );
    assert_eq!(current.selection_rev, rev);
    assert_eq!(
        runtime.begin_dispatch(profile).err(),
        Some(NexusError::Forbidden)
    );
}

/// <summary>高层调用超时后没有可交还的切换句柄，必须保留待办并允许排空后明确重试。</summary>
#[test]
fn timed_out_durable_switch_blocks_only_its_profile_and_can_be_retried() {
    let store = Arc::new(Store::default());
    let mgr = manager(&store);
    let (rt, work, other, _) = host();
    rt.confirm_source_selection(&work, 0, legacy()).unwrap();
    rt.confirm_source_selection(&other, 0, legacy()).unwrap();
    mgr.record_initial_source_intent(&rt, &work).unwrap();
    let old = rt.begin_dispatch(&work).unwrap();
    assert_eq!(
        mgr.switch_source_durably(&rt, &work, 1, local(), ShutdownDeadline::from_millis(0)),
        Err(NexusError::ShutdownTimeout)
    );
    assert_held(&rt, &work, local(), 1);
    let saved = store.get_source_intent(&work).unwrap().unwrap();
    assert!(
        matches!(saved.state, SourceIntentState::PendingSwitch { target, .. } if target == local())
    );
    assert_eq!(
        rt.confirm_source_selection(&work, 1, local()),
        Err(NexusError::Busy)
    );
    assert!(matches!(
        rt.begin_dispatch(&other),
        Ok(DispatchedRoute::Existing(_))
    ));
    assert_eq!(
        mgr.mark_clean_exit(&rt, ShutdownDeadline::from_millis(0)),
        Err(NexusError::Conflict)
    );
    drop(old);
    assert!(matches!(
        mgr.restore_mixed_source_intent_on_startup(&rt, &work),
        Ok(SourceIntentRestoreOutcome::BlockedPendingConfirmation {
            reason: BlockedConfirmationReason::SwitchOutcomeUnknown,
            ..
        })
    ));
    assert_eq!(
        mgr.mark_clean_exit(&rt, ShutdownDeadline::from_millis(0)),
        Err(NexusError::Conflict)
    );
    let committed = mgr
        .switch_source_durably(&rt, &work, 1, local(), ShutdownDeadline::from_millis(50))
        .unwrap();
    let current = rt.source_intent_record(&work).unwrap();
    assert_eq!(
        committed,
        DurableSourceSwitchOutcome::Committed(current.clone())
    );
    assert_eq!(current.selection_rev, 2);
    assert_eq!(store.get_source_intent(&work).unwrap(), Some(current));
    assert!(matches!(
        rt.begin_dispatch(&work),
        Ok(DispatchedRoute::NoAuth(_))
    ));
    mgr.mark_clean_exit(&rt, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>终态确认前后发生停用或停用后重新启用，都不能沿用先前的切换选择。</summary>
#[test]
fn managed_switch_must_keep_its_dispatch_revision_through_both_writes() {
    for during_final in [false, true] {
        for reenable in [false, true] {
            let store = Arc::new(Store::default());
            let mgr = manager(&store);
            let (rt, work, _, reg) = host();
            let target = managed(&reg);
            let running = Arc::clone(&rt);
            let change = move |record: &SourceIntentRecord| {
                let profile = &record.profile_id;
                assert_eq!(
                    running.begin_dispatch(profile).err(),
                    Some(NexusError::Busy)
                );
                running
                    .set_setting_disabled(profile, reg.setting_id, true)
                    .unwrap();
                if reenable {
                    running
                        .set_setting_disabled(profile, reg.setting_id, false)
                        .unwrap();
                }
            };
            if during_final {
                let inner = Arc::clone(&store);
                store.on_write(move |_| {
                    inner.on_write(change);
                });
            } else {
                store.on_write(change);
            }
            let err = if reenable {
                NexusError::Conflict
            } else {
                NexusError::Forbidden
            };
            assert_eq!(
                mgr.switch_source_durably(
                    &rt,
                    &work,
                    0,
                    target.clone(),
                    ShutdownDeadline::from_millis(50)
                ),
                Err(err)
            );
            let durable = store.get_source_intent(&work).unwrap().unwrap();
            assert_eq!(durable.selection_rev, u64::from(during_final));
            assert_held(&rt, &work, target, durable.selection_rev);
            assert_eq!(
                mgr.mark_clean_exit(&rt, ShutdownDeadline::from_millis(0)),
                Err(NexusError::Conflict)
            );
            assert!(matches!(
                mgr.switch_source_durably(
                    &rt,
                    &work,
                    durable.selection_rev,
                    legacy(),
                    ShutdownDeadline::from_millis(50)
                ),
                Ok(DurableSourceSwitchOutcome::Committed(_))
            ));
            mgr.mark_clean_exit(&rt, ShutdownDeadline::from_millis(500))
                .unwrap();
        }
    }
}

/// <summary>旧的启动记录不能覆盖用户的新选择，待确认状态也不能被同一份旧来源解开。</summary>
#[test]
fn stale_restore_does_not_reopen_the_previous_source() {
    let store = Arc::new(Store::default());
    let mgr = manager(&store);
    let (rt, work, _, _) = host();
    rt.confirm_source_selection(&work, 0, legacy()).unwrap();
    let old = mgr.record_initial_source_intent(&rt, &work).unwrap();
    let selected = rt.confirm_source_selection(&work, 1, local()).unwrap();
    assert_eq!(
        mgr.restore_mixed_source_intent_on_startup(&rt, &work),
        Err(NexusError::Conflict)
    );
    assert_eq!(rt.source_intent_record(&work).unwrap(), selected);
    // 旧待办在恢复时会转为待确认，同样不能以较新的版本重新挂到当前选择上。
    store
        .put_source_intent(SourceIntentRecord {
            state: SourceIntentState::PendingSwitch {
                switch_id: keynexus_types::SwitchId::from_bytes([7; 16]),
                target: legacy(),
            },
            ..old.clone()
        })
        .unwrap();
    assert_eq!(
        mgr.restore_mixed_source_intent_on_startup(&rt, &work),
        Err(NexusError::Conflict)
    );
    assert_eq!(rt.source_intent_record(&work).unwrap(), selected);
    let blocked = rt
        .block_profile_pending_confirmation(&work, BlockedConfirmationReason::SwitchOutcomeUnknown)
        .unwrap();
    assert_eq!(
        rt.apply_restored_source_intent(&work, old.state, blocked.selection_rev),
        Err(NexusError::Conflict)
    );
    assert_eq!(rt.source_intent_record(&work).unwrap(), blocked);
    rt.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>本代明确确认并耐久写入后，再调用启动恢复不得撤掉已通过的选择。</summary>
#[test]
fn startup_restore_cannot_replace_a_current_durable_selection() {
    for use_switch in [false, true] {
        let store = Arc::new(Store::default());
        let mgr = manager(&store);
        let (rt, work, _, _) = host();
        assert!(!mgr.recover_on_startup(&rt).unwrap().clean_previous_exit);
        let selected = if use_switch {
            let DurableSourceSwitchOutcome::Committed(record) = mgr
                .switch_source_durably(&rt, &work, 0, local(), ShutdownDeadline::from_millis(50))
                .unwrap()
            else {
                panic!("首次耐久切换应确认终态");
            };
            record
        } else {
            rt.confirm_source_selection(&work, 0, legacy()).unwrap();
            mgr.record_initial_source_intent(&rt, &work).unwrap()
        };
        assert_eq!(
            mgr.restore_mixed_source_intent_on_startup(&rt, &work),
            Err(NexusError::Conflict)
        );
        assert_eq!(rt.source_intent_record(&work).unwrap(), selected);
        assert_eq!(
            store.get_source_intent(&work).unwrap(),
            Some(selected.clone())
        );
        drop(rt.begin_dispatch(&work).unwrap());
        mgr.mark_clean_exit(&rt, ShutdownDeadline::from_millis(500))
            .unwrap();

        let (next, _, _, _) = host();
        assert!(mgr.recover_on_startup(&next).unwrap().clean_previous_exit);
        assert_eq!(
            mgr.restore_mixed_source_intent_on_startup(&next, &work),
            Ok(SourceIntentRestoreOutcome::Resumed(selected))
        );
        next.stop(ShutdownDeadline::from_millis(500)).unwrap();
    }
}

/// <summary>新一代复用协调器时不继承旧运行的内存阻断，耐久待办仍由后端检查。</summary>
#[test]
fn reused_manager_does_not_inherit_previous_run_source_hold() {
    let store = Arc::new(Store::default());
    let mgr = manager(&store);
    let (previous, work, other, _) = host();
    assert!(
        !mgr.recover_on_startup(&previous)
            .unwrap()
            .clean_previous_exit
    );
    assert!(matches!(
        mgr.restore_mixed_source_intent_on_startup(&previous, &work),
        Ok(SourceIntentRestoreOutcome::BlockedPendingConfirmation {
            reason: BlockedConfirmationReason::CorruptedOrIncompleteIntent,
            ..
        })
    ));
    assert_eq!(
        mgr.mark_clean_exit(&previous, ShutdownDeadline::from_millis(0)),
        Err(NexusError::Conflict)
    );
    previous.stop(ShutdownDeadline::from_millis(500)).unwrap();
    assert_eq!(store.get_source_intent(&work).unwrap(), None);

    let mut builder = NexusBuilder::new(ApplicationId::new("com.example.sources").unwrap());
    builder
        .register_profile(other, DisplayLabel::new("Other").unwrap())
        .unwrap();
    let next = builder.start_local().unwrap().runtime;
    assert!(!mgr.recover_on_startup(&next).unwrap().clean_previous_exit);
    mgr.mark_clean_exit(&next, ShutdownDeadline::from_millis(500))
        .unwrap();
    assert_eq!(
        store.read_exit_marker().unwrap(),
        Some(CleanExitMarker {
            last_host_run_id: next.host_run_id(),
            state: RunExitMarkerState::CleanExit,
            restored_from_backup: false,
        })
    );
}

/// <summary>损坏的退场标记被本次运行标记覆盖后，原有来源仍须等待用户确认。</summary>
#[test]
fn corrupted_exit_marker_is_remembered_during_source_restoration() {
    let store = Arc::new(Store::default());
    let mgr = manager(&store);
    let (previous, work, _, _) = host();
    previous
        .confirm_source_selection(&work, 0, legacy())
        .unwrap();
    mgr.record_initial_source_intent(&previous, &work).unwrap();
    previous.stop(ShutdownDeadline::from_millis(500)).unwrap();
    store
        .write_exit_marker(CleanExitMarker {
            last_host_run_id: previous.host_run_id(),
            state: RunExitMarkerState::CorruptedOrUnknown,
            restored_from_backup: false,
        })
        .unwrap();
    let (fresh, _, _, _) = host();
    // 宿主已加载更新的无钥来源。损坏的标记仍须阻断，但不能把旧目标挂到新版本上。
    fresh
        .apply_restored_source_intent(&work, SourceIntentState::Active(local()), 4)
        .unwrap();
    mgr.recover_on_startup(&fresh).unwrap();
    assert!(matches!(
        mgr.restore_mixed_source_intent_on_startup(&fresh, &work),
        Ok(SourceIntentRestoreOutcome::BlockedPendingConfirmation {
            reason: BlockedConfirmationReason::RestartRequiresConfirmation,
            ..
        })
    ));
    let current = fresh.source_intent_record(&work).unwrap();
    assert_eq!(current.selection_rev, 4);
    assert!(
        matches!(current.state, SourceIntentState::BlockedPendingConfirmation {
        last_intended: Some(target), ..
    } if target == local())
    );
    assert_eq!(
        fresh.begin_dispatch(&work).err(),
        Some(NexusError::Forbidden)
    );
    fresh.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>普通重启和备份恢复均须核对受管目标，只有目标失效才额外阻断完整退场。</summary>
#[test]
fn restored_managed_target_controls_clean_exit_but_never_opens_dispatch() {
    for backup in [false, true] {
        check_managed_restore(backup, true);
        check_managed_restore(backup, false);
    }
}

/// <summary>用本次目录的精确目标或缺失设置构造旧记录，验证恢复结果和显式了结范围。</summary>
fn check_managed_restore(backup: bool, registered: bool) {
    let store = Arc::new(Store::default());
    let mgr = manager(&store);
    let (rt, work, other, reg) = host();
    let target = if registered {
        managed(&reg)
    } else {
        SelectedSource::Nexus {
            setting_id: SettingId::from_bytes([0xde; 16]),
            model_entry_id: reg.model_entry_ids[0],
            operation: OP,
        }
    };
    let saved = SourceIntentRecord {
        profile_id: work.clone(),
        selection_rev: 1,
        state: SourceIntentState::Active(target.clone()),
    };
    store.put_source_intent(saved).unwrap();
    store
        .write_exit_marker(CleanExitMarker {
            last_host_run_id: HostRunId::from_bytes([0x21; 16]),
            state: RunExitMarkerState::CleanExit,
            restored_from_backup: false,
        })
        .unwrap();
    if backup {
        store.backend.simulate_backup_restore();
    }
    assert_eq!(
        mgr.recover_on_startup(&rt).unwrap().clean_previous_exit,
        !backup
    );
    let durable = store.get_source_intent(&work).unwrap().unwrap();
    rt.confirm_source_selection(&other, 0, legacy()).unwrap();

    let reason = if registered {
        BlockedConfirmationReason::RestartRequiresConfirmation
    } else {
        BlockedConfirmationReason::CorruptedOrIncompleteIntent
    };
    assert_eq!(
        mgr.restore_mixed_source_intent_on_startup(&rt, &work),
        Ok(SourceIntentRestoreOutcome::BlockedPendingConfirmation {
            record: SourceIntentRecord {
                state: SourceIntentState::BlockedPendingConfirmation {
                    reason,
                    last_intended: Some(target),
                },
                ..durable.clone()
            },
            reason,
        })
    );
    assert_eq!(rt.begin_dispatch(&work).err(), Some(NexusError::Forbidden));
    assert_eq!(store.get_source_intent(&work).unwrap(), Some(durable));
    if registered {
        mgr.mark_clean_exit(&rt, ShutdownDeadline::from_millis(500))
            .unwrap();
        return;
    }
    assert_eq!(
        mgr.mark_clean_exit(&rt, ShutdownDeadline::from_millis(500)),
        Err(NexusError::Conflict)
    );
    drop(rt.begin_dispatch(&other).unwrap());
    assert!(matches!(
        mgr.switch_source_durably(&rt, &work, 1, local(), ShutdownDeadline::from_millis(50)),
        Ok(DurableSourceSwitchOutcome::Committed(_))
    ));
    mgr.mark_clean_exit(&rt, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>旧切换待办不能覆盖较新目标或选择版本，仍要保留阻断的具体原因。</summary>
#[test]
fn stale_pending_restore_preserves_newer_target_and_specific_hold_reason() {
    let store = Arc::new(Store::default());
    let mgr = manager(&store);
    let (rt, work, _, _) = host();
    assert!(!mgr.recover_on_startup(&rt).unwrap().clean_previous_exit);
    rt.apply_restored_source_intent(&work, SourceIntentState::Active(local()), 4)
        .unwrap();
    let pending = SourceIntentRecord {
        profile_id: work.clone(),
        selection_rev: 1,
        state: SourceIntentState::PendingSwitch {
            switch_id: keynexus_types::SwitchId::from_bytes([9; 16]),
            target: legacy(),
        },
    };
    store.put_source_intent(pending.clone()).unwrap();
    let reason = BlockedConfirmationReason::SwitchOutcomeUnknown;
    let blocked = SourceIntentRecord {
        profile_id: work.clone(),
        selection_rev: 4,
        state: SourceIntentState::BlockedPendingConfirmation {
            reason,
            last_intended: Some(local()),
        },
    };
    assert_eq!(
        mgr.restore_mixed_source_intent_on_startup(&rt, &work),
        Ok(SourceIntentRestoreOutcome::BlockedPendingConfirmation {
            record: blocked,
            reason,
        })
    );
    assert_eq!(rt.begin_dispatch(&work).err(), Some(NexusError::Forbidden));
    assert_eq!(store.get_source_intent(&work).unwrap(), Some(pending));
    assert_eq!(
        mgr.mark_clean_exit(&rt, ShutdownDeadline::from_millis(0)),
        Err(NexusError::Conflict)
    );
    rt.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>同一配置在初始写入和两阶段切换时都应拒绝重复保存、启动恢复及抢占。其他配置继续工作。</summary>
#[test]
fn storage_callbacks_cannot_take_over_the_same_profile() {
    for initial in [true, false] {
        let store = Arc::new(Store::default());
        let mgr = manager(&store);
        let (rt, work, other, _) = host();
        let selected = rt.confirm_source_selection(&work, 0, legacy()).unwrap();
        let nested = Arc::downgrade(&mgr);
        let running = Arc::clone(&rt);
        store.on_write(move |record| {
            let mgr = nested.upgrade().unwrap();
            let profile = &record.profile_id;
            let deadline = ShutdownDeadline::from_millis(0);
            assert_eq!(
                running.begin_dispatch(profile).err(),
                Some(NexusError::Busy)
            );
            assert_eq!(
                mgr.switch_source_durably(&running, profile, 1, local(), deadline),
                Err(NexusError::Busy)
            );
            assert_eq!(
                running.confirm_source_selection(profile, 1, local()),
                Err(NexusError::Busy)
            );
            assert_eq!(
                mgr.restore_mixed_source_intent_on_startup(&running, profile),
                Err(NexusError::Busy)
            );
            assert_eq!(
                mgr.record_initial_source_intent(&running, profile),
                Err(NexusError::Busy)
            );
            assert_eq!(
                running.apply_restored_source_intent(
                    profile,
                    SourceIntentState::Active(legacy()),
                    1
                ),
                Err(NexusError::Busy)
            );
            assert_eq!(running.source_intent_record(profile).unwrap(), *record);
            assert!(matches!(
                mgr.switch_source_durably(&running, &other, 0, local(), deadline),
                Ok(DurableSourceSwitchOutcome::Committed(_))
            ));
            assert_eq!(
                mgr.mark_clean_exit(&running, deadline),
                Err(NexusError::Busy)
            );
        });
        if initial {
            assert_eq!(
                mgr.record_initial_source_intent(&rt, &work),
                Ok(selected.clone())
            );
            assert_eq!(store.get_source_intent(&work).unwrap(), Some(selected));
        }
        assert!(matches!(
            mgr.switch_source_durably(&rt, &work, 1, local(), ShutdownDeadline::from_millis(50)),
            Ok(DurableSourceSwitchOutcome::Committed(_))
        ));
        mgr.mark_clean_exit(&rt, ShutdownDeadline::from_millis(500))
            .unwrap();
    }
}

/// <summary>先前切换的成功不能抹掉下一次切换在审计回调期间登记的退场阻断。</summary>
#[test]
fn published_switch_does_not_clear_a_reentrant_switch_hold() {
    let store = Arc::new(Store::default());
    let mgr = manager(&store);
    let (rt, work, _, _) = host();
    let nested_runtime = Arc::downgrade(&rt);
    let nested_store = Arc::clone(&store);
    let nested_mgr = Arc::clone(&mgr);
    let nested_profile = work.clone();
    let hook: AuditHook = Box::new(move |event| {
        assert_eq!(event.rev, Some(1));
        let runtime = nested_runtime.upgrade().unwrap();
        assert_eq!(
            nested_mgr.mark_clean_exit(&runtime, ShutdownDeadline::from_millis(0)),
            Err(NexusError::Busy)
        );
        assert_eq!(
            nested_mgr.restore_mixed_source_intent_on_startup(&runtime, &nested_profile),
            Err(NexusError::Conflict)
        );
        nested_store.fail_next_put.store(true, Ordering::SeqCst);
        assert!(matches!(
            nested_mgr.switch_source_durably(
                &runtime,
                &nested_profile,
                1,
                local(),
                ShutdownDeadline::from_millis(50)
            ),
            Ok(DurableSourceSwitchOutcome::BlockedSwitchOutcomeUnknown {
                storage_error: StorageError::WriteOutcomeUnknown,
                ..
            })
        ));
    });
    rt.set_host_audit_sink(Some(Arc::new(SwitchAuditHook(Mutex::new(Some(hook))))))
        .unwrap();

    assert!(matches!(
        mgr.switch_source_durably(&rt, &work, 0, legacy(), ShutdownDeadline::from_millis(50)),
        Ok(DurableSourceSwitchOutcome::Committed(record)) if record.selection_rev == 1
    ));
    assert_held(&rt, &work, local(), 1);
    assert_eq!(
        mgr.mark_clean_exit(&rt, ShutdownDeadline::from_millis(0)),
        Err(NexusError::Conflict)
    );
    assert!(matches!(
        store.read_exit_marker().unwrap(),
        Some(CleanExitMarker {
            state: RunExitMarkerState::Running,
            ..
        })
    ));
    assert!(matches!(
        mgr.switch_source_durably(&rt, &work, 1, local(), ShutdownDeadline::from_millis(50)),
        Ok(DurableSourceSwitchOutcome::Committed(record)) if record.selection_rev == 2
    ));
    mgr.mark_clean_exit(&rt, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>初始来源写入期间，路由不能新建尝试，已准备的尝试也不能取得认证。写入结束后恢复准入。</summary>
#[test]
fn initial_write_pauses_route_preparation_and_admission() {
    let store = Arc::new(Store::default());
    let mgr = manager(&store);
    let (rt, work, _, reg) = host();
    rt.local_admin(reg.slot_id)
        .unwrap()
        .set_local(
            0,
            SecretInput::from_bytes(b"kf_synth_source_route").unwrap(),
        )
        .unwrap();
    let route_id = RouteId::from_bytes([1; 16]);
    let alias = ProviderModelId::new("alias").unwrap();
    let leaf = RouteLeafTarget {
        setting_id: reg.setting_id,
        model_entry_id: reg.model_entry_ids[0],
        binding_id: BindingId::from_bytes([9; 16]),
        operation: OP,
        is_gateway_entry: false,
        opaque_downstream_accepted: false,
    };
    let draft = RouteDraft {
        route_id,
        profile_id: work.clone(),
        adapter_id: RouteAdapterId::from_bytes([2; 16]),
        source_version: VersionLabel::new("1.0").unwrap(),
        mode: RouteMode::Aggregation,
        verification_level: IntegrationLevel::RouteEgress,
        allowed_operations: AllowedOperations::single(OP),
        aliases: vec![RouteAliasDef {
            wire_model_id: alias.clone(),
            target: RouteAliasTarget::Leaf(leaf),
            is_explicit_default: false,
            enabled: true,
        }],
        groups: Vec::new(),
        uninterpreted_semantics: Vec::new(),
        pure_preference_only: false,
        estimated_projection_bytes: 512,
    };
    let projection = compile_route_projection(&draft).unwrap();
    let ticket = rt.approve_route_draft(draft, 0, 0, 100, 20).unwrap();
    rt.publish_route_projection(ticket, projection, 101)
        .unwrap();

    // 同一份已核验连接在登记前准备，在回调内被拒绝后仍可在登记完成时使用一次。
    let attempt = Arc::new(
        rt.prepare_route_attempt(&work, route_id, Some(&alias), leaf)
            .unwrap(),
    );
    let connection = Arc::new(
        VerifiedConnection::verify_route_with_egress_policy(
            &attempt,
            &crate::egress::synthetic_direct(
                &CanonicalDestination::parse_https("https://source.example.test/v1").unwrap(),
                "source.example.test",
            ),
            &EgressNetworkPolicy::public_direct(),
        )
        .unwrap(),
    );
    let running = Arc::clone(&rt);
    let retry_alias = alias.clone();
    let prepared = Arc::clone(&attempt);
    let verified = Arc::clone(&connection);
    store.on_write(move |record| {
        assert_eq!(
            running
                .prepare_route_attempt(&record.profile_id, route_id, Some(&alias), leaf)
                .err(),
            Some(NexusError::Busy)
        );
        let mut out = AuthBuffer::<MAX_API_KEY_LEN>::new();
        assert_eq!(
            running.admit_route_attempt_record_into(&prepared, &verified, &mut out),
            Err(NexusError::Busy)
        );
        assert!(out.is_empty());
    });
    mgr.record_initial_source_intent(&rt, &work).unwrap();
    let mut out = AuthBuffer::<MAX_API_KEY_LEN>::new();
    rt.admit_route_attempt_record_into(&attempt, &connection, &mut out)
        .unwrap();
    assert_eq!(out.as_bytes(), b"kf_synth_source_route");
    out.clear();
    Arc::into_inner(attempt).unwrap().finish();

    // 未知结果后改选受管来源，普通与路由准备均须等待耐久确认。
    interrupt_write(&store, true);
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            mgr.record_initial_source_intent(&rt, &work)
        }))
        .is_err()
    );
    let confirmed = rt
        .confirm_source_selection(&work, 0, managed(&reg))
        .unwrap();
    let prepare = || rt.prepare_route_attempt(&work, route_id, Some(&retry_alias), leaf);
    assert_eq!(prepare().err(), Some(NexusError::Forbidden));
    assert_eq!(
        rt.prepare_selected_dispatch(&work).err(),
        Some(NexusError::Forbidden)
    );
    assert_eq!(mgr.record_initial_source_intent(&rt, &work), Ok(confirmed));
    prepare().unwrap().finish();
    drop(rt.prepare_selected_dispatch(&work).unwrap());
    mgr.mark_clean_exit(&rt, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>分两步调用的接口仍由原句柄继续排空。旧句柄不能影响新的切换。</summary>
#[test]
fn manual_switch_still_accepts_the_original_handle_after_timeout() {
    let (rt, work, _, _) = host();
    rt.confirm_source_selection(&work, 0, legacy()).unwrap();
    let old = rt.begin_dispatch(&work).unwrap();
    let (handle, pending) = rt.begin_source_switch(&work, 1, local()).unwrap();
    assert_eq!(
        rt.complete_source_switch(&handle, ShutdownDeadline::from_millis(0)),
        Err(NexusError::ShutdownTimeout)
    );
    assert_eq!(rt.source_intent_record(&work).unwrap(), pending);
    drop(old);
    assert_eq!(
        rt.complete_source_switch(&handle, ShutdownDeadline::from_millis(50))
            .unwrap()
            .selection_rev,
        2
    );
    let (next, record) = rt.begin_source_switch(&work, 2, legacy()).unwrap();
    assert_eq!(
        rt.mark_source_switch_unknown(handle),
        Err(NexusError::Conflict)
    );
    assert_eq!(rt.source_intent_record(&work).unwrap(), record);
    rt.abort_source_switch_if_uncommitted(next).unwrap();
    rt.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>启动恢复不能直接发布已保存的受管目标，也不能恢复没有运行句柄的待切换状态。</summary>
#[test]
fn direct_restore_uses_the_same_restart_rules_as_persistent_restore() {
    for pending in [false, true] {
        let (rt, work, _, reg) = host();
        let state = if pending {
            SourceIntentState::PendingSwitch {
                switch_id: keynexus_types::SwitchId::from_bytes([8; 16]),
                target: legacy(),
            }
        } else {
            SourceIntentState::Active(managed(&reg))
        };
        let expected = SourceIntentRecord {
            profile_id: work.clone(),
            selection_rev: 3,
            state: state.clone(),
        }
        .into_post_restart_state();
        let restored = rt.apply_restored_source_intent(&work, state, 3).unwrap();
        assert_eq!(restored.state, expected);
        assert_eq!(rt.begin_dispatch(&work).err(), Some(NexusError::Forbidden));
        rt.stop(ShutdownDeadline::from_millis(500)).unwrap();
    }
}

/// <summary>备份恢复后只重批一个配置，即使另一个配置未加载过，也不能在正常退出后恢复旧决定。</summary>
#[test]
fn only_explicitly_reconfirmed_sources_resume_after_a_backup() {
    let store = Arc::new(Store::default());
    let mgr = manager(&store);
    let (original, work, other, _) = host();
    for profile in [&work, &other] {
        original
            .confirm_source_selection(profile, 0, legacy())
            .unwrap();
        mgr.record_initial_source_intent(&original, profile)
            .unwrap();
    }
    mgr.mark_clean_exit(&original, ShutdownDeadline::from_millis(500))
        .unwrap();
    store.backend.simulate_backup_restore();
    let (restored, _, _, _) = host();
    mgr.recover_on_startup(&restored).unwrap();
    assert!(matches!(
        mgr.restore_mixed_source_intent_on_startup(&restored, &work),
        Ok(SourceIntentRestoreOutcome::BlockedPendingConfirmation { .. })
    ));
    assert!(matches!(
        mgr.switch_source_durably(
            &restored,
            &work,
            1,
            local(),
            ShutdownDeadline::from_millis(50)
        ),
        Ok(DurableSourceSwitchOutcome::Committed(_))
    ));
    mgr.mark_clean_exit(&restored, ShutdownDeadline::from_millis(500))
        .unwrap();
    let (later, _, _, _) = host();
    mgr.recover_on_startup(&later).unwrap();
    assert!(matches!(
        mgr.restore_mixed_source_intent_on_startup(&later, &work),
        Ok(SourceIntentRestoreOutcome::Resumed(_))
    ));
    assert!(matches!(
        later.begin_dispatch(&work),
        Ok(DispatchedRoute::NoAuth(_))
    ));
    assert!(matches!(
        mgr.restore_mixed_source_intent_on_startup(&later, &other),
        Ok(SourceIntentRestoreOutcome::BlockedPendingConfirmation {
            reason: BlockedConfirmationReason::RestartRequiresConfirmation,
            ..
        })
    ));
    assert_eq!(
        later.begin_dispatch(&other).err(),
        Some(NexusError::Forbidden)
    );
    mgr.mark_clean_exit(&later, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>目标投影未就绪或模型已停用时不登记切换。恢复后改名不会废止已经复核的派发版本。</summary>
#[test]
fn switch_checks_target_readiness_but_allows_display_changes() {
    let store = Arc::new(Store::default());
    let mgr = manager(&store);
    let (rt, work, _, reg) = host();
    let switch = || {
        mgr.switch_source_durably(
            &rt,
            &work,
            0,
            managed(&reg),
            ShutdownDeadline::from_millis(50),
        )
    };
    let rev = rt
        .set_model_enabled(&work, reg.setting_id, 0, reg.model_entry_ids[0], false)
        .unwrap();
    assert_eq!(switch(), Err(NexusError::ModelDisabled));
    let rev = rt
        .set_model_enabled(&work, reg.setting_id, rev, reg.model_entry_ids[0], true)
        .unwrap();
    let build = rt
        .begin_setting_projection_update(&work, reg.setting_id)
        .unwrap();
    assert_eq!(switch(), Err(NexusError::Unavailable));
    assert_eq!(store.get_source_intent(&work).unwrap(), None);
    rt.publish_setting_projection(build).unwrap();
    let running = Arc::clone(&rt);
    let setting = reg.setting_id;
    store.on_write(move |pending| {
        running
            .rename_setting(
                &pending.profile_id,
                setting,
                rev,
                DisplayLabel::new("Renamed").unwrap(),
            )
            .unwrap();
    });
    assert!(matches!(
        switch(),
        Ok(DurableSourceSwitchOutcome::Committed(_))
    ));
    mgr.mark_clean_exit(&rt, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>版本到达上限时拒绝进入切换态，不污染持久化待办。</summary>
#[test]
fn exhausted_selection_revision_preserves_the_last_active_source() {
    let store = Arc::new(Store::default());
    let mgr = manager(&store);
    let (rt, work, _, _) = host();
    let last = rt
        .apply_restored_source_intent(&work, SourceIntentState::Active(legacy()), u64::MAX - 1)
        .unwrap();
    assert_eq!(
        mgr.switch_source_durably(
            &rt,
            &work,
            last.selection_rev,
            local(),
            ShutdownDeadline::from_millis(0)
        ),
        Err(NexusError::Unavailable)
    );
    assert_eq!(rt.source_intent_record(&work).unwrap(), last);
    assert_eq!(store.get_source_intent(&work).unwrap(), None);
    rt.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>提交前后使用相同的异常载荷，协调器不得猜测存储结果或吞掉原异常。</summary>
fn interrupt_write(store: &Store, committed: bool) {
    let backend = Arc::clone(&store.backend);
    store.on_write(move |record| {
        if committed {
            backend.put_source_intent(record.clone()).unwrap();
        }
        std::panic::panic_any(record.clone());
    });
}

/// <summary>初始登记和启动恢复无法核实来源时，都应保留目标并要求用户明确确认。</summary>
fn check_interrupted_snapshot(
    mgr: &Manager,
    rt: &LocalNexusRuntime,
    work: &ProfileId,
    other: &ProfileId,
) {
    let held = rt.source_intent_record(work).unwrap();
    assert_eq!(held.selection_rev, 1);
    assert_eq!(
        held.state,
        SourceIntentState::BlockedPendingConfirmation {
            reason: BlockedConfirmationReason::CorruptedOrIncompleteIntent,
            last_intended: Some(legacy()),
        }
    );
    assert_eq!(rt.begin_dispatch(work).err(), Some(NexusError::Forbidden));
    assert_eq!(
        mgr.mark_clean_exit(rt, ShutdownDeadline::from_millis(0)),
        Err(NexusError::Conflict)
    );
    drop(rt.begin_dispatch(other).unwrap());
    let confirmed = rt.confirm_source_selection(work, 1, local()).unwrap();
    // 用户已选择目标，但重新登记尚未完成，不能提前派发。
    assert_eq!(rt.begin_dispatch(work).err(), Some(NexusError::Forbidden));
    assert_eq!(mgr.record_initial_source_intent(rt, work), Ok(confirmed));
    drop(rt.begin_dispatch(work).unwrap());
    mgr.mark_clean_exit(rt, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>首次登记在写入前后中断都不能留下可直接派发的旧选择。</summary>
#[test]
fn initial_write_unwind_requires_explicit_confirmation() {
    for committed in [false, true] {
        let store = Arc::new(Store::default());
        let mgr = manager(&store);
        let (rt, work, other, _) = host();
        rt.confirm_source_selection(&other, 0, legacy()).unwrap();
        let original = rt.confirm_source_selection(&work, 0, legacy()).unwrap();
        interrupt_write(&store, committed);
        let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            mgr.record_initial_source_intent(&rt, &work)
        }))
        .unwrap_err();
        assert_eq!(
            payload.downcast_ref::<SourceIntentRecord>(),
            Some(&original)
        );
        assert_eq!(
            store.get_source_intent(&work).unwrap(),
            committed.then_some(original)
        );
        check_interrupted_snapshot(&mgr, &rt, &work, &other);
    }
}

/// <summary>恢复时标记、格式或来源读取中断，不得让预先加载的选择绕过核对。</summary>
#[test]
fn restore_read_unwind_requires_explicit_confirmation() {
    for stage in ["schema", "marker", "source"] {
        let store = Arc::new(Store::default());
        let mgr = manager(&store);
        let (rt, work, other, _) = host();
        mgr.recover_on_startup(&rt).unwrap();
        rt.confirm_source_selection(&work, 0, legacy()).unwrap();
        rt.confirm_source_selection(&other, 0, legacy()).unwrap();
        let hook: ReadHook = Box::new(move || std::panic::panic_any(stage));
        let slot = match stage {
            "schema" => &store.before_schema_read,
            "marker" => &store.before_marker_read,
            _ => &store.before_source_read,
        };
        *slot.lock().unwrap() = Some(hook);
        let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            mgr.restore_mixed_source_intent_on_startup(&rt, &work)
        }))
        .unwrap_err();
        assert_eq!(payload.downcast_ref::<&str>(), Some(&stage));
        assert_eq!(store.get_source_intent(&work).unwrap(), None);
        check_interrupted_snapshot(&mgr, &rt, &work, &other);
    }
}

/// <summary>待办和终态中断均须归还切换权。终态可能已提交时，重试不得复用该版本。</summary>
#[test]
fn switch_write_unwind_preserves_revision_and_allows_retry() {
    for final_write in [false, true] {
        for committed in [false, true] {
            let store = Arc::new(Store::default());
            let mgr = manager(&store);
            let (rt, work, other, _) = host();
            rt.confirm_source_selection(&other, 0, legacy()).unwrap();
            let original = rt.confirm_source_selection(&work, 0, legacy()).unwrap();
            mgr.record_initial_source_intent(&rt, &work).unwrap();
            // 待办先于排空写入。中断不能抢先归还仍在执行的旧派发。
            let old = (!final_write).then(|| rt.begin_dispatch(&work).unwrap());
            if final_write {
                let writer = Arc::downgrade(&store);
                store.on_write(move |_| interrupt_write(&writer.upgrade().unwrap(), committed));
            } else {
                interrupt_write(&store, committed);
            }
            let now = ShutdownDeadline::from_millis(0);
            let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                mgr.switch_source_durably(&rt, &work, 1, local(), now)
            }))
            .unwrap_err();
            let attempted = payload.downcast_ref::<SourceIntentRecord>().unwrap();
            let rev = if final_write { 2 } else { 1 };
            assert_eq!(attempted.profile_id, work);
            assert_eq!(attempted.selection_rev, rev);
            let durable = store.get_source_intent(&work).unwrap().unwrap();
            if committed {
                assert_eq!(&durable, attempted);
            } else if final_write {
                assert_eq!(durable.selection_rev, 1);
                assert!(
                    matches!(durable.state, SourceIntentState::PendingSwitch { target, .. } if target == local())
                );
            } else {
                assert_eq!(durable, original);
            }
            assert_held(&rt, &work, local(), rev);
            assert_eq!(mgr.mark_clean_exit(&rt, now), Err(NexusError::Conflict));
            drop(rt.begin_dispatch(&other).unwrap());
            if let Some(old) = old {
                assert_eq!(
                    rt.confirm_source_selection(&work, rev, local()),
                    Err(NexusError::Busy)
                );
                drop(old);
            }
            assert!(matches!(
                mgr.switch_source_durably(&rt, &work, rev, legacy(), now),
                Ok(DurableSourceSwitchOutcome::Committed(next)) if next.selection_rev == rev + 1
            ));
            assert!(matches!(
                rt.begin_dispatch(&work),
                Ok(DispatchedRoute::Existing(_))
            ));
            mgr.mark_clean_exit(&rt, ShutdownDeadline::from_millis(500))
                .unwrap();
        }
    }
}

/// <summary>终态提交前失败或提交后丢失回执时，均不自动派发。已确认写入的版本不得被下一次切换复用。</summary>
#[test]
fn failed_final_write_never_reopens_or_reuses_a_committed_revision() {
    for (fault, committed, reserved_rev) in [
        (StorageError::Unavailable, false, 1),
        (StorageError::WriteOutcomeUnknown, false, 2),
        (StorageError::WriteOutcomeUnknown, true, 2),
    ] {
        let store = Arc::new(Store::default());
        let mgr = manager(&store);
        let (rt, work, _, _) = host();
        rt.confirm_source_selection(&work, 0, legacy()).unwrap();
        mgr.record_initial_source_intent(&rt, &work).unwrap();
        let writer = Arc::downgrade(&store);
        store.on_write(move |_| {
            let backend = writer.upgrade().unwrap();
            backend.on_write(move |record| {
                let store = writer.upgrade().unwrap();
                // 模拟原子写入已生效，调用端只收到结果未知。
                if committed {
                    store.backend.put_source_intent(record.clone()).unwrap();
                }
                store.backend.configure_faults(|f| {
                    f.next_source_intent_put_err = Some(fault);
                });
            });
        });
        let outcome = mgr
            .switch_source_durably(&rt, &work, 1, local(), ShutdownDeadline::from_millis(0))
            .unwrap();
        let durable = store.get_source_intent(&work).unwrap().unwrap();
        assert_eq!(durable.selection_rev, if committed { 2 } else { 1 });
        assert_held(&rt, &work, local(), reserved_rev);
        assert_eq!(
            outcome,
            DurableSourceSwitchOutcome::BlockedSwitchOutcomeUnknown {
                record: rt.source_intent_record(&work).unwrap(),
                storage_error: fault
            }
        );
        assert_eq!(
            mgr.mark_clean_exit(&rt, ShutdownDeadline::from_millis(500)),
            Err(NexusError::Conflict)
        );
        let retry = mgr
            .switch_source_durably(
                &rt,
                &work,
                reserved_rev,
                legacy(),
                ShutdownDeadline::from_millis(50),
            )
            .unwrap();
        assert!(
            matches!(retry, DurableSourceSwitchOutcome::Committed(next) if next.selection_rev == reserved_rev + 1)
        );
        mgr.mark_clean_exit(&rt, ShutdownDeadline::from_millis(500))
            .unwrap();
    }
}

/// <summary>初始意图提交失败后释放配置预留，保留原选择，并允许按原版本再次登记。</summary>
#[test]
fn failed_initial_write_releases_the_reservation() {
    let store = Arc::new(Store::default());
    let mgr = manager(&store);
    let (rt, work, _, _) = host();
    let original = rt.confirm_source_selection(&work, 0, legacy()).unwrap();
    store.backend.configure_faults(|f| {
        f.next_source_intent_put_err = Some(StorageError::Unavailable);
    });
    assert_eq!(
        mgr.record_initial_source_intent(&rt, &work),
        Err(NexusError::Unavailable)
    );
    assert!(matches!(
        rt.begin_dispatch(&work),
        Ok(DispatchedRoute::Existing(_))
    ));
    assert_eq!(
        mgr.record_initial_source_intent(&rt, &work),
        Ok(original.clone())
    );
    assert_eq!(store.get_source_intent(&work).unwrap(), Some(original));
    mgr.mark_clean_exit(&rt, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>初始来源写入已提交但回执丢失时阻断配置和退场，明确确认后才恢复。</summary>
#[test]
fn unknown_initial_write_blocks_profile_and_clean_exit_until_confirmed() {
    let store = Arc::new(Store::default());
    let mgr = manager(&store);
    let (rt, work, _, _) = host();
    rt.confirm_source_selection(&work, 0, legacy()).unwrap();
    let writer = Arc::downgrade(&store);
    store.on_write(move |_record| {
        writer
            .upgrade()
            .unwrap()
            .fail_next_put
            .store(true, Ordering::SeqCst);
    });
    assert_eq!(
        mgr.record_initial_source_intent(&rt, &work),
        Err(NexusError::Unavailable)
    );
    let current = rt.source_intent_record(&work).unwrap();
    assert_eq!(
        current.state,
        SourceIntentState::BlockedPendingConfirmation {
            reason: BlockedConfirmationReason::CorruptedOrIncompleteIntent,
            last_intended: Some(legacy()),
        }
    );
    assert_eq!(rt.begin_dispatch(&work).err(), Some(NexusError::Forbidden));
    assert_eq!(
        mgr.mark_clean_exit(&rt, ShutdownDeadline::from_millis(500)),
        Err(NexusError::Conflict)
    );
    assert_eq!(
        mgr.record_initial_source_intent(&rt, &work),
        Ok(current.clone())
    );
    assert_eq!(
        mgr.mark_clean_exit(&rt, ShutdownDeadline::from_millis(500)),
        Err(NexusError::Conflict)
    );

    let confirmed = rt
        .confirm_source_selection(&work, current.selection_rev, local())
        .unwrap();
    assert_eq!(rt.begin_dispatch(&work).err(), Some(NexusError::Forbidden));
    store.backend.configure_faults(|f| {
        f.next_source_intent_put_err = Some(StorageError::Unavailable);
    });
    assert_eq!(
        mgr.record_initial_source_intent(&rt, &work),
        Err(NexusError::Unavailable)
    );
    assert_eq!(rt.begin_dispatch(&work).err(), Some(NexusError::Forbidden));
    mgr.record_initial_source_intent(&rt, &work).unwrap();
    assert_eq!(rt.source_intent_record(&work).unwrap(), confirmed);
    drop(rt.begin_dispatch(&work).unwrap());
    mgr.mark_clean_exit(&rt, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>已写回的未决状态跨协调器保留；启动或备份恢复不能把它当成普通重启确认。</summary>
#[test]
fn persisted_unresolved_source_keeps_clean_exit_blocked_after_restart() {
    for (reason, backup) in [
        (
            BlockedConfirmationReason::CorruptedOrIncompleteIntent,
            false,
        ),
        (BlockedConfirmationReason::SwitchOutcomeUnknown, true),
    ] {
        let store = Arc::new(Store::default());
        let (previous, work, other, _) = host();
        let previous_mgr = manager(&store);
        previous
            .confirm_source_selection(&work, 0, legacy())
            .unwrap();
        previous_mgr
            .record_initial_source_intent(&previous, &work)
            .unwrap();
        let held = previous
            .block_profile_pending_confirmation(&work, reason)
            .unwrap();
        assert_eq!(
            previous_mgr.record_initial_source_intent(&previous, &work),
            Ok(held.clone())
        );
        previous
            .confirm_source_selection(&other, 0, legacy())
            .unwrap();
        assert_eq!(
            previous_mgr.mark_clean_exit(&previous, ShutdownDeadline::from_millis(500)),
            Err(NexusError::Conflict)
        );
        drop(previous.begin_dispatch(&other).unwrap());
        previous.stop(ShutdownDeadline::from_millis(500)).unwrap();
        if backup {
            store.backend.simulate_backup_restore();
        }

        let (fresh, _, _, _) = host();
        let mgr = manager(&store);
        assert!(!mgr.recover_on_startup(&fresh).unwrap().clean_previous_exit);
        assert_eq!(store.get_source_intent(&work).unwrap(), Some(held.clone()));
        assert_eq!(
            mgr.restore_mixed_source_intent_on_startup(&fresh, &work),
            Ok(SourceIntentRestoreOutcome::BlockedPendingConfirmation {
                record: held.clone(),
                reason,
            })
        );
        assert_eq!(
            fresh.begin_dispatch(&work).err(),
            Some(NexusError::Forbidden)
        );
        assert_eq!(
            mgr.mark_clean_exit(&fresh, ShutdownDeadline::from_millis(0)),
            Err(NexusError::Conflict)
        );
        assert!(matches!(
            mgr.switch_source_durably(
                &fresh,
                &work,
                held.selection_rev,
                local(),
                ShutdownDeadline::from_millis(50)
            ),
            Ok(DurableSourceSwitchOutcome::Committed(_))
        ));
        mgr.mark_clean_exit(&fresh, ShutdownDeadline::from_millis(500))
            .unwrap();
    }
}

/// <summary>完整退场属于整个持久范围，不能忽略本次宿主根本未登记的配置。</summary>
#[test]
fn clean_exit_checks_durable_intents_for_unloaded_profiles() {
    let states = [
        SourceIntentState::PendingSwitch {
            switch_id: keynexus_types::SwitchId::from_bytes([6; 16]),
            target: local(),
        },
        SourceIntentState::BlockedPendingConfirmation {
            reason: BlockedConfirmationReason::SwitchOutcomeUnknown,
            last_intended: Some(local()),
        },
        SourceIntentState::BlockedPendingConfirmation {
            reason: BlockedConfirmationReason::CorruptedOrIncompleteIntent,
            last_intended: Some(local()),
        },
    ];
    for state in states {
        let store = Arc::new(Store::default());
        let (previous, work, other, _) = host();
        assert!(
            !manager(&store)
                .recover_on_startup(&previous)
                .unwrap()
                .clean_previous_exit
        );
        let durable = SourceIntentRecord {
            profile_id: work.clone(),
            selection_rev: 1,
            state,
        };
        store.put_source_intent(durable.clone()).unwrap();
        previous.stop(ShutdownDeadline::from_millis(500)).unwrap();

        let mut builder = NexusBuilder::new(ApplicationId::new("com.example.sources").unwrap());
        builder
            .register_profile(other, DisplayLabel::new("Other").unwrap())
            .unwrap();
        let fresh = builder.start_local().unwrap().runtime;
        let mgr = manager(&store);
        assert!(!mgr.recover_on_startup(&fresh).unwrap().clean_previous_exit);
        assert_eq!(
            mgr.mark_clean_exit(&fresh, ShutdownDeadline::from_millis(500)),
            Err(NexusError::Conflict)
        );
        assert_eq!(
            store.read_exit_marker().unwrap(),
            Some(CleanExitMarker {
                last_host_run_id: fresh.host_run_id(),
                state: RunExitMarkerState::Running,
                restored_from_backup: false,
            })
        );
        assert_eq!(store.get_source_intent(&work).unwrap(), Some(durable));

        let (resolving, _, _, _) = host();
        let resolving_mgr = manager(&store);
        assert!(
            !resolving_mgr
                .recover_on_startup(&resolving)
                .unwrap()
                .clean_previous_exit
        );
        assert!(matches!(
            resolving_mgr.restore_mixed_source_intent_on_startup(&resolving, &work),
            Ok(SourceIntentRestoreOutcome::BlockedPendingConfirmation { .. })
        ));
        assert!(matches!(
            resolving_mgr.switch_source_durably(
                &resolving,
                &work,
                1,
                local(),
                ShutdownDeadline::from_millis(50)
            ),
            Ok(DurableSourceSwitchOutcome::Committed(_))
        ));
        resolving_mgr
            .mark_clean_exit(&resolving, ShutdownDeadline::from_millis(500))
            .unwrap();
        assert!(matches!(
            store.read_exit_marker().unwrap(),
            Some(CleanExitMarker {
                state: RunExitMarkerState::CleanExit,
                ..
            })
        ));
    }
}

/// <summary>新运行不能借用旧完整退场标记写入来源，崩溃后已写入但未确认的来源不自动派发。</summary>
#[test]
fn lost_initial_source_acknowledgement_does_not_resume_after_restart() {
    for (target, transition_first) in [(legacy(), false), (local(), true)] {
        let store = Arc::new(Store::default());
        let (previous, work, _, _) = host();
        manager(&store)
            .mark_clean_exit(&previous, ShutdownDeadline::from_millis(500))
            .unwrap();

        let (interrupted, _, _, _) = host();
        let interrupted_mgr = manager(&store);
        let intended = interrupted
            .confirm_source_selection(&work, 0, target.clone())
            .unwrap();
        assert_eq!(
            interrupted_mgr.record_initial_source_intent(&interrupted, &work),
            Err(NexusError::Unavailable)
        );
        assert_eq!(
            interrupted_mgr.switch_source_durably(
                &interrupted,
                &work,
                intended.selection_rev,
                legacy(),
                ShutdownDeadline::from_millis(0)
            ),
            Err(NexusError::Unavailable)
        );
        assert_eq!(interrupted.source_intent_record(&work).unwrap(), intended);
        assert_eq!(store.get_source_intent(&work).unwrap(), None);
        assert!(
            interrupted_mgr
                .recover_on_startup(&interrupted)
                .unwrap()
                .clean_previous_exit
        );
        store.fail_next_put.store(true, Ordering::SeqCst);
        assert_eq!(
            interrupted_mgr.record_initial_source_intent(&interrupted, &work),
            Err(NexusError::Unavailable)
        );
        assert_eq!(store.get_source_intent(&work).unwrap(), Some(intended));
        interrupted
            .stop(ShutdownDeadline::from_millis(500))
            .unwrap();
        drop(interrupted_mgr);

        let (restarted, _, _, _) = host();
        let restarted_mgr = manager(&store);
        if transition_first {
            assert!(
                !restarted_mgr
                    .recover_on_startup(&restarted)
                    .unwrap()
                    .clean_previous_exit
            );
        }
        let held = SourceIntentRecord {
            profile_id: work.clone(),
            selection_rev: 1,
            state: SourceIntentState::BlockedPendingConfirmation {
                reason: BlockedConfirmationReason::RestartRequiresConfirmation,
                last_intended: Some(target),
            },
        };
        assert_eq!(
            restarted_mgr.restore_mixed_source_intent_on_startup(&restarted, &work),
            Ok(SourceIntentRestoreOutcome::BlockedPendingConfirmation {
                record: held,
                reason: BlockedConfirmationReason::RestartRequiresConfirmation,
            })
        );
        assert_eq!(
            restarted.begin_dispatch(&work).err(),
            Some(NexusError::Forbidden)
        );
        restarted.stop(ShutdownDeadline::from_millis(500)).unwrap();
    }
}

/// <summary>缺失退场标记时，即使未加载该配置，也不能借本次完整退场重新认可旧来源。</summary>
#[test]
fn missing_exit_marker_does_not_reopen_an_unloaded_source_on_later_clean_exit() {
    for (explicit_startup, register_other) in [(true, false), (false, true), (false, false)] {
        let store = Arc::new(Store::default());
        let (first, work, other, _) = host();
        store
            .put_source_intent(SourceIntentRecord {
                profile_id: work.clone(),
                selection_rev: 1,
                state: SourceIntentState::Active(legacy()),
            })
            .unwrap();
        let mgr = manager(&store);
        if explicit_startup {
            assert!(!mgr.recover_on_startup(&first).unwrap().clean_previous_exit);
        }
        if register_other {
            first.confirm_source_selection(&other, 0, local()).unwrap();
            mgr.record_initial_source_intent(&first, &other).unwrap();
        }
        mgr.mark_clean_exit(&first, ShutdownDeadline::from_millis(500))
            .unwrap();

        let (second, _, _, _) = host();
        assert!(matches!(
            manager(&store).restore_mixed_source_intent_on_startup(&second, &work),
            Ok(SourceIntentRestoreOutcome::BlockedPendingConfirmation {
                reason: BlockedConfirmationReason::RestartRequiresConfirmation,
                ..
            })
        ));
        assert_eq!(
            second.begin_dispatch(&work).err(),
            Some(NexusError::Forbidden)
        );
        second.stop(ShutdownDeadline::from_millis(500)).unwrap();
    }
}

/// <summary>旧完整退场标记不能替代本次启动事务；连续两次直接恢复都不得派发。</summary>
#[test]
fn mixed_source_resume_requires_current_startup_evidence() {
    for source in [legacy(), local()] {
        let store = Arc::new(Store::default());
        let mgr = manager(&store);
        let (previous, work, _, _) = host();
        let selected = previous
            .confirm_source_selection(&work, 0, source.clone())
            .unwrap();
        mgr.record_initial_source_intent(&previous, &work).unwrap();
        mgr.mark_clean_exit(&previous, ShutdownDeadline::from_millis(500))
            .unwrap();
        let previous_marker = store.read_exit_marker().unwrap();

        for preloaded in [false, true] {
            let (fresh, _, _, _) = host();
            let fresh_mgr = manager(&store);
            let expected_rev = if preloaded {
                fresh
                    .apply_restored_source_intent(&work, SourceIntentState::Active(local()), 7)
                    .unwrap();
                7
            } else {
                selected.selection_rev
            };
            let expected_target = if preloaded { local() } else { source.clone() };
            assert_eq!(
                fresh_mgr.restore_mixed_source_intent_on_startup(&fresh, &work),
                Ok(SourceIntentRestoreOutcome::BlockedPendingConfirmation {
                    record: SourceIntentRecord {
                        profile_id: work.clone(),
                        selection_rev: expected_rev,
                        state: SourceIntentState::BlockedPendingConfirmation {
                            reason: BlockedConfirmationReason::RestartRequiresConfirmation,
                            last_intended: Some(expected_target),
                        },
                    },
                    reason: BlockedConfirmationReason::RestartRequiresConfirmation,
                })
            );
            assert_eq!(
                fresh.begin_dispatch(&work).err(),
                Some(NexusError::Forbidden)
            );
            assert_eq!(store.read_exit_marker().unwrap(), previous_marker);
            fresh.stop(ShutdownDeadline::from_millis(500)).unwrap();
        }

        let (fresh, _, _, _) = host();
        let fresh_mgr = manager(&store);
        assert!(
            fresh_mgr
                .recover_on_startup(&fresh)
                .unwrap()
                .clean_previous_exit
        );
        assert_eq!(
            fresh_mgr.restore_mixed_source_intent_on_startup(&fresh, &work),
            Ok(SourceIntentRestoreOutcome::Resumed(selected))
        );
        assert_eq!(
            store.read_exit_marker().unwrap(),
            Some(CleanExitMarker {
                last_host_run_id: fresh.host_run_id(),
                state: RunExitMarkerState::Running,
                restored_from_backup: false,
            })
        );
        drop(fresh.begin_dispatch(&work).unwrap());
        fresh.stop(ShutdownDeadline::from_millis(500)).unwrap();

        let (after_crash, _, _, _) = host();
        let crash_mgr = manager(&store);
        assert!(
            !crash_mgr
                .recover_on_startup(&after_crash)
                .unwrap()
                .clean_previous_exit
        );
        assert!(matches!(
            crash_mgr.restore_mixed_source_intent_on_startup(&after_crash, &work),
            Ok(SourceIntentRestoreOutcome::BlockedPendingConfirmation {
                reason: BlockedConfirmationReason::RestartRequiresConfirmation,
                ..
            })
        ));
        assert_eq!(
            after_crash.begin_dispatch(&work).err(),
            Some(NexusError::Forbidden)
        );
        after_crash
            .stop(ShutdownDeadline::from_millis(500))
            .unwrap();
    }
}

/// <summary>启动事务未确认时，上次完整退场不提供本次派发或再次完整退场的依据。</summary>
#[test]
fn unconfirmed_startup_does_not_reuse_previous_clean_exit() {
    let store = Arc::new(Store::default());
    let (previous, work, _, _) = host();
    let mgr = manager(&store);
    previous
        .confirm_source_selection(&work, 0, local())
        .unwrap();
    mgr.record_initial_source_intent(&previous, &work).unwrap();
    mgr.mark_clean_exit(&previous, ShutdownDeadline::from_millis(500))
        .unwrap();

    let (restarted, _, _, _) = host();
    store.lose_startup_ack.store(true, Ordering::SeqCst);
    assert!(
        !mgr.recover_on_startup(&restarted)
            .unwrap()
            .clean_previous_exit
    );
    assert_eq!(
        store.read_exit_marker().unwrap(),
        Some(CleanExitMarker {
            last_host_run_id: restarted.host_run_id(),
            state: RunExitMarkerState::Running,
            restored_from_backup: false,
        })
    );
    assert!(matches!(
        mgr.restore_mixed_source_intent_on_startup(&restarted, &work),
        Ok(SourceIntentRestoreOutcome::BlockedPendingConfirmation {
            reason: BlockedConfirmationReason::RestartRequiresConfirmation,
            ..
        })
    ));
    assert_eq!(
        mgr.mark_clean_exit(&restarted, ShutdownDeadline::from_millis(0)),
        Err(NexusError::Conflict)
    );
    restarted.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

#[test]
fn implicit_startup_lost_ack_is_not_replaced_by_a_running_marker() {
    let deadline = ShutdownDeadline::from_millis(500);
    for via_exit in [false, true] {
        let store = Arc::new(Store::default());
        let mgr = manager(&store);
        let (rt, work, other, setting) = host();
        rt.confirm_source_selection(&work, 0, legacy()).unwrap();
        store.lose_startup_ack.store(true, Ordering::SeqCst);
        let first = if via_exit {
            mgr.mark_clean_exit(&rt, deadline)
        } else {
            mgr.record_initial_source_intent(&rt, &work).map(|_| ())
        };
        assert_eq!(first, Err(NexusError::Unavailable));
        let marker = store.read_exit_marker().unwrap().unwrap();
        assert_eq!(marker.state, RunExitMarkerState::Running);
        assert_eq!(marker.last_host_run_id, rt.host_run_id());
        assert_eq!(
            mgr.record_initial_source_intent(&rt, &work),
            Err(NexusError::Unavailable)
        );
        assert_eq!(
            mgr.switch_source_durably(&rt, &other, 0, local(), deadline),
            Err(NexusError::Unavailable)
        );
        assert_eq!(
            mgr.save_local_credential(
                &rt,
                &work,
                setting.setting_id,
                SecretInput::from_bytes(b"synthetic-first-run").unwrap()
            ),
            Err(StorageError::LockConflict)
        );
        assert_eq!(
            mgr.mark_clean_exit(&rt, deadline),
            Err(NexusError::Conflict)
        );
        assert_eq!(store.read_exit_marker().unwrap(), Some(marker));
        assert!(store.get_source_intent(&work).unwrap().is_none());
        assert!(store.get_source_intent(&other).unwrap().is_none());
        assert!(store.list_entries().unwrap().is_empty());
        rt.stop(deadline).unwrap();
        let (fresh, _, _, _) = host();
        assert!(!mgr.recover_on_startup(&fresh).unwrap().clean_previous_exit);
        mgr.record_initial_source_intent(&fresh, &work).unwrap();
        mgr.mark_clean_exit(&fresh, deadline).unwrap();
    }
}

#[test]
fn failed_explicit_startup_cannot_be_replaced_by_implicit_initialization() {
    let store = Arc::new(Store::default());
    let mgr = manager(&store);
    let (rt, work, _, _) = host();
    let deadline = ShutdownDeadline::from_millis(500);
    rt.confirm_source_selection(&work, 0, legacy()).unwrap();
    store
        .backend
        .configure_faults(|f| f.next_startup_transition_err = Some(StorageError::Unavailable));
    assert!(!mgr.recover_on_startup(&rt).unwrap().clean_previous_exit);
    assert!(store.read_exit_marker().unwrap().is_none());
    assert_eq!(
        mgr.record_initial_source_intent(&rt, &work),
        Err(NexusError::Unavailable)
    );
    assert_eq!(
        mgr.mark_clean_exit(&rt, deadline),
        Err(NexusError::Conflict)
    );
    // An explicit successful retry may establish the running marker.
    assert!(!mgr.recover_on_startup(&rt).unwrap().clean_previous_exit);
    mgr.record_initial_source_intent(&rt, &work).unwrap();
    mgr.mark_clean_exit(&rt, deadline).unwrap();
}

#[test]
fn implicit_startup_requires_reconfirmation_even_for_a_newer_loaded_choice() {
    let store = Arc::new(Store::default());
    let mgr = manager(&store);
    let (rt, work, other, _) = host();
    store
        .put_source_intent(SourceIntentRecord {
            profile_id: work.clone(),
            selection_rev: 1,
            state: SourceIntentState::Active(legacy()),
        })
        .unwrap();
    rt.apply_restored_source_intent(&work, SourceIntentState::Active(local()), 4)
        .unwrap();
    store
        .backend
        .configure_faults(|f| f.next_startup_transition_err = Some(StorageError::Unavailable));
    assert_eq!(
        mgr.record_initial_source_intent(&rt, &other),
        Err(NexusError::Unavailable)
    );
    assert!(store.read_exit_marker().unwrap().is_none());
    // A definite failure before commit can be retried on the same run.
    mgr.record_initial_source_intent(&rt, &other).unwrap();
    let reason = BlockedConfirmationReason::RestartRequiresConfirmation;
    assert_eq!(
        mgr.restore_mixed_source_intent_on_startup(&rt, &work),
        Ok(SourceIntentRestoreOutcome::BlockedPendingConfirmation {
            reason,
            record: SourceIntentRecord {
                profile_id: work.clone(),
                selection_rev: 4,
                state: SourceIntentState::BlockedPendingConfirmation {
                    reason,
                    last_intended: Some(local())
                },
            }
        })
    );
    assert_eq!(rt.begin_dispatch(&work).err(), Some(NexusError::Forbidden));
    mgr.mark_clean_exit(&rt, ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>未加载的配置也须核对选择版本。损坏版本阻断完整退场，最后一个有效版本仍可正常退出。</summary>
#[test]
fn clean_exit_checks_unloaded_source_revision_before_publishing_marker() {
    for state in [
        SourceIntentState::Unselected,
        SourceIntentState::BlockedPendingConfirmation {
            reason: BlockedConfirmationReason::RestartRequiresConfirmation,
            last_intended: Some(local()),
        },
    ] {
        for revision in [u64::MAX, u64::MAX - 1] {
            let store = Arc::new(Store::default());
            let (previous, work, other, _) = host();
            manager(&store).recover_on_startup(&previous).unwrap();
            let durable = SourceIntentRecord {
                profile_id: work.clone(),
                selection_rev: revision,
                state: state.clone(),
            };
            store.put_source_intent(durable.clone()).unwrap();
            previous.stop(ShutdownDeadline::from_millis(500)).unwrap();

            let mut builder = NexusBuilder::new(ApplicationId::new("com.example.sources").unwrap());
            builder
                .register_profile(other, DisplayLabel::new("Other").unwrap())
                .unwrap();
            let fresh = builder.start_local().unwrap().runtime;
            let mgr = manager(&store);
            assert!(!mgr.recover_on_startup(&fresh).unwrap().clean_previous_exit);
            let result = mgr.mark_clean_exit(&fresh, ShutdownDeadline::from_millis(500));
            let expected = if revision == u64::MAX {
                assert_eq!(result, Err(NexusError::Conflict));
                RunExitMarkerState::Running
            } else {
                assert_eq!(result, Ok(()));
                RunExitMarkerState::CleanExit
            };
            assert_eq!(
                store.read_exit_marker().unwrap(),
                Some(CleanExitMarker {
                    last_host_run_id: fresh.host_run_id(),
                    state: expected,
                    restored_from_backup: false,
                })
            );
            assert_eq!(store.get_source_intent(&work).unwrap(), Some(durable));
            if revision == u64::MAX {
                let (loaded, _, _, _) = host();
                let checker = manager(&store);
                assert!(
                    !checker
                        .recover_on_startup(&loaded)
                        .unwrap()
                        .clean_previous_exit
                );
                assert!(matches!(
                    checker.restore_mixed_source_intent_on_startup(&loaded, &work),
                    Ok(SourceIntentRestoreOutcome::BlockedPendingConfirmation {
                        reason: BlockedConfirmationReason::CorruptedOrIncompleteIntent,
                        ..
                    })
                ));
                assert_eq!(
                    loaded.begin_dispatch(&work).err(),
                    Some(NexusError::Forbidden)
                );
                loaded.stop(ShutdownDeadline::from_millis(500)).unwrap();
            }
        }
    }
}

/// <summary>初始登记在前置读取中断时也阻断原选择，保留原异常并允许同一协调器重新登记。</summary>
#[test]
fn initial_read_unwind_requires_durable_reconfirmation() {
    for stage in ["marker", "schema"] {
        let store = Arc::new(Store::default());
        let mgr = manager(&store);
        let (rt, work, other, _) = host();
        rt.confirm_source_selection(&work, 0, legacy()).unwrap();
        rt.confirm_source_selection(&other, 0, legacy()).unwrap();
        let slot = if stage == "marker" {
            &store.before_marker_read
        } else {
            &store.before_schema_read
        };
        *slot.lock().unwrap() = Some(Box::new(move || std::panic::panic_any(stage)));
        let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            mgr.record_initial_source_intent(&rt, &work)
        }))
        .unwrap_err();
        assert_eq!(payload.downcast_ref::<&str>(), Some(&stage));
        assert_eq!(store.get_source_intent(&work).unwrap(), None);
        check_interrupted_snapshot(&mgr, &rt, &work, &other);
    }
}

/// <summary>持久化中断后，分步完成切换只更新选择，只有耐久切换成功才恢复派发。</summary>
#[test]
fn interrupted_durable_switch_cannot_be_settled_by_runtime_switch() {
    let store = Arc::new(Store::default());
    let mgr = manager(&store);
    let (rt, work, _, _) = host();
    let deadline = ShutdownDeadline::from_millis(500);
    interrupt_write(&store, true);
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            mgr.switch_source_durably(&rt, &work, 0, legacy(), deadline)
        }))
        .is_err()
    );
    let (handle, _) = rt.begin_source_switch(&work, 0, local()).unwrap();
    let changed = rt.complete_source_switch(&handle, deadline).unwrap();
    assert_eq!(rt.begin_dispatch(&work).err(), Some(NexusError::Forbidden));
    assert_eq!(
        mgr.mark_clean_exit(&rt, deadline),
        Err(NexusError::Conflict)
    );
    assert!(matches!(
        mgr.switch_source_durably(&rt, &work, changed.selection_rev, local(), deadline),
        Ok(DurableSourceSwitchOutcome::Committed(_))
    ));
    drop(rt.begin_dispatch(&work).unwrap());
    mgr.mark_clean_exit(&rt, deadline).unwrap();
}
