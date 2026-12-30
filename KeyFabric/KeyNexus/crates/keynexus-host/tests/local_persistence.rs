#![forbid(unsafe_code)]

#[path = "support/egress.rs"]
mod egress;

use std::sync::Arc;

use keynexus_core::{AuthBuffer, ManualClock, SecretInput};
use keynexus_host::{
    BindingDisclosureSpec, ControlStartConfig, InMemoryPersistenceBackend, LocalNexusRuntime,
    LocalPersistenceManager, LocalSettingSpec, MetadataStoreBackend, ModelSpec, NexusBuilder,
    SelectionSpec, VerifiedConnection,
};
use keynexus_types::EgressNetworkPolicy;
use keynexus_types::limits::MAX_API_KEY_LEN;
use keynexus_types::{
    AcquireMode, AllowedOperations, ApplicationId, AuthMode, AuthScheme, BindingId,
    CanonicalDestination, CertFingerprint, DisplayLabel, EndpointId, EntryRecoveryOutcome,
    GrantCapabilities, NexusError, OfferId, OperationKind, PairingOffer, PendingStorageIntent,
    PendingStorageOpKind, PersistedEntryState, PersistenceStageOutcome, ProfileId, ProviderBinding,
    ProviderId, ProviderModelId, RecoveryHoldReason, SettingId, ShutdownDeadline, SlotAccessPolicy,
    SlotId, SlotStateKind, SlotVisibility, StorageError, StorageTaskId, TargetAddress, TlsBoundary,
    VerifiedPeerIdentity,
};

fn test_binding() -> ProviderBinding {
    ProviderBinding {
        binding_id: BindingId::from_bytes([0x44; 16]),
        provider_id: ProviderId::new("openai").unwrap(),
        endpoint_id: EndpointId::new("primary").unwrap(),
        destination: CanonicalDestination::parse_https("https://api.persist.test/v1").unwrap(),
        auth_mode: AuthMode::ApiKey,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
    }
}

fn test_setting_spec(policy: SlotAccessPolicy) -> LocalSettingSpec {
    LocalSettingSpec {
        label: DisplayLabel::new("Local Persist").unwrap(),
        slot_label: None,
        binding: test_binding(),
        access_policy: policy,
        initial_models: vec![ModelSpec {
            provider_model_id: ProviderModelId::new("gpt-5-local").unwrap(),
            label: DisplayLabel::new("Local").unwrap(),
            operations: AllowedOperations::single(OperationKind::OpenAiResponses),
            enabled: true,
        }],
    }
}

fn start_fresh_runtime(
    setting_id: SettingId,
    slot_id: SlotId,
    policy: SlotAccessPolicy,
) -> (LocalNexusRuntime, ProfileId, keynexus_types::ModelEntryId) {
    let mut builder = NexusBuilder::new(ApplicationId::new("com.example.kf19").unwrap());
    let profile_id = builder
        .register_profile(
            ProfileId::new("default").unwrap(),
            DisplayLabel::new("Default").unwrap(),
        )
        .unwrap();
    let reg = builder
        .register_restored_local_setting(
            &profile_id,
            setting_id,
            slot_id,
            test_setting_spec(policy),
        )
        .unwrap();
    let started = builder.start_local().unwrap();
    (started.runtime, profile_id, reg.model_entry_ids[0])
}

fn make_manager() -> (
    Arc<InMemoryPersistenceBackend>,
    LocalPersistenceManager<Arc<InMemoryPersistenceBackend>, Arc<InMemoryPersistenceBackend>>,
) {
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let manager = LocalPersistenceManager::new(Arc::clone(&backend), Arc::clone(&backend));
    (backend, manager)
}

#[test]
fn save_vs_apply_cas_conflict_quota_and_unknown_write_outcome() {
    let setting_id = SettingId::from_bytes([0x11; 16]);
    let slot_id = SlotId::from_bytes([0x22; 16]);
    let (runtime, profile_id, model_id) =
        start_fresh_runtime(setting_id, slot_id, SlotAccessPolicy::private());
    let (backend, manager) = make_manager();

    // 1. `save_local_credential` saves to vault + metadata as SavedUnapplied; slot stays Blocked!
    let saved = manager
        .save_local_credential(
            &runtime,
            &profile_id,
            setting_id,
            SecretInput::from_bytes(b"synthetic-saved-v1").unwrap(),
        )
        .unwrap();
    assert_eq!(saved.state, PersistedEntryState::SavedUnapplied);
    assert_eq!(saved.storage_rev, 1);
    assert_eq!(
        runtime
            .local_admin(slot_id)
            .unwrap()
            .snapshot()
            .unwrap()
            .state,
        SlotStateKind::Blocked
    );
    assert_eq!(backend.vault_entry_count(), 1);

    // 2. Concurrent ClearLocal advances rev from 0 -> 1 even on empty slot (`G17`),
    //    so `save_and_apply_local_credential` with stale `if_rev = 0` reports SavedNotApplied!
    let rev1 = runtime
        .local_admin(slot_id)
        .unwrap()
        .clear_local(0)
        .unwrap();
    assert_eq!(rev1, 1);

    let outcome = manager
        .save_and_apply_local_credential(
            &runtime,
            &profile_id,
            setting_id,
            0, // stale if_rev
            SecretInput::from_bytes(b"synthetic-saved-v2").unwrap(),
        )
        .unwrap();
    assert!(matches!(
        outcome,
        PersistenceStageOutcome::SavedNotApplied {
            storage_rev: 2,
            runtime_error: NexusError::Conflict,
            ..
        }
    ));
    // Old replaced ref v1 was cleaned up automatically; slot is still Blocked!
    assert_eq!(backend.vault_entry_count(), 1);
    assert_eq!(
        runtime
            .local_admin(slot_id)
            .unwrap()
            .snapshot()
            .unwrap()
            .state,
        SlotStateKind::Blocked
    );

    // 3. Explicit apply with exact storage_rev=2 and current if_rev=1 succeeds and admits v2!
    let rev2 = manager
        .apply_saved_credential(&runtime, &profile_id, setting_id, 2, rev1)
        .unwrap();
    assert_eq!(rev2, 2);

    let _ = runtime
        .confirm_selection(
            0,
            SelectionSpec {
                profile_id: profile_id.clone(),
                setting_id,
                model_entry_id: Some(model_id),
                operation: OperationKind::OpenAiResponses,
            },
        )
        .unwrap();
    let attempt = runtime.prepare_selected_dispatch(&profile_id).unwrap();
    let conn = VerifiedConnection::verify_with_egress_policy(
        &attempt,
        &crate::egress::synthetic_direct(&test_binding().destination, "api.persist.test"),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();
    let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
    let _ = runtime
        .admit_prepared_auth_into(&attempt, &conn, &mut auth)
        .unwrap();
    assert_eq!(auth.as_bytes(), b"synthetic-saved-v2");
    auth.clear();
    attempt.finish();

    // 4. Late apply fenced by BlockAndDisarm (`G17`): BlockAndDisarm bumps rev 2 -> 3,
    //    stale apply with if_rev=2 is rejected with Conflict and slot stays Blocked!
    let _rev3 = runtime
        .local_admin(slot_id)
        .unwrap()
        .block_and_disarm()
        .unwrap();
    assert_eq!(
        manager.apply_saved_credential(&runtime, &profile_id, setting_id, 2, rev2),
        Err(NexusError::Conflict)
    );
    assert_eq!(
        runtime
            .local_admin(slot_id)
            .unwrap()
            .snapshot()
            .unwrap()
            .state,
        SlotStateKind::Blocked
    );

    // 5. Fault injection: QuotaExceeded and WriteOutcomeUnknown preserve active saved version!
    backend.configure_faults(|f| f.next_vault_put_err = Some(StorageError::QuotaExceeded));
    assert_eq!(
        manager.save_local_credential(
            &runtime,
            &profile_id,
            setting_id,
            SecretInput::from_bytes(b"synthetic-quota-fail").unwrap(),
        ),
        Err(StorageError::QuotaExceeded)
    );
    let rec_after_quota = backend.get_entry(setting_id).unwrap().unwrap();
    assert_eq!(rec_after_quota.storage_rev, 2);
    assert!(rec_after_quota.pending_intent.is_none());

    backend.configure_faults(|f| f.next_vault_put_err = Some(StorageError::WriteOutcomeUnknown));
    assert_eq!(
        manager.save_local_credential(
            &runtime,
            &profile_id,
            setting_id,
            SecretInput::from_bytes(b"synthetic-unknown-outcome").unwrap(),
        ),
        Err(StorageError::WriteOutcomeUnknown)
    );
    let rec_after_unknown = backend.get_entry(setting_id).unwrap().unwrap();
    assert_eq!(rec_after_unknown.storage_rev, 2);
    assert!(rec_after_unknown.pending_intent.unwrap().outcome_unknown);

    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

#[test]
fn durable_disable_delete_pending_cleanup_and_restart_isolation() {
    let setting_id = SettingId::from_bytes([0x31; 16]);
    let slot_id = SlotId::from_bytes([0x32; 16]);
    let (runtime, profile_id, _model_id) =
        start_fresh_runtime(setting_id, slot_id, SlotAccessPolicy::private());
    let (backend, manager) = make_manager();

    let saved = manager
        .save_and_apply_local_credential(
            &runtime,
            &profile_id,
            setting_id,
            0,
            SecretInput::from_bytes(b"synthetic-disable-delete").unwrap(),
        )
        .unwrap();
    let PersistenceStageOutcome::SavedAndApplied {
        secret_ref_id: ref1,
        ..
    } = saved
    else {
        panic!("expected SavedAndApplied");
    };

    // 1. Metadata failure during disable -> runtime IS ALREADY BLOCKED, reported honestly!
    backend.configure_faults(|f| f.next_metadata_put_err = Some(StorageError::Unavailable));
    let res = manager
        .disable_saved_entry(&runtime, &profile_id, setting_id)
        .unwrap();
    assert_eq!(
        res,
        PersistenceStageOutcome::RuntimeBlockedDurabilityUnconfirmed {
            storage_error: StorageError::Unavailable,
        }
    );
    assert!(
        runtime
            .setting_snapshot(&profile_id, setting_id)
            .unwrap()
            .local_disabled
    );
    assert_eq!(
        runtime
            .local_admin(slot_id)
            .unwrap()
            .snapshot()
            .unwrap()
            .state,
        SlotStateKind::Blocked
    );

    // Retry disable cleanly -> DurablyDisabled; vault preserves key, apply is refused!
    let res2 = manager
        .disable_saved_entry(&runtime, &profile_id, setting_id)
        .unwrap();
    assert_eq!(
        res2,
        PersistenceStageOutcome::DurablyDisabled { storage_rev: 2 }
    );
    assert!(backend.vault_contains(ref1));
    assert_eq!(
        manager.apply_saved_credential(&runtime, &profile_id, setting_id, 2, 2),
        Err(NexusError::Forbidden)
    );

    // Explicit re-enable transitions to SavedUnapplied (does NOT auto-apply key!).
    let srev = manager
        .enable_saved_entry(&runtime, &profile_id, setting_id)
        .unwrap();
    assert_eq!(srev, 3);
    assert_eq!(
        runtime
            .local_admin(slot_id)
            .unwrap()
            .snapshot()
            .unwrap()
            .state,
        SlotStateKind::Blocked
    );

    // 2. Durable delete with injected vault delete failure -> DeletedPendingCleanup!
    backend.configure_faults(|f| f.next_vault_delete_err = Some(StorageError::WriteOutcomeUnknown));
    let del = manager
        .delete_saved_entry(&runtime, &profile_id, setting_id, false)
        .unwrap();
    assert_eq!(
        del,
        PersistenceStageOutcome::DurablyDeletedPendingCleanup {
            storage_rev: 4,
            pending_ref: ref1,
            cleanup_error: StorageError::WriteOutcomeUnknown,
        }
    );
    // Loading/applying deleted entry is IMMEDIATELY refused even before cleanup succeeds!
    assert_eq!(
        manager.apply_saved_credential(&runtime, &profile_id, setting_id, 4, 3),
        Err(NexusError::Forbidden)
    );

    // Restart: DeletedPendingCleanup is ignored (never loaded!), and reconcile_pending_cleanups
    // finishes physical deletion and transitions to DeletedCleaned!
    manager
        .mark_clean_exit(&runtime, ShutdownDeadline::from_millis(500))
        .unwrap();
    let (runtime2, _p2, _m2) =
        start_fresh_runtime(setting_id, slot_id, SlotAccessPolicy::private());
    let report = manager.recover_on_startup(&runtime2).unwrap();
    assert_eq!(
        report.entries,
        vec![EntryRecoveryOutcome::DeletedIgnored {
            setting_id,
            storage_rev: 4,
        }]
    );
    assert_eq!(
        runtime2
            .local_admin(slot_id)
            .unwrap()
            .snapshot()
            .unwrap()
            .state,
        SlotStateKind::Blocked
    );

    assert_eq!(manager.reconcile_pending_cleanups(), Ok(1));
    assert_eq!(backend.vault_entry_count(), 0);
    assert_eq!(
        backend.get_entry(setting_id).unwrap().unwrap().state,
        PersistedEntryState::DeletedCleaned
    );
    runtime2.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>停用和重新启用只推进元数据版本，显式应用与重启仍读取原写入版本。</summary>
#[test]
fn reenabled_entry_recovers_original_secret_revision_with_current_approval() {
    let setting_id = SettingId::from_bytes([0x41; 16]);
    let slot_id = SlotId::from_bytes([0x42; 16]);
    let (runtime, profile_id, _) =
        start_fresh_runtime(setting_id, slot_id, SlotAccessPolicy::private());
    let (backend, manager) = make_manager();
    let saved = manager
        .save_local_credential(
            &runtime,
            &profile_id,
            setting_id,
            SecretInput::from_bytes(b"synthetic-reenable").unwrap(),
        )
        .unwrap();
    assert_eq!(
        manager.disable_saved_entry(&runtime, &profile_id, setting_id),
        Ok(PersistenceStageOutcome::DurablyDisabled { storage_rev: 2 })
    );
    let current = manager
        .enable_saved_entry(&runtime, &profile_id, setting_id)
        .unwrap();
    assert_eq!(current, 3);
    let record = backend.get_entry(setting_id).unwrap().unwrap();
    assert_eq!(record.active_secret_storage_rev, Some(1));
    assert_eq!(record.active_secret_ref, saved.active_secret_ref);
    let slot_rev = runtime
        .local_admin(slot_id)
        .unwrap()
        .snapshot()
        .unwrap()
        .rev;
    assert_eq!(
        manager.apply_saved_credential(&runtime, &profile_id, setting_id, 1, slot_rev),
        Err(NexusError::Conflict)
    );
    manager
        .apply_saved_credential(&runtime, &profile_id, setting_id, current, slot_rev)
        .unwrap();
    assert_eq!(
        manager.approve_auto_recovery(&runtime, &profile_id, setting_id, 1),
        Err(NexusError::Conflict)
    );
    let approval = manager
        .approve_auto_recovery(&runtime, &profile_id, setting_id, current)
        .unwrap();
    assert_eq!(approval.storage_rev, current);
    assert_eq!(Some(approval.secret_ref_id), saved.active_secret_ref);
    manager
        .mark_clean_exit(&runtime, ShutdownDeadline::from_millis(500))
        .unwrap();

    let (restarted, _, _) = start_fresh_runtime(setting_id, slot_id, SlotAccessPolicy::private());
    let report = manager.recover_on_startup(&restarted).unwrap();
    assert_eq!(
        report.entries,
        vec![EntryRecoveryOutcome::AutoRecovered {
            setting_id,
            slot_rev: 1,
            storage_rev: current,
        }]
    );
    restarted.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>缺失、为零或超前的原写入版本不能触发读取、生成批准或改变运行版本。</summary>
#[test]
fn invalid_secret_revision_refuses_apply_and_approval_before_vault_read() {
    let setting_id = SettingId::from_bytes([0x43; 16]);
    let slot_id = SlotId::from_bytes([0x44; 16]);
    let (runtime, profile_id, _) =
        start_fresh_runtime(setting_id, slot_id, SlotAccessPolicy::private());
    let (backend, manager) = make_manager();
    manager
        .save_and_apply_local_credential(
            &runtime,
            &profile_id,
            setting_id,
            0,
            SecretInput::from_bytes(b"synthetic-revision").unwrap(),
        )
        .unwrap();
    let saved = backend.get_entry(setting_id).unwrap().unwrap();
    backend.configure_faults(|faults| {
        faults.next_vault_get_err = Some(StorageError::Unavailable);
    });
    for invalid in [None, Some(0), Some(2), Some(u64::MAX)] {
        let mut record = saved.clone();
        record.active_secret_storage_rev = invalid;
        backend.put_entry(record.clone()).unwrap();
        let expected_error = if invalid.is_none() {
            NexusError::NotFound
        } else {
            NexusError::DestinationMismatch
        };
        assert_eq!(
            manager.apply_saved_credential(&runtime, &profile_id, setting_id, 1, 1),
            Err(expected_error)
        );
        assert_eq!(
            manager.approve_auto_recovery(&runtime, &profile_id, setting_id, 1),
            Err(NexusError::Conflict)
        );
        assert_eq!(backend.get_entry(setting_id).unwrap(), Some(record));
    }
    // 只有恢复合法元数据后的第一次读取才应消耗故障。
    backend.put_entry(saved).unwrap();
    assert_eq!(
        manager.apply_saved_credential(&runtime, &profile_id, setting_id, 1, 1),
        Err(NexusError::Unavailable)
    );
    assert_eq!(
        manager.apply_saved_credential(&runtime, &profile_id, setting_id, 1, 1),
        Ok(2)
    );
    manager
        .approve_auto_recovery(&runtime, &profile_id, setting_id, 1)
        .unwrap();
    let mut approved = backend.get_entry(setting_id).unwrap().unwrap();
    approved.active_secret_storage_rev = Some(2);
    backend.put_entry(approved).unwrap();
    assert_eq!(
        manager.approve_auto_recovery(&runtime, &profile_id, setting_id, 1),
        Err(NexusError::Conflict)
    );
    manager
        .mark_clean_exit(&runtime, ShutdownDeadline::from_millis(500))
        .unwrap();
    let retired = backend.get_entry(setting_id).unwrap().unwrap();
    assert!(retired.auto_recovery.is_none());
    assert_eq!(retired.storage_rev, 2);
}

/// <summary>完整退场后原写入版本异常时，启动不得读取或复用旧批准。</summary>
#[test]
fn invalid_secret_revision_holds_startup_and_retires_stale_approval() {
    let setting_id = SettingId::from_bytes([0x45; 16]);
    let slot_id = SlotId::from_bytes([0x46; 16]);
    for invalid in [None, Some(0), Some(2)] {
        let (runtime, profile_id, _) =
            start_fresh_runtime(setting_id, slot_id, SlotAccessPolicy::private());
        let (backend, manager) = make_manager();
        manager
            .save_and_apply_local_credential(
                &runtime,
                &profile_id,
                setting_id,
                0,
                SecretInput::from_bytes(b"synthetic-restart").unwrap(),
            )
            .unwrap();
        manager
            .approve_auto_recovery(&runtime, &profile_id, setting_id, 1)
            .unwrap();
        manager
            .mark_clean_exit(&runtime, ShutdownDeadline::from_millis(500))
            .unwrap();
        let mut record = backend.get_entry(setting_id).unwrap().unwrap();
        record.active_secret_storage_rev = invalid;
        backend.put_entry(record).unwrap();
        backend.configure_faults(|faults| {
            faults.next_vault_get_err = Some(StorageError::Unavailable);
        });

        let (restarted, _, _) =
            start_fresh_runtime(setting_id, slot_id, SlotAccessPolicy::private());
        let report = manager.recover_on_startup(&restarted).unwrap();
        assert!(report.clean_previous_exit);
        assert_eq!(
            report.entries,
            vec![EntryRecoveryOutcome::WaitingExplicitUserApply {
                setting_id,
                storage_rev: 1,
                reason: RecoveryHoldReason::ApprovalRevokedOrStale,
            }]
        );
        let snapshot = restarted.local_admin(slot_id).unwrap().snapshot().unwrap();
        assert_eq!(snapshot.state, SlotStateKind::Blocked);
        assert_eq!(snapshot.rev, 0);
        manager
            .mark_clean_exit(&restarted, ShutdownDeadline::from_millis(500))
            .unwrap();
        let retired = backend.get_entry(setting_id).unwrap().unwrap();
        assert!(retired.auto_recovery.is_none());
        assert_eq!(retired.storage_rev, 2);
    }
}

#[test]
fn conditional_auto_recovery_clean_exit_crash_backup_marker_fault_and_unknown_schema() {
    let setting_id = SettingId::from_bytes([0x51; 16]);
    let slot_id = SlotId::from_bytes([0x52; 16]);
    let (backend, manager) = make_manager();

    // Run 1: Save & apply local key, approve auto-recovery for exact storage_rev=1, clean exit.
    let (rt1, profile_id, _m1) =
        start_fresh_runtime(setting_id, slot_id, SlotAccessPolicy::private());
    let _ = manager
        .save_and_apply_local_credential(
            &rt1,
            &profile_id,
            setting_id,
            0,
            SecretInput::from_bytes(b"synthetic-auto-recover-v1").unwrap(),
        )
        .unwrap();
    let approval = manager
        .approve_auto_recovery(&rt1, &profile_id, setting_id, 1)
        .unwrap();
    assert_eq!(approval.storage_rev, 1);
    manager
        .mark_clean_exit(&rt1, ShutdownDeadline::from_millis(500))
        .unwrap();

    // Run 2 (after clean exit): Auto-recovers exact approved local version!
    let (rt2, _p2, m2) = start_fresh_runtime(setting_id, slot_id, SlotAccessPolicy::private());
    let report2 = manager.recover_on_startup(&rt2).unwrap();
    assert!(report2.clean_previous_exit);
    assert!(!report2.revoked_stale_approvals);
    assert_eq!(
        report2.entries,
        vec![EntryRecoveryOutcome::AutoRecovered {
            setting_id,
            slot_rev: 1,
            storage_rev: 1,
        }]
    );
    // Verify recovered key works on admission.
    let _ = rt2
        .confirm_selection(
            0,
            SelectionSpec {
                profile_id: profile_id.clone(),
                setting_id,
                model_entry_id: Some(m2),
                operation: OperationKind::OpenAiResponses,
            },
        )
        .unwrap();
    let att = rt2.prepare_selected_dispatch(&profile_id).unwrap();
    let conn = VerifiedConnection::verify_with_egress_policy(
        &att,
        &crate::egress::synthetic_direct(&test_binding().destination, "api.persist.test"),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();
    let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
    let _ = rt2
        .admit_prepared_auth_into(&att, &conn, &mut auth)
        .unwrap();
    assert_eq!(auth.as_bytes(), b"synthetic-auto-recover-v1");
    auth.clear();
    att.finish();

    // Simulate process CRASH during Run 2 (no mark_clean_exit; marker remains `Running`)!
    backend.simulate_crash(rt2.host_run_id());
    rt2.stop(ShutdownDeadline::from_millis(500)).unwrap();

    // Run 3 (after crash): Does NOT auto-recover AND durably revokes old approval!
    let (rt3, _p3, _m3) = start_fresh_runtime(setting_id, slot_id, SlotAccessPolicy::private());
    let report3 = manager.recover_on_startup(&rt3).unwrap();
    assert!(!report3.clean_previous_exit);
    assert!(report3.revoked_stale_approvals);
    assert_eq!(
        report3.entries,
        vec![EntryRecoveryOutcome::WaitingExplicitUserApply {
            setting_id,
            storage_rev: 2, // bumped when old approval was durably revoked
            reason: RecoveryHoldReason::UncleanPreviousExit,
        }]
    );
    assert_eq!(
        rt3.local_admin(slot_id).unwrap().snapshot().unwrap().state,
        SlotStateKind::Blocked
    );

    // Clean exit of Run 3 WITHOUT re-approving -> Run 4 MUST NOT resurrect old approval (`G13`)!
    manager
        .mark_clean_exit(&rt3, ShutdownDeadline::from_millis(500))
        .unwrap();
    let (rt4, _p4, _m4) = start_fresh_runtime(setting_id, slot_id, SlotAccessPolicy::private());
    let report4 = manager.recover_on_startup(&rt4).unwrap();
    assert!(report4.clean_previous_exit);
    assert_eq!(
        report4.entries,
        vec![EntryRecoveryOutcome::WaitingExplicitUserApply {
            setting_id,
            storage_rev: 2,
            reason: RecoveryHoldReason::ManualApplyDefault,
        }]
    );

    // Re-apply and re-approve, clean exit, then simulate BACKUP RESTORE -> held & revoked!
    let _ = manager
        .apply_saved_credential(&rt4, &profile_id, setting_id, 2, 0)
        .unwrap();
    let _ = manager
        .approve_auto_recovery(&rt4, &profile_id, setting_id, 2)
        .unwrap();
    manager
        .mark_clean_exit(&rt4, ShutdownDeadline::from_millis(500))
        .unwrap();
    backend.simulate_backup_restore();

    let (rt5, _p5, _m5) = start_fresh_runtime(setting_id, slot_id, SlotAccessPolicy::private());
    let report5 = manager.recover_on_startup(&rt5).unwrap();
    assert!(!report5.clean_previous_exit);
    assert!(report5.revoked_stale_approvals);
    assert_eq!(
        report5.entries,
        vec![EntryRecoveryOutcome::WaitingExplicitUserApply {
            setting_id,
            storage_rev: 3,
            reason: RecoveryHoldReason::RestoredFromBackup,
        }]
    );

    // Re-apply, re-approve, clean exit, then inject startup marker write failure -> stays blocked!
    let _ = manager
        .apply_saved_credential(&rt5, &profile_id, setting_id, 3, 0)
        .unwrap();
    let _ = manager
        .approve_auto_recovery(&rt5, &profile_id, setting_id, 3)
        .unwrap();
    manager
        .mark_clean_exit(&rt5, ShutdownDeadline::from_millis(500))
        .unwrap();

    backend.configure_faults(|f| {
        f.next_startup_transition_err = Some(StorageError::WriteOutcomeUnknown);
    });
    let (rt6, _p6, _m6) = start_fresh_runtime(setting_id, slot_id, SlotAccessPolicy::private());
    let report6 = manager.recover_on_startup(&rt6).unwrap();
    assert!(!report6.clean_previous_exit);
    assert_eq!(
        report6.entries,
        vec![EntryRecoveryOutcome::WaitingExplicitUserApply {
            setting_id,
            storage_rev: 3,
            reason: RecoveryHoldReason::StartupMarkerWriteFailed,
        }]
    );
    assert_eq!(
        rt6.local_admin(slot_id).unwrap().snapshot().unwrap().state,
        SlotStateKind::Blocked
    );

    // Unknown schema version -> held as SchemaOrMetadataCorrupted without loading anything!
    backend.configure_faults(|f| f.schema_version_override = Some(999));
    let report_schema = manager.recover_on_startup(&rt6).unwrap();
    assert_eq!(
        report_schema.entries,
        vec![EntryRecoveryOutcome::WaitingExplicitUserApply {
            setting_id,
            storage_rev: 3,
            reason: RecoveryHoldReason::SchemaOrMetadataCorrupted,
        }]
    );
    rt6.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

#[test]
fn auto_recovery_is_mutually_exclusive_with_external_writes_leases_and_unconfirmed_revocation() {
    let setting_id = SettingId::from_bytes([0x61; 16]);
    let slot_id = SlotId::from_bytes([0x62; 16]);
    let policy = SlotAccessPolicy {
        visibility: SlotVisibility::Public,
        discover: false,
        pair: true,
        inspect: true,
        preview_config: false,
        get_key: false,
        write_credential: true,
        write_config: false,
    };
    let (runtime, profile_id, _m) = start_fresh_runtime(setting_id, slot_id, policy);
    let (backend, manager) = make_manager();

    let clock = ManualClock::new(1_000);
    let control = runtime
        .start_control(ControlStartConfig {
            clock: Arc::clone(&clock) as Arc<dyn keynexus_core::MonotonicClock>,
            server_ca_der: vec![0x30, 0x82, 0x01, 0x0a],
            server_leaf_sha256: CertFingerprint::from_bytes([0xaa; 32]),
            registry_label: None,
        })
        .unwrap();
    control
        .mark_listener_ready(control.control_runtime_id())
        .unwrap();

    // 1. Save & apply local baseline, then approve auto-recovery -> `allow_external_checked` MUST fail!
    let _ = manager
        .save_and_apply_local_credential(
            &runtime,
            &profile_id,
            setting_id,
            0,
            SecretInput::from_bytes(b"synthetic-mutex-key").unwrap(),
        )
        .unwrap();
    let _ = manager
        .approve_auto_recovery(&runtime, &profile_id, setting_id, 1)
        .unwrap();
    assert_eq!(
        manager.allow_external_checked(&runtime, slot_id, 1),
        Err(NexusError::Forbidden)
    );

    // 2. Inject failure while revoking auto-recovery during ClearLocal -> runtime clears FIRST,
    //    saved key stays in vault, AND unconfirmed revocation keeps external writes CLOSED and
    //    prevents `mark_clean_exit`!
    backend.configure_faults(|f| f.next_metadata_put_err = Some(StorageError::WriteOutcomeUnknown));
    let (rev_after_clear, revoke_res) = manager
        .clear_local_and_invalidate_recovery(&runtime, &profile_id, setting_id, 1)
        .unwrap();
    assert_eq!(rev_after_clear, 2);
    assert_eq!(revoke_res, Err(StorageError::WriteOutcomeUnknown));
    assert_eq!(backend.vault_entry_count(), 1);
    assert_eq!(
        manager.allow_external_checked(&runtime, slot_id, rev_after_clear),
        Err(NexusError::Forbidden)
    );
    assert_eq!(
        manager.mark_clean_exit(&runtime, ShutdownDeadline::from_millis(500)),
        Err(NexusError::Conflict)
    );

    // Confirm revocation succeeds -> now `allow_external_checked` succeeds!
    manager.revoke_auto_recovery(setting_id).unwrap();
    let rev_ext = manager
        .allow_external_checked(&runtime, slot_id, rev_after_clear)
        .unwrap();

    // 3. While external writes are enabled OR an active external lease holds the slot,
    //    `approve_auto_recovery` MUST be rejected (`Forbidden`)!
    let rt_id = control.control_runtime_id();
    let offer = PairingOffer {
        offer_id: OfferId::from_bytes([0x71; 16]),
        instance_id: rt_id.instance_id,
        epoch: rt_id.epoch,
        client_ca_der: vec![0x30, 0x82, 0x01, 0x0b],
        client_leaf_sha256: CertFingerprint::from_bytes([0x71; 32]),
    };
    let caps = GrantCapabilities {
        inspect: true,
        write: true,
        ..GrantCapabilities::empty()
    };
    let pending = control
        .import_pairing_offer(
            &profile_id,
            slot_id,
            offer.clone(),
            caps,
            60_000,
            Some(BindingDisclosureSpec {
                audience: "api.persist.test".to_string(),
                dialect: ProviderId::new("openai").unwrap(),
                api_version: None,
                auth_scheme: AuthScheme::Bearer,
                scope: None,
                tls_boundary: TlsBoundary::Direct,
            }),
        )
        .unwrap();
    let (rev_grant, material) = control.approve_grant(&pending).unwrap();
    let grant_id = material.approval.grant_id;
    let target = TargetAddress {
        instance_id: rt_id.instance_id,
        epoch: rt_id.epoch,
        profile_id: profile_id.clone(),
        slot_id,
    };
    let peer = VerifiedPeerIdentity {
        instance_id: rt_id.instance_id,
        epoch: rt_id.epoch,
        client_leaf_sha256: offer.client_leaf_sha256,
    };
    let conn_id = control.accept_connection().unwrap();
    control
        .bind_target(conn_id, Some(peer), target.clone(), grant_id)
        .unwrap();
    let _ = control
        .acquire(
            conn_id,
            &target,
            grant_id,
            1,
            rev_grant,
            AcquireMode::Unleased,
            30_000,
            SecretInput::from_bytes(b"synthetic-external-lease").unwrap(),
            None,
        )
        .unwrap();
    // Pause external writes while lease is still active -> active lease STILL cannot be approved for auto-recovery!
    let rev_paused = runtime
        .local_admin(slot_id)
        .unwrap()
        .pause_external(rev_grant + 1)
        .unwrap();
    assert_eq!(rev_paused, rev_grant + 2);
    let cur_srev = backend.get_entry(setting_id).unwrap().unwrap().storage_rev;
    assert_eq!(
        manager.approve_auto_recovery(&runtime, &profile_id, setting_id, cur_srev),
        Err(NexusError::Forbidden)
    );
    let _ = rev_ext;

    control.stop(ShutdownDeadline::from_millis(500)).unwrap();
    manager
        .mark_clean_exit(&runtime, ShutdownDeadline::from_millis(500))
        .unwrap();
}

#[test]
fn unknown_disable_durability_blocks_enable_and_clean_exit_until_retry() {
    let setting_id = SettingId::from_bytes([0x81; 16]);
    let slot_id = SlotId::from_bytes([0x82; 16]);
    let (runtime, profile_id, _model_id) =
        start_fresh_runtime(setting_id, slot_id, SlotAccessPolicy::private());
    let (backend, manager) = make_manager();

    let _ = manager
        .save_and_apply_local_credential(
            &runtime,
            &profile_id,
            setting_id,
            0,
            SecretInput::from_bytes(b"synthetic-disable-unknown").unwrap(),
        )
        .unwrap();

    backend.configure_faults(|faults| {
        faults.next_metadata_put_err = Some(StorageError::WriteOutcomeUnknown);
    });
    assert_eq!(
        manager.disable_saved_entry(&runtime, &profile_id, setting_id),
        Ok(
            PersistenceStageOutcome::RuntimeBlockedDurabilityUnconfirmed {
                storage_error: StorageError::WriteOutcomeUnknown,
            }
        )
    );
    assert!(
        runtime
            .setting_snapshot(&profile_id, setting_id)
            .unwrap()
            .local_disabled
    );
    assert_eq!(
        runtime
            .local_admin(slot_id)
            .unwrap()
            .snapshot()
            .unwrap()
            .state,
        SlotStateKind::Blocked
    );
    assert_eq!(
        manager.enable_saved_entry(&runtime, &profile_id, setting_id),
        Err(NexusError::Conflict)
    );
    assert_eq!(
        manager.mark_clean_exit(&runtime, ShutdownDeadline::from_millis(500)),
        Err(NexusError::Conflict)
    );

    backend.configure_faults(|faults| faults.next_metadata_put_err = None);
    assert_eq!(
        manager.disable_saved_entry(&runtime, &profile_id, setting_id),
        Ok(PersistenceStageOutcome::DurablyDisabled { storage_rev: 2 })
    );
    assert_eq!(
        manager.enable_saved_entry(&runtime, &profile_id, setting_id),
        Ok(3)
    );
    assert!(
        !runtime
            .setting_snapshot(&profile_id, setting_id)
            .unwrap()
            .local_disabled
    );
    assert_eq!(
        runtime
            .local_admin(slot_id)
            .unwrap()
            .snapshot()
            .unwrap()
            .state,
        SlotStateKind::Blocked
    );
    manager
        .mark_clean_exit(&runtime, ShutdownDeadline::from_millis(500))
        .unwrap();
}

#[test]
fn unknown_delete_durability_never_reopens_saved_value() {
    let setting_id = SettingId::from_bytes([0x91; 16]);
    let slot_id = SlotId::from_bytes([0x92; 16]);
    let (runtime, profile_id, _model_id) =
        start_fresh_runtime(setting_id, slot_id, SlotAccessPolicy::private());
    let (backend, manager) = make_manager();

    let _ = manager
        .save_and_apply_local_credential(
            &runtime,
            &profile_id,
            setting_id,
            0,
            SecretInput::from_bytes(b"synthetic-delete-unknown").unwrap(),
        )
        .unwrap();
    backend.configure_faults(|faults| {
        faults.next_metadata_put_err = Some(StorageError::WriteOutcomeUnknown);
    });
    assert_eq!(
        manager.delete_saved_entry(&runtime, &profile_id, setting_id, false),
        Ok(
            PersistenceStageOutcome::RuntimeBlockedDurabilityUnconfirmed {
                storage_error: StorageError::WriteOutcomeUnknown,
            }
        )
    );
    assert_eq!(backend.vault_entry_count(), 1);
    assert_eq!(
        manager.apply_saved_credential(&runtime, &profile_id, setting_id, 1, 2),
        Err(NexusError::Forbidden)
    );
    assert_eq!(
        manager.mark_clean_exit(&runtime, ShutdownDeadline::from_millis(500)),
        Err(NexusError::Conflict)
    );

    backend.configure_faults(|faults| faults.next_metadata_put_err = None);
    assert_eq!(
        manager.delete_saved_entry(&runtime, &profile_id, setting_id, false),
        Ok(PersistenceStageOutcome::DurablyDeletedCleaned { storage_rev: 2 })
    );
    assert_eq!(backend.vault_entry_count(), 0);
    manager
        .mark_clean_exit(&runtime, ShutdownDeadline::from_millis(500))
        .unwrap();
}

#[test]
fn durable_disable_intent_survives_crash_and_recovery() {
    let setting_id = SettingId::from_bytes([0xa1; 16]);
    let slot_id = SlotId::from_bytes([0xa2; 16]);
    let (runtime, profile_id, _model_id) =
        start_fresh_runtime(setting_id, slot_id, SlotAccessPolicy::private());
    let (backend, manager) = make_manager();

    manager
        .save_and_apply_local_credential(
            &runtime,
            &profile_id,
            setting_id,
            0,
            SecretInput::from_bytes(b"synthetic-disable-crash").unwrap(),
        )
        .unwrap();
    let mut record = backend.get_entry(setting_id).unwrap().unwrap();
    record.pending_intent = Some(PendingStorageIntent {
        task_id: StorageTaskId::from_bytes([0xa3; 16]),
        setting_id,
        expected_storage_rev: 2,
        kind: PendingStorageOpKind::Disable,
        outcome_unknown: true,
    });
    backend.put_entry(record).unwrap();
    let crashed_run_id = runtime.host_run_id();
    backend.simulate_crash(crashed_run_id);
    drop(runtime);

    let (runtime2, _profile2, _model2) =
        start_fresh_runtime(setting_id, slot_id, SlotAccessPolicy::private());
    let report = manager.recover_on_startup(&runtime2).unwrap();
    assert_eq!(
        report.entries,
        vec![EntryRecoveryOutcome::DisabledWaitingEnable {
            setting_id,
            storage_rev: 2,
        }]
    );
    assert_eq!(
        backend.get_entry(setting_id).unwrap().unwrap().state,
        PersistedEntryState::Disabled
    );
    assert_eq!(
        runtime2
            .local_admin(slot_id)
            .unwrap()
            .snapshot()
            .unwrap()
            .state,
        SlotStateKind::Blocked
    );
}

#[test]
fn durable_delete_intent_survives_crash_before_cleanup() {
    let setting_id = SettingId::from_bytes([0xb1; 16]);
    let slot_id = SlotId::from_bytes([0xb2; 16]);
    let (runtime, profile_id, _model_id) =
        start_fresh_runtime(setting_id, slot_id, SlotAccessPolicy::private());
    let (backend, manager) = make_manager();

    manager
        .save_and_apply_local_credential(
            &runtime,
            &profile_id,
            setting_id,
            0,
            SecretInput::from_bytes(b"synthetic-delete-crash").unwrap(),
        )
        .unwrap();
    let saved_ref = backend
        .get_entry(setting_id)
        .unwrap()
        .unwrap()
        .active_secret_ref;
    let mut record = backend.get_entry(setting_id).unwrap().unwrap();
    record.pending_intent = Some(PendingStorageIntent {
        task_id: StorageTaskId::from_bytes([0xb3; 16]),
        setting_id,
        expected_storage_rev: 2,
        kind: PendingStorageOpKind::Delete {
            ref_to_cleanup: saved_ref,
        },
        outcome_unknown: true,
    });
    backend.put_entry(record).unwrap();
    backend.simulate_crash(runtime.host_run_id());
    drop(runtime);

    let (runtime2, _profile2, _model2) =
        start_fresh_runtime(setting_id, slot_id, SlotAccessPolicy::private());
    let report = manager.recover_on_startup(&runtime2).unwrap();
    assert_eq!(
        report.entries,
        vec![EntryRecoveryOutcome::DeletedIgnored {
            setting_id,
            storage_rev: 2,
        }]
    );
    let recovered = backend.get_entry(setting_id).unwrap().unwrap();
    assert_eq!(recovered.state, PersistedEntryState::DeletedPendingCleanup);
    assert!(recovered.active_secret_ref.is_none());
    assert_eq!(backend.vault_entry_count(), 1);
    assert_eq!(manager.reconcile_pending_cleanups(), Ok(1));
    assert_eq!(backend.vault_entry_count(), 0);
    assert_eq!(
        backend.get_entry(setting_id).unwrap().unwrap().state,
        PersistedEntryState::DeletedCleaned
    );
    assert_eq!(
        runtime2
            .local_admin(slot_id)
            .unwrap()
            .snapshot()
            .unwrap()
            .state,
        SlotStateKind::Blocked
    );
}
