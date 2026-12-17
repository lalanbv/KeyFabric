//! <summary>宿主控制期签发、配对材料绑定和握手根证书查询。仅用合成身份。</summary>

use super::*;
use keynexus_host::PendingPairingConfirmation;
use keynexus_types::limits::MAX_ISSUED_INSTANCE_IDS_PER_HOST;
use std::panic::{AssertUnwindSafe, catch_unwind};

/// <summary>用本次实例标识生成可对照的公开材料，不承载真实私钥。</summary>
fn config(id: ControlRuntimeId) -> ControlStartConfig {
    ControlStartConfig {
        clock: ManualClock::new(1_000),
        server_ca_der: id.instance_id.as_bytes().to_vec(),
        server_leaf_sha256: CertFingerprint::from_bytes(keynexus_core::sha256(id.epoch.as_bytes())),
        registry_label: None,
    }
}

/// <summary>为同槽的每个提议指定不同根证书和叶指纹。</summary>
fn import(
    ctrl: &ControlRuntime,
    profile: &ProfileId,
    slot: SlotId,
    seed: u8,
) -> PendingPairingConfirmation {
    ctrl.import_pairing_offer(
        profile,
        slot,
        make_offer(ctrl.control_runtime_id(), seed, seed + 1),
        GrantCapabilities {
            inspect: true,
            ..GrantCapabilities::empty()
        },
        1_000,
        None,
    )
    .unwrap()
}

/// <summary>准备期间不发布，失败及展开不消耗标识或登记，重试成功后批准材料直接可用。</summary>
#[test]
fn prepare_identity_before_publication_and_recover_failed_reservations() {
    let (host, old, _, profile, managed, _) = start_host_and_control(1_000, public_full_policy());
    host.stop_control(ShutdownDeadline::from_millis(500))
        .unwrap();
    for _ in 0..MAX_ISSUED_INSTANCE_IDS_PER_HOST {
        assert!(matches!(
            host.start_control_with_identity::<()>(|_| Err(NexusError::Unavailable)),
            Err(NexusError::Unavailable)
        ));
    }
    let panic = catch_unwind(AssertUnwindSafe(|| {
        let _ = host.start_control_with_identity::<()>(|_| panic!("合成签发中断"));
    }));
    assert!(panic.is_err());
    let token = Arc::new(());
    let failed = host.start_control_with_identity(|id| {
        let mut invalid = config(id);
        invalid.server_ca_der.clear();
        Ok((invalid, Arc::clone(&token)))
    });
    assert!(matches!(failed, Err(NexusError::InvalidArgument)));
    assert_eq!(Arc::strong_count(&token), 1);
    assert_eq!(host.active_registrations(), 0);
    let (ctrl, id) = host
        .start_control_with_identity(|id| {
            assert!(host.active_control().is_none());
            assert_eq!(
                host.stop(ShutdownDeadline::from_millis(1)),
                Err(NexusError::CallbackReentrancy)
            );
            assert!(matches!(
                host.start_control_with_identity::<()>(|_| unreachable!()),
                Err(NexusError::Busy)
            ));
            Ok((config(id), id))
        })
        .unwrap();
    assert_ne!(id, old.control_runtime_id());
    assert_eq!(ctrl.control_runtime_id(), id);
    assert!(ctrl.directed_target().is_none());
    ctrl.mark_listener_ready(id).unwrap();
    let pending = import(&ctrl, &profile, managed.slot_id, 1);
    let (_, material) = ctrl.approve_grant(&pending).unwrap();
    assert_eq!(material.approval.server_ca_der, config(id).server_ca_der);
    assert_eq!(
        material.approval.server_leaf_sha256,
        config(id).server_leaf_sha256
    );
}

/// <summary>签发时请求宿主停机，提交许可必须拒绝迟到的发布并释放传输状态。</summary>
#[test]
fn stop_during_prepare_drops_identity_without_publishing() {
    let (host, _, _, _, _, _) = start_host_and_control(1_000, public_full_policy());
    host.stop_control(ShutdownDeadline::from_millis(500))
        .unwrap();
    let token = Arc::new(());
    let result = host.start_control_with_identity(|id| {
        host.request_stop();
        Ok((config(id), Arc::clone(&token)))
    });
    assert!(matches!(result, Err(NexusError::RuntimeStopping)));
    assert_eq!(Arc::strong_count(&token), 1);
    assert!(host.active_control().is_none());
    assert_eq!(host.active_registrations(), 0);
    host.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>确认对象由调用方持有，替换根或代际不能冒用原票据，也不能消耗编号。</summary>
#[test]
fn changed_offer_does_not_replace_the_imported_root() {
    let (_host, ctrl, _, profile, managed, _) = start_host_and_control(1_000, public_full_policy());
    let pending = import(&ctrl, &profile, managed.slot_id, 2);
    let leaf = pending.offer.client_leaf_sha256;
    let mut wrong_ca = pending.clone();
    wrong_ca.offer.client_ca_der[1] ^= 1;
    let mut wrong_epoch = pending.clone();
    wrong_epoch.offer.epoch = keynexus_types::EpochId::from_bytes([9; 16]);
    for forged in [wrong_ca, wrong_epoch] {
        assert_eq!(ctrl.approve_grant(&forged), Err(NexusError::Forbidden));
        assert_eq!(ctrl.client_ca_der(&leaf), None);
    }
    assert_eq!(ctrl.resource_watermarks().unwrap().issued_grant_ids, 0);
    ctrl.approve_grant(&pending).unwrap();
    let mut returned = ctrl.client_ca_der(&leaf).unwrap();
    returned.clear();
    assert_eq!(ctrl.client_ca_der(&leaf), Some(pending.offer.client_ca_der));
}

/// <summary>已用指纹只作索引。同槽撤权、组织策略和急停后必须重读实际授权。</summary>
#[test]
fn roots_follow_live_grants_not_used_fingerprints() {
    let (host, ctrl, _, profile, managed, _) = start_host_and_control(1_000, public_full_policy());
    let admin = host.local_admin(managed.slot_id).unwrap();
    let first = import(&ctrl, &profile, managed.slot_id, 3);
    let (_, material) = ctrl.approve_grant(&first).unwrap();
    let second = import(&ctrl, &profile, managed.slot_id, 4);
    let (rev, _) = ctrl.approve_grant(&second).unwrap();
    let a = first.offer.client_leaf_sha256;
    let b = second.offer.client_leaf_sha256;
    admin
        .set_access_policy(
            rev,
            SlotAccessPolicy {
                pair: false,
                ..public_full_policy()
            },
        )
        .unwrap();
    assert_eq!(ctrl.client_ca_der(&a), Some(first.offer.client_ca_der));
    admin.remove_grant(material.approval.grant_id).unwrap();
    assert_eq!(ctrl.client_ca_der(&a), None);
    assert_eq!(
        ctrl.client_ca_der(&b),
        Some(second.offer.client_ca_der.clone())
    );
    admin.set_organization_allows(false).unwrap();
    assert_eq!(ctrl.client_ca_der(&b), None);
    admin.set_organization_allows(true).unwrap();
    assert_eq!(ctrl.client_ca_der(&b), Some(second.offer.client_ca_der));
    admin.block_and_disarm().unwrap();
    assert_eq!(ctrl.client_ca_der(&b), None);
    assert_eq!(ctrl.resource_watermarks().unwrap().used_client_leaves, 2);
    assert_eq!(ctrl.active_registrations(), 0);
    assert_eq!(host.active_registrations(), 0);
}

/// <summary>采用区间上界核对精确截止，采样失败后即使恢复时钟也不能继续握手。</summary>
#[test]
fn root_lookup_fails_closed_at_deadline_and_latches_clock_fault() {
    for fault in [false, true] {
        let (_host, ctrl, clock, profile, managed, _) =
            start_host_and_control(1_000, public_full_policy());
        let pending = import(&ctrl, &profile, managed.slot_id, 5);
        ctrl.approve_grant(&pending).unwrap();
        let leaf = pending.offer.client_leaf_sha256;
        clock.set_exact(1_999);
        assert_eq!(ctrl.client_ca_der(&leaf), Some(pending.offer.client_ca_der));
        if fault {
            clock.set_faulted(true);
        } else {
            clock.set_interval(1_999, 2_000).unwrap();
        }
        assert_eq!(ctrl.client_ca_der(&leaf), None);
        assert_eq!(ctrl.is_clock_faulted(), fault);
        clock.set_faulted(false);
        assert_eq!(ctrl.client_ca_der(&leaf), None);
    }
}

/// <summary>停止请求立即拒绝查询。相同叶指纹在新代际重新批准后不恢复旧句柄。</summary>
#[test]
fn reopened_epoch_never_revives_old_roots() {
    let (host, ctrl, _, profile, managed, _) = start_host_and_control(1_000, public_full_policy());
    let pending = import(&ctrl, &profile, managed.slot_id, 6);
    ctrl.approve_grant(&pending).unwrap();
    let leaf = pending.offer.client_leaf_sha256;
    assert!(ctrl.client_ca_der(&leaf).is_some());
    ctrl.request_stop();
    assert_eq!(ctrl.client_ca_der(&leaf), None);
    host.stop_control(ShutdownDeadline::from_millis(500))
        .unwrap();
    let (next, id) = host
        .start_control_with_identity(|id| Ok((config(id), id)))
        .unwrap();
    next.mark_listener_ready(id).unwrap();
    assert_eq!(next.client_ca_der(&leaf), None);
    let fresh = import(&next, &profile, managed.slot_id, 6);
    next.approve_grant(&fresh).unwrap();
    assert_eq!(next.client_ca_der(&leaf), Some(fresh.offer.client_ca_der));
    assert_eq!(ctrl.client_ca_der(&leaf), None);
}

/// <summary>同一时钟样本发现租约和持有者到期时只结算一次，误差收窄不能恢复凭证。</summary>
#[test]
fn handshake_settles_holder_and_lease_once_before_clock_interval_narrows() {
    let (host, ctrl, clock, profile, managed, _) =
        start_host_and_control(1_000, public_full_policy());
    let admin = host.local_admin(managed.slot_id).unwrap();
    admin.allow_external(0).unwrap();
    let (grant, conn, offer) = approve_and_bind(
        &ctrl,
        &profile,
        managed.slot_id,
        10,
        11,
        GrantCapabilities {
            inspect: true,
            write: true,
            ..GrantCapabilities::empty()
        },
        1_000,
        true,
    );
    let target = target_for(&ctrl, &profile, managed.slot_id);
    ctrl.acquire(
        conn,
        &target,
        grant,
        1,
        2,
        AcquireMode::Unleased,
        1_000,
        SecretInput::from_bytes(b"synthetic-timed").unwrap(),
        None,
    )
    .unwrap();
    assert_eq!(admin.snapshot().unwrap().state, SlotStateKind::Leased);
    clock.set_interval(1_999, 2_000).unwrap();
    assert_eq!(ctrl.client_ca_der(&offer.client_leaf_sha256), None);
    clock.set_exact(1_999);
    assert_eq!(ctrl.client_ca_der(&offer.client_leaf_sha256), None);
    let snapshot = admin.snapshot().unwrap();
    assert_eq!(snapshot.rev, 4);
    assert_eq!(snapshot.state, SlotStateKind::Blocked);
    assert_eq!(snapshot.credential_rev, None);
    assert!(admin.list_grants().unwrap().is_empty());
}

/// <summary>保留相同的票据、根和叶指纹，逐字段替换绑定说明也必须拒绝。</summary>
#[test]
fn pairing_confirmation_binds_every_disclosed_field() {
    let (_host, ctrl, _, profile, managed, _) = start_host_and_control(1_000, public_full_policy());
    let spec = make_disclosure("api.example.test");
    let pending = ctrl
        .import_pairing_offer(
            &profile,
            managed.slot_id,
            make_offer(ctrl.control_runtime_id(), 21, 22),
            GrantCapabilities {
                inspect: true,
                write: true,
                ..GrantCapabilities::empty()
            },
            10_000,
            Some(spec.clone()),
        )
        .unwrap();
    for changed in [
        BindingDisclosureSpec {
            audience: "other.example.test".into(),
            ..spec.clone()
        },
        BindingDisclosureSpec {
            dialect: ProviderId::new("other").unwrap(),
            ..spec.clone()
        },
        BindingDisclosureSpec {
            api_version: None,
            ..spec.clone()
        },
        BindingDisclosureSpec {
            auth_scheme: AuthScheme::XApiKey,
            ..spec.clone()
        },
        BindingDisclosureSpec {
            scope: None,
            ..spec.clone()
        },
        BindingDisclosureSpec {
            tls_boundary: TlsBoundary::ApprovedTermination,
            ..spec.clone()
        },
    ] {
        let mut forged = pending.clone();
        forged.binding_disclosure = Some(changed);
        assert!(matches!(
            ctrl.approve_grant(&forged),
            Err(NexusError::Forbidden)
        ));
    }
    assert_eq!(ctrl.resource_watermarks().unwrap().issued_grant_ids, 0);
    assert_eq!(ctrl.approve_grant(&pending).unwrap().0, 1);
}

/// <summary>模拟可信适配器在身份销毁时尝试排空宿主，记录同步拒绝的结果。</summary>
struct StopOnDrop<'a> {
    host: &'a LocalNexusRuntime,
    outcome: &'a std::cell::Cell<Option<Result<(), NexusError>>>,
}

impl Drop for StopOnDrop<'_> {
    /// <summary>使用短截止，避免错误实现长期等待自身登记。</summary>
    fn drop(&mut self) {
        self.outcome
            .set(Some(self.host.stop(ShutdownDeadline::from_millis(5))));
    }
}

/// <summary>验证配置拒绝和发布被停机抢先时，清理回调都不能等待自己的登记。</summary>
#[test]
fn failed_identity_cleanup_cannot_drain_its_own_registration() {
    for stop_first in [false, true] {
        let (host, _, _, _, _, _) = start_host_and_control(1_000, public_full_policy());
        host.stop_control(ShutdownDeadline::from_millis(500))
            .unwrap();
        let outcome = std::cell::Cell::new(None);
        let result = host.start_control_with_identity(|id| {
            let mut cfg = config(id);
            if stop_first {
                host.request_stop();
            } else {
                cfg.server_ca_der.clear();
            }
            Ok((
                cfg,
                StopOnDrop {
                    host: &host,
                    outcome: &outcome,
                },
            ))
        });
        assert!(result.is_err());
        assert_eq!(outcome.get(), Some(Err(NexusError::CallbackReentrancy)));
        assert_eq!(host.active_registrations(), 0);
        if !stop_first {
            assert_eq!(host.lifecycle_state(), RuntimeLifecycleState::Serving);
            host.start_control_with_identity(|id| Ok((config(id), ())))
                .unwrap();
        }
        host.stop(ShutdownDeadline::from_millis(500)).unwrap();
    }
}

/// <summary>材料拒绝和并发重复建档均不消耗未发布的槽与授权编号，只有胜出行留下信任根。</summary>
#[test]
fn onboarding_rechecks_identity_and_returns_unpublished_ids() {
    let (host, ctrl, _, profile, _, _) = start_host_and_control(1_000, public_full_policy());
    let original = host.resource_watermarks().unwrap().issued_slot_ids;
    let row = ConfigTargetRowSpec {
        profile_id: profile,
        setting_label: DisplayLabel::new("Synthetic").unwrap(),
        slot_label: None,
        binding: make_binding(0x61, "https://onboard.example.test/v1"),
        access_policy: public_full_policy(),
        initial_models: vec![],
        offer: make_offer(ctrl.control_runtime_id(), 30, 31),
        capabilities: GrantCapabilities::empty(),
        grant_ttl_ms: 1_000,
        binding_disclosure: None,
    };
    let mut invalid = row.clone();
    invalid.grant_ttl_ms = 0;
    assert_eq!(
        ctrl.approve_config_targets(vec![invalid]).unwrap()[0],
        Err(NexusError::InvalidArgument)
    );
    assert_eq!(
        host.resource_watermarks().unwrap().issued_slot_ids,
        original
    );
    assert_eq!(ctrl.resource_watermarks().unwrap().issued_grant_ids, 0);
    assert_eq!(ctrl.client_ca_der(&row.offer.client_leaf_sha256), None);

    let start = std::sync::Barrier::new(2);
    let attempt = || {
        start.wait();
        ctrl.approve_config_targets(vec![row.clone()])
            .unwrap()
            .pop()
            .unwrap()
    };
    let (a, b) = std::thread::scope(|scope| {
        let other = scope.spawn(attempt);
        (attempt(), other.join().unwrap())
    });
    assert!(matches!(
        (a, b),
        (Ok(_), Err(NexusError::Forbidden)) | (Err(NexusError::Forbidden), Ok(_))
    ));
    assert_eq!(
        host.resource_watermarks().unwrap().issued_slot_ids,
        original + 1
    );
    assert_eq!(ctrl.resource_watermarks().unwrap().issued_grant_ids, 1);
    assert_eq!(
        ctrl.client_ca_der(&row.offer.client_leaf_sha256),
        Some(row.offer.client_ca_der)
    );
}
