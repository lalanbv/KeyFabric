//! <summary>用合成提议和手动时钟核对宿主本地确认的清退、保留与提交。</summary>

use super::*;
use keynexus_core::ClockSample;
use keynexus_host::PendingPairingConfirmation;
use keynexus_types::limits::MAX_GRANTS_PER_SLOT;
use std::sync::Mutex;

struct Fixture {
    host: LocalNexusRuntime,
    control: ControlRuntime,
    clock: Arc<ManualClock>,
    profile: ProfileId,
    slot: SlotId,
}

impl Fixture {
    /// <summary>每例从无授权、版本为零的独立槽位开始。</summary>
    fn new(policy: SlotAccessPolicy) -> Self {
        let (host, control, clock, profile, managed, _) = start_host_and_control(1_000, policy);
        Self {
            host,
            control,
            clock,
            profile,
            slot: managed.slot_id,
        }
    }

    /// <summary>分别指定提议与叶证书，以便独立核对两种已用记录。</summary>
    fn import(
        &self,
        offer: u8,
        leaf: u8,
        capabilities: GrantCapabilities,
        disclosure: Option<BindingDisclosureSpec>,
    ) -> Result<PendingPairingConfirmation, NexusError> {
        self.control.import_pairing_offer(
            &self.profile,
            self.slot,
            make_offer(self.control.control_runtime_id(), offer, leaf),
            capabilities,
            120_000,
            disclosure,
        )
    }

    /// <summary>只申请查看状态，不需要绑定确认。</summary>
    fn inspect(&self, offer: u8, leaf: u8) -> Result<PendingPairingConfirmation, NexusError> {
        let capabilities = GrantCapabilities {
            inspect: true,
            ..GrantCapabilities::empty()
        };
        self.import(offer, leaf, capabilities, None)
    }

    /// <summary>核对拒绝没有产生额外版本或授权，并用精确取消区分已清退和仍占位。</summary>
    fn assert_retired(&self, pending: &PendingPairingConfirmation, rev: u64, grants: usize) {
        assert_eq!(
            self.control.approve_grant(pending),
            Err(NexusError::Forbidden)
        );
        assert_eq!(self.control.cancel_pairing_confirmation(pending), Ok(false));
        let admin = self.host.local_admin(self.slot).unwrap();
        assert_eq!(admin.snapshot().unwrap().rev, rev);
        assert_eq!(admin.list_grants().unwrap().len(), grants);
    }
}

/// <summary>即便临时写门控原本已关闭、版本不变，组织收紧再放开也不恢复原确认。</summary>
#[test]
fn organization_denial_retires_confirmation_without_a_revision_change() {
    let fixture = Fixture::new(public_full_policy());
    let admin = fixture.host.local_admin(fixture.slot).unwrap();
    let pending = fixture.inspect(1, 11).unwrap();
    let before = admin.snapshot().unwrap();
    assert!(!before.external_writes_allowed);
    admin.set_organization_allows(false).unwrap();
    let denied = admin.snapshot().unwrap();
    assert_eq!(denied.rev, 0);
    assert_eq!(denied.policy_rev, before.policy_rev);
    assert_eq!(fixture.inspect(2, 12), Err(NexusError::Forbidden));
    admin.set_organization_allows(true).unwrap();
    let restored = admin.snapshot().unwrap();
    assert_eq!(restored.policy_rev, before.policy_rev);
    assert!(!restored.external_writes_allowed);
    assert_eq!(
        fixture.control.cancel_pairing_confirmation(&pending),
        Ok(false)
    );
    fixture.assert_retired(&pending, 0, 0);
    let fresh = fixture.inspect(1, 11).unwrap();
    assert_eq!(fixture.control.approve_grant(&fresh).unwrap().0, 1);
}

/// <summary>只有临时外写从开变关才推进一次版本。重新允许后，原提议须重新导入，外写须显式开启。</summary>
#[test]
fn organization_denial_advances_only_when_closing_external_writes() {
    let fixture = Fixture::new(public_full_policy());
    let admin = fixture.host.local_admin(fixture.slot).unwrap();
    assert_eq!(admin.allow_external(0), Ok(1));
    let pending = fixture.inspect(1, 11).unwrap();
    assert_eq!(pending.observed_rev, 1);
    let before = admin.snapshot().unwrap();
    assert!(before.external_writes_allowed);

    // 首次禁止、重复禁止和重新放开分别观察，避免最后的读数掩盖中间状态。
    for allowed in [false, false, true] {
        admin.set_organization_allows(allowed).unwrap();
        let current = admin.snapshot().unwrap();
        assert_eq!(current.rev, 2);
        assert_eq!(current.policy_rev, before.policy_rev);
        assert!(!current.external_writes_allowed);
        if !allowed {
            assert_eq!(
                fixture.control.cancel_pairing_confirmation(&pending),
                Ok(false)
            );
            assert_eq!(fixture.inspect(2, 12), Err(NexusError::Forbidden));
        }
    }
    fixture.assert_retired(&pending, 2, 0);
    let fresh = fixture.inspect(1, 11).unwrap();
    assert_eq!(fresh.observed_rev, 2);
    assert_eq!(fixture.control.approve_grant(&fresh).unwrap().0, 3);
    assert!(!admin.snapshot().unwrap().external_writes_allowed);
    assert_eq!(admin.allow_external(3), Ok(4));
    assert!(admin.snapshot().unwrap().external_writes_allowed);
}

/// <summary>导入前就关闭对应开关，避免把策略变更引起的失效误当成批准拒绝。</summary>
#[test]
fn pairing_or_capability_denial_retires_only_the_current_confirmation() {
    let write = GrantCapabilities {
        inspect: true,
        write: true,
        ..GrantCapabilities::empty()
    };
    for policy in [
        SlotAccessPolicy {
            pair: false,
            ..public_full_policy()
        },
        SlotAccessPolicy {
            write_credential: false,
            ..public_full_policy()
        },
    ] {
        let fixture = Fixture::new(policy);
        let request = || fixture.import(1, 11, write, Some(make_disclosure("api.example.test")));
        let pending = request().unwrap();
        fixture.assert_retired(&pending, 0, 0);
        let admin = fixture.host.local_admin(fixture.slot).unwrap();
        assert_eq!(admin.set_access_policy(0, public_full_policy()), Ok(1));
        let fresh = request().unwrap();
        assert_eq!(fixture.control.approve_grant(&fresh).unwrap().0, 2);
    }
}

/// <summary>写入和取钥各自要求绑定确认。拒绝不登记已用身份，补齐后须重新导入。</summary>
#[test]
fn missing_binding_retires_confirmation_but_does_not_spend_identity() {
    for capabilities in [
        GrantCapabilities {
            inspect: true,
            write: true,
            ..GrantCapabilities::empty()
        },
        GrantCapabilities {
            get_key: true,
            ..GrantCapabilities::empty()
        },
    ] {
        let fixture = Fixture::new(public_full_policy());
        let pending = fixture.import(1, 11, capabilities, None).unwrap();
        fixture.assert_retired(&pending, 0, 0);
        let binding = make_disclosure("api.example.test");
        let fresh = fixture.import(1, 11, capabilities, Some(binding)).unwrap();
        let (rev, material) = fixture.control.approve_grant(&fresh).unwrap();
        assert_eq!(rev, 1);
        assert!(material.binding_confirmation.is_some());
    }
}

/// <summary>已用提议或叶证书优先于容量拒绝。保留原材料，也不占用另一半未用身份。</summary>
#[test]
fn used_identity_retires_confirmation_even_when_the_ledger_is_full() {
    let fixture = Fixture::new(public_full_policy());
    let control = &fixture.control;
    control.set_max_used_identities_for_test(1).unwrap();
    let first = fixture.inspect(1, 11).unwrap();
    let (_, original) = control.approve_grant(&first).unwrap();
    for (offer, leaf) in [(1, 12), (2, 11)] {
        let pending = fixture.inspect(offer, leaf).unwrap();
        fixture.assert_retired(&pending, 1, 1);
    }
    let grant = original.approval.grant_id;
    assert_eq!(
        control.redeliver_grant_material(&fixture.profile, fixture.slot, grant),
        Ok(original)
    );
    control.set_max_used_identities_for_test(2).unwrap();
    let fresh = fixture.inspect(2, 12).unwrap();
    assert_eq!(control.approve_grant(&fresh).unwrap().0, 2);
}

/// <summary>模拟配额短缺。重复拒绝不能续期；恢复配额后分别在原截止前、恰到和超过时复核。</summary>
#[test]
fn quota_retry_uses_the_original_deadline() {
    for elapsed in [
        CONFIRMATION_WINDOW_MS - 1,
        CONFIRMATION_WINDOW_MS,
        CONFIRMATION_WINDOW_MS + 1,
    ] {
        let fixture = Fixture::new(public_full_policy());
        let control = &fixture.control;
        let admin = fixture.host.local_admin(fixture.slot).unwrap();
        control.set_max_used_identities_for_test(0).unwrap();
        let pending = fixture.inspect(1, 11).unwrap();
        assert_eq!(pending.deadline_ms, 1_000 + CONFIRMATION_WINDOW_MS);
        let before = control.resource_watermarks().unwrap();
        for offset in [0, CONFIRMATION_WINDOW_MS / 2] {
            fixture.clock.set_exact(1_000 + offset);
            assert_eq!(
                control.approve_grant(&pending),
                Err(NexusError::LimitExceeded)
            );
            assert_eq!(fixture.inspect(2, 12), Err(NexusError::Busy));
            // 预检已能判定满额，不能先占池或消耗控制期的已发编号。
            let after = control.resource_watermarks().unwrap();
            assert_eq!(after.grants, before.grants);
            assert_eq!(after.issued_grant_ids, before.issued_grant_ids);
            assert_eq!(after.used_offers, before.used_offers);
            assert_eq!(after.used_client_leaves, before.used_client_leaves);
            assert_eq!(admin.snapshot().unwrap().rev, 0);
            assert!(admin.list_grants().unwrap().is_empty());
        }

        control.set_max_used_identities_for_test(1).unwrap();
        fixture.clock.set_exact(1_000 + elapsed);
        let current = if elapsed < CONFIRMATION_WINDOW_MS {
            pending
        } else {
            fixture.assert_retired(&pending, 0, 0);
            fixture.inspect(1, 11).unwrap()
        };
        assert_eq!(control.approve_grant(&current).unwrap().0, 1);
        assert_eq!(control.cancel_pairing_confirmation(&current), Ok(false));
        assert_eq!(admin.list_grants().unwrap().len(), 1);
    }
}

/// <summary>槽内授权满时保留确认。撤销未匹配不影响它；实际腾出名额会改变版本，须重新确认。</summary>
#[test]
fn slot_capacity_and_revocation_have_different_effects_on_pending_approval() {
    let fixture = Fixture::new(public_full_policy());
    let control = &fixture.control;
    let admin = fixture.host.local_admin(fixture.slot).unwrap();
    for index in 1..=MAX_GRANTS_PER_SLOT {
        let seed = u8::try_from(index).unwrap();
        let pending = fixture.inspect(seed, seed).unwrap();
        assert_eq!(control.approve_grant(&pending).unwrap().0, index as u64);
    }
    let full_rev = MAX_GRANTS_PER_SLOT as u64;
    let pending = fixture.inspect(99, 99).unwrap();
    assert_eq!(
        control.approve_grant(&pending),
        Err(NexusError::LimitExceeded)
    );
    assert_eq!(fixture.inspect(100, 100), Err(NexusError::Busy));
    let grant = admin.list_grants().unwrap()[0].grant_id;
    assert_eq!(admin.remove_grant(grant), Ok((full_rev + 1, true)));
    fixture.assert_retired(&pending, full_rev + 1, MAX_GRANTS_PER_SLOT - 1);
    let fresh = fixture.inspect(99, 99).unwrap();
    assert_eq!(admin.remove_grant(grant), Ok((full_rev + 1, false)));
    assert_eq!(control.approve_grant(&fresh).unwrap().0, full_rev + 2);
}

/// <summary>同一提议在同一版本再次导入。迟到的批准和取消都不能移除新占位。</summary>
#[test]
fn delayed_actions_cannot_retire_a_reimported_offer() {
    for expired in [false, true] {
        let fixture = Fixture::new(public_full_policy());
        let control = &fixture.control;
        let old = fixture.inspect(1, 11).unwrap();
        if expired {
            fixture.clock.set_exact(old.deadline_ms);
        } else {
            assert_eq!(control.cancel_pairing_confirmation(&old), Ok(true));
        }
        let fresh = fixture.inspect(1, 11).unwrap();
        assert_ne!(fresh.ticket, old.ticket);
        assert_eq!(fresh.observed_rev, old.observed_rev);
        fixture.assert_retired(&old, 0, 0);
        assert_eq!(fixture.inspect(2, 12), Err(NexusError::Busy));
        assert_eq!(control.approve_grant(&fresh).unwrap().0, 1);
    }
}

/// <summary>容量恢复不绕过先前的策略变更，即使开关已恢复原值，旧版本仍失效。</summary>
#[test]
fn quota_retry_cannot_outlive_a_policy_revision() {
    let fixture = Fixture::new(public_full_policy());
    let control = &fixture.control;
    let admin = fixture.host.local_admin(fixture.slot).unwrap();
    control.set_max_used_identities_for_test(0).unwrap();
    let pending = fixture.inspect(1, 11).unwrap();
    assert_eq!(
        control.approve_grant(&pending),
        Err(NexusError::LimitExceeded)
    );
    let closed = SlotAccessPolicy {
        pair: false,
        ..public_full_policy()
    };
    assert_eq!(admin.set_access_policy(0, closed), Ok(1));
    assert_eq!(admin.set_access_policy(1, public_full_policy()), Ok(2));
    control.set_max_used_identities_for_test(1).unwrap();
    fixture.assert_retired(&pending, 2, 0);
    let fresh = fixture.inspect(1, 11).unwrap();
    assert_eq!(control.approve_grant(&fresh).unwrap().0, 3);
}

/// <summary>批准复核先结算同一采样到期的两份授权，拒绝旧确认本身不再推进版本。</summary>
#[test]
fn simultaneous_grant_expiry_advances_revision_once_before_rejection() {
    let fixture = Fixture::new(public_full_policy());
    let control = &fixture.control;
    for seed in [1, 2] {
        let short = control
            .import_pairing_offer(
                &fixture.profile,
                fixture.slot,
                make_offer(control.control_runtime_id(), seed, seed),
                GrantCapabilities::empty(),
                1_000,
                None,
            )
            .unwrap();
        control.approve_grant(&short).unwrap();
    }
    let pending = fixture.inspect(3, 13).unwrap();
    assert_eq!(pending.observed_rev, 2);
    fixture.clock.advance(1_000);
    fixture.assert_retired(&pending, 3, 0);
    let fresh = fixture.inspect(3, 13).unwrap();
    assert_eq!(control.approve_grant(&fresh).unwrap().0, 4);
}

/// <summary>只在导入后安排一次跳时，预检返回旧样本，提交及以后的读取使用新样本。</summary>
struct ApprovalClock {
    current: Arc<ManualClock>,
    after_precheck: Mutex<Option<ClockSample>>,
}

impl MonotonicClock for ApprovalClock {
    /// <summary>在同一测试线程按取样顺序切换，不依赖休眠或启动期取样次数。</summary>
    fn sample(&self) -> Result<ClockSample, NexusError> {
        let sample = self.current.sample()?;
        if let Some(next) = self.after_precheck.lock().unwrap().take() {
            self.current
                .set_interval(next.earliest_ms(), next.latest_ms())?;
        }
        Ok(sample)
    }
}

/// <summary>预检通过后才跨越截止，核对已发编号、授权池、已用身份和实际授权时长。</summary>
#[test]
fn final_sample_decides_publication_and_releases_uncommitted_reservations() {
    let inspect = GrantCapabilities {
        inspect: true,
        ..GrantCapabilities::empty()
    };
    let write = GrantCapabilities {
        write: true,
        ..inspect
    };
    let read = GrantCapabilities {
        get_key: true,
        ..GrantCapabilities::empty()
    };
    let deadline = 1_000 + CONFIRMATION_WINDOW_MS;
    let before = ClockSample::interval(deadline - 2, deadline - 1).unwrap();
    let crossing = ClockSample::interval(deadline - 1, deadline).unwrap();
    for (capabilities, binding) in [
        (GrantCapabilities::empty(), false),
        (inspect, false),
        (write, true),
        (read, true),
    ] {
        for (sample, accepted) in [
            (ClockSample::exact(deadline - 1), true),
            (before, true),
            (crossing, false),
            (ClockSample::exact(deadline), false),
            (ClockSample::exact(deadline + 1), false),
        ] {
            check_commit_sample(capabilities, binding, sample, accepted);
        }
    }
}

/// <summary>在独立控制期内核对单次提交；过期只允许重新导入，不重用原确认。</summary>
fn check_commit_sample(
    capabilities: GrantCapabilities,
    binding: bool,
    sample: ClockSample,
    accepted: bool,
) {
    let clock = Arc::new(ApprovalClock {
        current: ManualClock::new(1_000),
        after_precheck: Mutex::new(None),
    });
    let (host, control, profile, managed, _) =
        start_host_with_clock(public_full_policy(), clock.clone());
    let fixture = Fixture {
        host,
        control,
        clock: clock.current.clone(),
        profile,
        slot: managed.slot_id,
    };
    let admin = fixture.host.local_admin(fixture.slot).unwrap();
    let control = &fixture.control;
    let import = || {
        let disclosure = binding.then(|| make_disclosure("api.example.test"));
        fixture.import(1, 11, capabilities, disclosure).unwrap()
    };
    let pending = import();
    *clock.after_precheck.lock().unwrap() = Some(sample);
    let result = control.approve_grant(&pending);
    assert_eq!(result.is_ok(), accepted, "{capabilities:?}, {sample:?}");
    let counts = control.resource_watermarks().unwrap();
    // 已发编号不回收；只有提交成功才保留授权池占位并记入两份已用索引。
    assert_eq!(counts.issued_grant_ids, 1);
    assert_eq!(counts.grants.peak_in_use, 1);
    assert_eq!(counts.grants.in_use, usize::from(accepted));
    assert_eq!(counts.used_offers, usize::from(accepted));
    assert_eq!(counts.used_client_leaves, usize::from(accepted));
    assert_eq!(counts.control_registrations, 0);
    assert_eq!(control.cancel_pairing_confirmation(&pending), Ok(false));
    assert!(!control.is_clock_faulted());

    let (rev, material) = if accepted {
        result.unwrap()
    } else {
        assert_eq!(result, Err(NexusError::Forbidden));
        assert_eq!(admin.snapshot().unwrap().rev, 0);
        assert!(admin.list_grants().unwrap().is_empty());
        control.approve_grant(&import()).unwrap()
    };
    assert_eq!(rev, 1);
    assert_eq!(material.binding_confirmation.is_some(), binding);
    let grants = admin.list_grants().unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].grant_id, material.approval.grant_id);
    let uncertainty = sample.latest_ms() - sample.earliest_ms();
    assert_eq!(grants[0].remaining_ms, pending.grant_ttl_ms - uncertainty);
}

/// <summary>满槽暂拒不消费确认。到期释放同槽名额时版本改变，即使确认仍在原窗口内也须重新导入。</summary>
#[test]
fn slot_capacity_freed_by_expiry_requires_a_new_confirmation() {
    let fixture = Fixture::new(public_full_policy());
    let control = &fixture.control;
    let admin = fixture.host.local_admin(fixture.slot).unwrap();
    let full_rev = MAX_GRANTS_PER_SLOT as u64;
    for index in 1..=MAX_GRANTS_PER_SLOT {
        let seed = u8::try_from(index).unwrap();
        let ttl = if index == MAX_GRANTS_PER_SLOT {
            30_000
        } else {
            3_600_000
        };
        let pending = control
            .import_pairing_offer(
                &fixture.profile,
                fixture.slot,
                make_offer(control.control_runtime_id(), seed, seed),
                GrantCapabilities {
                    inspect: true,
                    ..GrantCapabilities::empty()
                },
                ttl,
                None,
            )
            .unwrap();
        control.approve_grant(&pending).unwrap();
    }
    let pending = fixture.inspect(100, 100).unwrap();
    assert_eq!(pending.observed_rev, full_rev);
    fixture.clock.advance(29_999);
    assert_eq!(
        control.approve_grant(&pending),
        Err(NexusError::LimitExceeded)
    );
    assert_eq!(fixture.inspect(101, 101), Err(NexusError::Busy));
    assert_eq!(admin.snapshot().unwrap().rev, full_rev);
    let before = control.resource_watermarks().unwrap();

    // 确认本身尚余三十秒，拒绝来自原先看到的槽版本已经失效。
    fixture.clock.advance(1);
    fixture.assert_retired(&pending, full_rev + 1, MAX_GRANTS_PER_SLOT - 1);
    let after = control.resource_watermarks().unwrap();
    assert_eq!(after.used_offers, before.used_offers);
    assert_eq!(after.used_client_leaves, before.used_client_leaves);
    assert_eq!(after.issued_grant_ids, before.issued_grant_ids);
    let fresh = fixture.inspect(100, 100).unwrap();
    assert_ne!(fresh.ticket, pending.ticket);
    assert_eq!(fresh.observed_rev, full_rev + 1);
    assert_eq!(control.approve_grant(&fresh).unwrap().0, full_rev + 2);
    assert_eq!(admin.list_grants().unwrap().len(), MAX_GRANTS_PER_SLOT);
}
