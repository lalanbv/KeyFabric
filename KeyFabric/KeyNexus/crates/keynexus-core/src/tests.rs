use std::sync::Arc;

use keynexus_types::limits::{MAX_API_KEY_LEN, MAX_LOCAL_VIEWS, MAX_LOCAL_WRITE_PREPARATIONS};
use keynexus_types::{
    AuthMode, BindingId, EndpointId, GrantId, HostRunId, NexusError, ProfileId, ProviderId,
    SlotAccessPolicy, SlotId, SlotSpec, SlotStateKind, SlotVisibility, VerifiedPeerIdentity,
};

use crate::{
    AuthBuffer, BoundedPool, RevealBuffer, RuntimeGate, SecretInput, SlotCore,
    VerifiedDestinationRef,
};

pub(crate) mod admission_stages;
mod local_properties;

const KEY_A: &[u8] = b"synthetic-kf08-key-alpha";
const KEY_B: &[u8] = b"synthetic-kf08-key-beta!";
const DIRTY: u8 = 0x7f;

fn make_slot(host_byte: u8, slot_byte: u8, binding_byte: u8, gate: &Arc<RuntimeGate>) -> SlotCore {
    let spec = SlotSpec {
        profile_id: ProfileId::new("default").unwrap(),
        binding_id: BindingId::from_bytes([binding_byte; 16]),
        provider_id: ProviderId::new("openai").unwrap(),
        endpoint_id: EndpointId::new("primary").unwrap(),
        slot_label: None,
        auth_mode: AuthMode::ApiKey,
        access_policy: SlotAccessPolicy::private(),
    };
    SlotCore::new(
        HostRunId::from_bytes([host_byte; 16]),
        SlotId::from_bytes([slot_byte; 16]),
        spec,
        Arc::clone(gate),
    )
    .unwrap()
}

fn verified_for(slot: &SlotCore) -> VerifiedDestinationRef {
    VerifiedDestinationRef {
        host_run_id: slot.host_run_id(),
        slot_id: slot.slot_id(),
        binding_id: slot.spec().binding_id,
    }
}

fn set_value(
    slot: &SlotCore,
    reg: &crate::Registration,
    write_pool: &Arc<BoundedPool>,
    key: &[u8],
) -> u64 {
    let if_rev = slot.snapshot().unwrap().rev;
    let prepared = slot
        .prepare_local_set(if_rev, SecretInput::from_bytes(key).unwrap(), write_pool)
        .unwrap();
    let rev = slot.set_local(reg, prepared).unwrap();
    assert_eq!(write_pool.in_use(), 0);
    rev
}

/// <summary>开轮决定持有槽锁与宿主许可，归还后没有新增发送记录，停机也不能再次取许可。</summary>
#[test]
fn turn_commit_guard_covers_publication_without_recording_admission() {
    let gate = RuntimeGate::new(8);
    let reg = gate.register().unwrap();
    let slot = make_slot(1, 1, 1, &gate);
    let lock = || slot.lock_for_turn_commit(&reg, None, verified_for(&slot));
    assert_eq!(lock().err(), Some(NexusError::NoCurrentValue));
    assert_eq!(gate.active_permits(), 0);
    let rev = set_value(&slot, &reg, &BoundedPool::new(1), KEY_A);
    let before = slot.snapshot().unwrap();
    let guard = lock().unwrap();
    assert_eq!(guard.credential_rev(), rev);
    assert!(slot.locked_for_test());
    assert_eq!(gate.active_permits(), 1);
    gate.request_stop();
    drop(guard);
    assert!(!slot.locked_for_test());
    assert_eq!(gate.active_permits(), 0);
    assert_eq!(slot.snapshot().unwrap(), before);
    assert_eq!(lock().err(), Some(NexusError::RuntimeStopping));
}

/// <summary>从最终复核到发布结束始终占有同一槽锁和许可，停止后不能再发布。</summary>
#[test]
fn catalog_commit_guard_holds_the_slot_and_stop_permit_until_publication() {
    use keynexus_types::AuthGeneration::{
        NexusCredentialRev, Unauthenticated, UnverifiableExisting,
    };
    let gate = RuntimeGate::new(8);
    let reg = gate.register().unwrap();
    let slot = make_slot(1, 1, 1, &gate);
    let pool = BoundedPool::new(MAX_LOCAL_WRITE_PREPARATIONS);
    let rev = set_value(&slot, &reg, &pool, KEY_A);
    let lock =
        |generation| slot.lock_for_catalog_commit(&reg, None, verified_for(&slot), generation);

    assert_eq!(
        lock(UnverifiableExisting).err(),
        Some(NexusError::WrongTarget)
    );
    assert_eq!(
        lock(NexusCredentialRev(rev + 1)).err(),
        Some(NexusError::Conflict)
    );
    assert_eq!(gate.active_permits(), 0);
    assert!(!slot.locked_for_test());

    let guard = lock(NexusCredentialRev(rev)).unwrap();
    assert!(slot.locked_for_test());
    assert_eq!(gate.active_permits(), 1);
    gate.request_stop();
    assert!(!gate.is_sealed());
    drop(guard);
    assert!(!slot.locked_for_test());
    assert!(gate.is_sealed());
    assert_eq!(
        lock(Unauthenticated).err(),
        Some(NexusError::RuntimeStopping)
    );
    assert_eq!(slot.snapshot().unwrap().last_admitted_credential_rev, None);
}

#[test]
fn clear_and_disarm_fence_prepared_writes_even_while_blocked() {
    for is_clear in [true, false] {
        let gate = RuntimeGate::new(8);
        let reg = gate.register().unwrap();
        let write_pool = BoundedPool::new(MAX_LOCAL_WRITE_PREPARATIONS);
        let slot = make_slot(1, 1, 1, &gate);

        let before_fence = slot
            .prepare_local_set(0, SecretInput::from_bytes(KEY_A).unwrap(), &write_pool)
            .unwrap();

        let fenced_rev = if is_clear {
            slot.clear_local(&reg, 0).unwrap()
        } else {
            slot.block_and_disarm().unwrap()
        };
        assert_eq!(fenced_rev, 1);

        assert_eq!(
            slot.set_local(&reg, before_fence),
            Err(NexusError::Conflict)
        );
        assert_eq!(write_pool.in_use(), 0);

        let snap = slot.snapshot().unwrap();
        assert_eq!(snap.rev, 1);
        assert_eq!(snap.state, SlotStateKind::Blocked);
        assert_eq!(snap.credential_rev, None);

        let mut auth = AuthBuffer::<64>::new();
        auth.dirty_for_test(DIRTY);
        assert_eq!(
            slot.admit_auth_into(&reg, verified_for(&slot), None, &mut auth),
            Err(NexusError::NoCurrentValue)
        );
        assert!(auth.is_empty());
        assert!(auth.backing_for_test().iter().all(|&b| b == 0));
    }
}

#[test]
fn set_before_clear_or_disarm_is_removed_and_late_admission_is_rejected() {
    for is_clear in [true, false] {
        let gate = RuntimeGate::new(8);
        let reg = gate.register().unwrap();
        let write_pool = BoundedPool::new(MAX_LOCAL_WRITE_PREPARATIONS);
        let slot = make_slot(1, 1, 1, &gate);

        assert_eq!(set_value(&slot, &reg, &write_pool, KEY_A), 1);

        let fenced_rev = if is_clear {
            slot.clear_local(&reg, 1).unwrap()
        } else {
            slot.block_and_disarm().unwrap()
        };
        assert_eq!(fenced_rev, 2);
        assert!(slot.secret_is_zeroed_for_test());

        let mut auth = AuthBuffer::<64>::new();
        auth.dirty_for_test(DIRTY);
        assert_eq!(
            slot.admit_auth_into(&reg, verified_for(&slot), Some(1), &mut auth),
            Err(NexusError::NoCurrentValue)
        );
        assert!(auth.is_empty());
        assert!(auth.backing_for_test().iter().all(|&b| b == 0));
        assert_eq!(slot.snapshot().unwrap().last_admitted_credential_rev, None);
    }
}

#[test]
fn stale_clear_fails_cas_and_preserves_current_value() {
    let gate = RuntimeGate::new(8);
    let reg = gate.register().unwrap();
    let write_pool = BoundedPool::new(MAX_LOCAL_WRITE_PREPARATIONS);
    let view_pool = BoundedPool::new(MAX_LOCAL_VIEWS);
    let slot = make_slot(1, 1, 1, &gate);

    let observed = set_value(&slot, &reg, &write_pool, KEY_A);
    assert_eq!(set_value(&slot, &reg, &write_pool, KEY_B), 2);
    assert_eq!(slot.clear_local(&reg, observed), Err(NexusError::Conflict));

    let mut reveal = RevealBuffer::<MAX_API_KEY_LEN>::new();
    reveal.dirty_for_test(DIRTY);
    assert_eq!(
        slot.get_key_into(&reg, &view_pool, 2, &mut reveal),
        Ok(KEY_B.len())
    );
    assert_eq!(reveal.as_bytes(), KEY_B);
}

#[test]
fn slot_identity_and_binding_fence_cross_slot_preparations_and_admissions() {
    let gate = RuntimeGate::new(8);
    let reg = gate.register().unwrap();
    let write_pool = BoundedPool::new(MAX_LOCAL_WRITE_PREPARATIONS);
    let first = make_slot(1, 1, 10, &gate);
    let second = make_slot(1, 2, 20, &gate);

    assert_eq!(set_value(&first, &reg, &write_pool, KEY_A), 1);
    assert_eq!(set_value(&second, &reg, &write_pool, KEY_B), 1);

    let wrong_target = first
        .prepare_local_set(1, SecretInput::from_bytes(KEY_A).unwrap(), &write_pool)
        .unwrap();
    assert_eq!(
        second.set_local(&reg, wrong_target),
        Err(NexusError::WrongTarget)
    );
    assert_eq!(write_pool.in_use(), 0);

    assert_eq!(first.block_and_disarm(), Ok(2));
    assert_eq!(second.snapshot().unwrap().rev, 1);

    let mut auth = AuthBuffer::<64>::new();
    auth.dirty_for_test(DIRTY);
    assert_eq!(
        second.admit_auth_into(&reg, verified_for(&first), None, &mut auth),
        Err(NexusError::WrongTarget)
    );
    assert!(auth.backing_for_test().iter().all(|&b| b == 0));

    let wrong_binding = VerifiedDestinationRef {
        host_run_id: second.host_run_id(),
        slot_id: second.slot_id(),
        binding_id: first.spec().binding_id,
    };
    auth.dirty_for_test(DIRTY);
    assert_eq!(
        second.admit_auth_into(&reg, wrong_binding, None, &mut auth),
        Err(NexusError::DestinationMismatch)
    );
    assert!(auth.backing_for_test().iter().all(|&b| b == 0));

    let admitted = second
        .admit_auth_into(&reg, verified_for(&second), None, &mut auth)
        .unwrap();
    assert_eq!(admitted.credential_rev, 1);
    assert_eq!(admitted.len, KEY_B.len());
    assert_eq!(auth.as_bytes(), KEY_B);
}

#[test]
fn same_bytes_advance_credential_rev_and_old_observation_stays_historical() {
    let gate = RuntimeGate::new(8);
    let reg = gate.register().unwrap();
    let write_pool = BoundedPool::new(MAX_LOCAL_WRITE_PREPARATIONS);
    let slot = make_slot(1, 1, 1, &gate);

    assert_eq!(set_value(&slot, &reg, &write_pool, KEY_A), 1);
    let mut auth = AuthBuffer::<64>::new();
    let first = slot
        .admit_auth_into(&reg, verified_for(&slot), Some(1), &mut auth)
        .unwrap();
    assert_eq!(first.credential_rev, 1);
    assert_eq!(
        slot.snapshot().unwrap().last_admitted_credential_rev,
        Some(1)
    );

    assert_eq!(set_value(&slot, &reg, &write_pool, KEY_A), 2);
    assert_eq!(slot.snapshot().unwrap().credential_rev, Some(2));
    assert_eq!(
        slot.admit_auth_into(&reg, verified_for(&slot), Some(1), &mut auth),
        Err(NexusError::Conflict)
    );
    assert!(auth.is_empty());
    assert_eq!(
        slot.snapshot().unwrap().last_admitted_credential_rev,
        Some(1)
    );

    let second = slot
        .admit_auth_into(&reg, verified_for(&slot), Some(2), &mut auth)
        .unwrap();
    assert_eq!(second.credential_rev, 2);
    assert_eq!(
        slot.snapshot().unwrap().last_admitted_credential_rev,
        Some(2)
    );
}

#[test]
fn short_output_buffers_are_cleared_and_never_advance_observation() {
    let gate = RuntimeGate::new(8);
    let reg = gate.register().unwrap();
    let write_pool = BoundedPool::new(MAX_LOCAL_WRITE_PREPARATIONS);
    let view_pool = BoundedPool::new(MAX_LOCAL_VIEWS);
    let slot = make_slot(1, 1, 1, &gate);

    assert_eq!(set_value(&slot, &reg, &write_pool, KEY_A), 1);

    let mut short_reveal = RevealBuffer::<8>::new();
    short_reveal.dirty_for_test(DIRTY);
    assert_eq!(
        slot.get_key_into(&reg, &view_pool, 1, &mut short_reveal),
        Err(NexusError::BufferTooSmall)
    );
    assert!(short_reveal.is_empty());
    assert!(short_reveal.backing_for_test().iter().all(|&b| b == 0));

    let mut short_auth = AuthBuffer::<8>::new();
    short_auth.dirty_for_test(DIRTY);
    assert_eq!(
        slot.admit_auth_into(&reg, verified_for(&slot), Some(1), &mut short_auth),
        Err(NexusError::BufferTooSmall)
    );
    assert!(short_auth.is_empty());
    assert!(short_auth.backing_for_test().iter().all(|&b| b == 0));
    assert_eq!(slot.snapshot().unwrap().last_admitted_credential_rev, None);

    // Even when `N` (64) exceeds the stored key length, local `get_key_into` must require
    // `N >= MAX_API_KEY_LEN` (4096) upfront so actual key length is never disclosed (`04-protocol.md` §4).
    let mut sub_max_reveal = RevealBuffer::<64>::new();
    sub_max_reveal.dirty_for_test(DIRTY);
    assert_eq!(
        slot.get_key_into(&reg, &view_pool, 1, &mut sub_max_reveal),
        Err(NexusError::BufferTooSmall)
    );
    assert!(sub_max_reveal.is_empty());
    assert!(sub_max_reveal.backing_for_test().iter().all(|&b| b == 0));

    let mut full_reveal = RevealBuffer::<MAX_API_KEY_LEN>::new();
    assert_eq!(
        slot.get_key_into(&reg, &view_pool, 1, &mut full_reveal),
        Ok(KEY_A.len())
    );
    assert_eq!(full_reveal.as_bytes(), KEY_A);
    assert_eq!(slot.snapshot().unwrap().last_admitted_credential_rev, None);
}

#[test]
fn fixed_capacity_and_secret_validation_reject_invalid_inputs_without_mutating_slot() {
    let gate = RuntimeGate::new(8);
    let reg = gate.register().unwrap();
    let write_pool = BoundedPool::new(MAX_LOCAL_WRITE_PREPARATIONS);
    let view_pool = BoundedPool::new(MAX_LOCAL_VIEWS);
    let slot = make_slot(1, 1, 1, &gate);

    let max_key = [b'K'; MAX_API_KEY_LEN];
    assert_eq!(set_value(&slot, &reg, &write_pool, &max_key), 1);

    assert!(matches!(
        SecretInput::from_bytes(&[b'B'; MAX_API_KEY_LEN + 1]),
        Err(NexusError::InvalidSecretLength)
    ));
    assert!(matches!(
        SecretInput::from_bytes(b""),
        Err(NexusError::InvalidSecretLength)
    ));
    assert!(matches!(
        SecretInput::from_bytes(b"has space"),
        Err(NexusError::InvalidSecretByte)
    ));

    let mut reveal = RevealBuffer::<MAX_API_KEY_LEN>::new();
    assert_eq!(
        slot.get_key_into(&reg, &view_pool, 1, &mut reveal),
        Ok(MAX_API_KEY_LEN)
    );
    assert_eq!(reveal.as_bytes(), &max_key);
}

/// <summary>用合成绑定为测试槽建立一份仅可取钥的有效授权，避免把缺少授权误判为代际拒绝。</summary>
fn grant_key_read(
    slot: &SlotCore,
    host: &crate::Registration,
    control: &crate::Registration,
    clock: &crate::ControlClockGuard,
) -> (VerifiedPeerIdentity, GrantId) {
    use keynexus_types::{
        ApprovedGrantMaterial, AuthScheme, BindingConfirmation, CanonicalDestination,
        CertFingerprint, EpochId, GrantCapabilities, InstanceId, OfferId, PairingApproval,
        TlsBoundary,
    };
    let peer = VerifiedPeerIdentity {
        instance_id: InstanceId::from_bytes([1; 16]),
        epoch: EpochId::from_bytes([2; 16]),
        client_leaf_sha256: CertFingerprint::from_bytes([3; 32]),
    };
    let grant_id = GrantId::from_bytes([4; 16]);
    let capabilities = GrantCapabilities {
        get_key: true,
        ..GrantCapabilities::empty()
    };
    let approval = PairingApproval {
        offer_id: OfferId::from_bytes([5; 16]),
        instance_id: peer.instance_id,
        epoch: peer.epoch,
        profile_id: slot.spec().profile_id.clone(),
        slot_id: slot.slot_id(),
        grant_id,
        capabilities,
        grant_ttl_ms: 100_000,
        server_ca_der: vec![0x30, 0x01, 0x01],
        server_leaf_sha256: CertFingerprint::from_bytes([6; 32]),
    };
    let binding = BindingConfirmation {
        offer_id: approval.offer_id,
        instance_id: peer.instance_id,
        epoch: peer.epoch,
        profile_id: approval.profile_id.clone(),
        slot_id: slot.slot_id(),
        grant_id,
        binding_id: slot.spec().binding_id,
        audience: "synthetic".to_owned(),
        base_url: CanonicalDestination::parse_https("https://example.test/v1").unwrap(),
        dialect: slot.spec().provider_id.clone(),
        api_version: None,
        auth_scheme: AuthScheme::Bearer,
        scope: None,
        tls_boundary: TlsBoundary::Direct,
        setting_id: None,
    };
    approval.validate().unwrap();
    binding.validate().unwrap();
    slot.commit_initial_onboarding_grant(
        host,
        control,
        clock,
        peer.control_runtime(),
        peer.client_leaf_sha256,
        capabilities,
        approval.grant_ttl_ms,
        true,
        crate::PreparedGrantApproval::new(
            grant_id,
            ApprovedGrantMaterial {
                approval,
                binding_confirmation: Some(binding),
            },
            BoundedPool::new(1).try_reserve().unwrap(),
        ),
    )
    .unwrap();
    (peer, grant_id)
}

/// <summary>最后可用代际仍可提交；耗尽后清零待交接结果，不重开外部读取，也不关闭本地槽。</summary>
#[test]
fn organization_read_epoch_ceiling_retires_output_without_closing_local_slot() {
    use keynexus_types::ReadId;

    let host_gate = RuntimeGate::new(8);
    let control_gate = RuntimeGate::new(8);
    let host = host_gate.register().unwrap();
    let control = control_gate.register().unwrap();
    let clock = crate::ControlClockGuard::verify_and_new(crate::ManualClock::new(10_000)).unwrap();
    let slot = make_slot(1, 2, 3, &host_gate);
    let policy = SlotAccessPolicy {
        visibility: SlotVisibility::Public,
        pair: true,
        get_key: true,
        ..SlotAccessPolicy::private()
    };
    let policy_rev = slot.set_access_policy(&host, 0, policy).unwrap();
    let (peer, grant) = grant_key_read(&slot, &host, &control, &clock);
    let credential_rev = set_value(&slot, &host, &BoundedPool::new(1), KEY_A);
    let before = slot.snapshot().unwrap();
    let approve = |read_id| {
        slot.approve_external_key_read(
            &host,
            &control,
            &clock,
            peer.control_runtime(),
            grant,
            read_id,
            policy_rev,
            credential_rev,
        )
    };

    slot.approach_read_epoch_ceiling_for_test();
    slot.set_organization_allows(&host, false).unwrap();
    slot.set_organization_allows(&host, false).unwrap();
    slot.set_organization_allows(&host, true).unwrap();
    let read_id = ReadId::from_bytes([7; 16]);
    approve(read_id).unwrap();
    let reads = BoundedPool::new(1);
    let (mut prepared, _audit, _audit_lease) = slot
        .commit_external_key_read(
            host_gate.register().unwrap(),
            control_gate.register().unwrap(),
            &clock,
            1,
            peer,
            grant,
            read_id,
            credential_rev,
            Some(reads.try_reserve().unwrap()),
            Some(BoundedPool::new(1).try_reserve().unwrap()),
        )
        .unwrap();
    assert_eq!(prepared.organization_key_read_epoch, u64::MAX - 1);
    assert_eq!(prepared.buffer.as_bytes(), KEY_A);

    slot.set_organization_allows(&host, false).unwrap();
    slot.set_organization_allows(&host, true).unwrap();
    let mut output = RevealBuffer::<MAX_API_KEY_LEN>::new();
    output.dirty_for_test(DIRTY);
    assert_eq!(
        slot.handoff_external_key_read(&clock, &mut prepared, true, &mut output),
        Err(NexusError::ConnectionClosed)
    );
    assert!(!prepared.is_available());
    for buffer in [&output, &prepared.buffer] {
        assert!(buffer.is_empty());
        assert!(buffer.backing_for_test().iter().all(|&byte| byte == 0));
    }
    prepared.cancel_and_clear();
    assert_eq!(reads.in_use(), 0);

    // 先核对刚耗尽的状态，再经过一次完整开关，防止溢出回到可用代际。
    assert_eq!(
        approve(ReadId::from_bytes([8; 16])).err(),
        Some(NexusError::Forbidden)
    );
    slot.set_organization_allows(&host, false).unwrap();
    slot.set_organization_allows(&host, true).unwrap();
    assert_eq!(
        approve(ReadId::from_bytes([9; 16])).err(),
        Some(NexusError::Forbidden)
    );
    assert_eq!(
        slot.active_grant_count(peer.control_runtime(), &clock),
        Ok(1)
    );
    assert_eq!(slot.snapshot().unwrap(), before);
    slot.get_key_into(&host, &BoundedPool::new(1), credential_rev, &mut output)
        .unwrap();
    assert_eq!(output.as_bytes(), KEY_A);
    output.clear();
}

#[test]
fn revision_ceiling_closes_slot_and_zeroizes_secret() {
    let gate = RuntimeGate::new(8);
    let reg = gate.register().unwrap();
    let write_pool = BoundedPool::new(MAX_LOCAL_WRITE_PREPARATIONS);
    let view_pool = BoundedPool::new(MAX_LOCAL_VIEWS);
    let slot = make_slot(1, 1, 1, &gate);

    assert_eq!(set_value(&slot, &reg, &write_pool, KEY_A), 1);
    slot.set_rev_for_ceiling_test(u64::MAX - 1);

    let mut prepared = slot
        .prepare_local_set(
            u64::MAX - 1,
            SecretInput::from_bytes(KEY_B).unwrap(),
            &write_pool,
        )
        .unwrap();
    prepared.clear();
    assert!(prepared.secret_is_zeroed());
    drop(prepared);

    let prepared = slot
        .prepare_local_set(
            u64::MAX - 1,
            SecretInput::from_bytes(KEY_B).unwrap(),
            &write_pool,
        )
        .unwrap();
    assert_eq!(slot.set_local(&reg, prepared), Err(NexusError::Unavailable));
    assert_eq!(write_pool.in_use(), 0);
    assert!(slot.secret_is_zeroed_for_test());

    let snap = slot.snapshot().unwrap();
    assert_eq!(snap.state, SlotStateKind::Closed);
    assert_eq!(snap.rev, u64::MAX);
    assert_eq!(snap.credential_rev, None);

    let late = slot
        .prepare_local_set(
            u64::MAX,
            SecretInput::from_bytes(KEY_B).unwrap(),
            &write_pool,
        )
        .unwrap();
    assert_eq!(slot.set_local(&reg, late), Err(NexusError::Closed));
    assert_eq!(write_pool.in_use(), 0);

    assert_eq!(slot.block_and_disarm(), Err(NexusError::Closed));
    let mut reveal = RevealBuffer::<MAX_API_KEY_LEN>::new();
    reveal.dirty_for_test(DIRTY);
    assert_eq!(
        slot.get_key_into(&reg, &view_pool, 1, &mut reveal),
        Err(NexusError::Closed)
    );
    assert!(reveal.backing_for_test().iter().all(|&b| b == 0));
}

#[test]
fn bounded_write_preparation_pool_and_per_slot_guard_enforce_limits() {
    let gate = RuntimeGate::new(8);
    let write_pool = BoundedPool::new(2);
    let slot_a = make_slot(1, 1, 1, &gate);
    let slot_b = make_slot(1, 2, 2, &gate);
    let slot_c = make_slot(1, 3, 3, &gate);

    let prep_a = slot_a
        .prepare_local_set(0, SecretInput::from_bytes(KEY_A).unwrap(), &write_pool)
        .unwrap();
    // Second concurrent preparation for the same slot is rejected.
    assert!(matches!(
        slot_a.prepare_local_set(0, SecretInput::from_bytes(KEY_B).unwrap(), &write_pool),
        Err(NexusError::CapacityExhausted)
    ));
    let prep_b = slot_b
        .prepare_local_set(0, SecretInput::from_bytes(KEY_B).unwrap(), &write_pool)
        .unwrap();
    // Host write pool of size 2 is now exhausted.
    assert!(matches!(
        slot_c.prepare_local_set(0, SecretInput::from_bytes(KEY_A).unwrap(), &write_pool),
        Err(NexusError::CapacityExhausted)
    ));

    // Emergency disarm still succeeds even while write pool is completely full.
    assert_eq!(slot_c.block_and_disarm(), Ok(1));

    drop(prep_a);
    drop(prep_b);
    assert_eq!(write_pool.in_use(), 0);
    assert!(
        slot_a
            .prepare_local_set(0, SecretInput::from_bytes(KEY_A).unwrap(), &write_pool)
            .is_ok()
    );
}

#[test]
fn policy_switches_external_gate_and_non_secret_snapshot_sentinel() {
    let gate = RuntimeGate::new(8);
    let reg = gate.register().unwrap();
    let write_pool = BoundedPool::new(MAX_LOCAL_WRITE_PREPARATIONS);
    let slot = make_slot(1, 1, 1, &gate);

    let sentinel = b"SENTINEL-DO-NOT-LEAK-KF08-9999";
    assert_eq!(set_value(&slot, &reg, &write_pool, sentinel), 1);

    let public_write = SlotAccessPolicy {
        visibility: SlotVisibility::Public,
        discover: true,
        pair: true,
        inspect: true,
        preview_config: false,
        get_key: false,
        write_credential: true,
        write_config: false,
    };
    assert_eq!(slot.set_access_policy(&reg, 1, public_write), Ok(2));
    assert_eq!(slot.snapshot().unwrap().policy_rev, 2);
    // Control is not ready in local-only mode.
    assert_eq!(
        slot.allow_external(&reg, 2, false),
        Err(NexusError::Unavailable)
    );
    assert_eq!(slot.allow_external(&reg, 2, true), Ok(3));
    assert!(slot.snapshot().unwrap().external_writes_allowed);

    // Switching back to private clears external_writes_allowed and updates policy_rev.
    assert_eq!(
        slot.set_access_policy(&reg, 3, SlotAccessPolicy::private()),
        Ok(4)
    );
    let snap = slot.snapshot().unwrap();
    assert!(!snap.external_writes_allowed);
    assert_eq!(snap.policy_rev, 4);

    // Snapshot Debug output must never contain secret bytes.
    let debug_text = format!("{snap:?}");
    let sentinel_str = std::str::from_utf8(sentinel).unwrap();
    assert!(!debug_text.contains(sentinel_str));
}

/// <summary>在槽内拒绝已到期的尝试，清除输出且不改变首次准入观测。</summary>
#[test]
fn expired_attempt_is_rejected_at_the_slot_before_copy() {
    let gate = RuntimeGate::new(8);
    let reg = gate.register().unwrap();
    let slot = make_slot(1, 1, 1, &gate);
    let rev = set_value(&slot, &reg, &BoundedPool::new(1), KEY_A);
    let attempt = crate::AttemptAdmission::with_deadline(std::time::Instant::now());
    let before = slot.snapshot().unwrap();
    let mut out = AuthBuffer::<64>::new();
    out.dirty_for_test(DIRTY);
    assert_eq!(
        slot.admit_attempt_auth_into(
            &reg,
            None,
            verified_for(&slot),
            Some(rev),
            &attempt,
            &mut out
        ),
        Err(NexusError::Busy)
    );
    assert!(out.backing_for_test().iter().all(|&byte| byte == 0));
    assert_eq!(attempt.admitted_rev(), None);
    assert_eq!(slot.snapshot().unwrap(), before);
}

/// <summary>目录关槽必须持有同宿主的有效登记，停机拒绝目录提交后仍可紧急关槽。</summary>
#[test]
fn catalog_close_checks_host_and_stop_without_blocking_emergency_close() {
    let gate = RuntimeGate::new(2);
    let registration = gate.register().unwrap();
    let other = RuntimeGate::new(1).register().unwrap();
    let slot = make_slot(1, 2, 3, &gate);
    let before = slot.snapshot().unwrap();
    assert_eq!(
        slot.close_slot_for_catalog(&other),
        Err(NexusError::WrongTarget)
    );
    gate.request_stop();
    assert_eq!(
        slot.close_slot_for_catalog(&registration),
        Err(NexusError::RuntimeStopping)
    );
    assert_eq!(slot.snapshot().unwrap(), before);
    assert_eq!(gate.active_permits(), 0);
    slot.close_slot().unwrap();
    assert_eq!(slot.snapshot().unwrap().state, SlotStateKind::Closed);
}

#[test]
fn closed_slot_remains_closed_through_repeated_shutdown_cleanup() {
    let gate = RuntimeGate::new(1);
    let slot = make_slot(1, 2, 3, &gate);
    slot.close_slot().unwrap();
    gate.request_stop();
    for _ in 0..2 {
        assert_eq!(slot.clear_for_host_shutdown(), Err(NexusError::Closed));
        assert_eq!(slot.close_slot(), Err(NexusError::Closed));
    }
}

/// <summary>快照和版本查询可以与读取并行。关槽请求到达后，两种查询都必须退出共享路径。</summary>
#[test]
fn slot_observers_share_reads_and_yield_to_pending_close() {
    use std::thread;
    use std::time::{Duration, Instant};

    let gate = RuntimeGate::new(4);
    let reg = gate.register().unwrap();
    let slot = make_slot(1, 2, 3, &gate);
    let rev = set_value(&slot, &reg, &BoundedPool::new(1), KEY_A);
    let mut out = AuthBuffer::<64>::new();
    slot.admit_auth_into(&reg, verified_for(&slot), Some(rev), &mut out)
        .unwrap();
    out.clear();
    let before = slot.snapshot().unwrap();
    let live = (SlotStateKind::Baseline, Some(rev));
    let closed = (SlotStateKind::Closed, None);
    let limit = Duration::from_secs(10);
    thread::scope(|scope| {
        // 持有读锁时，独占查询必然登记并等待。先检测排队，避免靠短暂超时推断并行。
        let held = slot.shared_admission_for_test().unwrap();
        let snapshot = scope.spawn(|| slot.snapshot());
        let version = scope.spawn(|| slot.state_and_credential_rev());
        let start = Instant::now();
        while !snapshot.is_finished() || !version.is_finished() {
            assert_eq!(slot.pending_writers_for_test(), 0, "纯读取进入独占队列");
            assert!(start.elapsed() < limit);
            thread::yield_now();
        }
        assert_eq!(snapshot.join().unwrap(), Ok(before.clone()));
        assert_eq!(version.join().unwrap(), Ok(live));

        let close = scope.spawn(|| slot.close_slot());
        while slot.pending_writers_for_test() != 1 {
            assert!(start.elapsed() < limit);
            thread::yield_now();
        }
        let snapshot = scope.spawn(|| slot.snapshot());
        let version = scope.spawn(|| slot.state_and_credential_rev());
        // 关槽占一项，普通读者共用准入排队入口，至多再有一项进入独占队列。
        while slot.pending_writers_for_test() != 2 {
            assert!(!snapshot.is_finished() && !version.is_finished());
            assert!(slot.pending_writers_for_test() <= 2);
            assert!(start.elapsed() < limit);
            thread::yield_now();
        }
        assert!(slot.observation_queued_for_test());
        assert_eq!(gate.active_permits(), 0);
        drop(held);
        close.join().unwrap().unwrap();
        // 锁没有跨平台的唤醒顺序保证。每次查询只能对应一个完整的关槽前或关槽后状态。
        let after = slot.snapshot().unwrap();
        let observed = snapshot.join().unwrap().unwrap();
        assert!(observed == before || observed == after);
        assert_eq!(after.state, SlotStateKind::Closed);
        assert_eq!(after.credential_rev, None);
        assert!([live, closed].contains(&version.join().unwrap().unwrap()));
    });
    assert_eq!(slot.state_and_credential_rev(), Ok(closed));
    assert_eq!(slot.pending_writers_for_test(), 0);
    assert!(!slot.observation_queued_for_test());
    assert!(slot.secret_is_zeroed_for_test());
    reg.finish();
    assert_eq!(gate.active_registrations(), 0);
    assert_eq!(gate.active_permits(), 0);
}

/// <summary>独占提交异常展开后，两种读取都不得把锁失信解释为有效快照。</summary>
#[test]
fn slot_observations_refuse_poisoned_state() {
    let gate = RuntimeGate::new(2);
    let reg = gate.register().unwrap();
    let slot = make_slot(1, 2, 3, &gate);
    set_value(&slot, &reg, &BoundedPool::new(1), KEY_A);
    let panic = std::panic::catch_unwind(|| {
        let _guard = slot
            .lock_for_turn_commit(&reg, None, verified_for(&slot))
            .unwrap();
        panic!("模拟独占提交展开");
    })
    .unwrap_err();
    assert_eq!(panic.downcast_ref::<&str>(), Some(&"模拟独占提交展开"));
    assert_eq!(gate.active_permits(), 0);
    assert_eq!(slot.snapshot(), Err(NexusError::Unavailable));
    assert_eq!(
        slot.state_and_credential_rev(),
        Err(NexusError::Unavailable)
    );
    assert_eq!(slot.pending_writers_for_test(), 0);
    assert!(!slot.observation_queued_for_test());
}

/// <summary>状态查询不能替代首次成功准入。轮换、清除与关槽各自公布完整版本。</summary>
#[test]
fn slot_observations_preserve_each_committed_generation() {
    let gate = RuntimeGate::new(2);
    let reg = gate.register().unwrap();
    let slot = make_slot(1, 2, 3, &gate);
    let pool = BoundedPool::new(1);
    let mut out = AuthBuffer::<64>::new();
    let mut last = None;
    for key in [KEY_A, KEY_B] {
        let rev = set_value(&slot, &reg, &pool, key);
        let first = slot.snapshot().unwrap();
        assert_eq!(
            (first.state, first.credential_rev),
            (SlotStateKind::Baseline, Some(rev))
        );
        assert_eq!(first.last_admitted_credential_rev, last);
        assert_eq!(
            slot.state_and_credential_rev(),
            Ok((first.state, Some(rev)))
        );
        assert_eq!(slot.snapshot().unwrap(), first);
        slot.admit_auth_into(&reg, verified_for(&slot), Some(rev), &mut out)
            .unwrap();
        assert_eq!(out.as_bytes(), key);
        out.clear();
        last = Some(rev);
        let observed = slot.snapshot().unwrap();
        assert_eq!(observed.last_admitted_credential_rev, last);
        assert_eq!(observed.change_seq, first.change_seq + 1);
        assert_eq!(slot.clear_local(&reg, rev), Ok(rev + 1));
        let cleared = slot.snapshot().unwrap();
        assert_eq!(
            (cleared.state, cleared.credential_rev),
            (SlotStateKind::Blocked, None)
        );
        assert_eq!(slot.state_and_credential_rev(), Ok((cleared.state, None)));
    }
    slot.close_slot().unwrap();
    assert_eq!(slot.snapshot().unwrap().state, SlotStateKind::Closed);
    assert_eq!(
        slot.state_and_credential_rev(),
        Ok((SlotStateKind::Closed, None))
    );
}

/// <summary>已观测的本地值能并行复制。组织停用与急停等待原读者退出，排队期间不占许可。</summary>
#[test]
fn repeated_admission_shares_until_exclusive_requests_queue() {
    use std::sync::mpsc;
    use std::thread;
    use std::time::{Duration, Instant};

    let gate = RuntimeGate::new(8);
    let reg = gate.register().unwrap();
    let slot = make_slot(1, 2, 3, &gate);
    let target = verified_for(&slot);
    let rev = set_value(&slot, &reg, &BoundedPool::new(1), KEY_A);
    assert!(slot.shared_admission_for_test().is_none());
    let mut out = AuthBuffer::<64>::new();
    slot.admit_auth_into(&reg, target, Some(rev), &mut out)
        .unwrap();
    let limit = Duration::from_secs(10);
    thread::scope(|scope| {
        // 超时或断言失败也先释放守卫，再由作用域回收线程。
        let held = slot.shared_admission_for_test().unwrap();
        let (tx, rx) = mpsc::channel();
        let slot_ref = &slot;
        let gate_ref = &gate;
        scope.spawn(move || {
            let reg = gate_ref.register().unwrap();
            let mut other = AuthBuffer::<64>::new();
            let (_, changed) = slot_ref
                .admit_auth_with_observation_into(&reg, None, target, Some(rev), &mut other)
                .unwrap();
            assert!(!changed && other.as_bytes() == KEY_A);
            tx.send(()).unwrap();
        });
        rx.recv_timeout(limit).unwrap();
        let policy = scope.spawn(|| slot.set_organization_allows(&reg, false));
        let emergency = scope.spawn(|| slot.block_and_disarm());
        let start = Instant::now();
        while slot.pending_writers_for_test() != 2 {
            assert!(start.elapsed() < limit);
            thread::yield_now();
        }
        assert!(slot.shared_admission_for_test().is_none());
        assert_eq!(gate.active_permits(), 0);
        drop(held);
        policy.join().unwrap().unwrap();
        emergency.join().unwrap().unwrap();
    });
    assert_eq!(slot.pending_writers_for_test(), 0);
    assert_eq!(gate.active_registrations(), 1);
    assert_eq!(
        slot.admit_auth_into(&reg, target, None, &mut out),
        Err(NexusError::NoCurrentValue)
    );
    assert!(out.is_empty() && slot.secret_is_zeroed_for_test());
    assert_eq!(gate.active_permits(), 0);
}

/// <summary>在同一槽上固定一个已观测的读版本，等预备写和首个准入读都请求独占，再选择是否先封闭门控。</summary>
fn exercise_queued_admissions(stop_before_unlock: bool) {
    use std::thread;
    use std::time::{Duration, Instant};

    const READERS: usize = 8;
    let gate = RuntimeGate::new(READERS + 1);
    let writer = gate.register().unwrap();
    let slot = make_slot(1, 2, 3, &gate);
    let target = verified_for(&slot);
    let pool = BoundedPool::new(1);
    let rev = set_value(&slot, &writer, &pool, KEY_A);
    let mut out = AuthBuffer::<64>::new();
    slot.admit_auth_into(&writer, target, Some(rev), &mut out)
        .unwrap();
    out.clear();
    let before = slot.snapshot().unwrap();
    let pending = slot
        .prepare_local_set(rev, SecretInput::from_bytes(KEY_B).unwrap(), &pool)
        .unwrap();

    thread::scope(|scope| {
        // 守卫在作用域内声明，超时和断言展开也会先放行，再由作用域回收工作者。
        let held = slot.shared_admission_for_test().unwrap();
        let start = Instant::now();
        let limit = Duration::from_secs(10);
        let slot_ref = &slot;
        let write = scope.spawn(move || slot_ref.set_local(&writer, pending));
        while slot.pending_writers_for_test() != 1 {
            assert!(!write.is_finished() && start.elapsed() < limit);
            thread::yield_now();
        }
        let readers: [_; READERS] = std::array::from_fn(|_| {
            scope.spawn(|| {
                let reg = gate.register().unwrap();
                let mut buf = AuthBuffer::<64>::new();
                buf.dirty_for_test(DIRTY);
                let result =
                    slot.admit_auth_with_observation_into(&reg, None, target, None, &mut buf);
                if stop_before_unlock {
                    assert!(matches!(result, Err(NexusError::RuntimeStopping)));
                    assert!(buf.is_empty() && buf.backing_for_test().iter().all(|&b| b == 0));
                    return (false, false);
                }
                let (record, changed) = result.unwrap();
                let updated = record.credential_rev == rev + 1;
                assert!(record.credential_rev == rev || updated);
                assert_eq!(buf.as_bytes(), if updated { KEY_B } else { KEY_A });
                assert!(!changed || updated);
                (updated, changed)
            })
        });

        // 九个登记不表示九人同时执行。第二个独占请求和已占用的复核队列共同见证真实慢路。
        while gate.active_registrations() != READERS + 1 || slot.pending_writers_for_test() != 2 {
            assert!(slot.pending_writers_for_test() <= 2);
            assert!(readers.iter().all(|r| !r.is_finished()));
            assert!(start.elapsed() < limit);
            thread::yield_now();
        }
        assert!(slot.observation_queued_for_test());
        assert_eq!(pool.in_use(), 1);
        assert_eq!(gate.active_permits(), 0);
        if stop_before_unlock {
            gate.request_stop();
            assert!(gate.is_sealed() && !gate.is_drained());
            assert_eq!(gate.active_registrations(), READERS + 1);
            assert!(matches!(gate.register(), Err(NexusError::RuntimeStopping)));
        }
        drop(held);

        // 不依赖读写线程的唤醒次序。仅当有读者读到新版时，首次观测才应恰好发生一次。
        let committed = write.join().unwrap();
        let mut observed = false;
        let mut changes = 0;
        for reader in readers {
            let (updated, changed) = reader.join().unwrap();
            observed |= updated;
            changes += usize::from(changed);
        }
        assert_eq!(changes, usize::from(observed));
        let after = slot.snapshot().unwrap();
        if stop_before_unlock {
            assert_eq!(committed, Err(NexusError::RuntimeStopping));
            assert_eq!(after, before);
            assert!(gate.is_drained());
        } else {
            assert_eq!(committed, Ok(rev + 1));
            assert_eq!(after.rev, rev + 1);
            assert_eq!(after.credential_rev, Some(rev + 1));
            assert_eq!(
                after.last_admitted_credential_rev,
                Some(rev + u64::from(observed))
            );
            assert_eq!(
                after.change_seq,
                before.change_seq + 1 + u64::from(observed)
            );
            assert!(!gate.is_stop_requested());
        }
    });

    assert_eq!(slot.pending_writers_for_test(), 0);
    assert!(!slot.observation_queued_for_test());
    assert_eq!(gate.active_registrations(), 0);
    assert_eq!(gate.active_permits(), 0);
    assert_eq!(pool.in_use(), 0);
    // 准备只预留资源，不提交值。再预留一次才能同时证明每槽标志和宿主池均已归还。
    let next = slot.snapshot().unwrap().rev;
    drop(
        slot.prepare_local_set(next, SecretInput::from_bytes(KEY_A).unwrap(), &pool)
            .unwrap(),
    );
    assert_eq!(pool.in_use(), 0);
    gate.request_stop();
    assert!(gate.is_drained());
    slot.close_slot().unwrap();
    assert!(slot.secret_is_zeroed_for_test());
}

/// <summary>不请求停止时，排队的预备写正常提交，每名读者只能交付完整的旧版或新版。</summary>
#[test]
fn queued_admissions_preserve_committed_versions() {
    exercise_queued_admissions(false);
}

/// <summary>先封闭时，已登记的排队读写也不得在唤醒后交付或提交，清理结束才排空。</summary>
#[test]
fn queued_admissions_reject_after_seal_and_drain_after_cleanup() {
    exercise_queued_admissions(true);
}

/// <summary>共享读取也须核对组织开关、授权依赖、截止、尝试与版本。拒绝路径清除整个脏缓冲。</summary>
#[test]
fn repeated_admission_rechecks_authority_and_clears_rejected_buffers() {
    use crate::{AttemptAdmission, ControlAdmissionContext, ControlClockGuard, ManualClock};
    use keynexus_types::{ControlRuntimeId, EpochId, InstanceId};

    let gate = RuntimeGate::new(2);
    let reg = gate.register().unwrap();
    let slot = make_slot(1, 2, 3, &gate);
    let pool = BoundedPool::new(1);
    let rev = set_value(&slot, &reg, &pool, KEY_A);
    let target = verified_for(&slot);
    let mut out = AuthBuffer::<64>::new();
    slot.admit_auth_into(&reg, target, Some(rev), &mut out)
        .unwrap();
    let before = slot.snapshot().unwrap();
    let control = RuntimeGate::new(2);
    let linked = control.register().unwrap();
    let clock = ControlClockGuard::verify_and_new(ManualClock::new(100)).unwrap();
    let ctx = ControlAdmissionContext {
        control_registration: &linked,
        control_runtime: ControlRuntimeId {
            instance_id: InstanceId::from_bytes([4; 16]),
            epoch: EpochId::from_bytes([5; 16]),
        },
        clock: &clock,
        required_use_grant: Some(GrantId::from_bytes([6; 16])),
    };
    let attempt = AttemptAdmission::default();
    let mut short = AuthBuffer::<8>::new();
    short.dirty_for_test(DIRTY);
    assert_eq!(
        slot.admit_attempt_auth_into(&reg, None, target, Some(rev), &attempt, &mut short),
        Err(NexusError::BufferTooSmall)
    );
    assert!(short.is_empty() && short.backing_for_test().iter().all(|&b| b == 0));
    let mut reject = |ctx, expected, fence: &AttemptAdmission, err| {
        out.dirty_for_test(DIRTY);
        assert_eq!(
            slot.admit_attempt_auth_into(&reg, ctx, target, expected, fence, &mut out),
            Err(err)
        );
        assert!(out.is_empty() && out.backing_for_test().iter().all(|&b| b == 0));
        assert_eq!((gate.active_permits(), control.active_permits()), (0, 0));
    };
    reject(Some(ctx), Some(rev), &attempt, NexusError::Forbidden);
    control.request_stop();
    reject(Some(ctx), Some(rev), &attempt, NexusError::RuntimeStopping);
    reject(None, None, &attempt, NexusError::Conflict);
    reject(None, Some(rev + 1), &attempt, NexusError::Conflict);
    let expired = AttemptAdmission::with_deadline(std::time::Instant::now());
    reject(None, Some(rev), &expired, NexusError::Busy);
    slot.set_organization_allows(&reg, false).unwrap();
    reject(None, Some(rev), &attempt, NexusError::Forbidden);
    slot.set_organization_allows(&reg, true).unwrap();
    assert_eq!(attempt.admitted_rev(), None);
    assert_eq!(slot.snapshot().unwrap(), before);
    let next = set_value(&slot, &reg, &pool, KEY_B);
    reject(None, Some(rev), &attempt, NexusError::Conflict);
    assert_eq!(
        slot.snapshot().unwrap().last_admitted_credential_rev,
        Some(rev)
    );
    let (record, changed) = slot
        .admit_attempt_auth_with_observation_into(
            &reg,
            None,
            target,
            Some(next),
            &attempt,
            &mut out,
        )
        .unwrap();
    assert!(changed && record.credential_rev == next && out.as_bytes() == KEY_B);
    gate.request_stop();
    assert_eq!(
        slot.admit_auth_into(&reg, target, Some(next), &mut out),
        Err(NexusError::RuntimeStopping)
    );
    assert!(out.is_empty());
    slot.close_slot().unwrap();
    assert_eq!(
        slot.admit_auth_into(&reg, target, None, &mut out),
        Err(NexusError::Closed)
    );
    assert_eq!(gate.active_permits(), 0);
}

/// <summary>每次换代只有一次首次观测。重复读者竞争同一次尝试时最多一个交付，取消后禁止重放。</summary>
#[test]
fn repeated_admission_orders_first_observation_replay_and_cancellation() {
    use crate::AttemptAdmission;
    use std::sync::{RwLock, mpsc};
    use std::thread;
    use std::time::Duration;

    const READERS: usize = 8;
    let gate = RuntimeGate::new(READERS + 1);
    let reg = gate.register().unwrap();
    let slot = make_slot(1, 2, 3, &gate);
    let pool = BoundedPool::new(1);
    let target = verified_for(&slot);

    for key in [KEY_A, KEY_A, KEY_B] {
        let rev = set_value(&slot, &reg, &pool, key);
        let before = slot.snapshot().unwrap();
        for (single_use, cancel) in [(false, false), (true, false), (true, true)] {
            let attempt = AttemptAdmission::default();
            let start = RwLock::new(());
            let (ready, arrivals) = mpsc::channel();
            let (copies, changes) = thread::scope(|scope| {
                // 启动或登记失败也会解锁，避免其余线程永久等待未到达的参与者。
                let release = start.write().unwrap();
                let mut readers = Vec::with_capacity(READERS);
                for _ in 0..READERS {
                    readers.push(scope.spawn(|| {
                        let registration = gate.register().unwrap();
                        let mut out = AuthBuffer::<64>::new();
                        out.dirty_for_test(DIRTY);
                        ready.send(()).unwrap();
                        drop(start.read().unwrap());
                        let result = if single_use {
                            slot.admit_attempt_auth_with_observation_into(
                                &registration,
                                None,
                                target,
                                Some(rev),
                                &attempt,
                                &mut out,
                            )
                        } else {
                            slot.admit_auth_with_observation_into(
                                &registration,
                                None,
                                target,
                                Some(rev),
                                &mut out,
                            )
                        };
                        match result {
                            Ok((record, changed)) => {
                                assert_eq!(record.credential_rev, rev);
                                assert!(record.len == key.len() && out.as_bytes() == key);
                                (1, usize::from(changed))
                            }
                            Err(err) => {
                                assert!(single_use);
                                assert!(
                                    err == NexusError::AlreadyExists
                                        || (cancel && err == NexusError::Forbidden)
                                );
                                assert!(
                                    out.is_empty()
                                        && out.backing_for_test().iter().all(|&b| b == 0)
                                );
                                (0, 0)
                            }
                        }
                    }));
                }
                for _ in 0..READERS {
                    arrivals.recv_timeout(Duration::from_secs(10)).unwrap();
                }
                drop(release);
                if cancel {
                    attempt.cancel();
                }
                let (mut copies, mut changes) = (0, 0);
                for reader in readers {
                    let (copied, changed) = reader.join().unwrap();
                    copies += copied;
                    changes += changed;
                }
                (copies, changes)
            });
            if cancel {
                assert!(copies <= 1 && attempt.is_cancelled());
                let mut out = AuthBuffer::<64>::new();
                assert_eq!(
                    slot.admit_attempt_auth_into(&reg, None, target, Some(rev), &attempt, &mut out),
                    Err(NexusError::Forbidden)
                );
            } else if single_use {
                assert_eq!(copies, 1);
                assert_eq!(attempt.admitted_rev(), Some(rev));
            } else {
                assert_eq!(copies, READERS);
            }
            assert_eq!(changes, usize::from(!single_use));
            let after = slot.snapshot().unwrap();
            assert_eq!(after.change_seq, before.change_seq + 1);
            assert_eq!(after.last_admitted_credential_rev, Some(rev));
            assert_eq!(after.rev, rev);
            assert_eq!((gate.active_registrations(), gate.active_permits()), (1, 0));
        }
    }
    assert_eq!(pool.in_use(), 0);
    drop(reg);
    gate.request_stop();
    assert!(gate.is_sealed());
    assert_eq!(gate.active_registrations(), 0);
}
