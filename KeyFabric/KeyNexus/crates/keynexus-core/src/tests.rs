use std::sync::Arc;

use keynexus_types::limits::{MAX_API_KEY_LEN, MAX_LOCAL_VIEWS, MAX_LOCAL_WRITE_PREPARATIONS};
use keynexus_types::{
    AuthMode, BindingId, EndpointId, HostRunId, NexusError, ProfileId, ProviderId,
    SlotAccessPolicy, SlotId, SlotSpec, SlotStateKind, SlotVisibility,
};

use crate::{
    AuthBuffer, BoundedPool, RevealBuffer, RuntimeGate, SecretInput, SlotCore,
    VerifiedDestinationRef,
};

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
