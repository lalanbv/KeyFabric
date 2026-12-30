#[path = "../../../Tests/support/allocation.rs"]
mod allocation;
#[path = "../../../Tests/support/contention.rs"]
mod contention;

use allocation::{AllocCounts, calibrate, count_window};
use std::hint::black_box;
use std::sync::Arc;
use std::thread;

use keynexus_core::{
    AuthBuffer, BoundedPool, ConfirmationMatch, ControlAdmissionContext, ControlClockGuard,
    EpochMacKey, ExternalWriteCommand, ManualClock, PreparedGrantApproval, RuntimeGate,
    SecretBuffer, SecretInput, SlotCore, VerifiedDestinationRef,
};
use keynexus_types::limits::{MAX_API_KEY_LEN, MAX_LOCAL_WRITE_PREPARATIONS};
use keynexus_types::{
    AcquireMode, ApprovedGrantMaterial, AuthMode, BindingId, CertFingerprint, ConfirmationTicketId,
    ControlRuntimeId, EndpointId, EpochId, GrantCapabilities, GrantId, HostRunId, InstanceId,
    LeaseId, NexusError, OfferId, PairingApproval, ProfileId, ProjectionDigest, ProviderId,
    SlotAccessPolicy, SlotId, SlotSpec, SlotVisibility, TargetAddress, VerifiedPeerIdentity,
};

fn synthetic_key(len: usize) -> Vec<u8> {
    b"synthetic-kf08-zero-alloc-"
        .iter()
        .copied()
        .cycle()
        .take(len)
        .collect()
}

/// <summary>新线程首次直接进入四层回调，包含同门复入、外层归属检查和拒绝等待自身。</summary>
#[test]
fn callback_tracking_needs_no_heap_on_first_entry_or_reuse() {
    let host = RuntimeGate::new(1);
    let control = RuntimeGate::new(1);
    let nested = RuntimeGate::new(1);
    thread::spawn(move || {
        let visit = || {
            host.enter_callback_scope(|| {
                control.enter_callback_scope(|| {
                    host.enter_callback_scope(|| {
                        nested.enter_callback_scope(|| {
                            assert!(nested.is_in_callback_scope());
                            assert!(control.is_in_callback_scope());
                            host.wait_drained(keynexus_types::ShutdownDeadline::from_millis(0))
                        })
                    })
                })
            })
        };
        for _ in 0..2 {
            let (result, counts) = count_window(visit);
            assert_eq!(result, Err(NexusError::CallbackReentrancy));
            assert_eq!(counts, AllocCounts::default());
            for gate in [&host, &control, &nested] {
                assert!(!gate.is_in_callback_scope());
                assert!(!gate.is_stop_requested());
            }
        }
        let (_, control_counts) = count_window(|| drop(black_box(Box::new(1_u64))));
        assert!(control_counts.total() > 0);
    })
    .join()
    .unwrap();
}

/// <summary>在引入下一个门控前先复入第一个，随后交错调用，逐层核对退出前后的归属。</summary>
fn reenter_callbacks(gates: &[Arc<RuntimeGate>], level: usize) {
    if level == 64 {
        for gate in gates {
            assert!(gate.is_in_callback_scope());
            let now = keynexus_types::ShutdownDeadline::from_millis(0);
            assert_eq!(gate.wait_sealed(now), Err(NexusError::CallbackReentrancy));
            assert_eq!(gate.wait_drained(now), Err(NexusError::CallbackReentrancy));
        }
        return;
    }
    let gate = &gates[level.saturating_sub(1) % gates.len()];
    gate.enter_callback_scope(|| {
        assert!(gate.is_in_callback_scope());
        reenter_callbacks(gates, level + 1);
        assert!(gate.is_in_callback_scope());
    });
}

/// <summary>每组用新线程计数，首次与复用分开，避免后备向量预热掩盖首次扩容。</summary>
#[test]
fn callback_reentry_up_to_four_distinct_gates_needs_no_heap() {
    for distinct in 1..=4 {
        let counts = thread::spawn(move || {
            let gates: [_; 4] = std::array::from_fn(|_| RuntimeGate::new(1));
            calibrate();
            let mut counts = [AllocCounts::default(); 2];
            for count in &mut counts {
                let ((), observed) = count_window(|| reenter_callbacks(&gates[..distinct], 0));
                *count = observed;
                for gate in &gates {
                    assert!(!gate.is_in_callback_scope());
                    assert!(!gate.is_stop_requested());
                    assert_eq!(gate.active_registrations(), 0);
                    assert_eq!(gate.active_permits(), 0);
                }
            }
            counts
        })
        .join()
        .unwrap();
        assert_eq!(counts, [AllocCounts::default(); 2], "门控数 {distinct}");
    }
}

/// <summary>预先构造时钟和无分配回调，分别核对正常采样、首次失信与迟到安装的交接。</summary>
#[test]
fn initialized_clock_notification_needs_no_heap_staging() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    for fault_first in [false, true] {
        let clock = ManualClock::new(10);
        let guard = ControlClockGuard::verify_and_new(clock.clone()).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&calls);
        let handler: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            observed.fetch_add(1, Ordering::Relaxed);
        });
        let (sample, normal_counts) = count_window(|| guard.sample_verified());
        assert_eq!(sample.unwrap().latest_ms(), 10);
        assert_eq!(normal_counts, AllocCounts::default());

        clock.set_faulted(true);
        let ((installed, failure), counts) = count_window(|| {
            if fault_first {
                let failure = guard.sample_verified();
                (guard.set_fault_handler(handler), failure)
            } else {
                let installed = guard.set_fault_handler(handler);
                (installed, guard.sample_verified())
            }
        });
        assert!(installed);
        assert_eq!(failure, Err(NexusError::ClockFault));
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert_eq!(counts, AllocCounts::default());

        let (retry, retry_counts) = count_window(|| {
            guard.latch_fault();
            guard.sample_verified()
        });
        assert_eq!(retry, Err(NexusError::ClockFault));
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert_eq!(retry_counts, AllocCounts::default());
    }
}

/// <summary>只计向已有容量写入公开摘要的过程，不计接收方准备和拥有字符串的转换接口。</summary>
#[test]
fn digest_formatting_uses_no_heap_staging() {
    use std::fmt::Write;

    let fingerprint = CertFingerprint::from_bytes(black_box([0xab; 32]));
    let digest = ProjectionDigest::from_bytes(black_box([0x10; 32]));
    let a = "ab".repeat(32);
    let b = "10".repeat(32);
    let expected = format!("{a} CertFingerprint({a}) {b} ProjectionDigest({b})");
    let mut out = String::with_capacity(expected.len());
    let (result, counts) =
        count_window(|| write!(out, "{fingerprint} {fingerprint:?} {digest} {digest:?}"));
    result.unwrap();
    assert_eq!(out, expected);
    assert_eq!(counts, AllocCounts::default());
}

/// <summary>只计已构造输入的规范写入校验，不计解码、参数构造、传输或整个控制请求。</summary>
#[test]
fn credential_write_mac_needs_no_heap_staging() {
    let epoch = EpochMacKey::from_bytes([0x41; 32]);
    let target = TargetAddress {
        instance_id: InstanceId::from_bytes([0x42; 16]),
        epoch: EpochId::from_bytes([0x43; 16]),
        profile_id: ProfileId::new("allocation-test").unwrap(),
        slot_id: SlotId::from_bytes([0x44; 16]),
    };
    let grant = GrantId::from_bytes([0x45; 16]);
    let lease = LeaseId::from_bytes([0x46; 16]);
    let measured = [1, 256, MAX_API_KEY_LEN].map(|length| {
        let bytes = synthetic_key(length);
        let input = SecretInput::from_bytes(&bytes).unwrap();
        let (acquired, acquire_counts) = count_window(|| {
            epoch.mac_acquire(&target, grant, 1, 0, AcquireMode::Unleased, 1000, &input)
        });
        let (rotated, rotate_counts) =
            count_window(|| epoch.mac_rotate(&target, grant, 2, 1, lease, &input));
        assert!(black_box(acquired).is_ok() && black_box(rotated).is_ok());
        (acquire_counts, rotate_counts)
    });
    assert_eq!(
        measured,
        [(AllocCounts::default(), AllocCounts::default()); 3]
    );
}

fn make_slot(gate: &Arc<RuntimeGate>) -> SlotCore {
    SlotCore::new(
        HostRunId::from_bytes([0x11; 16]),
        SlotId::from_bytes([0x22; 16]),
        SlotSpec {
            profile_id: ProfileId::new("default").unwrap(),
            binding_id: BindingId::from_bytes([0x33; 16]),
            provider_id: ProviderId::new("openai").unwrap(),
            endpoint_id: EndpointId::new("primary").unwrap(),
            slot_label: None,
            auth_mode: AuthMode::ApiKey,
            access_policy: SlotAccessPolicy::private(),
        },
        Arc::clone(gate),
    )
    .unwrap()
}

#[test]
fn counter_detects_intentional_allocation() {
    let (_, counts) = count_window(|| {
        let v: Vec<u8> = black_box(vec![1u8; 64]);
        black_box(v.len())
    });
    assert!(
        counts.total() >= 1,
        "counting allocator must observe heap allocations"
    );
}

#[test]
fn admit_auth_into_is_zero_allocation_on_success_and_all_failure_paths() {
    let gate = RuntimeGate::new(16);
    let reg = gate.register().unwrap();
    let write_pool = BoundedPool::new(MAX_LOCAL_WRITE_PREPARATIONS);
    let slot = make_slot(&gate);
    let verified = VerifiedDestinationRef {
        host_run_id: slot.host_run_id(),
        slot_id: slot.slot_id(),
        binding_id: slot.spec().binding_id,
    };

    let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
    let mut short_auth = AuthBuffer::<16>::new();

    // 1. Empty/blocked rejection path: 0 heap allocations per call.
    for _ in 0..500 {
        let (res, counts) = count_window(|| slot.admit_auth_into(&reg, verified, None, &mut auth));
        assert_eq!(res, Err(NexusError::NoCurrentValue));
        assert_eq!(counts.total(), 0);
    }

    // 2. 256-byte success path: 0 heap allocations per call.
    let key_256 = synthetic_key(256);
    let prep = slot
        .prepare_local_set(0, SecretInput::from_bytes(&key_256).unwrap(), &write_pool)
        .unwrap();
    assert_eq!(slot.set_local(&reg, prep), Ok(1));

    // Warm up once before measuring.
    let warm = slot
        .admit_auth_into(&reg, verified, Some(1), &mut auth)
        .unwrap();
    assert_eq!(warm.len, 256);
    auth.clear();

    for _ in 0..1_000 {
        let (res, counts) = count_window(|| {
            let rec = slot.admit_auth_into(&reg, verified, Some(1), &mut auth);
            black_box(auth.as_bytes());
            auth.clear();
            rec
        });
        assert_eq!(res.unwrap().len, 256);
        assert_eq!(counts.total(), 0);
    }

    // 3. Rejection paths on populated slot: wrong target, wrong binding, conflict, short buffer.
    let wrong_slot = VerifiedDestinationRef {
        slot_id: SlotId::from_bytes([0x99; 16]),
        ..verified
    };
    let wrong_binding = VerifiedDestinationRef {
        binding_id: BindingId::from_bytes([0x88; 16]),
        ..verified
    };
    for _ in 0..200 {
        let (r1, c1) = count_window(|| slot.admit_auth_into(&reg, wrong_slot, None, &mut auth));
        assert_eq!(r1, Err(NexusError::WrongTarget));
        assert_eq!(c1.total(), 0);

        let (r2, c2) = count_window(|| slot.admit_auth_into(&reg, wrong_binding, None, &mut auth));
        assert_eq!(r2, Err(NexusError::DestinationMismatch));
        assert_eq!(c2.total(), 0);

        let (r3, c3) = count_window(|| slot.admit_auth_into(&reg, verified, Some(99), &mut auth));
        assert_eq!(r3, Err(NexusError::Conflict));
        assert_eq!(c3.total(), 0);

        let (r4, c4) =
            count_window(|| slot.admit_auth_into(&reg, verified, Some(1), &mut short_auth));
        assert_eq!(r4, Err(NexusError::BufferTooSmall));
        assert_eq!(c4.total(), 0);
    }

    // 4. 4096-byte max key success path: 0 heap allocations per call.
    let key_4096 = synthetic_key(MAX_API_KEY_LEN);
    let prep_max = slot
        .prepare_local_set(1, SecretInput::from_bytes(&key_4096).unwrap(), &write_pool)
        .unwrap();
    assert_eq!(slot.set_local(&reg, prep_max), Ok(2));

    for _ in 0..1_000 {
        let (res, counts) = count_window(|| {
            let rec = slot.admit_auth_into(&reg, verified, Some(2), &mut auth);
            black_box(auth.as_bytes());
            auth.clear();
            rec
        });
        assert_eq!(res.unwrap().len, MAX_API_KEY_LEN);
        assert_eq!(counts.total(), 0);
    }

    // 5. Disarmed/stopped rejection paths: 0 heap allocations.
    assert_eq!(slot.block_and_disarm(), Ok(3));
    let (r_disarm, c_disarm) =
        count_window(|| slot.admit_auth_into(&reg, verified, None, &mut auth));
    assert_eq!(r_disarm, Err(NexusError::NoCurrentValue));
    assert_eq!(c_disarm.total(), 0);

    gate.request_stop();
    let (r_stop, c_stop) = count_window(|| slot.admit_auth_into(&reg, verified, None, &mut auth));
    assert_eq!(r_stop, Err(NexusError::RuntimeStopping));
    assert_eq!(c_stop.total(), 0);
}

/// <summary>登记和预热完成才开始计数。会合前失败时唤醒同伴，退出作用域时归还全部登记。</summary>
fn check_same_slot_readers(gate: &Arc<RuntimeGate>) {
    let write_pool = BoundedPool::new(MAX_LOCAL_WRITE_PREPARATIONS);
    let slot = make_slot(gate);
    let verified = VerifiedDestinationRef {
        host_run_id: slot.host_run_id(),
        slot_id: slot.slot_id(),
        binding_id: slot.spec().binding_id,
    };

    let setup_reg = gate.register().unwrap();
    let key = synthetic_key(256);
    let prep = slot
        .prepare_local_set(0, SecretInput::from_bytes(&key).unwrap(), &write_pool)
        .unwrap();
    assert_eq!(slot.set_local(&setup_reg, prep), Ok(1));
    setup_reg.finish();

    let slot = &slot;
    let key = key.as_slice();
    let workers = contention::collect(8, |_| {
        move |round: &contention::Round| {
            let reg = gate
                .register()
                .unwrap_or_else(|error| std::panic::panic_any(error));
            let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
            // Warm up before barrier.
            let read = |auth: &mut AuthBuffer<MAX_API_KEY_LEN>| {
                let rec = slot.admit_auth_into(&reg, verified, Some(1), auth).unwrap();
                assert!(rec.host_run_id == verified.host_run_id && rec.slot_id == verified.slot_id);
                assert_eq!((rec.credential_rev, rec.len), (1, key.len()));
                assert!(black_box(auth.as_bytes()) == key, "合成值复制不完整");
                auth.clear();
            };
            read(&mut auth);
            calibrate();
            round.wait()?;
            for _ in 0..1_000 {
                let ((), counts) = count_window(|| read(&mut auth));
                assert_eq!(counts, AllocCounts::default());
            }
            reg.finish();
            Some(())
        }
    });
    assert_eq!(workers.len(), 8);
    assert_eq!(write_pool.in_use(), 0);
}

/// <summary>带非空标签的槽在八个新线程中首次及连续查询都不分配，计入快照归还和另一线程轮换。</summary>
#[test]
fn slot_observations_on_eight_threads_are_allocation_free() {
    let gate = RuntimeGate::new(8);
    let mut spec = make_slot(&gate).spec().clone();
    spec.slot_label = Some(keynexus_types::SlotLabel::new("本地合成槽").unwrap());
    let slot = SlotCore::new(
        HostRunId::from_bytes([1; 16]),
        SlotId::from_bytes([2; 16]),
        spec,
        Arc::clone(&gate),
    )
    .unwrap();
    let reg = gate.register().unwrap();
    let pool = BoundedPool::new(1);
    let input = SecretInput::from_bytes(b"synthetic-slot-value").unwrap();
    let prepared = slot.prepare_local_set(0, input.reborrow(), &pool).unwrap();
    assert_eq!(slot.set_local(&reg, prepared), Ok(1));
    let slot = &slot;
    let workers = contention::collect(9, |index| {
        let (reg, pool, input) = (&reg, &pool, &input);
        move |round: &contention::Round| {
            calibrate();
            round.wait()?;
            let ((), counts) = count_window(|| {
                if index == 8 {
                    for rev in 1..=1_000 {
                        let prepared = slot.prepare_local_set(rev, input.reborrow(), pool).unwrap();
                        assert_eq!(slot.set_local(reg, prepared), Ok(rev + 1));
                    }
                    return;
                }
                let mut previous = 1;
                for _ in 0..1_000 {
                    let snapshot = black_box(slot.snapshot().unwrap());
                    assert!(snapshot.rev >= previous);
                    assert_eq!(snapshot.state, keynexus_types::SlotStateKind::Baseline);
                    assert_eq!(snapshot.credential_rev, Some(snapshot.rev));
                    assert_eq!(snapshot.last_admitted_credential_rev, None);
                    assert_eq!(snapshot.slot_label, slot.spec().slot_label);
                    // 两次查询间可以再次轮换，分别核对整份状态与版本单调性。
                    let (state, rev) = slot.state_and_credential_rev().unwrap();
                    assert_eq!(state, keynexus_types::SlotStateKind::Baseline);
                    previous = rev.unwrap();
                    assert!((snapshot.rev..=1_001).contains(&previous));
                }
            });
            Some(counts)
        }
    });
    reg.finish();
    assert_eq!(workers.len(), 9);
    for counts in workers {
        assert_eq!(counts, AllocCounts::default());
    }
    assert_eq!(slot.snapshot().unwrap().credential_rev, Some(1_001));
    assert_eq!(gate.active_registrations(), 0);
    assert_eq!(gate.active_permits(), 0);
    assert_eq!(pool.in_use(), 0);
}

/// <summary>八名读者均完成全部窗口，返回时没有遗留的登记或提交许可。</summary>
#[test]
fn admit_auth_into_is_zero_allocation_under_8_thread_same_slot_contention() {
    let gate = RuntimeGate::new(16);
    check_same_slot_readers(&gate);
    assert_eq!(gate.active_registrations(), 0);
    assert_eq!(gate.active_permits(), 0);
}

/// <summary>七份名额不能完成八方会合。拒绝必须向外传播，并让全部已登记读者退出。</summary>
#[test]
fn registration_failure_releases_waiting_readers() {
    let gate = RuntimeGate::new(7);
    let failure = std::panic::catch_unwind(|| check_same_slot_readers(&gate)).unwrap_err();
    assert_eq!(
        failure.downcast_ref::<NexusError>(),
        Some(&NexusError::CapacityExhausted)
    );
    assert_eq!(gate.active_registrations(), 0);
    assert_eq!(gate.active_permits(), 0);
    let registrations: Vec<_> = (0..7).map(|_| gate.register().unwrap()).collect();
    assert_eq!(gate.active_registrations(), 7);
    drop(registrations);
    assert_eq!(gate.active_registrations(), 0);
}

/// <summary>计数窗口外建立真实租约。普通交付与停机交错使用相同的授权、写入和最大长度凭证。</summary>
fn install_test_lease(
    host_gate: &Arc<RuntimeGate>,
    host_reg: &keynexus_core::Registration,
    control_reg: &keynexus_core::Registration,
    clock_guard: &ControlClockGuard,
) -> (SlotCore, VerifiedDestinationRef, ControlRuntimeId, GrantId) {
    let grant_pool = BoundedPool::new(128);
    let control_runtime = ControlRuntimeId {
        instance_id: InstanceId::from_bytes([0x44; 16]),
        epoch: EpochId::from_bytes([0x55; 16]),
    };
    let slot = make_slot(host_gate);
    let verified = VerifiedDestinationRef {
        host_run_id: slot.host_run_id(),
        slot_id: slot.slot_id(),
        binding_id: slot.spec().binding_id,
    };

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
    assert_eq!(slot.set_access_policy(host_reg, 0, policy), Ok(1));
    assert_eq!(slot.allow_external(host_reg, 1, true), Ok(2));

    let caps = GrantCapabilities {
        inspect: true,
        write: true,
        ..GrantCapabilities::empty()
    };
    let offer_id = OfferId::from_bytes([0x66; 16]);
    let client_leaf = CertFingerprint::from_bytes([0x77; 32]);
    let ticket = ConfirmationTicketId::from_bytes([0x88; 16]);
    let grant_id = GrantId::from_bytes([0x99; 16]);

    let info = slot
        .open_pairing_confirmation(
            host_reg,
            control_reg,
            clock_guard,
            control_runtime,
            ticket,
            offer_id,
            client_leaf,
            caps,
            60_000,
            true,
        )
        .unwrap();
    assert_eq!(info.observed_rev, 2);

    let material = ApprovedGrantMaterial {
        approval: PairingApproval {
            offer_id,
            instance_id: control_runtime.instance_id,
            epoch: control_runtime.epoch,
            profile_id: slot.spec().profile_id.clone(),
            slot_id: slot.slot_id(),
            grant_id,
            capabilities: caps,
            grant_ttl_ms: 60_000,
            server_ca_der: vec![0x30, 0x82, 0x01, 0x0a],
            server_leaf_sha256: CertFingerprint::from_bytes([0xaa; 32]),
        },
        binding_confirmation: None,
    };
    let prepared =
        PreparedGrantApproval::new(grant_id, material, grant_pool.try_reserve().unwrap());
    let expected = ConfirmationMatch {
        ticket,
        control_runtime,
        offer_id,
        client_leaf_sha256: client_leaf,
        expected_rev: 2,
        grant_ttl_ms: 60_000,
        capabilities: caps,
        binding_confirmed: true,
    };
    assert_eq!(
        slot.commit_approved_grant(
            host_reg,
            control_reg,
            clock_guard,
            expected,
            true,
            true,
            prepared
        ),
        Ok(3)
    );

    let peer = VerifiedPeerIdentity {
        instance_id: control_runtime.instance_id,
        epoch: control_runtime.epoch,
        client_leaf_sha256: client_leaf,
    };
    let lease_id = LeaseId::from_bytes([0xbb; 16]);
    let key_4096 = synthetic_key(MAX_API_KEY_LEN);
    let _ = slot
        .external_credential_write(
            host_reg,
            control_reg,
            clock_guard,
            peer,
            grant_id,
            1,
            3,
            [0x12; 32],
            None,
            ExternalWriteCommand::Acquire {
                mode: AcquireMode::Unleased,
                ttl_ms: 30_000,
                lease_id,
                secret: SecretBuffer::from_input(SecretInput::from_bytes(&key_4096).unwrap()),
            },
        )
        .unwrap();

    (slot, verified, control_runtime, grant_id)
}

/// <summary>核对租约准入、共享授权、拒绝与到期结算各自的分配窗口。</summary>
#[test]
fn admit_auth_into_with_control_is_zero_allocation_for_leased_slot() {
    let host_gate = RuntimeGate::new(16);
    let control_gate = RuntimeGate::new(16);
    let host_reg = host_gate.register().unwrap();
    let control_reg = control_gate.register().unwrap();
    let clock = ManualClock::new(1_000);
    let clock_guard = ControlClockGuard::verify_and_new(clock.clone()).unwrap();

    let (slot, verified, control_runtime, grant_id) =
        install_test_lease(&host_gate, &host_reg, &control_reg, &clock_guard);
    let ctx = ControlAdmissionContext {
        control_registration: &control_reg,
        control_runtime,
        clock: &clock_guard,
        required_use_grant: None,
    };
    let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
    let mut short_auth = AuthBuffer::<32>::new();

    // Warm up once before measuring.
    let _ = slot
        .admit_auth_into_with_control(&host_reg, Some(ctx), verified, Some(4), &mut auth)
        .unwrap();
    auth.clear();

    // 4096-byte Leased admission success: strictly 0 allocations per call.
    for _ in 0..1_000 {
        let (res, counts) = count_window(|| {
            let rec = slot.admit_auth_into_with_control(
                &host_reg,
                Some(ctx),
                verified,
                Some(4),
                &mut auth,
            );
            black_box(auth.as_bytes());
            auth.clear();
            rec
        });
        assert_eq!(res.unwrap().len, MAX_API_KEY_LEN);
        assert_eq!(counts.total(), 0);
    }

    // Grant-dependent `use` admission (`required_use_grant: Some(grant_id)`): strictly 0 allocations.
    let ctx_with_use = ControlAdmissionContext {
        required_use_grant: Some(grant_id),
        ..ctx
    };
    // 回合核验复用槽内授权。租约和依赖授权在状态提交前持续占用两级许可。
    for control in [ctx, ctx_with_use] {
        let (guard, counts) =
            count_window(|| slot.lock_for_turn_commit(&host_reg, Some(control), verified));
        let guard = guard.unwrap();
        assert_eq!(guard.credential_rev(), 4);
        assert_eq!(counts.total(), 0);
        assert_eq!(host_gate.active_permits(), 1);
        assert_eq!(control_gate.active_permits(), 1);
        drop(guard);
        assert_eq!(host_gate.active_permits(), 0);
        assert_eq!(control_gate.active_permits(), 0);
    }
    // 租约与共享使用权都需要双许可，独立无钥查询即使面对租约槽也只依赖宿主。
    use keynexus_types::AuthGeneration::{NexusCredentialRev, Unauthenticated};
    for (generation, control, expected_control) in [
        (NexusCredentialRev(4), Some(ctx), 1),
        (NexusCredentialRev(4), Some(ctx_with_use), 1),
        (Unauthenticated, Some(ctx_with_use), 1),
        (Unauthenticated, None, 0),
    ] {
        let (guard, counts) =
            count_window(|| slot.lock_for_catalog_commit(&host_reg, control, verified, generation));
        let guard = guard.unwrap();
        assert_eq!(counts.total(), 0);
        assert_eq!(host_gate.active_permits(), 1);
        assert_eq!(control_gate.active_permits(), expected_control);
        drop(guard);
        assert_eq!(host_gate.active_permits(), 0);
        assert_eq!(control_gate.active_permits(), 0);
    }
    for _ in 0..200 {
        let (res, counts) = count_window(|| {
            let rec = slot.admit_auth_into_with_control(
                &host_reg,
                Some(ctx_with_use),
                verified,
                Some(4),
                &mut auth,
            );
            black_box(auth.as_bytes());
            auth.clear();
            rec
        });
        assert_eq!(res.unwrap().len, MAX_API_KEY_LEN);
        assert_eq!(counts.total(), 0);
    }
    let ctx_missing_use = ControlAdmissionContext {
        required_use_grant: Some(GrantId::from_bytes([0xcc; 16])),
        ..ctx
    };
    let (guard, counts) =
        count_window(|| slot.lock_for_turn_commit(&host_reg, Some(ctx_missing_use), verified));
    assert_eq!(guard.err(), Some(NexusError::Forbidden));
    assert_eq!(counts.total(), 0);
    assert_eq!(host_gate.active_permits(), 0);
    assert_eq!(control_gate.active_permits(), 0);
    let (res, counts) = count_window(|| {
        slot.admit_auth_into_with_control(
            &host_reg,
            Some(ctx_missing_use),
            verified,
            None,
            &mut auth,
        )
    });
    assert_eq!(res, Err(NexusError::Forbidden));
    assert_eq!(counts.total(), 0);

    // Rejection paths (missing control ctx, wrong control runtime, short buffer, expired lease, clock fault): 0 allocations.
    let (res, counts) = count_window(|| {
        slot.admit_auth_into_with_control(&host_reg, None, verified, None, &mut auth)
    });
    assert_eq!(res, Err(NexusError::Unavailable));
    assert_eq!(counts.total(), 0);

    let wrong_ctx = ControlAdmissionContext {
        control_runtime: ControlRuntimeId {
            epoch: EpochId::from_bytes([0xee; 16]),
            ..control_runtime
        },
        ..ctx
    };
    let (res, counts) = count_window(|| {
        slot.admit_auth_into_with_control(&host_reg, Some(wrong_ctx), verified, None, &mut auth)
    });
    assert_eq!(res, Err(NexusError::WrongTarget));
    assert_eq!(counts.total(), 0);

    let (res, counts) = count_window(|| {
        slot.admit_auth_into_with_control(&host_reg, Some(ctx), verified, None, &mut short_auth)
    });
    assert_eq!(res, Err(NexusError::BufferTooSmall));
    assert_eq!(counts.total(), 0);

    // Expiry settlement on admission path: 0 allocations.
    clock.set_exact(31_000);
    let (res, counts) = count_window(|| {
        slot.admit_auth_into_with_control(&host_reg, Some(ctx), verified, None, &mut auth)
    });
    assert_eq!(res, Err(NexusError::NoCurrentValue));
    assert_eq!(counts.total(), 0);
}

#[test]
fn partitioned_registration_and_permits_do_not_allocate() {
    let gate = RuntimeGate::new_partitioned(1, 1);
    for _ in 0..256 {
        let ((), counts) = count_window(|| {
            let local = gate.register().unwrap();
            let linked = gate.register_control_linked().unwrap();
            assert_eq!(gate.active_local_registrations(), 1);
            assert_eq!(gate.active_control_linked_registrations(), 1);
            assert_eq!(gate.register().err(), Some(NexusError::CapacityExhausted));
            let _permit = local.try_permit().unwrap();
            let _second = linked.try_permit().unwrap();
        });
        assert_eq!(counts.total(), 0);
        assert_eq!(gate.active_permits(), 0);
        assert_eq!(gate.active_registrations(), 0);
    }
}

/// <summary>单独核对联合许可从取得到归还、两门最后通知、第一门拒绝与第二门拒绝回滚。</summary>
#[test]
fn joint_permit_release_and_rollback_do_not_allocate() {
    use keynexus_core::gate::JointPermit;

    calibrate();
    for (stop_host, stop_control) in [(false, false), (true, false), (false, true), (true, true)] {
        let host = RuntimeGate::new_partitioned(1, 1);
        let control = RuntimeGate::new(1);
        let h = host.register_control_linked().unwrap();
        let c = control.register().unwrap();
        let (_, first) = count_window(|| {
            let joint = JointPermit::acquire(&h, &c).unwrap();
            if stop_host {
                host.request_stop();
            }
            if stop_control {
                control.request_stop();
            }
            drop(black_box(joint));
        });
        assert_eq!(first, AllocCounts::default());
        let (result, retry) = count_window(|| JointPermit::acquire(&h, &c).map(drop));
        assert_eq!(retry, AllocCounts::default());
        if stop_host || stop_control {
            assert_eq!(result, Err(NexusError::RuntimeStopping));
        } else {
            result.unwrap();
        }
        assert_eq!(host.is_sealed(), stop_host);
        assert_eq!(control.is_sealed(), stop_control);
        assert_eq!((host.active_permits(), control.active_permits()), (0, 0));
        assert_eq!(host.active_control_linked_registrations(), 1);
        assert_eq!(control.active_registrations(), 1);
        host.request_stop();
        control.request_stop();
        drop((h, c));
        assert!(host.is_drained() && control.is_drained());
    }
}

/// <summary>在取得两门许可后的采样点请求停止，逐次核对交付、时钟失信、旧许可归还与重试。</summary>
#[test]
fn leased_admission_shutdown_and_clock_failure_do_not_allocate() {
    use keynexus_core::{ClockSample, MonotonicClock};
    use std::sync::atomic::{AtomicBool, Ordering};

    /// <summary>租约准备期间只返回固定时刻。开启后在本线程的下一次采样请求指定门停止。</summary>
    struct StopClock {
        gates: [(Arc<RuntimeGate>, bool); 2],
        armed: AtomicBool,
        fail: bool,
    }

    impl MonotonicClock for StopClock {
        /// <summary>许可仍在途，停止只能阻止新提交，尚不能封闭。采样不等待其他线程。</summary>
        fn sample(&self) -> Result<ClockSample, NexusError> {
            if self.armed.swap(false, Ordering::Relaxed) {
                for (gate, stop) in &self.gates {
                    assert_eq!(gate.active_permits(), 1);
                    if *stop {
                        gate.request_stop();
                    }
                    assert!(!gate.is_sealed());
                }
                if self.fail {
                    return Err(NexusError::ClockFault);
                }
            }
            Ok(ClockSample::exact(1_000))
        }
    }

    calibrate();
    let expected = synthetic_key(MAX_API_KEY_LEN);
    for (stop_host, stop_control) in [(true, false), (false, true), (true, true)] {
        for (require_grant, fail) in [(false, false), (false, true), (true, false), (true, true)] {
            let host = RuntimeGate::new_partitioned(1, 1);
            let control = RuntimeGate::new(1);
            let h = host.register_control_linked().unwrap();
            let c = control.register().unwrap();
            let source = Arc::new(StopClock {
                gates: [
                    (Arc::clone(&host), stop_host),
                    (Arc::clone(&control), stop_control),
                ],
                armed: AtomicBool::new(false),
                fail,
            });
            let clock = ControlClockGuard::verify_and_new_with_host_gate(
                source.clone(),
                Some(Arc::clone(&host)),
            )
            .unwrap();
            let (slot, target, control_runtime, grant) = install_test_lease(&host, &h, &c, &clock);
            let ctx = ControlAdmissionContext {
                control_registration: &c,
                control_runtime,
                clock: &clock,
                required_use_grant: require_grant.then_some(grant),
            };
            let admit = |out: &mut AuthBuffer<MAX_API_KEY_LEN>| {
                slot.admit_auth_into_with_control(&h, Some(ctx), target, Some(4), out)
            };
            // 预先填满旧输出，避免初始空缓冲掩盖时钟失信时遗漏清理。
            // 有效采样另用空缓冲，防止旧值掩盖交付时未写入的问题。
            let mut out = AuthBuffer::new();
            if fail {
                assert_eq!(admit(&mut out).unwrap().len, MAX_API_KEY_LEN);
                assert!(out.as_bytes() == expected);
            }
            source.armed.store(true, Ordering::Relaxed);
            let (result, first) = count_window(|| admit(&mut out));
            assert_eq!(first, AllocCounts::default());
            assert!(!source.armed.load(Ordering::Relaxed));
            if fail {
                assert_eq!(result, Err(NexusError::ClockFault));
                assert!(out.is_empty());
            } else {
                let record = result.unwrap();
                assert_eq!((record.credential_rev, record.len), (4, MAX_API_KEY_LEN));
                assert!(out.as_bytes() == expected);
            }
            // 两次返回后分别验证，重试不能补偿首次归还遗漏，也不能提前结束原登记。
            let check_gates = || {
                for (gate, stop) in &source.gates {
                    assert_eq!(gate.is_stop_requested(), *stop);
                    assert_eq!(gate.is_sealed(), *stop);
                    assert_eq!((gate.active_permits(), gate.active_registrations()), (0, 1));
                    assert!(!gate.is_drained());
                }
            };
            check_gates();
            // 单停控制期时，重试取得宿主许可后必须立即回滚，不能继续采样。
            source.armed.store(true, Ordering::Relaxed);
            let (result, retry) = count_window(|| admit(&mut out));
            assert_eq!(retry, AllocCounts::default());
            assert_eq!(result, Err(NexusError::RuntimeStopping));
            assert!(source.armed.load(Ordering::Relaxed));
            assert!(out.is_empty());
            check_gates();
            for gate in [&host, &control] {
                gate.request_stop();
                assert!(gate.is_sealed() && !gate.is_drained());
            }
            drop((h, c));
            assert!(host.is_drained() && control.is_drained());
        }
    }
}
