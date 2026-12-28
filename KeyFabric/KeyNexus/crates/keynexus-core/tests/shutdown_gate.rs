#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use keynexus_core::{RuntimeGate, SlotCore, acquire_dual_permits};
use keynexus_types::{
    AuthMode, BindingId, EndpointId, HostRunId, NexusError, ProfileId, ProviderId,
    RuntimeLifecycleState, ShutdownDeadline, SlotAccessPolicy, SlotId, SlotSpec,
};

#[test]
fn dual_waiters_observe_seal_after_last_permit_and_drain_after_cleanup() {
    let gate = RuntimeGate::new(4);
    let reg = gate.register().unwrap();
    let permit = reg.try_permit().unwrap();
    let cleaned = Arc::new(AtomicBool::new(false));
    let (seal_tx, seal_rx) = mpsc::channel();

    gate.request_stop();
    assert_eq!(gate.lifecycle_state(), RuntimeLifecycleState::Draining);
    assert!(!gate.try_seal());
    assert!(gate.register().is_err());
    assert!(reg.try_permit().is_err());

    let waiters: Vec<_> = (0..2)
        .map(|_| {
            let gate = Arc::clone(&gate);
            let cleaned = Arc::clone(&cleaned);
            let seal_tx = seal_tx.clone();
            thread::spawn(move || {
                gate.wait_sealed(ShutdownDeadline::from_millis(2_000))
                    .unwrap();
                seal_tx.send(()).unwrap();
                gate.wait_drained(ShutdownDeadline::from_millis(2_000))
                    .unwrap();
                assert!(cleaned.load(Ordering::Acquire));
            })
        })
        .collect();

    permit.release();
    for _ in 0..2 {
        seal_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    }
    assert!(gate.is_sealed());
    assert!(!gate.is_drained());
    assert_eq!(gate.lifecycle_state(), RuntimeLifecycleState::Draining);

    cleaned.store(true, Ordering::Release);
    reg.finish();

    for handle in waiters {
        handle.join().unwrap();
    }
    assert!(gate.is_drained());
    assert_eq!(gate.lifecycle_state(), RuntimeLifecycleState::Stopped);
}

#[test]
fn shutdown_timeout_keeps_draining_and_retry_succeeds_after_cleanup() {
    let gate = RuntimeGate::new(4);
    let reg = gate.register().unwrap();

    assert_eq!(
        gate.wait_drained(ShutdownDeadline::from_millis(15)),
        Err(NexusError::ShutdownTimeout)
    );
    assert!(gate.is_sealed());
    assert_eq!(gate.lifecycle_state(), RuntimeLifecycleState::Draining);

    reg.finish();
    assert_eq!(
        gate.wait_drained(ShutdownDeadline::from_millis(200)),
        Ok(())
    );
    assert_eq!(gate.lifecycle_state(), RuntimeLifecycleState::Stopped);
}

#[test]
fn callback_cannot_wait_synchronously_on_its_own_runtime_drain() {
    let gate = RuntimeGate::new(4);
    let reg = gate.register().unwrap();

    let result = gate.enter_callback_scope(|| {
        gate.request_stop();
        gate.wait_drained(ShutdownDeadline::from_millis(100))
    });
    assert_eq!(result, Err(NexusError::CallbackReentrancy));

    reg.finish();
    assert_eq!(
        gate.wait_drained(ShutdownDeadline::from_millis(200)),
        Ok(())
    );
}

/// <summary>检查每层的活动门控。正常返回后只应移除刚退出的层。</summary>
fn visit_callbacks(gates: &[Arc<RuntimeGate>], depth: usize, unwind: bool) {
    for (index, gate) in gates.iter().enumerate() {
        assert_eq!(gate.is_in_callback_scope(), index < depth);
    }
    if depth == gates.len() {
        let immediate = ShutdownDeadline::from_millis(0);
        for gate in gates {
            assert_eq!(
                gate.wait_sealed(immediate),
                Err(NexusError::CallbackReentrancy)
            );
            assert_eq!(
                gate.wait_drained(immediate),
                Err(NexusError::CallbackReentrancy)
            );
        }
        if unwind {
            panic!("展开嵌套回调");
        }
        return;
    }
    gates[depth].enter_callback_scope(|| visit_callbacks(gates, depth + 1, unwind));
    assert!(!gates[depth].is_in_callback_scope());
}

/// <summary>跨越内联容量和后备存储。异常展开要保留外层，同门复入不影响其他线程。</summary>
#[test]
fn callback_nesting_is_thread_local_and_survives_unwind() {
    let host = RuntimeGate::new(1);
    let gates: [_; 16] = std::array::from_fn(|_| RuntimeGate::new(1));
    host.enter_callback_scope(|| {
        let result = std::panic::catch_unwind(|| {
            host.enter_callback_scope(|| visit_callbacks(&gates, 0, true));
        });
        // 必须到达最深处，不能把前面的断言失败当成预期的异常。
        assert_eq!(
            result.unwrap_err().downcast_ref::<&str>(),
            Some(&"展开嵌套回调")
        );
        assert!(host.is_in_callback_scope());
        thread::scope(|scope| {
            scope.spawn(|| {
                assert!(!host.is_in_callback_scope());
                visit_callbacks(&gates, 0, false);
            });
        });
        visit_callbacks(&gates, 0, false);
        assert!(host.is_in_callback_scope());
    });
    for gate in gates.iter().chain([&host]) {
        assert!(!gate.is_in_callback_scope());
        assert!(!gate.is_stop_requested());
        gate.wait_drained(ShutdownDeadline::from_millis(0)).unwrap();
        assert!(gate.is_drained());
    }
}

/// <summary>内联刚满与后备已启用时，复入与异常均不应提前移除外层的登记。</summary>
#[test]
fn callback_reentry_unwind_preserves_inline_and_overflow_owners() {
    let gates: [_; 6] = std::array::from_fn(|_| RuntimeGate::new(1));
    let now = ShutdownDeadline::from_millis(0);
    // 第六个门控只在内层存活。进入前活动的门控在捕获异常后仍必须拒绝同步自等。
    let check = |active: usize| {
        let error = std::panic::catch_unwind(|| {
            gates[0].enter_callback_scope(|| {
                gates[5].enter_callback_scope(|| {
                    gates[active - 1].enter_callback_scope(|| {
                        for gate in &gates[..active] {
                            assert!(gate.is_in_callback_scope());
                        }
                        assert!(gates[5].is_in_callback_scope());
                        panic!("展开交错复入");
                    });
                });
            });
        });
        assert_eq!(
            error.unwrap_err().downcast_ref::<&str>(),
            Some(&"展开交错复入")
        );
        assert!(!gates[5].is_in_callback_scope());
        for gate in &gates[..active] {
            assert_eq!(gate.wait_sealed(now), Err(NexusError::CallbackReentrancy));
            assert_eq!(gate.wait_drained(now), Err(NexusError::CallbackReentrancy));
            assert!(!gate.is_stop_requested());
        }
        gates[5].enter_callback_scope(|| assert!(gates[5].is_in_callback_scope()));
        assert!(!gates[5].is_in_callback_scope());
    };
    let [host, control, third, fourth, fifth, _] = &gates;
    host.enter_callback_scope(|| {
        control.enter_callback_scope(|| {
            third.enter_callback_scope(|| {
                fourth.enter_callback_scope(|| {
                    check(4);
                    assert!(!fifth.is_in_callback_scope());
                    fifth.enter_callback_scope(|| check(5));
                });
                assert!(!fourth.is_in_callback_scope());
                assert!(!fifth.is_in_callback_scope());
                assert!(third.is_in_callback_scope());
            });
        });
    });
    for gate in gates {
        assert!(!gate.is_in_callback_scope());
        gate.wait_drained(now).unwrap();
        assert_eq!(gate.lifecycle_state(), RuntimeLifecycleState::Stopped);
    }
}

#[test]
fn dual_permit_refusal_returns_host_permit_and_keeps_local_decisions_open() {
    let host = RuntimeGate::new(4);
    let control = RuntimeGate::new(4);

    let host_reg = host.register().unwrap();
    let control_reg = control.register().unwrap();

    control.request_stop();
    assert!(matches!(
        acquire_dual_permits(&host_reg, &control_reg),
        Err(NexusError::RuntimeStopping)
    ));
    assert_eq!(host.active_permits(), 0);
    assert!(control.is_sealed());

    // Independent local host work still proceeds while control is stopped.
    let local_reg = host.register().unwrap();
    let local_permit = local_reg.try_permit().unwrap();
    local_permit.release();
    local_reg.finish();

    control_reg.finish();
    assert!(control.is_drained());

    host.request_stop();
    assert!(host.try_seal());
    host_reg.finish();
    assert!(host.is_drained());
}

#[test]
fn emergency_block_and_disarm_succeeds_when_registration_pool_is_full() {
    let gate = RuntimeGate::new(1);
    let _held = gate.register().unwrap();
    assert!(matches!(
        gate.register(),
        Err(NexusError::CapacityExhausted)
    ));

    let slot = SlotCore::new(
        HostRunId::from_bytes([1; 16]),
        SlotId::from_bytes([2; 16]),
        SlotSpec {
            profile_id: ProfileId::new("default").unwrap(),
            binding_id: BindingId::from_bytes([3; 16]),
            provider_id: ProviderId::new("openai").unwrap(),
            endpoint_id: EndpointId::new("primary").unwrap(),
            slot_label: None,
            auth_mode: AuthMode::ApiKey,
            access_policy: SlotAccessPolicy::private(),
        },
        Arc::clone(&gate),
    )
    .unwrap();

    assert_eq!(slot.block_and_disarm(), Ok(1));
}

#[test]
fn partitioned_groups_release_independently_and_share_one_stop() {
    let gate = RuntimeGate::new_partitioned(1, 1);
    let start = std::sync::Barrier::new(2);
    thread::scope(|scope| {
        for local in [true, false] {
            let gate = &gate;
            let start = &start;
            scope.spawn(move || {
                start.wait();
                for _ in 0..4096 {
                    let register = || {
                        if local {
                            gate.register()
                        } else {
                            gate.register_control_linked()
                        }
                    };
                    let reg = register().unwrap();
                    let own_count = if local {
                        gate.active_local_registrations()
                    } else {
                        gate.active_control_linked_registrations()
                    };
                    assert_eq!(own_count, 1);
                    assert!(gate.active_registrations() <= gate.max_registrations());
                    assert_eq!(register().err(), Some(NexusError::CapacityExhausted));
                    reg.try_permit().unwrap().release();
                    reg.finish();
                }
            });
        }
    });
    let first = gate.register().unwrap();
    let last = gate.register_control_linked().unwrap();
    let permit = first.try_permit().unwrap();
    gate.request_stop();
    assert_eq!(last.try_permit().err(), Some(NexusError::RuntimeStopping));
    assert_eq!(
        gate.register_control_linked().err(),
        Some(NexusError::RuntimeStopping)
    );
    assert!(!gate.is_sealed());
    drop(permit);
    drop(first);
    assert!(gate.is_sealed());
    assert!(!gate.is_drained());
    assert_eq!(gate.active_local_registrations(), 0);
    assert_eq!(gate.active_control_linked_registrations(), 1);
    drop(last);
    assert_eq!(gate.active_registrations(), 0);
    assert_eq!(gate.active_control_linked_registrations(), 0);
    assert!(gate.is_drained());
}

#[test]
fn shared_gate_still_limits_total_and_accepts_full_capacity_range() {
    let gate = RuntimeGate::new(2);
    let _local = gate.register().unwrap();
    let linked = gate.register_control_linked().unwrap();
    assert_eq!(gate.register().err(), Some(NexusError::CapacityExhausted));
    drop(linked);
    let _second = gate.register().unwrap();
    assert_eq!(gate.active_local_registrations(), 2);
    assert_eq!(gate.active_control_linked_registrations(), 0);
    let max = (1usize << 31) - 1;
    for gate in [
        RuntimeGate::new(max),
        RuntimeGate::new_partitioned(max - 1, 1),
    ] {
        assert_eq!(gate.max_registrations(), max);
        let _control = gate.register_control_linked().unwrap();
        let _local = gate.register().unwrap();
        assert_eq!(gate.active_local_registrations(), 1);
        assert_eq!(gate.active_control_linked_registrations(), 1);
    }
}

mod shutdown_phases {
    use std::time::{Duration, Instant};

    use keynexus_core::{Registration, RuntimeGate};
    use keynexus_types::{NexusError, RuntimeLifecycleState};

    const PER_GROUP: usize = 64;

    /// <summary>按本地组在前、关联控制组在后的顺序占满登记，在取得短许可前准备好固定数组。</summary>
    fn fill_groups(gate: &std::sync::Arc<RuntimeGate>) -> [Registration; 2 * PER_GROUP] {
        std::array::from_fn(|index| {
            if index < PER_GROUP {
                gate.register().unwrap()
            } else {
                gate.register_control_linked().unwrap()
            }
        })
    }

    /// <summary>各留最后一份旧许可和登记，分别核对封闭与排空，不把停止请求当作完成。</summary>
    #[test]
    fn full_groups_seal_and_drain_only_after_their_last_release() {
        let gate = RuntimeGate::new_partitioned(PER_GROUP, PER_GROUP);
        let registrations = fill_groups(&gate);
        assert_eq!(gate.active_local_registrations(), PER_GROUP);
        assert_eq!(gate.active_control_linked_registrations(), PER_GROUP);
        let mut permits = registrations
            .each_ref()
            .map(|task| task.try_permit().unwrap())
            .into_iter();
        assert_eq!(gate.active_permits(), 2 * PER_GROUP);
        gate.request_stop();
        assert!(gate.is_stop_requested());
        assert!(!gate.is_sealed());
        assert_eq!(
            registrations[0].try_permit().err(),
            Some(NexusError::RuntimeStopping)
        );

        let last_permit = permits.next_back().unwrap();
        drop(permits);
        assert_eq!(gate.active_permits(), 1);
        assert!(!gate.is_sealed());
        last_permit.release();
        assert_eq!(gate.active_permits(), 0);
        assert!(gate.is_sealed());
        assert!(!gate.is_drained());

        let mut tasks = registrations.into_iter();
        let last_task = tasks.next_back().unwrap();
        drop(tasks);
        assert_eq!(gate.active_local_registrations(), 0);
        assert_eq!(gate.active_control_linked_registrations(), 1);
        assert_eq!(gate.active_registrations(), 1);
        assert_eq!(gate.register().err(), Some(NexusError::RuntimeStopping));
        assert_eq!(
            gate.register_control_linked().err(),
            Some(NexusError::RuntimeStopping)
        );
        assert!(!gate.is_drained());
        assert_eq!(gate.lifecycle_state(), RuntimeLifecycleState::Draining);
        last_task.finish();
        assert_eq!(gate.active_registrations(), 0);
        assert_eq!(gate.active_control_linked_registrations(), 0);
        assert!(gate.is_drained());
        assert_eq!(gate.lifecycle_state(), RuntimeLifecycleState::Stopped);
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Load {
        Idle,
        Registered,
        Permitted,
    }

    /// <summary>以同一停止起点记录公开调用返回时刻；若已在请求返回时完成则沿用首个时间戳。</summary>
    fn measure(load: Load) -> [Duration; 3] {
        let gate = RuntimeGate::new_partitioned(PER_GROUP, PER_GROUP);
        let tasks = (load != Load::Idle).then(|| fill_groups(&gate));
        let permits = (load == Load::Permitted).then(|| {
            tasks
                .as_ref()
                .unwrap()
                .each_ref()
                .map(|task| task.try_permit().unwrap())
        });
        let start = Instant::now();
        gate.request_stop();
        let requested = start.elapsed();
        let sealed_on_request = gate.is_sealed();
        let drained_on_request = gate.is_drained();
        drop(permits);
        let sealed = if sealed_on_request {
            requested
        } else {
            start.elapsed()
        };
        let sealed_after_release = gate.is_sealed();
        let drained_after_release = gate.is_drained();
        drop(tasks);
        let drained = if drained_on_request {
            requested
        } else {
            start.elapsed()
        };

        assert_eq!(sealed_on_request, load != Load::Permitted);
        assert_eq!(drained_on_request, load == Load::Idle);
        assert!(sealed_after_release);
        assert_eq!(drained_after_release, load == Load::Idle);
        assert!(gate.is_drained());
        assert_eq!(gate.active_permits(), 0);
        assert_eq!(gate.active_registrations(), 0);
        [requested, sealed, drained]
    }

    /// <summary>在普通回归中核对三种负载的完成点；时钟分辨率不足时允许相邻时间戳相同。</summary>
    #[test]
    fn coincident_phases_share_the_request_timestamp() {
        let [request, seal, drain] = measure(Load::Idle);
        assert_eq!([seal, drain], [request; 2]);
        let [request, seal, drain] = measure(Load::Registered);
        assert_eq!(request, seal);
        assert!(seal <= drain);
        let [request, seal, drain] = measure(Load::Permitted);
        assert!(request <= seal && seal <= drain);
    }

    /// <summary>单线程分轮报告各阶段累计耗时，排序和输出均放在本轮计时区间之外。</summary>
    #[test]
    #[ignore = "手动量测门控内部停止、封闭与排空成本，不按时延判定通过"]
    fn measure_gate_shutdown() {
        const SAMPLES: usize = 2_000;
        println!("轮,负载,阶段,样本,p50_ns,p95_ns,p99_ns,最大_ns");
        for round in 1..=5 {
            for load in [Load::Idle, Load::Registered, Load::Permitted] {
                for _ in 0..100 {
                    measure(load);
                }
                let mut samples: Vec<_> = (0..SAMPLES).map(|_| measure(load)).collect();
                for (index, phase) in ["请求", "封闭", "排空"].into_iter().enumerate() {
                    samples.sort_unstable_by_key(|sample| sample[index]);
                    let rank = |percent: usize| {
                        samples[(SAMPLES * percent).div_ceil(100) - 1][index].as_nanos()
                    };
                    println!(
                        "{round},{load:?},{phase},{SAMPLES},{},{},{},{}",
                        rank(50),
                        rank(95),
                        rank(99),
                        rank(100)
                    );
                }
            }
        }
    }
}

mod ordered_shutdown {
    use keynexus_core::{RuntimeGate, acquire_dual_permits};
    use keynexus_types::{NexusError, RuntimeLifecycleState};

    /// <summary>双许可申请是一个公开调用；两个许可的归还可以分别观察。</summary>
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Event {
        TakeLocal,
        ReturnLocal,
        TakeBoth,
        ReturnHost,
        ReturnControl,
        StopHost,
        StopControl,
    }

    /// <summary>固定前缀后逐个交换剩余事件，遍历完成后恢复原数组。</summary>
    fn permutations<Step>(events: &mut [Step], start: usize, visit: &mut impl FnMut(&[Step])) {
        if start == events.len() {
            visit(events);
            return;
        }
        for index in start..events.len() {
            events.swap(start, index);
            permutations(events, start + 1, visit);
            events.swap(start, index);
        }
    }

    /// <summary>按合同区分停止请求、最后一份短许可归还和最后一个登记清理。</summary>
    #[track_caller]
    fn check_gate(
        gate: &RuntimeGate,
        stopping: bool,
        permits: usize,
        (local, linked): (usize, usize),
        events: &[Event],
        cleanup: &[usize],
    ) {
        let sealed = stopping && permits == 0;
        let drained = sealed && local + linked == 0;
        let expected = if drained {
            RuntimeLifecycleState::Stopped
        } else if stopping {
            RuntimeLifecycleState::Draining
        } else {
            RuntimeLifecycleState::Serving
        };
        assert_eq!(
            (
                gate.active_permits(),
                gate.active_local_registrations(),
                gate.active_control_linked_registrations(),
                gate.active_registrations(),
            ),
            (permits, local, linked, local + linked),
            "事件 {events:?}，清理 {cleanup:?}"
        );
        assert_eq!(
            (
                gate.is_stop_requested(),
                gate.is_sealed(),
                gate.is_drained(),
                gate.lifecycle_state(),
            ),
            (stopping, sealed, drained, expected),
            "事件 {events:?}，清理 {cleanup:?}"
        );
    }

    /// <summary>以事件位置推导许可区间，不用运行期返回的状态生成预期。</summary>
    fn replay(events: &[Event], cleanup: &[usize], local_allowed: bool, dual_allowed: bool) {
        use Event::*;

        let host = RuntimeGate::new_partitioned(1, 1);
        let control = RuntimeGate::new(1);
        let local = host.register().unwrap();
        let linked = host.register_control_linked().unwrap();
        let remote = control.register().unwrap();
        let mut local_permit = None;
        let mut host_permit = None;
        let mut control_permit = None;
        for (index, event) in events.iter().enumerate() {
            match event {
                TakeLocal if local_allowed => local_permit = Some(local.try_permit().unwrap()),
                TakeLocal => {
                    assert_eq!(local.try_permit().err(), Some(NexusError::RuntimeStopping));
                }
                TakeBoth if dual_allowed => {
                    let (first, second) = acquire_dual_permits(&linked, &remote).unwrap();
                    host_permit = Some(first);
                    control_permit = Some(second);
                }
                TakeBoth => assert_eq!(
                    acquire_dual_permits(&linked, &remote).err(),
                    Some(NexusError::RuntimeStopping)
                ),
                ReturnLocal => drop(local_permit.take()),
                ReturnHost => drop(host_permit.take()),
                ReturnControl => drop(control_permit.take()),
                StopHost => host.request_stop(),
                StopControl => control.request_stop(),
            }
            let prefix = &events[..=index];
            let seen = |step| prefix.contains(&step);
            let local_held = local_allowed && seen(TakeLocal) && !seen(ReturnLocal);
            let dual_started = dual_allowed && seen(TakeBoth);
            let host_held = dual_started && !seen(ReturnHost);
            let control_held = dual_started && !seen(ReturnControl);
            check_gate(
                &host,
                seen(StopHost),
                usize::from(local_held) + usize::from(host_held),
                (1, 1),
                prefix,
                &[],
            );
            check_gate(
                &control,
                seen(StopControl),
                usize::from(control_held),
                (1, 0),
                prefix,
                &[],
            );
        }
        drop((local_permit, host_permit, control_permit));

        let mut registrations = [Some(local), Some(linked), Some(remote)];
        for (index, owner) in cleanup.iter().enumerate() {
            registrations[*owner].take().unwrap().finish();
            let done = &cleanup[..=index];
            let pending = |owner| usize::from(!done.contains(&owner));
            check_gate(&host, true, 0, (pending(0), pending(1)), events, done);
            check_gate(&control, true, 0, (pending(2), 0), events, done);
        }
    }

    /// <summary>覆盖本地与双门控许可成败的四种组合，以及三个登记的全部清理次序。</summary>
    #[test]
    fn local_and_dual_permits_follow_each_gate_until_its_last_owner_leaves() {
        use Event::*;

        let mut events = [
            TakeLocal,
            ReturnLocal,
            TakeBoth,
            ReturnHost,
            ReturnControl,
            StopHost,
            StopControl,
        ];
        let mut counts = [[0; 2]; 2];
        let mut traces = 0;
        permutations(&mut events, 0, &mut |order| {
            let position = |event| order.iter().position(|step| *step == event).unwrap();
            if position(TakeLocal) > position(ReturnLocal)
                || position(TakeBoth) > position(ReturnHost).min(position(ReturnControl))
            {
                return;
            }
            let local_allowed = position(TakeLocal) < position(StopHost);
            let dual_allowed = position(TakeBoth) < position(StopHost).min(position(StopControl));
            counts[usize::from(local_allowed)][usize::from(dual_allowed)] += 1;
            permutations(&mut [0, 1, 2], 0, &mut |cleanup| {
                replay(order, cleanup, local_allowed, dual_allowed);
                traces += 1;
            });
        });
        assert_eq!(counts, [[160, 120], [176, 384]]);
        assert_eq!(traces, 5_040);
    }
}
