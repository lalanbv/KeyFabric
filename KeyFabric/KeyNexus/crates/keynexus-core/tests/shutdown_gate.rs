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
