#[path = "support/egress.rs"]
mod egress;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};

use keynexus_core::{AuthBuffer, SecretInput};
use keynexus_host::{
    LocalSettingSpec, ModelSpec, NexusBuilder, VerifiedConnection, compile_route_projection,
};
use keynexus_types::EgressNetworkPolicy;
use keynexus_types::limits::{MAX_API_KEY_LEN, MAX_ROUTE_RECEIPTS_PER_ROUTE};
use keynexus_types::{
    AllowedOperations, ApplicationId, AuthMode, BindingId, CanonicalDestination, DisplayLabel,
    EndpointId, IntegrationLevel, NexusError, OperationKind, ProfileId, ProviderBinding,
    ProviderId, ProviderModelId, RouteAdapterId, RouteAliasDef, RouteAliasTarget, RouteDraft,
    RouteGroupDef, RouteGroupId, RouteGroupMemberRef, RouteId, RouteLeafTarget, RouteMode,
    RoutePolicyKind, ShutdownDeadline, SlotAccessPolicy, VersionLabel,
};

struct CountingAllocator;

thread_local! {
    // 只在同步调用线程上开启窗口。常量初始化、无析构，不在分配器里再次申请内存。
    static WINDOW: Cell<Option<usize>> = const { Cell::new(None) };
}

// 进程总数只作诊断。各窗口取两次快照之差，不复位其他线程正在观察的计数。
static PROCESS: AtomicUsize = AtomicUsize::new(0);

/// <summary>分配器回调不能展开栈。线程退出时若局部槽不可用，仍原样转交系统分配器。</summary>
fn record_allocation() {
    PROCESS.fetch_add(1, Ordering::Relaxed);
    let _ = WINDOW.try_with(|slot| {
        if let Some(count) = slot.get() {
            slot.set(Some(count.saturating_add(1)));
        }
    });
}

#[global_allocator]
static GLOBAL: CountingAllocator = CountingAllocator;

// SAFETY: 只观察调用，指针、布局及重分配大小均原样交给 System。
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record_allocation();
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record_allocation();
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record_allocation();
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

/// <summary>返回同步调用线程和进程的分配次数，后者可能包括测试框架或其他用例。</summary>
fn measure_window(f: impl FnOnce()) -> (usize, usize) {
    struct Reset;

    impl Drop for Reset {
        /// <summary>即使被测操作展开栈也要关闭当前窗口，不污染下一次测量。</summary>
        fn drop(&mut self) {
            WINDOW.set(None);
        }
    }

    assert!(WINDOW.get().is_none(), "禁止嵌套分配测量");
    let before = PROCESS.load(Ordering::Relaxed);
    WINDOW.set(Some(0));
    let reset = Reset;
    f();
    let local = WINDOW.get().unwrap();
    drop(reset);
    (local, PROCESS.load(Ordering::Relaxed).wrapping_sub(before))
}

/// <summary>只断言本线程的同步调用。出现分配时在窗口外报告位置和两种读数。</summary>
#[track_caller]
fn measure_allocs(f: impl FnOnce()) -> usize {
    let (local, process) = measure_window(f);
    if process != 0 || local != 0 {
        eprintln!(
            "{} 分配次数：调用线程 {local}，进程 {process}",
            std::panic::Location::caller()
        );
    }
    local
}

/// <summary>直接调用三种计数入口，验证计数非空转，释放内存不增加读数。</summary>
#[test]
fn counts_each_allocation_entry_on_this_thread() {
    let word = Layout::new::<u64>();
    let pair = Layout::new::<[u64; 2]>();
    // SAFETY: 布局非空且对齐相同。重新分配成功后只按新布局释放，失败时保留原指针。
    let (local, process) = measure_window(|| unsafe {
        let ptr = GLOBAL.alloc(word);
        assert!(!ptr.is_null());
        let grown = GLOBAL.realloc(ptr, word, pair.size());
        if grown.is_null() {
            GLOBAL.dealloc(ptr, word);
            panic!("合成重分配失败");
        }
        GLOBAL.dealloc(grown, pair);
        let zeroed = GLOBAL.alloc_zeroed(word);
        assert!(!zeroed.is_null());
        GLOBAL.dealloc(zeroed, word);
    });
    assert_eq!(local, 3);
    assert!(process >= local);
}

/// <summary>嵌套测量不能覆盖外层，异常退出后同一线程仍可重新测量。</summary>
#[test]
fn an_unwound_window_is_closed() {
    let failure = std::panic::catch_unwind(|| {
        measure_window(|| {
            measure_window(|| {});
        })
    });
    assert!(failure.is_err());
    assert_eq!(measure_window(|| {}).0, 0);
}

/// <summary>线程启动和退出都在窗口外，窗口内只让另一个线程申请一块内存。</summary>
#[test]
fn other_thread_allocations_are_diagnostic_only() {
    let stage = AtomicUsize::new(0);
    let wait_for = |target| {
        let start = std::time::Instant::now();
        while stage.load(Ordering::Acquire) < target {
            assert!(start.elapsed().as_secs() < 10);
            std::thread::yield_now();
        }
    };
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            stage.store(1, Ordering::Release);
            wait_for(2);
            drop(std::hint::black_box(Box::new(42_u64)));
            stage.store(3, Ordering::Release);
            wait_for(4);
        });
        wait_for(1);
        let (local, process) = measure_window(|| {
            stage.store(2, Ordering::Release);
            wait_for(3);
        });
        stage.store(4, Ordering::Release);
        worker.join().unwrap();
        assert_eq!(local, 0);
        assert!(process >= 1);
    });
}

/// <summary>建立全新槽目录。构建在窗口外，建好后不执行读写。</summary>
fn shutdown_host(count: usize) -> keynexus_host::StartedLocalNexus {
    host_with_policy(count, SlotAccessPolicy::private())
}

/// <summary>停机用例仍用私有槽。轮转用例只开放配对和查询。</summary>
fn host_with_policy(count: usize, policy: SlotAccessPolicy) -> keynexus_host::StartedLocalNexus {
    let mut builder = NexusBuilder::new(ApplicationId::new("shutdown").unwrap());
    let profile = builder
        .register_profile(
            ProfileId::new("local").unwrap(),
            DisplayLabel::new("本地").unwrap(),
        )
        .unwrap();
    for index in 0..count {
        let byte = u8::try_from(index + 1).unwrap();
        builder
            .register_local_setting(
                &profile,
                LocalSettingSpec {
                    label: DisplayLabel::new(format!("设置{index}")).unwrap(),
                    slot_label: None,
                    binding: ProviderBinding {
                        binding_id: BindingId::from_bytes([byte; 16]),
                        provider_id: ProviderId::new("provider").unwrap(),
                        endpoint_id: EndpointId::new("endpoint").unwrap(),
                        destination: CanonicalDestination::parse_https(
                            "https://stop.example.test/v1",
                        )
                        .unwrap(),
                        auth_mode: AuthMode::ApiKey,
                        allowed_operations: AllowedOperations::single(
                            OperationKind::OpenAiResponses,
                        ),
                    },
                    access_policy: policy,
                    initial_models: Vec::new(),
                },
            )
            .unwrap();
    }
    builder.start_local().unwrap()
}

/// <summary>量测调度器首次使用、满载复用、满队清理和错误恢复，不把构造或配对计入窗口。</summary>
#[cfg(feature = "control")]
#[test]
fn fair_scheduler_reuses_capacity_through_rotation_pruning_and_faults() {
    use keynexus_core::ManualClock;
    use keynexus_host::{ControlFairScheduler, ControlStartConfig};
    use keynexus_types::{
        CertFingerprint, GrantCapabilities, OfferId, PairingOffer, TargetAddress,
        VerifiedPeerIdentity, limits::MAX_BOUND_CONNECTIONS,
    };

    let started = host_with_policy(
        2,
        SlotAccessPolicy {
            pair: true,
            inspect: true,
            ..SlotAccessPolicy::private()
        },
    );
    let host = started.runtime;
    let clock = ManualClock::new(1_000);
    let ctrl = host
        .start_control(ControlStartConfig {
            clock: clock.clone(),
            server_ca_der: vec![0x30, 1],
            server_leaf_sha256: CertFingerprint::from_bytes([2; 32]),
            registry_label: None,
        })
        .unwrap();
    let id = ctrl.control_runtime_id();
    ctrl.mark_listener_ready(id).unwrap();
    let bind = |index: usize| {
        let setting = &started.registered_settings[index % 2];
        let byte = u8::try_from(index + 1).unwrap();
        let peer = VerifiedPeerIdentity {
            instance_id: id.instance_id,
            epoch: id.epoch,
            client_leaf_sha256: CertFingerprint::from_bytes([byte; 32]),
        };
        let pending = ctrl
            .import_pairing_offer(
                &setting.profile_id,
                setting.slot_id,
                PairingOffer {
                    offer_id: OfferId::from_bytes([byte; 16]),
                    instance_id: id.instance_id,
                    epoch: id.epoch,
                    client_ca_der: vec![0x30, byte],
                    client_leaf_sha256: peer.client_leaf_sha256,
                },
                GrantCapabilities {
                    inspect: true,
                    ..GrantCapabilities::empty()
                },
                60_000,
                None,
            )
            .unwrap();
        let grant = ctrl.approve_grant(&pending).unwrap().1.approval.grant_id;
        let target = TargetAddress {
            instance_id: id.instance_id,
            epoch: id.epoch,
            profile_id: setting.profile_id.clone(),
            slot_id: setting.slot_id,
        };
        let conn = ctrl.accept_connection().unwrap();
        ctrl.bind_target(conn, Some(peer), target.clone(), grant)
            .unwrap();
        (conn, target, grant)
    };
    let ready: [_; MAX_BOUND_CONNECTIONS] = std::array::from_fn(bind);
    let mut queue = ControlFairScheduler::new();
    let enqueue = |q: &mut ControlFairScheduler<usize>, i: usize| {
        let (conn, target, grant) = &ready[i];
        let deadline = if i == 1 { 1_001 } else { 5_000 };
        q.enqueue(&ctrl, *conn, target.clone(), *grant, Some(deadline), i)
    };
    let first = measure_allocs(|| enqueue(&mut queue, 0).unwrap());
    let fill = measure_allocs(|| {
        for i in 1..ready.len() {
            enqueue(&mut queue, i).unwrap();
        }
        assert_eq!(enqueue(&mut queue, 0), Err(NexusError::Busy));
    });
    let rotate = measure_allocs(|| {
        for i in (0..ready.len()).cycle().take(64 * ready.len()) {
            let (guard, job) = queue.dequeue_next(&ctrl).unwrap().unwrap();
            assert_eq!(
                (job, guard.conn_id(), guard.grant_id()),
                (i, ready[i].0, ready[i].2)
            );
            assert_eq!(
                ctrl.get_slot(guard.conn_id(), guard.target(), guard.grant_id())
                    .unwrap()
                    .slot_id,
                ready[i].1.slot_id
            );
            guard.finish();
            enqueue(&mut queue, i).unwrap();
        }
    });
    let mut fault_queue = ControlFairScheduler::new();
    for i in 0..ready.len() {
        enqueue(&mut fault_queue, i).unwrap();
    }
    // 旧队首已断开，第二项恰好到期。新授权应在其余十项之后。
    ctrl.disconnect(ready[0].0);
    let (conn, target, grant) = bind(ready.len());
    clock.set_exact(1_001);
    let prune = measure_allocs(|| {
        queue
            .enqueue(&ctrl, conn, target.clone(), grant, None, ready.len())
            .unwrap();
        assert_eq!(queue.disconnected_dropped_count(), 1);
        assert_eq!(queue.expired_dropped_count(), 1);
        assert_eq!(queue.pending_len(), ready.len() - 1);
        for i in 2..=ready.len() {
            let (guard, job) = queue.dequeue_next(&ctrl).unwrap().unwrap();
            assert_eq!(job, i);
            drop(guard);
        }
    });
    let busy = measure_allocs(|| {
        let guard = ctrl
            .begin_bound_request(conn, target.clone(), grant, None)
            .unwrap();
        queue
            .enqueue(&ctrl, conn, target.clone(), grant, Some(5_000), 99)
            .unwrap();
        // 忙项必须让行。其余就绪项出队后，再扫描一圈也不能丢失或复制忙项。
        enqueue(&mut queue, 2).unwrap();
        enqueue(&mut queue, 3).unwrap();
        let (next, job) = queue.dequeue_next(&ctrl).unwrap().unwrap();
        assert_eq!(job, 2);
        next.finish();
        guard.finish();
        let (next, job) = queue.dequeue_next(&ctrl).unwrap().unwrap();
        assert_eq!(job, 3);
        next.finish();
        let guard = ctrl
            .begin_bound_request(conn, target.clone(), grant, None)
            .unwrap();
        assert!(queue.dequeue_next(&ctrl).unwrap().is_none());
        assert_eq!(queue.cancel_connection(conn), Some(99));
        assert_eq!(queue.cancel_connection(conn), None);
        guard.finish();
    });
    let fault = measure_allocs(|| {
        // 第一项已标记断开，第二项取时失败。整批保持原状，调用方仍能逐一取回。
        clock.set_faulted(true);
        assert_eq!(
            fault_queue.enqueue(&ctrl, conn, target, grant, None, ready.len()),
            Err(NexusError::ClockFault)
        );
        assert_eq!(fault_queue.pending_len(), ready.len());
        assert_eq!(fault_queue.disconnected_dropped_count(), 0);
        assert_eq!(fault_queue.expired_dropped_count(), 0);
        for (i, (connection, _, _)) in ready.iter().enumerate() {
            assert_eq!(fault_queue.cancel_connection(*connection), Some(i));
        }
        assert_eq!(fault_queue.pending_len(), 0);
        host.stop(ShutdownDeadline::from_millis(0)).unwrap();
    });
    assert_eq!(ctrl.in_flight_bound_request_count(), 0);
    assert_eq!(
        (host.active_registrations(), ctrl.active_registrations()),
        (0, 0)
    );
    assert_eq!([first, fill, rotate, prune, busy, fault], [0; 6]);
}

/// <summary>首次停止、仍有登记时的超时和重试都不得分配。通过保留的管理句柄逐槽核对最终清理。</summary>
#[test]
fn host_shutdown_drains_empty_and_full_directories_without_allocating() {
    use keynexus_types::{RuntimeLifecycleState, SlotStateKind, limits::MAX_SLOTS_PER_HOST};
    let now = ShutdownDeadline::from_millis(0);
    for count in [0, 1, MAX_SLOTS_PER_HOST] {
        let started = shutdown_host(count);
        let host = started.runtime;
        let admins: Vec<_> = started
            .registered_settings
            .iter()
            .map(|setting| host.local_admin(setting.slot_id).unwrap())
            .collect();
        let last = host.register_external_callback_handle().unwrap();
        assert_eq!(measure_allocs(|| host.request_stop()), 0);
        let timeout = measure_allocs(|| {
            assert_eq!(host.stop(now), Err(NexusError::ShutdownTimeout));
            assert_eq!(host.lifecycle_state(), RuntimeLifecycleState::Draining);
            assert_eq!(host.active_registrations(), 1);
            drop(last);
        });
        assert_eq!(timeout, 0);
        assert_eq!(host.active_registrations(), 0);
        assert_eq!(measure_allocs(|| host.stop(now).unwrap()), 0);
        assert_eq!(host.lifecycle_state(), RuntimeLifecycleState::Stopped);
        for admin in admins {
            let slot = admin.snapshot().unwrap();
            assert_eq!(slot.state, SlotStateKind::Blocked);
            assert_eq!(slot.rev, 1);
            assert_eq!(admin.block_and_disarm(), Err(NexusError::RuntimeStopped));
            assert_eq!(slot.credential_rev, None);
        }
        assert_eq!(measure_allocs(|| host.stop(now).unwrap()), 0);
    }
}

/// <summary>关停时解除全部在册订阅，保留此前合并的最后水位。调用方迟到释放不得重复扣减。</summary>
#[test]
fn shutdown_releases_full_subscriptions_and_retains_pending_watermark_without_allocating() {
    use keynexus_types::limits::MAX_LOCAL_SUBSCRIPTIONS;
    use std::time::Duration;

    let started = shutdown_host(1);
    let host = started.runtime;
    let admin = host
        .local_admin(started.registered_settings[0].slot_id)
        .unwrap();
    let mut held: [_; MAX_LOCAL_SUBSCRIPTIONS] = std::array::from_fn(|_| host.subscribe().unwrap());
    assert_eq!(
        host.resource_watermarks().unwrap().subscriptions_active,
        held.len()
    );
    assert!(matches!(
        host.subscribe(),
        Err(NexusError::CapacityExhausted)
    ));
    let key = SecretInput::from_bytes(b"synthetic-subscription").unwrap();
    admin.set_local(0, key).unwrap();
    admin.block_and_disarm().unwrap();
    let last = host.register_external_callback_handle().unwrap();
    let now = ShutdownDeadline::from_millis(0);
    let count = measure_allocs(|| {
        host.request_stop();
        assert_eq!(host.stop(now), Err(NexusError::ShutdownTimeout));
        assert!(matches!(host.subscribe(), Err(NexusError::RuntimeStopping)));
    });
    assert_eq!(count, 0);
    assert_eq!(host.resource_watermarks().unwrap().subscriptions_active, 0);
    assert_eq!(host.active_registrations(), 1);
    drop(last);
    let count = measure_allocs(|| {
        host.stop(now).unwrap();
        for sub in &mut held {
            assert_eq!(sub.wait_change(Duration::ZERO), Ok(Some(2)));
            assert_eq!(
                sub.wait_change(Duration::ZERO),
                Err(NexusError::RuntimeStopping)
            );
            assert_eq!(sub.last_seen_seq(), 2);
        }
        drop(held);
        host.stop(now).unwrap();
    });
    assert_eq!(count, 0);
    assert_eq!(host.resource_watermarks().unwrap().subscriptions_active, 0);
}

/// <summary>停控制仍通知本地订阅，停宿主则永久关闭。控制清理即使迟于超时也不能恢复通知。</summary>
#[cfg(feature = "control")]
#[test]
fn control_cleanup_cannot_revive_closed_subscriptions() {
    use keynexus_core::ManualClock;
    use keynexus_host::ControlStartConfig;
    use keynexus_types::{CertFingerprint, RuntimeLifecycleState};
    use std::time::Duration;

    let host = shutdown_host(1).runtime;
    let now = ShutdownDeadline::from_millis(0);
    let config = || ControlStartConfig {
        clock: ManualClock::new(1_000),
        server_ca_der: vec![0x30, 1],
        server_leaf_sha256: CertFingerprint::from_bytes([2; 32]),
        registry_label: None,
    };
    let mut sub = host.subscribe().unwrap();
    let old = host.start_control(config()).unwrap();
    host.stop_control(now).unwrap();
    assert_eq!(old.lifecycle_state(), RuntimeLifecycleState::Stopped);
    assert_eq!(host.lifecycle_state(), RuntimeLifecycleState::Serving);
    assert_eq!(sub.wait_change(Duration::ZERO), Ok(Some(1)));
    assert_eq!(sub.wait_change(Duration::ZERO), Ok(None));
    assert_eq!(host.resource_watermarks().unwrap().subscriptions_active, 1);

    let next = host.start_control(config()).unwrap();
    next.mark_listener_ready(next.control_runtime_id()).unwrap();
    let wire = next.accept_wire_connection().unwrap();
    let count = measure_allocs(|| {
        host.request_stop();
        assert_eq!(
            sub.wait_change(Duration::ZERO),
            Err(NexusError::RuntimeStopping)
        );
        assert_eq!(host.stop(now), Err(NexusError::ShutdownTimeout));
        drop(wire);
        host.stop(now).unwrap();
        assert_eq!(next.lifecycle_state(), RuntimeLifecycleState::Stopped);
        assert_eq!(host.lifecycle_state(), RuntimeLifecycleState::Stopped);
        assert_eq!(
            sub.wait_change(Duration::ZERO),
            Err(NexusError::RuntimeStopping)
        );
        assert_eq!(sub.last_seen_seq(), 1);
    });
    assert_eq!(count, 0);
    assert_eq!(host.resource_watermarks().unwrap().subscriptions_active, 0);
}

/// <summary>主动回收只释放逻辑连接。首次回收、重复、取样失败和失信拒绝都不申请堆空间。</summary>
#[cfg(feature = "control")]
#[test]
fn reaper_tracks_both_gates_without_allocating() {
    use keynexus_core::ManualClock;
    use keynexus_host::ControlStartConfig;
    use keynexus_types::{CertFingerprint, limits::CONTROL_PREBIND_TIMEOUT_MS};

    let host = shutdown_host(1).runtime;
    let clock = ManualClock::new(1_000);
    let ctrl = host
        .start_control(ControlStartConfig {
            clock: clock.clone(),
            server_ca_der: vec![0x30, 1],
            server_leaf_sha256: CertFingerprint::from_bytes([5; 32]),
            registry_label: None,
        })
        .unwrap();
    ctrl.mark_listener_ready(ctrl.control_runtime_id()).unwrap();
    ctrl.accept_connection().unwrap();
    clock.advance(CONTROL_PREBIND_TIMEOUT_MS);
    let count = measure_allocs(|| {
        assert_eq!(ctrl.reap_expired_connections(), Ok((1, 0)));
        assert_eq!(ctrl.reap_expired_connections(), Ok((0, 0)));
        clock.set_faulted(true);
        assert_eq!(ctrl.reap_expired_connections(), Err(NexusError::ClockFault));
        clock.set_faulted(false);
        assert_eq!(ctrl.reap_expired_connections(), Err(NexusError::ClockFault));
    });
    assert_eq!(count, 0);
    assert_eq!(
        (host.active_registrations(), ctrl.active_registrations()),
        (0, 0)
    );
    host.stop(ShutdownDeadline::from_millis(0)).unwrap();
}

/// <summary>旧控制期失信时等待物理连接归还，保留本地基线。新期与宿主一起停止也无需临时清单。</summary>
#[cfg(feature = "control")]
#[test]
fn control_shutdown_retries_and_reopens_without_allocating() {
    use keynexus_core::ManualClock;
    use keynexus_host::ControlStartConfig;
    use keynexus_types::{CertFingerprint, RuntimeLifecycleState, limits::MAX_SLOTS_PER_HOST};
    let now = ShutdownDeadline::from_millis(0);
    let started = shutdown_host(MAX_SLOTS_PER_HOST);
    let host = started.runtime;
    let config = || ControlStartConfig {
        clock: ManualClock::new(1_000),
        server_ca_der: vec![0x30, 1],
        server_leaf_sha256: CertFingerprint::from_bytes([2; 32]),
        registry_label: None,
    };
    let old = host.start_control(config()).unwrap();
    old.mark_listener_ready(old.control_runtime_id()).unwrap();
    let admin = host
        .local_admin(started.registered_settings[0].slot_id)
        .unwrap();
    admin
        .set_local(0, SecretInput::from_bytes(b"synthetic-shutdown").unwrap())
        .unwrap();
    let rev = admin.snapshot().unwrap().credential_rev;
    assert!(rev.is_some());
    let wire = old.accept_wire_connection().unwrap();
    let fault = measure_allocs(|| {
        old.latch_clock_fault();
        assert_eq!(host.stop_control(now), Err(NexusError::ShutdownTimeout));
    });
    assert_eq!(fault, 0);
    assert_eq!(old.lifecycle_state(), RuntimeLifecycleState::Draining);
    assert_eq!(old.active_registrations(), 1);
    assert_eq!(host.start_control(config()).err(), Some(NexusError::Busy));
    assert_eq!(measure_allocs(|| drop(wire)), 0);
    assert_eq!(measure_allocs(|| host.stop_control(now).unwrap()), 0);
    assert_eq!(old.lifecycle_state(), RuntimeLifecycleState::Stopped);
    assert_eq!(
        old.resource_watermarks()
            .unwrap()
            .prebind_connections
            .in_use,
        0
    );
    assert_eq!(host.lifecycle_state(), RuntimeLifecycleState::Serving);

    let next = host.start_control(config()).unwrap();
    next.mark_listener_ready(next.control_runtime_id()).unwrap();
    assert_ne!(old.control_runtime_id(), next.control_runtime_id());
    assert_eq!(measure_allocs(|| old.stop(now).unwrap()), 0);
    assert_eq!(next.lifecycle_state(), RuntimeLifecycleState::Serving);
    assert_eq!(admin.snapshot().unwrap().credential_rev, rev);
    assert_eq!(measure_allocs(|| host.stop(now).unwrap()), 0);
    assert_eq!(admin.snapshot().unwrap().credential_rev, None);
    assert_eq!(host.lifecycle_state(), RuntimeLifecycleState::Stopped);
    assert_eq!(next.lifecycle_state(), RuntimeLifecycleState::Stopped);
    assert_eq!(host.active_registrations(), 0);
}

/// <summary>在所有宿主句柄离开作用域之后，首次快照的文字和版本仍可在另一线程读取。</summary>
#[cfg(feature = "control")]
#[test]
fn bound_get_slot_rechecks_policy_without_allocating_snapshot_text() {
    let label = "测".repeat(21) + "a";
    let (original, rev) = measure_bound_snapshot(&label);
    std::thread::spawn(move || {
        assert_eq!(original.rev, rev);
        assert_eq!(original.application_id.as_str(), "snapshot");
        assert_eq!(original.display_name.unwrap().as_str(), "宿主");
        assert_eq!(original.application_version.unwrap().as_str(), "1+local");
        assert_eq!(original.keynexus_sdk_version.unwrap().as_str(), "2+sdk");
        assert_eq!(original.slot_label.unwrap().as_str(), label);
        assert_eq!(original.provider_id.as_str(), "provider");
        assert_eq!(original.endpoint_id.as_str(), "endpoint");
    })
    .join()
    .unwrap();
}

/// <summary>计数覆盖首次及后续宿主直接查询。关闭查询不改变旧快照，恢复后须按当次权限与版本重读。</summary>
#[cfg(feature = "control")]
fn measure_bound_snapshot(label: &str) -> (keynexus_types::ExternalSlotSnapshot, u64) {
    use keynexus_core::ManualClock;
    use keynexus_host::ControlStartConfig;
    use keynexus_types::{
        CertFingerprint, GrantCapabilities, OfferId, PairingOffer, SlotLabel, TargetAddress,
        VerifiedPeerIdentity,
    };

    // 填齐全部可选文字字段，包含 64 字节的多字节槽名。构造、批准和绑定在窗口外。
    let mut builder = NexusBuilder::new(ApplicationId::new("snapshot").unwrap())
        .display_name(DisplayLabel::new("宿主").unwrap())
        .application_version(VersionLabel::new("1+local").unwrap())
        .keynexus_sdk_version(VersionLabel::new("2+sdk").unwrap());
    let profile = builder
        .register_profile(
            ProfileId::new("main").unwrap(),
            DisplayLabel::new("Main").unwrap(),
        )
        .unwrap();
    let policy = SlotAccessPolicy {
        pair: true,
        inspect: true,
        ..SlotAccessPolicy::private()
    };
    let slot = builder
        .register_local_setting(
            &profile,
            LocalSettingSpec {
                label: DisplayLabel::new("Private").unwrap(),
                slot_label: Some(SlotLabel::new(label).unwrap()),
                binding: ProviderBinding {
                    binding_id: BindingId::from_bytes([1; 16]),
                    provider_id: ProviderId::new("provider").unwrap(),
                    endpoint_id: EndpointId::new("endpoint").unwrap(),
                    destination: CanonicalDestination::parse_https(
                        "https://snapshot.example.test/v1",
                    )
                    .unwrap(),
                    auth_mode: AuthMode::ApiKey,
                    allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                },
                access_policy: policy,
                initial_models: Vec::new(),
            },
        )
        .unwrap()
        .slot_id;
    let host = builder.start_local().unwrap().runtime;
    let admin = host.local_admin(slot).unwrap();
    let control = host
        .start_control(ControlStartConfig {
            clock: ManualClock::new(1_000),
            server_ca_der: vec![0x30, 1],
            server_leaf_sha256: CertFingerprint::from_bytes([2; 32]),
            registry_label: None,
        })
        .unwrap();
    let id = control.control_runtime_id();
    control.mark_listener_ready(id).unwrap();
    let peer = VerifiedPeerIdentity {
        instance_id: id.instance_id,
        epoch: id.epoch,
        client_leaf_sha256: CertFingerprint::from_bytes([3; 32]),
    };
    let pending = control
        .import_pairing_offer(
            &profile,
            slot,
            PairingOffer {
                offer_id: OfferId::from_bytes([4; 16]),
                instance_id: id.instance_id,
                epoch: id.epoch,
                client_ca_der: vec![0x30, 2],
                client_leaf_sha256: peer.client_leaf_sha256,
            },
            GrantCapabilities {
                inspect: true,
                ..GrantCapabilities::empty()
            },
            60_000,
            None,
        )
        .unwrap();
    let (rev, material) = control.approve_grant(&pending).unwrap();
    let grant = material.approval.grant_id;
    let target = TargetAddress {
        instance_id: id.instance_id,
        epoch: id.epoch,
        profile_id: profile,
        slot_id: slot,
    };
    let conn = control.accept_connection().unwrap();
    control
        .bind_target(conn, Some(peer), target.clone(), grant)
        .unwrap();

    let read = || control.get_slot(conn, &target, grant);
    let mut retained = None;
    let first = measure_allocs(|| {
        retained = Some(read().unwrap());
    });
    assert_eq!(first, 0);
    let original = retained.unwrap();
    assert_eq!(original.rev, rev);
    let paused = admin
        .set_access_policy(rev, SlotAccessPolicy::private())
        .unwrap();
    let denied = measure_allocs(|| {
        assert_eq!(read(), Err(NexusError::Forbidden));
    });
    assert_eq!(denied, 0);
    let resumed = admin.set_access_policy(paused, policy).unwrap();
    let repeated = measure_allocs(|| {
        for _ in 0..64 {
            let current = std::hint::black_box(read().unwrap());
            assert_eq!((current.rev, current.policy_rev), (resumed, resumed));
            assert_eq!(current.slot_label, original.slot_label);
        }
    });
    assert_eq!(repeated, 0);
    // 已绑定连接与实际授权同时存在，清理时只归还当前代际的资源。
    assert_eq!(
        measure_allocs(|| host.stop(ShutdownDeadline::from_millis(0)).unwrap()),
        0
    );
    assert_eq!(host.active_registrations(), 0);
    assert_eq!(control.resource_watermarks().unwrap().grants.in_use, 0);

    (original, rev)
}

/// <summary>与路由用例串行复用调用线程计数器，分别核对首次提交、并存票据与满额轮换。</summary>
fn check_probe_commits(
    runtime: &keynexus_host::LocalNexusRuntime,
    setting: &keynexus_host::RegisteredLocalSetting,
) {
    use keynexus_types::limits::MAX_PROBE_EVIDENCES_PER_SETTING;
    use keynexus_types::{ProbeKind, ProbeResultCode};

    let profile = &setting.profile_id;
    let id = setting.setting_id;
    let begin = || {
        runtime
            .begin_probe(
                profile,
                id,
                ProbeKind::TestInference,
                Some(OperationKind::OpenAiResponses),
                Some(setting.model_entry_ids[0]),
                true,
            )
            .unwrap()
    };
    // 计数覆盖整个提交入口。申请票据、读取历史和构造模型均在计数区外。
    let mut last = None;
    for pair in 0..=MAX_PROBE_EVIDENCES_PER_SETTING / 2 {
        let first = begin();
        let second = begin();
        for (index, ticket) in [second, first].into_iter().enumerate() {
            let elapsed = (2 * pair + index) as u64;
            let count = measure_allocs(|| {
                last = Some(
                    runtime
                        .commit_probe_evidence(ticket, ProbeResultCode::Verified, elapsed)
                        .unwrap(),
                );
            });
            assert_eq!(count, 0, "提交第 {} 份探测证据时发生分配", elapsed + 1);
        }
    }
    let history = runtime.probe_evidences(profile, id).unwrap();
    assert_eq!(history.len(), MAX_PROBE_EVIDENCES_PER_SETTING);
    assert_eq!(history.last(), last.as_ref());
    for (index, item) in history.iter().enumerate() {
        assert_eq!(item.duration_ms, (index + 2) as u64);
        assert_eq!(
            item.provider_model_id.as_ref().unwrap().as_str(),
            "model-00"
        );
    }
}

/// <summary>分别量测回合准入、封闭与拒绝，开轮和准备时的预留不计入热路径。</summary>
fn check_turn_cancellation(
    runtime: &keynexus_host::LocalNexusRuntime,
    setting: &keynexus_host::RegisteredLocalSetting,
) {
    use keynexus_types::{ConversationLeaf, ConversationTargetMode, TurnState};

    let leaf = ConversationLeaf {
        setting_id: setting.setting_id,
        model_entry_id: setting.model_entry_ids[0],
        operation: OperationKind::OpenAiResponses,
    };
    let id = runtime
        .create_conversation(&setting.profile_id, ConversationTargetMode::FixedLeaf(leaf))
        .unwrap();
    let turn_id = runtime.open_conversation_turn(id).unwrap().turn_id;
    let first = runtime.prepare_turn_step(id, turn_id).unwrap();
    let pending = runtime.prepare_turn_step(id, turn_id).unwrap();
    let verify = |attempt: &keynexus_host::PreparedAttempt| {
        VerifiedConnection::verify_with_egress_policy(
            attempt,
            &crate::egress::synthetic_direct(attempt.destination(), "route-perf.example.com"),
            &EgressNetworkPolicy::public_direct(),
        )
        .unwrap()
    };
    let first_conn = verify(&first);
    let pending_conn = verify(&pending);
    let mut buf = AuthBuffer::<MAX_API_KEY_LEN>::new();
    let admitted = measure_allocs(|| {
        runtime
            .admit_prepared_auth_record_into(&first, &first_conn, &mut buf)
            .unwrap();
        assert!(!first.is_cancelled());
    });
    assert_eq!(admitted, 0, "回合准入时发生分配");
    assert!(!buf.is_empty());
    let cancelled = measure_allocs(|| {
        assert_eq!(
            runtime.cancel_conversation_turn(id, turn_id),
            Ok(TurnState::Draining { turn_id })
        );
        assert!(first.is_cancelled());
        assert!(pending.is_cancelled());
        buf.clear();
    });
    assert_eq!(cancelled, 0, "回合封闭、读取消信号或清理时发生分配");
    let rejected = measure_allocs(|| {
        assert_eq!(
            runtime.admit_prepared_auth_record_into(&pending, &pending_conn, &mut buf),
            Err(NexusError::Forbidden)
        );
    });
    assert_eq!(rejected, 0, "拒绝同轮待发请求时发生分配");
    assert!(buf.is_empty());
    first.finish();
    pending.finish();
    runtime.close_conversation(id).unwrap();
}

/// <summary>连续重建十轮独立场景，每轮均验证成功、拒绝、清理与停止。</summary>
#[test]
fn route_attempt_hot_path_admission_performs_zero_heap_allocations_on_64_member_group() {
    for _ in 0..10 {
        check_route_admission();
    }
}

/// <summary>只在已准备好的操作上计数，构建、准备和停止均在窗口之外。</summary>
fn check_route_admission() {
    let mut builder = NexusBuilder::new(ApplicationId::new("route-zero-alloc").unwrap());
    let p1 = ProfileId::new("default").unwrap();
    builder
        .register_profile(p1.clone(), DisplayLabel::new("Default").unwrap())
        .unwrap();

    let binding = ProviderBinding {
        binding_id: BindingId::from_bytes([0x77; 16]),
        provider_id: ProviderId::new("openai").unwrap(),
        endpoint_id: EndpointId::new("primary").unwrap(),
        destination: CanonicalDestination::parse_https("https://route-perf.example.com/v1")
            .unwrap(),
        auth_mode: AuthMode::ApiKey,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
    };

    let models: Vec<ModelSpec> = (0..64usize)
        .map(|i| ModelSpec {
            provider_model_id: ProviderModelId::new(format!("model-{i:02}")).unwrap(),
            label: DisplayLabel::new(format!("Model {i:02}")).unwrap(),
            operations: AllowedOperations::single(OperationKind::OpenAiResponses),
            enabled: true,
        })
        .collect();

    let reg = builder
        .register_local_setting(
            &p1,
            LocalSettingSpec {
                label: DisplayLabel::new("64 Models").unwrap(),
                slot_label: None,
                binding: binding.clone(),
                access_policy: SlotAccessPolicy::private(),
                initial_models: models,
            },
        )
        .unwrap();

    let runtime = builder.start_local().unwrap().runtime;
    let admin = runtime.local_admin(reg.slot_id).unwrap();
    admin
        .set_local(
            0,
            SecretInput::from_bytes(b"kf_synth_zero_alloc_route_key").unwrap(),
        )
        .unwrap();

    check_probe_commits(&runtime, &reg);
    check_turn_cancellation(&runtime, &reg);

    let route_id = RouteId::from_bytes([0x88; 16]);
    let adapter_id = RouteAdapterId::from_bytes([0x89; 16]);
    let group_id = RouteGroupId::from_bytes([0x8a; 16]);
    let leaves: Vec<RouteLeafTarget> = reg
        .model_entry_ids
        .iter()
        .map(|&mid| RouteLeafTarget {
            setting_id: reg.setting_id,
            model_entry_id: mid,
            binding_id: binding.binding_id,
            operation: OperationKind::OpenAiResponses,
            is_gateway_entry: false,
            opaque_downstream_accepted: false,
        })
        .collect();

    let draft = RouteDraft {
        route_id,
        profile_id: p1.clone(),
        adapter_id,
        source_version: VersionLabel::new("1.0.0").unwrap(),
        mode: RouteMode::Group,
        verification_level: IntegrationLevel::RouteEgress,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        aliases: vec![RouteAliasDef {
            wire_model_id: ProviderModelId::new("big-group").unwrap(),
            target: RouteAliasTarget::Group(group_id),
            is_explicit_default: false,
            enabled: true,
        }],
        groups: vec![RouteGroupDef {
            group_id,
            public_alias: Some(ProviderModelId::new("big-group").unwrap()),
            enabled: true,
            policy_kind: RoutePolicyKind::Order,
            members: leaves
                .iter()
                .copied()
                .map(RouteGroupMemberRef::Leaf)
                .collect(),
        }],
        uninterpreted_semantics: Vec::new(),
        pure_preference_only: false,
        estimated_projection_bytes: 8_192,
    };

    // 预留回执队列后，首次安装、满队列轮换和拒绝重放都不应触发分配。
    let mut draft = draft;
    for rev in 0..=MAX_ROUTE_RECEIPTS_PER_ROUTE as u64 {
        draft.pure_preference_only = rev > 0;
        let now = 1_000 + rev;
        let ticket = runtime
            .approve_route_draft(draft.clone(), rev, rev, now, 10_000)
            .unwrap();
        let prep = compile_route_projection(&draft).unwrap();
        let replay = (ticket.clone(), prep.clone());
        let installed = measure_allocs(|| {
            let receipt = runtime.publish_route_projection(ticket, prep, now).unwrap();
            assert_eq!(receipt.installed_route_rev, rev + 1);
        });
        assert_eq!(installed, 0, "安装第 {} 版投影时产生分配", rev + 1);
        let denied = measure_allocs(|| {
            assert_eq!(
                runtime.publish_route_projection(replay.0, replay.1, now),
                Err(NexusError::Conflict)
            );
        });
        assert_eq!(denied, 0, "拒绝重复票据时产生分配");
    }
    assert_eq!(
        runtime.route_install_receipt(&p1, route_id, 1).unwrap(),
        None
    );
    assert!(
        runtime
            .route_install_receipt(&p1, route_id, 2)
            .unwrap()
            .is_some()
    );

    let alias = ProviderModelId::new("big-group").unwrap();
    let chosen = leaves[42];

    // Warm up and prepare attempts outside measurement window.
    let attempt_ok = runtime
        .prepare_route_attempt(&p1, route_id, Some(&alias), chosen)
        .unwrap();
    let conn_ok = VerifiedConnection::verify_route_with_egress_policy(
        &attempt_ok,
        &crate::egress::synthetic_direct(&binding.destination, "route-perf.example.com"),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();
    let attempt_fail = runtime
        .prepare_route_attempt(&p1, route_id, Some(&alias), chosen)
        .unwrap();
    let conn_fail = VerifiedConnection::verify_route_with_egress_policy(
        &attempt_fail,
        &crate::egress::synthetic_direct(&binding.destination, "route-perf.example.com"),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();
    attempt_fail.cancel();

    let mut buf = AuthBuffer::<MAX_API_KEY_LEN>::new();

    // Success path: strictly 0 heap allocations.
    let ok_allocs = measure_allocs(|| {
        let rec = runtime
            .admit_route_attempt_record_into(&attempt_ok, &conn_ok, &mut buf)
            .unwrap();
        assert_eq!(rec.credential_rev, 1);
    });
    assert_eq!(ok_allocs, 0, "route hot-path success allocated {ok_allocs}");
    assert_eq!(buf.as_bytes(), b"kf_synth_zero_alloc_route_key");
    buf.clear();

    // Failure path (cancelled attempt): strictly 0 heap allocations.
    let fail_allocs = measure_allocs(|| {
        assert_eq!(
            runtime.admit_route_attempt_record_into(&attempt_fail, &conn_fail, &mut buf),
            Err(NexusError::Forbidden)
        );
    });
    assert_eq!(
        fail_allocs, 0,
        "route hot-path failure allocated {fail_allocs}"
    );
    assert!(buf.is_empty());

    attempt_ok.finish();
    attempt_fail.finish();
    check_host_audit_batches(&runtime, &admin);
    runtime.stop(ShutdownDeadline::from_millis(1_000)).unwrap();
}

/// <summary>预留缓冲后单独计量有待取事件、输出无余量和环已空三条宿主审计排出路径。</summary>
fn check_host_audit_batches(
    runtime: &keynexus_host::LocalNexusRuntime,
    admin: &keynexus_host::LocalSlotAdmin,
) {
    runtime.drain_host_audit_events().unwrap();
    let mut batch = Vec::with_capacity(4);
    let capacity = batch.capacity();
    for _ in 0..=capacity {
        admin.block_and_disarm().unwrap();
    }
    let allocations = measure_allocs(|| {
        assert_eq!(
            runtime.drain_host_audit_events_into(&mut batch),
            Ok(capacity)
        );
        assert_eq!(runtime.drain_host_audit_events_into(&mut batch), Ok(0));
        batch.clear();
        assert_eq!(runtime.drain_host_audit_events_into(&mut batch), Ok(1));
        assert_eq!(runtime.drain_host_audit_events_into(&mut batch), Ok(0));
    });
    assert_eq!(allocations, 0, "复用宿主审计批次时发生分配");
}
