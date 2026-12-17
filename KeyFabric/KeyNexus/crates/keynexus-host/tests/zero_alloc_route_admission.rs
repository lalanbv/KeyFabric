use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use keynexus_core::{AuthBuffer, SecretInput};
use keynexus_host::{
    LocalSettingSpec, ModelSpec, NexusBuilder, VerifiedConnection, compile_route_projection,
};
use keynexus_types::limits::{MAX_API_KEY_LEN, MAX_ROUTE_RECEIPTS_PER_ROUTE};
use keynexus_types::{
    AllowedOperations, ApplicationId, AuthMode, BindingId, CanonicalDestination, DisplayLabel,
    EndpointId, IntegrationLevel, NexusError, OperationKind, ProfileId, ProviderBinding,
    ProviderId, ProviderModelId, RouteAdapterId, RouteAliasDef, RouteAliasTarget, RouteDraft,
    RouteGroupDef, RouteGroupId, RouteGroupMemberRef, RouteId, RouteLeafTarget, RouteMode,
    RoutePolicyKind, ShutdownDeadline, SlotAccessPolicy, VersionLabel,
};

struct CountingAllocator;

static COUNTING_ENABLED: AtomicBool = AtomicBool::new(false);
static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);

#[global_allocator]
static GLOBAL: CountingAllocator = CountingAllocator;

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if COUNTING_ENABLED.load(Ordering::Relaxed) {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if COUNTING_ENABLED.load(Ordering::Relaxed) {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if COUNTING_ENABLED.load(Ordering::Relaxed) {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

fn measure_allocs<F: FnOnce()>(f: F) -> usize {
    ALLOC_COUNT.store(0, Ordering::SeqCst);
    COUNTING_ENABLED.store(true, Ordering::SeqCst);
    f();
    COUNTING_ENABLED.store(false, Ordering::SeqCst);
    ALLOC_COUNT.load(Ordering::SeqCst)
}

/// <summary>与路由用例串行复用进程分配计数器，分别核对首次提交、并存票据与满额轮换。</summary>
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
        VerifiedConnection::verify(
            attempt,
            attempt.destination().clone(),
            "route-perf.example.com",
            true,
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

#[test]
fn route_attempt_hot_path_admission_performs_zero_heap_allocations_on_64_member_group() {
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
    let conn_ok = VerifiedConnection::verify_route_attempt(
        &attempt_ok,
        binding.destination.clone(),
        "route-perf.example.com",
        true,
    )
    .unwrap();
    let attempt_fail = runtime
        .prepare_route_attempt(&p1, route_id, Some(&alias), chosen)
        .unwrap();
    let conn_fail = VerifiedConnection::verify_route_attempt(
        &attempt_fail,
        binding.destination,
        "route-perf.example.com",
        true,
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
