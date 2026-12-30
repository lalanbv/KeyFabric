#![forbid(unsafe_code)]

#[path = "support/egress.rs"]
mod egress;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};

use keynexus_core::{AuthBuffer, SecretInput};
use keynexus_host::HostAuditSink;
use keynexus_host::{
    LocalNexusRuntime, LocalSettingSpec, ModelSpec, NexusBuilder, VerifiedConnection,
    compile_route_projection,
};
use keynexus_types::EgressNetworkPolicy;
use keynexus_types::limits::{
    MAX_API_KEY_LEN, MAX_ROUTE_GROUP_DIRECT_MEMBERS, MAX_ROUTE_PROJECTION_BYTES,
};
use keynexus_types::{
    AllowedOperations, ApplicationId, AuthMode, BindingId, CanonicalDestination, DisplayLabel,
    EndpointId, IntegrationLevel, NexusError, OperationKind, ProfileId, ProviderBinding,
    ProviderId, ProviderModelId, RouteAdapterId, RouteAliasDef, RouteAliasTarget, RouteDraft,
    RouteEntryState, RouteGroupDef, RouteGroupId, RouteGroupMemberRef, RouteId, RouteLeafTarget,
    RouteMode, RoutePolicyKind, ShutdownDeadline, SlotAccessPolicy, UninterpretedSemantic,
    VersionLabel,
};
use keynexus_types::{HostAuditAction, HostAuditEvent};

fn test_binding(seed: u8, url: &str) -> ProviderBinding {
    ProviderBinding {
        binding_id: BindingId::from_bytes([seed; 16]),
        provider_id: ProviderId::new("openai").unwrap(),
        endpoint_id: EndpointId::new("primary").unwrap(),
        destination: CanonicalDestination::parse_https(url).unwrap(),
        auth_mode: AuthMode::ApiKey,
        allowed_operations: AllowedOperations::from_slice(&[
            OperationKind::OpenAiResponses,
            OperationKind::OpenAiChatCompletions,
        ]),
    }
}

fn direct_leaf(
    setting_id: keynexus_types::SettingId,
    model_entry_id: keynexus_types::ModelEntryId,
    binding_id: BindingId,
) -> RouteLeafTarget {
    RouteLeafTarget {
        setting_id,
        model_entry_id,
        binding_id,
        operation: OperationKind::OpenAiResponses,
        is_gateway_entry: false,
        opaque_downstream_accepted: false,
    }
}

/// <summary>构建同一配置下指向相同叶子的不同组，便于独立核对组身份和名额。</summary>
fn grouped_route(count: u8) -> (LocalNexusRuntime, RouteDraft) {
    let mut builder = NexusBuilder::new(ApplicationId::new("route-limits").unwrap());
    let profile_id = ProfileId::new("local").unwrap();
    builder
        .register_profile(profile_id.clone(), DisplayLabel::new("Local").unwrap())
        .unwrap();
    let binding = test_binding(1, "https://route.example.com/v1");
    let binding_id = binding.binding_id;
    let ops = AllowedOperations::single(OperationKind::OpenAiResponses);
    let reg = builder
        .register_local_setting(
            &profile_id,
            LocalSettingSpec {
                label: DisplayLabel::new("Local").unwrap(),
                slot_label: None,
                binding,
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("fast").unwrap(),
                    label: DisplayLabel::new("Fast").unwrap(),
                    operations: ops,
                    enabled: true,
                }],
            },
        )
        .unwrap();
    let leaf = direct_leaf(reg.setting_id, reg.model_entry_ids[0], binding_id);
    let groups = (0..count)
        .map(|i| RouteGroupDef {
            group_id: RouteGroupId::from_bytes([i; 16]),
            public_alias: None,
            enabled: true,
            policy_kind: RoutePolicyKind::Order,
            members: vec![RouteGroupMemberRef::Leaf(leaf)],
        })
        .collect();
    let draft = RouteDraft {
        route_id: RouteId::from_bytes([1; 16]),
        profile_id,
        adapter_id: RouteAdapterId::from_bytes([2; 16]),
        source_version: VersionLabel::new("1.0").unwrap(),
        mode: RouteMode::Group,
        verification_level: IntegrationLevel::RouteEgress,
        allowed_operations: ops,
        aliases: vec![RouteAliasDef {
            wire_model_id: ProviderModelId::new("fast").unwrap(),
            target: RouteAliasTarget::Group(RouteGroupId::from_bytes([0; 16])),
            is_explicit_default: false,
            enabled: true,
        }],
        groups,
        uninterpreted_semantics: Vec::new(),
        pure_preference_only: false,
        estimated_projection_bytes: 0,
    };
    (builder.start_local().unwrap().runtime, draft)
}

/// <summary>在安装回调中尝试停机，弱引用避免宿主与后端互相持有。</summary>
struct RouteAuditSink {
    runtime: Weak<LocalNexusRuntime>,
    called: AtomicBool,
}

impl HostAuditSink for RouteAuditSink {
    /// <summary>只测试普通审计回调，不声称具备持久性。</summary>
    fn is_durable(&self) -> bool {
        false
    }

    /// <summary>回调不能等待自身持有的登记排空。</summary>
    fn record(&self, event: &HostAuditEvent) -> Result<(), NexusError> {
        if event.action == HostAuditAction::RouteProjectionPublish {
            let runtime = self.runtime.upgrade().unwrap();
            assert_eq!(
                runtime.stop(ShutdownDeadline::from_millis(0)),
                Err(NexusError::CallbackReentrancy)
            );
            self.called.store(true, Ordering::Release);
        }
        Ok(())
    }
}

/// <summary>审计回调不能将正在提交的宿主切换至排空状态。</summary>
#[test]
fn route_audit_cannot_drain_its_own_host() {
    let (runtime, draft) = grouped_route(1);
    let runtime = Arc::new(runtime);
    let sink = Arc::new(RouteAuditSink {
        runtime: Arc::downgrade(&runtime),
        called: AtomicBool::new(false),
    });
    runtime.set_host_audit_sink(Some(sink.clone())).unwrap();
    let ticket = runtime
        .approve_route_draft(draft.clone(), 0, 0, 100, 20)
        .unwrap();
    runtime
        .publish_route_projection(ticket, compile_route_projection(&draft).unwrap(), 101)
        .unwrap();
    assert!(sink.called.load(Ordering::Acquire));
    runtime.set_host_audit_sink(None).unwrap();
    runtime.approve_route_draft(draft, 1, 1, 102, 20).unwrap();
    runtime.stop(ShutdownDeadline::from_millis(1_000)).unwrap();
}

struct BlockingProjectionAudit {
    entered: std::sync::mpsc::Sender<()>,
    resume: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

impl HostAuditSink for BlockingProjectionAudit {
    fn is_durable(&self) -> bool {
        false
    }

    fn record(&self, event: &HostAuditEvent) -> Result<(), NexusError> {
        if event.action == HostAuditAction::SettingProjectionPublish {
            self.entered.send(()).unwrap();
            self.resume.lock().unwrap().recv().unwrap();
        }
        Ok(())
    }
}

#[test]
fn setting_projection_audit_finishes_before_host_drain() {
    let (runtime, draft) = grouped_route(1);
    let RouteGroupMemberRef::Leaf(leaf) = draft.groups[0].members[0] else {
        panic!("expected a direct leaf");
    };
    let ticket = runtime
        .begin_setting_projection_update(&draft.profile_id, leaf.setting_id)
        .unwrap();
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel();
    runtime
        .set_host_audit_sink(Some(Arc::new(BlockingProjectionAudit {
            entered: entered_tx,
            resume: std::sync::Mutex::new(resume_rx),
        })))
        .unwrap();

    std::thread::scope(|scope| {
        let runtime = &runtime;
        let publish = scope.spawn(move || runtime.publish_setting_projection(ticket));
        let entered = entered_rx.recv_timeout(std::time::Duration::from_secs(5));
        let registrations = runtime.active_registrations();
        let stop = runtime.stop(ShutdownDeadline::from_millis(0));
        let _ = resume_tx.send(());
        assert_eq!(entered, Ok(()));
        assert_eq!(registrations, 1);
        assert_eq!(stop, Err(NexusError::ShutdownTimeout));
        publish.join().unwrap().unwrap();
    });
    runtime.stop(ShutdownDeadline::from_millis(1_000)).unwrap();
}

/// <summary>安装必须核对原始期限、偏好标志与字节预算，拒绝时保留原票据。</summary>
#[test]
fn route_install_checks_approved_ticket_and_projection_budget_before_consumption() {
    let (runtime, draft) = grouped_route(1);
    let prepared = compile_route_projection(&draft).unwrap();
    let ticket = runtime
        .approve_route_draft(draft.clone(), 0, 0, 100, 20)
        .unwrap();
    let mut extended = ticket.clone();
    assert_eq!(
        runtime.publish_route_projection(ticket.clone(), prepared.clone(), 99),
        Err(NexusError::Forbidden)
    );
    extended.deadline_ms = u64::MAX;
    assert_eq!(
        runtime.publish_route_projection(extended, prepared.clone(), 120),
        Err(NexusError::Conflict)
    );
    let mut changed = ticket.clone();
    changed.pure_preference_only = true;
    assert_eq!(
        runtime.publish_route_projection(changed, prepared.clone(), 110),
        Err(NexusError::Conflict)
    );
    let mut oversized = prepared.clone();
    oversized.estimated_bytes = usize::MAX;
    assert_eq!(
        runtime.publish_route_projection(ticket.clone(), oversized, 110),
        Err(NexusError::LimitExceeded)
    );
    let mut understated = prepared.clone();
    understated.estimated_bytes = 0;
    assert_eq!(
        runtime.publish_route_projection(ticket.clone(), understated, 110),
        Err(NexusError::Conflict)
    );
    assert_eq!(
        runtime
            .route_install_receipt(&draft.profile_id, draft.route_id, 1)
            .unwrap(),
        None
    );
    runtime
        .publish_route_projection(ticket, prepared, 119)
        .unwrap();
    assert_eq!(
        runtime.cancel_route_intent(&draft.profile_id, draft.route_id, 1),
        Err(NexusError::Conflict)
    );
    assert_eq!(
        runtime
            .route_projection_snapshot(&draft.profile_id, draft.route_id)
            .unwrap()
            .route_intent_gen,
        1
    );
    runtime.stop(ShutdownDeadline::from_millis(1_000)).unwrap();
}

/// <summary>同一批叶子可以属于不同的组，改指另一组必须按结构变更重新审批。</summary>
#[test]
fn route_alias_retarget_with_identical_leaves_is_structural() {
    let (runtime, mut draft) = grouped_route(2);
    let ticket = runtime
        .approve_route_draft(draft.clone(), 0, 0, 100, 50)
        .unwrap();
    runtime
        .publish_route_projection(ticket, compile_route_projection(&draft).unwrap(), 101)
        .unwrap();
    draft.aliases[0].target = RouteAliasTarget::Group(draft.groups[1].group_id);
    draft.pure_preference_only = true;
    assert_eq!(
        runtime.approve_route_draft(draft.clone(), 1, 1, 102, 50),
        Err(NexusError::Conflict)
    );
    draft.pure_preference_only = false;
    let next = runtime
        .approve_route_draft(draft.clone(), 1, 1, 103, 50)
        .unwrap();
    let snapshot = runtime
        .route_projection_snapshot(&draft.profile_id, draft.route_id)
        .unwrap();
    assert_eq!(snapshot.state, RouteEntryState::PendingApply);
    assert_eq!(snapshot.pending_target_rev, Some(next.target_route_rev));
    runtime.stop(ShutdownDeadline::from_millis(1_000)).unwrap();
}

/// <summary>路由条目满额后允许更新已有标识。拒绝新条目时保留其他票据和代际。</summary>
#[test]
fn route_limit_counts_each_id_once_and_preserves_pending_tickets() {
    let (runtime, mut draft) = grouped_route(1);
    for id in 1..=64 {
        draft.route_id = RouteId::from_bytes([id; 16]);
        runtime
            .approve_route_draft(draft.clone(), 0, 0, 100, 50)
            .unwrap();
    }
    draft.route_id = RouteId::from_bytes([65; 16]);
    assert_eq!(
        runtime.approve_route_draft(draft.clone(), 0, 0, 101, 50),
        Err(NexusError::CapacityExhausted)
    );
    assert_eq!(
        runtime.route_projection_snapshot(&draft.profile_id, draft.route_id),
        Err(NexusError::NotFound)
    );
    draft.route_id = RouteId::from_bytes([1; 16]);
    let replacement = runtime
        .approve_route_draft(draft.clone(), 0, 1, 102, 50)
        .unwrap();
    let receipt = runtime
        .publish_route_projection(replacement, compile_route_projection(&draft).unwrap(), 103)
        .unwrap();
    assert_eq!(receipt.installed_route_rev, 2);
    let untouched = runtime
        .route_projection_snapshot(&draft.profile_id, RouteId::from_bytes([64; 16]))
        .unwrap();
    assert_eq!(untouched.pending_target_rev, Some(1));
    runtime.stop(ShutdownDeadline::from_millis(1_000)).unwrap();
}

/// <summary>多个别名引用同一组时只增加别名的预算，叶子和组索引不能按别名重复计费。</summary>
#[test]
fn shared_group_aliases_preserve_the_projection_byte_boundary() {
    let (runtime, mut draft) = grouped_route(1);
    let initial = compile_route_projection(&draft).unwrap();
    let alias = RouteAliasDef {
        wire_model_id: ProviderModelId::new("slow").unwrap(),
        ..draft.aliases[0].clone()
    };
    draft.aliases.push(alias);
    let shared = compile_route_projection(&draft).unwrap();
    assert_eq!(
        shared.estimated_bytes - initial.estimated_bytes,
        64 + "slow".len()
    );
    draft.estimated_projection_bytes = MAX_ROUTE_PROJECTION_BYTES;
    let exact = compile_route_projection(&draft).unwrap();
    assert_eq!(exact.estimated_bytes, MAX_ROUTE_PROJECTION_BYTES);
    let ticket = runtime
        .approve_route_draft(draft.clone(), 0, 0, 100, 50)
        .unwrap();
    assert_eq!(
        runtime.publish_route_projection(ticket.clone(), shared, 101),
        Err(NexusError::Conflict)
    );
    runtime
        .publish_route_projection(ticket, exact, 102)
        .unwrap();
    draft.estimated_projection_bytes += 1;
    assert_eq!(
        compile_route_projection(&draft),
        Err(NexusError::LimitExceeded)
    );
    assert_eq!(
        runtime.approve_route_draft(draft, 1, 1, 103, 50),
        Err(NexusError::LimitExceeded)
    );
    runtime.stop(ShutdownDeadline::from_millis(1_000)).unwrap();
}

/// <summary>同配置的活动组和待发布组共用限额，回收过期名额后旧票据不能再安装。</summary>
#[test]
fn route_group_capacity_reclaims_expired_intents_without_evicting_live_routes() {
    let (runtime, mut draft) = grouped_route(127);
    let profile = &draft.profile_id;
    let active = runtime
        .approve_route_draft(draft.clone(), 0, 0, 100, 50)
        .unwrap();
    runtime
        .publish_route_projection(active, compile_route_projection(&draft).unwrap(), 101)
        .unwrap();
    let first = draft.route_id;
    // 纯偏好与旧投影共用 127 个名额，过期后仍需保留活动投影。
    let pref = RouteDraft {
        pure_preference_only: true,
        ..draft.clone()
    };
    runtime.approve_route_draft(pref, 1, 1, 102, 10).unwrap();
    draft.groups.truncate(1);
    draft.route_id = RouteId::from_bytes([2; 16]);
    let second = draft.route_id;
    let pending = runtime
        .approve_route_draft(draft.clone(), 0, 0, 102, 10)
        .unwrap();
    let prepared = compile_route_projection(&draft).unwrap();
    draft.route_id = RouteId::from_bytes([3; 16]);
    assert_eq!(
        runtime.approve_route_draft(draft.clone(), 0, 0, 111, 10),
        Err(NexusError::LimitExceeded)
    );
    // 已达到截止时间，失败的审批也不能消耗其他意图或推进代际。
    assert_eq!(
        runtime.approve_route_draft(draft.clone(), 0, 1, 112, 10),
        Err(NexusError::Conflict)
    );
    assert_eq!(
        runtime
            .route_projection_snapshot(profile, second)
            .unwrap()
            .pending_target_rev,
        Some(1)
    );
    let replacement = runtime
        .approve_route_draft(draft.clone(), 0, 0, 112, 10)
        .unwrap();
    let expired = runtime.route_projection_snapshot(profile, second).unwrap();
    assert_eq!(expired.state, RouteEntryState::Draft);
    assert_eq!(expired.route_intent_gen, 2);
    assert_eq!(expired.pending_target_rev, None);
    assert_eq!(
        runtime.publish_route_projection(pending, prepared, 111),
        Err(NexusError::Conflict)
    );
    let live = runtime.route_projection_snapshot(profile, first).unwrap();
    assert_eq!(live.group_count, 127);
    assert_eq!(live.state, RouteEntryState::Applied);
    assert_eq!(live.route_intent_gen, 3);
    assert_eq!(live.pending_target_rev, None);
    runtime
        .cancel_route_intent(profile, draft.route_id, replacement.route_intent_gen)
        .unwrap();
    draft.route_id = second;
    let next = runtime
        .approve_route_draft(draft.clone(), 0, expired.route_intent_gen, 113, 10)
        .unwrap();
    assert_eq!(next.target_route_rev, 2);
    runtime.stop(ShutdownDeadline::from_millis(1_000)).unwrap();
}

#[test]
fn out_of_order_b_and_c_publish_cancellation_never_resurrects_b_and_ticket_replay_expiry() {
    let mut builder = NexusBuilder::new(ApplicationId::new("route-bc-app").unwrap());
    let p1 = ProfileId::new("default").unwrap();
    builder
        .register_profile(p1.clone(), DisplayLabel::new("Default").unwrap())
        .unwrap();

    let b_a = test_binding(1, "https://vendor-a.example.com/v1");
    let b_b = test_binding(2, "https://vendor-b.example.com/v1");
    let reg_a = builder
        .register_local_setting(
            &p1,
            LocalSettingSpec {
                label: DisplayLabel::new("Vendor A").unwrap(),
                slot_label: None,
                binding: b_a.clone(),
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("fast").unwrap(),
                    label: DisplayLabel::new("Fast A").unwrap(),
                    operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                    enabled: true,
                }],
            },
        )
        .unwrap();
    let reg_b = builder
        .register_local_setting(
            &p1,
            LocalSettingSpec {
                label: DisplayLabel::new("Vendor B").unwrap(),
                slot_label: None,
                binding: b_b.clone(),
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("fast").unwrap(),
                    label: DisplayLabel::new("Fast B").unwrap(),
                    operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                    enabled: true,
                }],
            },
        )
        .unwrap();

    let runtime = builder.start_local().unwrap().runtime;
    runtime
        .local_admin(reg_a.slot_id)
        .unwrap()
        .set_local(0, SecretInput::from_bytes(b"kf_synth_route_a").unwrap())
        .unwrap();
    runtime
        .local_admin(reg_b.slot_id)
        .unwrap()
        .set_local(0, SecretInput::from_bytes(b"kf_synth_route_b").unwrap())
        .unwrap();

    let route_id = RouteId::from_bytes([0x10; 16]);
    let adapter_id = RouteAdapterId::from_bytes([0x20; 16]);
    let group_id = RouteGroupId::from_bytes([0x30; 16]);
    let leaf_a = direct_leaf(reg_a.setting_id, reg_a.model_entry_ids[0], b_a.binding_id);
    let leaf_b = direct_leaf(reg_b.setting_id, reg_b.model_entry_ids[0], b_b.binding_id);

    let make_group_draft =
        |members: Vec<RouteGroupMemberRef>, policy: RoutePolicyKind, pure_pref: bool| RouteDraft {
            route_id,
            profile_id: p1.clone(),
            adapter_id,
            source_version: VersionLabel::new("1.0.0").unwrap(),
            mode: RouteMode::Group,
            verification_level: IntegrationLevel::RouteEgress,
            allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
            aliases: vec![RouteAliasDef {
                wire_model_id: ProviderModelId::new("grp-fast").unwrap(),
                target: RouteAliasTarget::Group(group_id),
                is_explicit_default: false,
                enabled: true,
            }],
            groups: vec![RouteGroupDef {
                group_id,
                public_alias: Some(ProviderModelId::new("grp-fast").unwrap()),
                enabled: true,
                policy_kind: policy,
                members,
            }],
            uninterpreted_semantics: Vec::new(),
            pure_preference_only: pure_pref,
            estimated_projection_bytes: 1024,
        };

    // Install initial projection A: [leaf_a, leaf_b]
    let draft_a = make_group_draft(
        vec![
            RouteGroupMemberRef::Leaf(leaf_a),
            RouteGroupMemberRef::Leaf(leaf_b),
        ],
        RoutePolicyKind::Order,
        false,
    );
    let ticket_a = runtime
        .approve_route_draft(draft_a.clone(), 0, 0, 1_000, 10_000)
        .unwrap();
    let prep_a = compile_route_projection(&draft_a).unwrap();
    let receipt_a = runtime
        .publish_route_projection(ticket_a, prep_a, 1_500)
        .unwrap();
    assert_eq!(receipt_a.installed_route_rev, 1);

    // Approve B (pure preference reorder: [leaf_b, leaf_a]) based on active A (rev 1, gen 1).
    let draft_b = make_group_draft(
        vec![
            RouteGroupMemberRef::Leaf(leaf_b),
            RouteGroupMemberRef::Leaf(leaf_a),
        ],
        RoutePolicyKind::Order,
        true,
    );
    let ticket_b = runtime
        .approve_route_draft(draft_b.clone(), 1, 1, 2_000, 10_000)
        .unwrap();
    let prep_b = compile_route_projection(&draft_b).unwrap();
    assert_eq!(ticket_b.route_intent_gen, 2);

    // Active projection A MUST remain serving while pure-preference B is pending!
    let snap_while_b = runtime.route_projection_snapshot(&p1, route_id).unwrap();
    assert_eq!(snap_while_b.state, RouteEntryState::Applied);
    assert_eq!(snap_while_b.active_route_rev, 1);

    // Approve C (pure preference weight policy) based on same active A (rev 1, gen 2).
    let draft_c = make_group_draft(
        vec![
            RouteGroupMemberRef::Leaf(leaf_b),
            RouteGroupMemberRef::Leaf(leaf_a),
        ],
        RoutePolicyKind::Weight,
        true,
    );
    let ticket_c = runtime
        .approve_route_draft(draft_c.clone(), 1, 2, 2_500, 10_000)
        .unwrap();
    let prep_c = compile_route_projection(&draft_c).unwrap();
    assert_eq!(ticket_c.route_intent_gen, 3);

    // Even while C is still preparing (NOT installed), late publish of B MUST fail!
    assert_eq!(
        runtime.publish_route_projection(ticket_b.clone(), prep_b.clone(), 3_000),
        Err(NexusError::Conflict)
    );
    assert_eq!(
        runtime
            .route_projection_snapshot(&p1, route_id)
            .unwrap()
            .active_route_rev,
        1
    );

    // Cancelling C advances route_intent_gen to 4 and MUST NOT resurrect B!
    let gen_after_cancel = runtime.cancel_route_intent(&p1, route_id, 3).unwrap();
    assert_eq!(gen_after_cancel, 4);
    assert_eq!(
        runtime.publish_route_projection(ticket_b, prep_b, 3_100),
        Err(NexusError::Conflict)
    );
    assert_eq!(
        runtime.publish_route_projection(ticket_c, prep_c, 3_100),
        Err(NexusError::Conflict)
    );

    // Approve D with fresh intent gen 4, test expiry rejection, then install fresh E and reject replay.
    let draft_d = make_group_draft(
        vec![
            RouteGroupMemberRef::Leaf(leaf_b),
            RouteGroupMemberRef::Leaf(leaf_a),
        ],
        RoutePolicyKind::Manual,
        true,
    );
    let ticket_d = runtime
        .approve_route_draft(draft_d.clone(), 1, 4, 4_000, 500)
        .unwrap();
    let prep_d = compile_route_projection(&draft_d).unwrap();
    // Expired at deadline (4_500 >= 4_500)
    assert_eq!(
        runtime.publish_route_projection(ticket_d.clone(), prep_d.clone(), 4_500),
        Err(NexusError::Forbidden)
    );
    // Valid before deadline
    let receipt_d = runtime
        .publish_route_projection(ticket_d.clone(), prep_d.clone(), 4_499)
        .unwrap();
    assert_eq!(receipt_d.installed_route_rev, ticket_d.target_route_rev);
    // Replay of consumed ticket D MUST fail!
    assert_eq!(
        runtime.publish_route_projection(ticket_d, prep_d, 4_499),
        Err(NexusError::Conflict)
    );
    // Stale base_route_rev = 1 approval MUST fail after D installed!
    assert_eq!(
        runtime.approve_route_draft(draft_a, 1, 5, 5_000, 5_000),
        Err(NexusError::Conflict)
    );

    runtime.stop(ShutdownDeadline::from_millis(1_000)).unwrap();
}

#[test]
fn structural_close_first_alias_no_default_fallback_gateway_opt_in_and_slot_disarm() {
    let mut builder = NexusBuilder::new(ApplicationId::new("route-alias-app").unwrap());
    let p1 = ProfileId::new("default").unwrap();
    builder
        .register_profile(p1.clone(), DisplayLabel::new("Default").unwrap())
        .unwrap();

    let b_a = test_binding(11, "https://agg-a.example.com/v1");
    let b_b = test_binding(12, "https://agg-b.example.com/v1");
    let reg_a = builder
        .register_local_setting(
            &p1,
            LocalSettingSpec {
                label: DisplayLabel::new("Agg A").unwrap(),
                slot_label: None,
                binding: b_a.clone(),
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("fast").unwrap(),
                    label: DisplayLabel::new("Fast").unwrap(),
                    operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                    enabled: true,
                }],
            },
        )
        .unwrap();
    let reg_b = builder
        .register_local_setting(
            &p1,
            LocalSettingSpec {
                label: DisplayLabel::new("Agg B").unwrap(),
                slot_label: None,
                binding: b_b.clone(),
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("fast").unwrap(),
                    label: DisplayLabel::new("Fast").unwrap(),
                    operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                    enabled: true,
                }],
            },
        )
        .unwrap();

    let runtime = builder.start_local().unwrap().runtime;
    let admin_a = runtime.local_admin(reg_a.slot_id).unwrap();
    let admin_b = runtime.local_admin(reg_b.slot_id).unwrap();
    admin_a
        .set_local(0, SecretInput::from_bytes(b"kf_synth_agg_a_key").unwrap())
        .unwrap();
    admin_b
        .set_local(0, SecretInput::from_bytes(b"kf_synth_agg_b_key").unwrap())
        .unwrap();

    let route_id = RouteId::from_bytes([0x40; 16]);
    let adapter_id = RouteAdapterId::from_bytes([0x41; 16]);
    let leaf_a = direct_leaf(reg_a.setting_id, reg_a.model_entry_ids[0], b_a.binding_id);
    let leaf_b = direct_leaf(reg_b.setting_id, reg_b.model_entry_ids[0], b_b.binding_id);

    // 1. Opaque gateway leaf without explicit acceptance MUST be rejected.
    let unaccepted_gw = RouteLeafTarget {
        is_gateway_entry: true,
        opaque_downstream_accepted: false,
        ..leaf_a
    };
    let bad_gw_draft = RouteDraft {
        route_id,
        profile_id: p1.clone(),
        adapter_id,
        source_version: VersionLabel::new("2.0.0").unwrap(),
        mode: RouteMode::GatewayEntry,
        verification_level: IntegrationLevel::Gateway,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        aliases: vec![RouteAliasDef {
            wire_model_id: ProviderModelId::new("gw-model").unwrap(),
            target: RouteAliasTarget::Leaf(unaccepted_gw),
            is_explicit_default: false,
            enabled: true,
        }],
        groups: Vec::new(),
        uninterpreted_semantics: Vec::new(),
        pure_preference_only: false,
        estimated_projection_bytes: 512,
    };
    assert_eq!(
        runtime.approve_route_draft(bad_gw_draft, 0, 0, 1_000, 5_000),
        Err(NexusError::Forbidden)
    );

    // 2. Aggregation route: active alias "fast-a" -> A, disabled alias "fast-dead" -> A,
    //    explicit default "default" -> B.
    let agg_draft = RouteDraft {
        route_id,
        profile_id: p1.clone(),
        adapter_id,
        source_version: VersionLabel::new("2.0.0").unwrap(),
        mode: RouteMode::Aggregation,
        verification_level: IntegrationLevel::RouteEgress,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        aliases: vec![
            RouteAliasDef {
                wire_model_id: ProviderModelId::new("fast-a").unwrap(),
                target: RouteAliasTarget::Leaf(leaf_a),
                is_explicit_default: false,
                enabled: true,
            },
            RouteAliasDef {
                wire_model_id: ProviderModelId::new("fast-dead").unwrap(),
                target: RouteAliasTarget::Leaf(leaf_a),
                is_explicit_default: false,
                enabled: false,
            },
            RouteAliasDef {
                wire_model_id: ProviderModelId::new("explicit-default").unwrap(),
                target: RouteAliasTarget::Leaf(leaf_b),
                is_explicit_default: true,
                enabled: true,
            },
        ],
        groups: Vec::new(),
        uninterpreted_semantics: Vec::new(),
        pure_preference_only: false,
        estimated_projection_bytes: 512,
    };
    let ticket = runtime
        .approve_route_draft(agg_draft.clone(), 0, 0, 1_000, 5_000)
        .unwrap();
    let prep = compile_route_projection(&agg_draft).unwrap();
    runtime
        .publish_route_projection(ticket, prep, 1_100)
        .unwrap();

    // Concrete alias "fast-a" admits A's key; trying to send B under "fast-a" is Forbidden.
    let alias_a = ProviderModelId::new("fast-a").unwrap();
    assert!(matches!(
        runtime.prepare_route_attempt(&p1, route_id, Some(&alias_a), leaf_b),
        Err(NexusError::Forbidden)
    ));
    let att_a = runtime
        .prepare_route_attempt(&p1, route_id, Some(&alias_a), leaf_a)
        .unwrap();
    let conn_a = VerifiedConnection::verify_route_with_egress_policy(
        &att_a,
        &crate::egress::synthetic_direct(&b_a.destination, "agg-a.example.com"),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();
    let mut buf = AuthBuffer::<MAX_API_KEY_LEN>::new();
    let adm_a = runtime
        .admit_route_attempt_into(&att_a, &conn_a, &mut buf)
        .unwrap();
    assert_eq!(adm_a.setting_id, reg_a.setting_id);
    assert_eq!(buf.as_bytes(), b"kf_synth_agg_a_key");
    buf.clear();
    att_a.finish();

    // Disabled concrete alias "fast-dead" MUST return ModelDisabled and NEVER fall back to default B!
    let alias_dead = ProviderModelId::new("fast-dead").unwrap();
    assert!(matches!(
        runtime.prepare_route_attempt(&p1, route_id, Some(&alias_dead), leaf_b),
        Err(NexusError::ModelDisabled)
    ));
    assert!(matches!(
        runtime.prepare_route_attempt(&p1, route_id, Some(&alias_dead), leaf_a),
        Err(NexusError::ModelDisabled)
    ));

    // Unlisted alias uses explicit default B (and admits B's key).
    let alias_other = ProviderModelId::new("unprefixed-any").unwrap();
    let att_b = runtime
        .prepare_route_attempt(&p1, route_id, Some(&alias_other), leaf_b)
        .unwrap();
    let conn_b = VerifiedConnection::verify_route_with_egress_policy(
        &att_b,
        &crate::egress::synthetic_direct(&b_b.destination, "agg-b.example.com"),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();
    let adm_b = runtime
        .admit_route_attempt_into(&att_b, &conn_b, &mut buf)
        .unwrap();
    assert_eq!(adm_b.setting_id, reg_b.setting_id);
    assert_eq!(buf.as_bytes(), b"kf_synth_agg_b_key");
    buf.clear();
    att_b.finish();

    // 3. Slot emergency disarm on A immediately blocks A WITHOUT recompiling the route,
    //    while B continues serving normally!
    let att_a_before_disarm = runtime
        .prepare_route_attempt(&p1, route_id, Some(&alias_a), leaf_a)
        .unwrap();
    let conn_a2 = VerifiedConnection::verify_route_with_egress_policy(
        &att_a_before_disarm,
        &crate::egress::synthetic_direct(&b_a.destination, "agg-a.example.com"),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();
    admin_a.block_and_disarm().unwrap();
    assert_eq!(
        runtime.admit_route_attempt_into(&att_a_before_disarm, &conn_a2, &mut buf),
        Err(NexusError::NoCurrentValue)
    );
    assert!(buf.is_empty());
    att_a_before_disarm.finish();

    let att_b2 = runtime
        .prepare_route_attempt(&p1, route_id, Some(&alias_other), leaf_b)
        .unwrap();
    let conn_b2 = VerifiedConnection::verify_route_with_egress_policy(
        &att_b2,
        &crate::egress::synthetic_direct(&b_b.destination, "agg-b.example.com"),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();
    runtime
        .admit_route_attempt_into(&att_b2, &conn_b2, &mut buf)
        .unwrap();
    assert_eq!(buf.as_bytes(), b"kf_synth_agg_b_key");
    buf.clear();
    att_b2.finish();

    // 4. Attempting to smuggle structural change under pure_preference_only = true fails!
    let structural_draft_as_pref = RouteDraft {
        aliases: vec![RouteAliasDef {
            wire_model_id: ProviderModelId::new("only-b").unwrap(),
            target: RouteAliasTarget::Leaf(leaf_b),
            is_explicit_default: false,
            enabled: true,
        }],
        pure_preference_only: true,
        ..agg_draft.clone()
    };
    assert_eq!(
        runtime.approve_route_draft(structural_draft_as_pref, 1, 1, 2_000, 5_000),
        Err(NexusError::Conflict)
    );

    // 5. Structural update (pure_preference_only = false) IMMEDIATELY closes active projection
    //    before publish_route_projection!
    let structural_draft = RouteDraft {
        aliases: vec![RouteAliasDef {
            wire_model_id: ProviderModelId::new("only-b").unwrap(),
            target: RouteAliasTarget::Leaf(leaf_b),
            is_explicit_default: false,
            enabled: true,
        }],
        pure_preference_only: false,
        ..agg_draft
    };
    let ticket2 = runtime
        .approve_route_draft(structural_draft.clone(), 1, 1, 2_100, 5_000)
        .unwrap();
    assert_eq!(
        runtime
            .route_projection_snapshot(&p1, route_id)
            .unwrap()
            .state,
        RouteEntryState::PendingApply
    );
    assert!(matches!(
        runtime.prepare_route_attempt(&p1, route_id, Some(&alias_other), leaf_b),
        Err(NexusError::Forbidden)
    ));
    let prep2 = compile_route_projection(&structural_draft).unwrap();
    runtime
        .publish_route_projection(ticket2, prep2, 2_200)
        .unwrap();
    assert_eq!(
        runtime
            .route_projection_snapshot(&p1, route_id)
            .unwrap()
            .state,
        RouteEntryState::Applied
    );

    runtime.stop(ShutdownDeadline::from_millis(1_000)).unwrap();
}

#[test]
fn graph_validation_cycles_depth_limits_uninterpreted_semantics_and_dependency_revocation() {
    let mut builder = NexusBuilder::new(ApplicationId::new("route-limits-app").unwrap());
    let p1 = ProfileId::new("default").unwrap();
    builder
        .register_profile(p1.clone(), DisplayLabel::new("Default").unwrap())
        .unwrap();

    let b1 = test_binding(31, "https://lim.example.com/v1");
    let reg1 = builder
        .register_local_setting(
            &p1,
            LocalSettingSpec {
                label: DisplayLabel::new("Lim 1").unwrap(),
                slot_label: None,
                binding: b1.clone(),
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("m1").unwrap(),
                    label: DisplayLabel::new("M1").unwrap(),
                    operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                    enabled: true,
                }],
            },
        )
        .unwrap();
    let runtime = builder.start_local().unwrap().runtime;
    let leaf = direct_leaf(reg1.setting_id, reg1.model_entry_ids[0], b1.binding_id);
    let route_id = RouteId::from_bytes([0x50; 16]);
    let adapter_id = RouteAdapterId::from_bytes([0x51; 16]);

    // 1. Uninterpreted semantics rejected.
    let uninterpreted = RouteDraft {
        route_id,
        profile_id: p1.clone(),
        adapter_id,
        source_version: VersionLabel::new("1.0.0").unwrap(),
        mode: RouteMode::Direct,
        verification_level: IntegrationLevel::RouteEgress,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        aliases: vec![RouteAliasDef {
            wire_model_id: ProviderModelId::new("m1").unwrap(),
            target: RouteAliasTarget::Leaf(leaf),
            is_explicit_default: false,
            enabled: true,
        }],
        groups: Vec::new(),
        uninterpreted_semantics: vec![UninterpretedSemantic {
            code: DisplayLabel::new("unknown_plugin").unwrap(),
            summary: DisplayLabel::new("Custom JS router plugin").unwrap(),
        }],
        pure_preference_only: false,
        estimated_projection_bytes: 256,
    };
    assert_eq!(
        runtime.approve_route_draft(uninterpreted, 0, 0, 1_000, 5_000),
        Err(NexusError::InvalidArgument)
    );

    // 2. Bridge / Manual verification levels cannot register verified route projections.
    let bridge_draft = RouteDraft {
        route_id,
        profile_id: p1.clone(),
        adapter_id,
        source_version: VersionLabel::new("1.0.0").unwrap(),
        mode: RouteMode::Direct,
        verification_level: IntegrationLevel::Bridge,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        aliases: vec![RouteAliasDef {
            wire_model_id: ProviderModelId::new("m1").unwrap(),
            target: RouteAliasTarget::Leaf(leaf),
            is_explicit_default: false,
            enabled: true,
        }],
        groups: Vec::new(),
        uninterpreted_semantics: Vec::new(),
        pure_preference_only: false,
        estimated_projection_bytes: 256,
    };
    assert_eq!(
        runtime.approve_route_draft(bridge_draft, 0, 0, 1_000, 5_000),
        Err(NexusError::Forbidden)
    );

    // 3. Cycle detection (G1 -> G2 -> G1).
    let g1 = RouteGroupId::from_bytes([1; 16]);
    let g2 = RouteGroupId::from_bytes([2; 16]);
    let cyclic = RouteDraft {
        route_id,
        profile_id: p1.clone(),
        adapter_id,
        source_version: VersionLabel::new("1.0.0").unwrap(),
        mode: RouteMode::Group,
        verification_level: IntegrationLevel::RouteEgress,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        aliases: Vec::new(),
        groups: vec![
            RouteGroupDef {
                group_id: g1,
                public_alias: None,
                enabled: true,
                policy_kind: RoutePolicyKind::Order,
                members: vec![RouteGroupMemberRef::NestedGroup(g2)],
            },
            RouteGroupDef {
                group_id: g2,
                public_alias: None,
                enabled: true,
                policy_kind: RoutePolicyKind::Order,
                members: vec![RouteGroupMemberRef::NestedGroup(g1)],
            },
        ],
        uninterpreted_semantics: Vec::new(),
        pure_preference_only: false,
        estimated_projection_bytes: 256,
    };
    assert_eq!(
        runtime.approve_route_draft(cyclic, 0, 0, 1_000, 5_000),
        Err(NexusError::InvalidArgument)
    );

    // 4. Nesting depth > 8 rejected (chain of 9 groups).
    let mut deep_groups = Vec::new();
    for i in 1..=9u8 {
        let gid = RouteGroupId::from_bytes([100 + i; 16]);
        let member = if i < 9 {
            RouteGroupMemberRef::NestedGroup(RouteGroupId::from_bytes([100 + i + 1; 16]))
        } else {
            RouteGroupMemberRef::Leaf(leaf)
        };
        deep_groups.push(RouteGroupDef {
            group_id: gid,
            public_alias: None,
            enabled: true,
            policy_kind: RoutePolicyKind::Order,
            members: vec![member],
        });
    }
    let too_deep = RouteDraft {
        route_id,
        profile_id: p1.clone(),
        adapter_id,
        source_version: VersionLabel::new("1.0.0").unwrap(),
        mode: RouteMode::Group,
        verification_level: IntegrationLevel::RouteEgress,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        aliases: Vec::new(),
        groups: deep_groups,
        uninterpreted_semantics: Vec::new(),
        pure_preference_only: false,
        estimated_projection_bytes: 1024,
    };
    assert_eq!(
        runtime.approve_route_draft(too_deep, 0, 0, 1_000, 5_000),
        Err(NexusError::LimitExceeded)
    );

    // 5. > 64 direct members and > 256 KiB projection bytes rejected.
    let too_wide_members = (0..=MAX_ROUTE_GROUP_DIRECT_MEMBERS)
        .map(|i| RouteGroupMemberRef::NestedGroup(RouteGroupId::from_bytes([i as u8; 16])))
        .collect();
    let too_wide = RouteDraft {
        route_id,
        profile_id: p1.clone(),
        adapter_id,
        source_version: VersionLabel::new("1.0.0").unwrap(),
        mode: RouteMode::Group,
        verification_level: IntegrationLevel::RouteEgress,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        aliases: Vec::new(),
        groups: vec![RouteGroupDef {
            group_id: g1,
            public_alias: None,
            enabled: true,
            policy_kind: RoutePolicyKind::Order,
            members: too_wide_members,
        }],
        uninterpreted_semantics: Vec::new(),
        pure_preference_only: false,
        estimated_projection_bytes: 1024,
    };
    assert_eq!(
        runtime.approve_route_draft(too_wide, 0, 0, 1_000, 5_000),
        Err(NexusError::LimitExceeded)
    );

    let oversized_bytes = RouteDraft {
        route_id,
        profile_id: p1.clone(),
        adapter_id,
        source_version: VersionLabel::new("1.0.0").unwrap(),
        mode: RouteMode::Direct,
        verification_level: IntegrationLevel::RouteEgress,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        aliases: vec![RouteAliasDef {
            wire_model_id: ProviderModelId::new("m1").unwrap(),
            target: RouteAliasTarget::Leaf(leaf),
            is_explicit_default: false,
            enabled: true,
        }],
        groups: Vec::new(),
        uninterpreted_semantics: Vec::new(),
        pure_preference_only: false,
        estimated_projection_bytes: MAX_ROUTE_PROJECTION_BYTES + 1,
    };
    assert_eq!(
        runtime.approve_route_draft(oversized_bytes, 0, 0, 1_000, 5_000),
        Err(NexusError::LimitExceeded)
    );

    // 6. Leaf disabled between approve_route_draft and publish_route_projection MUST block install!
    let valid_draft = RouteDraft {
        route_id,
        profile_id: p1.clone(),
        adapter_id,
        source_version: VersionLabel::new("1.0.0").unwrap(),
        mode: RouteMode::Direct,
        verification_level: IntegrationLevel::RouteEgress,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        aliases: vec![RouteAliasDef {
            wire_model_id: ProviderModelId::new("m1").unwrap(),
            target: RouteAliasTarget::Leaf(leaf),
            is_explicit_default: false,
            enabled: true,
        }],
        groups: Vec::new(),
        uninterpreted_semantics: Vec::new(),
        pure_preference_only: false,
        estimated_projection_bytes: 512,
    };
    let ticket = runtime
        .approve_route_draft(valid_draft.clone(), 0, 0, 1_000, 5_000)
        .unwrap();
    let prep = compile_route_projection(&valid_draft).unwrap();
    runtime
        .set_setting_disabled(&p1, reg1.setting_id, true)
        .unwrap();
    assert_eq!(
        runtime.publish_route_projection(ticket, prep, 1_100),
        Err(NexusError::Forbidden)
    );

    runtime.stop(ShutdownDeadline::from_millis(1_000)).unwrap();
}

#[test]
fn descending_group_ids_cannot_bypass_depth_limit_disabled_nested_groups_isolated_and_cancelled_metadata_preserved()
 {
    let mut builder = NexusBuilder::new(ApplicationId::new("route-regression-app").unwrap());
    let p1 = ProfileId::new("default").unwrap();
    builder
        .register_profile(p1.clone(), DisplayLabel::new("Default").unwrap())
        .unwrap();

    let b_a = test_binding(41, "https://reg-a.example.com/v1");
    let b_b = test_binding(42, "https://reg-b.example.com/v1");
    let reg_a = builder
        .register_local_setting(
            &p1,
            LocalSettingSpec {
                label: DisplayLabel::new("Reg A").unwrap(),
                slot_label: None,
                binding: b_a.clone(),
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("m-a").unwrap(),
                    label: DisplayLabel::new("MA").unwrap(),
                    operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                    enabled: true,
                }],
            },
        )
        .unwrap();
    let reg_b = builder
        .register_local_setting(
            &p1,
            LocalSettingSpec {
                label: DisplayLabel::new("Reg B").unwrap(),
                slot_label: None,
                binding: b_b.clone(),
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("m-b").unwrap(),
                    label: DisplayLabel::new("MB").unwrap(),
                    operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                    enabled: true,
                }],
            },
        )
        .unwrap();

    let runtime = builder.start_local().unwrap().runtime;
    runtime
        .local_admin(reg_a.slot_id)
        .unwrap()
        .set_local(0, SecretInput::from_bytes(b"kf_synth_reg_a").unwrap())
        .unwrap();
    runtime
        .local_admin(reg_b.slot_id)
        .unwrap()
        .set_local(0, SecretInput::from_bytes(b"kf_synth_reg_b").unwrap())
        .unwrap();

    let leaf_a = direct_leaf(reg_a.setting_id, reg_a.model_entry_ids[0], b_a.binding_id);
    let leaf_b = direct_leaf(reg_b.setting_id, reg_b.model_entry_ids[0], b_b.binding_id);
    let route_id = RouteId::from_bytes([0x60; 16]);
    let adapter_a = RouteAdapterId::from_bytes([0x61; 16]);
    let adapter_b = RouteAdapterId::from_bytes([0x62; 16]);

    // 1. Descending RouteGroupId chain of 9 groups MUST STILL fail MAX_ROUTE_GROUP_DEPTH (8)
    //    even though BTreeMap visits lower IDs (deeper descendants) first and memoizes them.
    let mut desc_groups = Vec::new();
    for i in 0..9u8 {
        let gid = RouteGroupId::from_bytes([209 - i; 16]);
        let member = if i < 8 {
            RouteGroupMemberRef::NestedGroup(RouteGroupId::from_bytes([209 - (i + 1); 16]))
        } else {
            RouteGroupMemberRef::Leaf(leaf_a)
        };
        desc_groups.push(RouteGroupDef {
            group_id: gid,
            public_alias: None,
            enabled: true,
            policy_kind: RoutePolicyKind::Order,
            members: vec![member],
        });
    }
    let too_deep_desc = RouteDraft {
        route_id,
        profile_id: p1.clone(),
        adapter_id: adapter_a,
        source_version: VersionLabel::new("1.0.0").unwrap(),
        mode: RouteMode::Group,
        verification_level: IntegrationLevel::RouteEgress,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        aliases: Vec::new(),
        groups: desc_groups,
        uninterpreted_semantics: Vec::new(),
        pure_preference_only: false,
        estimated_projection_bytes: 1024,
    };
    assert_eq!(
        compile_route_projection(&too_deep_desc),
        Err(NexusError::LimitExceeded)
    );
    assert_eq!(
        runtime.approve_route_draft(too_deep_desc, 0, 0, 1_000, 5_000),
        Err(NexusError::LimitExceeded)
    );

    // 2. Under-reported estimated_projection_bytes = 0 cannot bypass MAX_ROUTE_PROJECTION_BYTES.
    let huge_aliases: Vec<RouteAliasDef> = (0..4_200usize)
        .map(|i| RouteAliasDef {
            wire_model_id: ProviderModelId::new(format!("alias-{i:05}")).unwrap(),
            target: RouteAliasTarget::Leaf(leaf_a),
            is_explicit_default: false,
            enabled: true,
        })
        .collect();
    let spoofed_bytes_draft = RouteDraft {
        route_id,
        profile_id: p1.clone(),
        adapter_id: adapter_a,
        source_version: VersionLabel::new("1.0.0").unwrap(),
        mode: RouteMode::Aggregation,
        verification_level: IntegrationLevel::RouteEgress,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        aliases: huge_aliases,
        groups: Vec::new(),
        uninterpreted_semantics: Vec::new(),
        pure_preference_only: false,
        estimated_projection_bytes: 0,
    };
    assert_eq!(
        compile_route_projection(&spoofed_bytes_draft),
        Err(NexusError::LimitExceeded)
    );
    assert_eq!(
        runtime.approve_route_draft(spoofed_bytes_draft, 0, 0, 1_000, 5_000),
        Err(NexusError::LimitExceeded)
    );

    // 3. Disabled nested group MUST NOT leak its leaves into an enabled parent group, and an
    //    enabled group referencing only disabled nested groups is rejected as empty.
    let g_parent = RouteGroupId::from_bytes([0x71; 16]);
    let g_disabled = RouteGroupId::from_bytes([0x72; 16]);
    let only_disabled_child = RouteDraft {
        route_id,
        profile_id: p1.clone(),
        adapter_id: adapter_a,
        source_version: VersionLabel::new("1.0.0").unwrap(),
        mode: RouteMode::Group,
        verification_level: IntegrationLevel::RouteEgress,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        aliases: Vec::new(),
        groups: vec![
            RouteGroupDef {
                group_id: g_parent,
                public_alias: None,
                enabled: true,
                policy_kind: RoutePolicyKind::Order,
                members: vec![RouteGroupMemberRef::NestedGroup(g_disabled)],
            },
            RouteGroupDef {
                group_id: g_disabled,
                public_alias: None,
                enabled: false,
                policy_kind: RoutePolicyKind::Order,
                members: vec![RouteGroupMemberRef::Leaf(leaf_b)],
            },
        ],
        uninterpreted_semantics: Vec::new(),
        pure_preference_only: false,
        estimated_projection_bytes: 512,
    };
    assert_eq!(
        runtime.approve_route_draft(only_disabled_child, 0, 0, 1_000, 5_000),
        Err(NexusError::InvalidArgument)
    );

    let mixed_parent = RouteDraft {
        route_id,
        profile_id: p1.clone(),
        adapter_id: adapter_a,
        source_version: VersionLabel::new("1.0.0").unwrap(),
        mode: RouteMode::Group,
        verification_level: IntegrationLevel::RouteEgress,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        aliases: vec![RouteAliasDef {
            wire_model_id: ProviderModelId::new("grp-main").unwrap(),
            target: RouteAliasTarget::Group(g_parent),
            is_explicit_default: false,
            enabled: true,
        }],
        groups: vec![
            RouteGroupDef {
                group_id: g_parent,
                public_alias: Some(ProviderModelId::new("grp-main").unwrap()),
                enabled: true,
                policy_kind: RoutePolicyKind::Order,
                members: vec![
                    RouteGroupMemberRef::Leaf(leaf_a),
                    RouteGroupMemberRef::NestedGroup(g_disabled),
                ],
            },
            RouteGroupDef {
                group_id: g_disabled,
                public_alias: None,
                enabled: false,
                policy_kind: RoutePolicyKind::Order,
                members: vec![RouteGroupMemberRef::Leaf(leaf_b)],
            },
        ],
        uninterpreted_semantics: Vec::new(),
        pure_preference_only: false,
        estimated_projection_bytes: 512,
    };
    let t1 = runtime
        .approve_route_draft(mixed_parent.clone(), 0, 0, 1_000, 5_000)
        .unwrap();
    let p_prep = compile_route_projection(&mixed_parent).unwrap();
    runtime.publish_route_projection(t1, p_prep, 1_100).unwrap();

    let grp_alias = ProviderModelId::new("grp-main").unwrap();
    let att_a = runtime
        .prepare_route_attempt(&p1, route_id, Some(&grp_alias), leaf_a)
        .unwrap();
    att_a.finish();
    // leaf_b belongs only to g_disabled and MUST NOT be authorized!
    assert!(matches!(
        runtime.prepare_route_attempt(&p1, route_id, Some(&grp_alias), leaf_b),
        Err(NexusError::Forbidden)
    ));
    assert!(matches!(
        runtime.prepare_route_attempt(&p1, route_id, None, leaf_b),
        Err(NexusError::Forbidden)
    ));

    // 4. Changing `adapter_id` is structural (rejected under `pure_preference_only: true`),
    //    while a same-adapter pure-preference draft does NOT overwrite active `source_version`
    //    before publish, and cancelling a structural PendingApply clears state to Disabled.
    let bad_adapter_pref = RouteDraft {
        adapter_id: adapter_b,
        source_version: VersionLabel::new("2.0.0").unwrap(),
        pure_preference_only: true,
        ..mixed_parent.clone()
    };
    assert_eq!(
        runtime.approve_route_draft(bad_adapter_pref, 1, 1, 2_000, 5_000),
        Err(NexusError::Conflict)
    );

    let pref_v2 = RouteDraft {
        adapter_id: adapter_a,
        source_version: VersionLabel::new("2.0.0").unwrap(),
        pure_preference_only: true,
        ..mixed_parent.clone()
    };
    let _t_pref = runtime
        .approve_route_draft(pref_v2, 1, 1, 2_000, 5_000)
        .unwrap();
    let snap_during_pref = runtime.route_projection_snapshot(&p1, route_id).unwrap();
    assert_eq!(snap_during_pref.adapter_id, adapter_a);
    assert_eq!(snap_during_pref.source_version.as_str(), "1.0.0");
    assert_eq!(snap_during_pref.state, RouteEntryState::Applied);

    let gen_after_cancel_pref = runtime.cancel_route_intent(&p1, route_id, 2).unwrap();
    assert_eq!(gen_after_cancel_pref, 3);
    let snap_after_cancel_pref = runtime.route_projection_snapshot(&p1, route_id).unwrap();
    assert_eq!(snap_after_cancel_pref.adapter_id, adapter_a);
    assert_eq!(snap_after_cancel_pref.source_version.as_str(), "1.0.0");
    assert_eq!(snap_after_cancel_pref.state, RouteEntryState::Applied);

    let structural_v3 = RouteDraft {
        adapter_id: adapter_b,
        source_version: VersionLabel::new("3.0.0").unwrap(),
        pure_preference_only: false,
        ..mixed_parent
    };
    let _t_struct = runtime
        .approve_route_draft(structural_v3, 1, 3, 3_000, 5_000)
        .unwrap();
    assert_eq!(
        runtime
            .route_projection_snapshot(&p1, route_id)
            .unwrap()
            .state,
        RouteEntryState::PendingApply
    );
    runtime.cancel_route_intent(&p1, route_id, 4).unwrap();
    let snap_after_struct_cancel = runtime.route_projection_snapshot(&p1, route_id).unwrap();
    assert_eq!(snap_after_struct_cancel.state, RouteEntryState::Disabled);
    assert_eq!(snap_after_struct_cancel.pending_target_rev, None);
    assert_eq!(snap_after_struct_cancel.adapter_id, adapter_a);
    assert_eq!(snap_after_struct_cancel.source_version.as_str(), "1.0.0");

    runtime.stop(ShutdownDeadline::from_millis(1_000)).unwrap();
}
