//! 路由别名与急停在准入时的独立核对（G14）。
//!
//! 预期来自 [11 号路由文档](../../../Docs/11-routing.md)：
//! - `RouteAlias`：每个已发布别名只能指到一个目标；不按大小写猜目标；显式默认规则是
//!   独立的获准路由，不用于修补失效的具体别名。
//! - 「一个逻辑视图内准入」：发送前复核已选别名到叶子的有效关系。
//! - 「slot 急停独立于路由发布」：只撤 slot 时先在 slot 的权威状态阻断新准入；投影即使
//!   保留该叶子的元数据，也不能开放已失效的凭证。
//!
//! 文档未规定拒绝的错误种类，所以拒绝只断言「准备或准入失败，且没有交出 key」。
//! 放行时核对交出的正是该叶子的合成 key，以确认解析到了正确的叶子。

mod common;

use common::direct_evidence;
use keynexus_core::{AuthBuffer, SecretInput};
use keynexus_host::{
    LocalNexusRuntime, LocalSettingSpec, LocalSlotAdmin, ModelSpec, NexusBuilder,
    VerifiedConnection, compile_route_projection,
};
use keynexus_types::limits::MAX_API_KEY_LEN;
use keynexus_types::{
    AllowedOperations, ApplicationId, AuthMode, BindingId, CanonicalDestination, DisplayLabel,
    EgressNetworkPolicy, EndpointId, IntegrationLevel, OperationKind, ProfileId, ProviderBinding,
    ProviderId, ProviderModelId, RouteAdapterId, RouteAliasDef, RouteAliasTarget, RouteDraft,
    RouteGroupDef, RouteGroupId, RouteGroupMemberRef, RouteId, RouteLeafTarget, RouteMode,
    RoutePolicyKind, SlotAccessPolicy, VersionLabel,
};

const ROUTE: RouteId = RouteId::from_bytes([0x52; 16]);

/// 一个叶子及其所在 slot：合成 key、目标地址与本地管理入口。
struct Leaf {
    target: RouteLeafTarget,
    destination: CanonicalDestination,
    host: &'static str,
    key: &'static [u8],
    admin: LocalSlotAdmin,
}

struct Host {
    runtime: LocalNexusRuntime,
    profile: ProfileId,
    leaves: Vec<Leaf>,
}

/// 起一个宿主，含三条设置，各有一个模型和一把合成 key。
fn start_host() -> Host {
    let profile = ProfileId::new("sdk-check").unwrap();
    let mut builder = NexusBuilder::new(ApplicationId::new("sdk-check-routes").unwrap());
    builder
        .register_profile(profile.clone(), DisplayLabel::new("Route Check").unwrap())
        .unwrap();
    let specs: [(u8, &'static str, &'static [u8]); 3] = [
        (0x61, "a.example.invalid", b"kf-sdk-check-key-a"),
        (0x62, "b.example.invalid", b"kf-sdk-check-key-b"),
        (0x63, "c.example.invalid", b"kf-sdk-check-key-c"),
    ];
    let mut registered = Vec::new();
    for (seed, host, key) in specs {
        let destination = CanonicalDestination::parse_https(&format!("https://{host}/v1")).unwrap();
        let binding = ProviderBinding {
            binding_id: BindingId::from_bytes([seed; 16]),
            provider_id: ProviderId::new("openai").unwrap(),
            endpoint_id: EndpointId::new("primary").unwrap(),
            destination: destination.clone(),
            auth_mode: AuthMode::ApiKey,
            allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        };
        let reg = builder
            .register_local_setting(
                &profile,
                LocalSettingSpec {
                    label: DisplayLabel::new("Route Leaf").unwrap(),
                    slot_label: None,
                    binding: binding.clone(),
                    access_policy: SlotAccessPolicy::private(),
                    initial_models: vec![ModelSpec {
                        provider_model_id: ProviderModelId::new("model").unwrap(),
                        label: DisplayLabel::new("Model").unwrap(),
                        operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                        enabled: true,
                    }],
                },
            )
            .unwrap();
        registered.push((reg, binding, destination, host, key));
    }
    let runtime = builder.start_local().unwrap().runtime;
    let leaves = registered
        .into_iter()
        .map(|(reg, binding, destination, host, key)| {
            let admin = runtime.local_admin(reg.slot_id).unwrap();
            admin
                .set_local(0, SecretInput::from_bytes(key).unwrap())
                .unwrap();
            Leaf {
                target: RouteLeafTarget {
                    setting_id: reg.setting_id,
                    model_entry_id: reg.model_entry_ids[0],
                    binding_id: binding.binding_id,
                    operation: OperationKind::OpenAiResponses,
                    is_gateway_entry: false,
                    opaque_downstream_accepted: false,
                },
                destination,
                host,
                key,
                admin,
            }
        })
        .collect();
    Host {
        runtime,
        profile,
        leaves,
    }
}

fn alias(name: &str, target: RouteAliasTarget, default: bool) -> RouteAliasDef {
    RouteAliasDef {
        wire_model_id: ProviderModelId::new(name).unwrap(),
        target,
        is_explicit_default: default,
        enabled: true,
    }
}

/// 审批并安装一份路由草稿（首个版本）。
fn publish(host: &Host, mode: RouteMode, aliases: Vec<RouteAliasDef>, groups: Vec<RouteGroupDef>) {
    let draft = RouteDraft {
        route_id: ROUTE,
        profile_id: host.profile.clone(),
        adapter_id: RouteAdapterId::from_bytes([0x41; 16]),
        source_version: VersionLabel::new("1.0.0").unwrap(),
        mode,
        verification_level: IntegrationLevel::RouteEgress,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        aliases,
        groups,
        uninterpreted_semantics: Vec::new(),
        pure_preference_only: false,
        estimated_projection_bytes: 0,
    };
    let ticket = host
        .runtime
        .approve_route_draft(draft.clone(), 0, 0, 1_000, 10_000)
        .expect("合法草稿须获批");
    let prepared = compile_route_projection(&draft).unwrap();
    host.runtime
        .publish_route_projection(ticket, prepared, 1_100)
        .expect("获批草稿须能安装");
}

/// 以 `wire` 名称请求叶子 `i`。放行时返回交出的 key；准备或准入被拒时返回 `None`，
/// 并确认被拒时缓冲区为空。
fn attempt(host: &Host, wire: &str, i: usize) -> Option<Vec<u8>> {
    let leaf = &host.leaves[i];
    let wire = ProviderModelId::new(wire).unwrap();
    let attempt = host
        .runtime
        .prepare_route_attempt(&host.profile, ROUTE, Some(&wire), leaf.target)
        .ok()?;
    let conn = VerifiedConnection::verify_route_with_egress_policy(
        &attempt,
        &direct_evidence(&leaf.destination, leaf.host),
        &EgressNetworkPolicy::public_direct(),
    )
    .expect("目标地址与绑定一致，连接核验须通过");
    let mut buf = AuthBuffer::<MAX_API_KEY_LEN>::new();
    let outcome = host
        .runtime
        .admit_route_attempt_into(&attempt, &conn, &mut buf);
    let key = match outcome {
        Ok(_) => Some(buf.as_bytes().to_vec()),
        Err(_) => {
            assert!(buf.is_empty(), "准入被拒时不得留下 key");
            None
        }
    };
    buf.clear();
    attempt.finish();
    key
}

fn admits(host: &Host, wire: &str, i: usize) -> bool {
    match attempt(host, wire, i) {
        Some(key) => {
            assert_eq!(key, host.leaves[i].key, "放行时交出的须是该叶子的 key");
            true
        }
        None => false,
    }
}

#[test]
fn aliases_match_exactly_and_case_variants_are_other_names() {
    let host = start_host();
    let [a, b] = [0, 1].map(|i| host.leaves[i].target);
    publish(
        &host,
        RouteMode::Aggregation,
        vec![
            alias("fast-a", RouteAliasTarget::Leaf(a), false),
            alias("Fast-B", RouteAliasTarget::Leaf(b), false),
        ],
        Vec::new(),
    );

    assert!(admits(&host, "fast-a", 0), "精确别名须放行其叶子");
    assert!(admits(&host, "Fast-B", 1), "精确别名须放行其叶子");
    assert!(!admits(&host, "fast-a", 1), "别名不得放行其他叶子");
    // 不按大小写猜目标：大小写不同的名字不是已发布别名，没有默认项时一律拒绝。
    for (wire, i) in [("Fast-A", 0), ("FAST-A", 0), ("fast-b", 1), ("FAST-B", 1)] {
        assert!(!admits(&host, wire, i), "{wire} 不得被当作已发布别名");
    }
}

#[test]
fn a_case_variant_never_reaches_the_named_leaf_even_with_a_default() {
    let host = start_host();
    let [a, b] = [0, 1].map(|i| host.leaves[i].target);
    publish(
        &host,
        RouteMode::Aggregation,
        vec![
            alias("fast-a", RouteAliasTarget::Leaf(a), false),
            alias("default", RouteAliasTarget::Leaf(b), true),
        ],
        Vec::new(),
    );

    // 有显式默认时，未发布的名字至多走默认叶子 B，不能被折叠成 fast-a 而放行 A。
    assert!(
        !admits(&host, "Fast-A", 0),
        "大小写变体不得放行 fast-a 的叶子"
    );
    assert!(admits(&host, "fast-a", 0), "精确别名仍须放行其叶子");
}

#[test]
fn a_group_alias_admits_only_its_members() {
    let host = start_host();
    let [a, b] = [0, 1].map(|i| host.leaves[i].target);
    let group_id = RouteGroupId::from_bytes([0x47; 16]);
    publish(
        &host,
        RouteMode::Group,
        vec![alias("pool", RouteAliasTarget::Group(group_id), false)],
        vec![RouteGroupDef {
            group_id,
            public_alias: None,
            enabled: true,
            policy_kind: RoutePolicyKind::Order,
            members: vec![RouteGroupMemberRef::Leaf(a), RouteGroupMemberRef::Leaf(b)],
        }],
    );

    assert!(admits(&host, "pool", 0), "组成员 A 须放行");
    assert!(admits(&host, "pool", 1), "组成员 B 须放行");
    assert!(!admits(&host, "pool", 2), "不在组内的叶子 C 不得放行");
}

#[test]
fn a_slot_emergency_stop_blocks_only_that_member_of_a_group() {
    let host = start_host();
    let [a, b] = [0, 1].map(|i| host.leaves[i].target);
    let group_id = RouteGroupId::from_bytes([0x47; 16]);
    publish(
        &host,
        RouteMode::Group,
        vec![alias("pool", RouteAliasTarget::Group(group_id), false)],
        vec![RouteGroupDef {
            group_id,
            public_alias: None,
            enabled: true,
            policy_kind: RoutePolicyKind::Order,
            members: vec![RouteGroupMemberRef::Leaf(a), RouteGroupMemberRef::Leaf(b)],
        }],
    );
    assert!(admits(&host, "pool", 0), "急停前 A 须放行");

    // 只在 slot 上急停 A，不重新发布路由。
    host.leaves[0].admin.block_and_disarm().unwrap();

    assert!(!admits(&host, "pool", 0), "急停后经组别名不得放行 A");
    assert!(admits(&host, "pool", 1), "同组的 B 须继续放行");
}
