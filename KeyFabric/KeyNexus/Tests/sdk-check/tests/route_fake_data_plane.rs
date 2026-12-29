//! KF-17 假数据面：用 mock 发送端与假上游对照路由投影。
//!
//! 依据 [11 号路由文档 §5「开工与验收」](../../../Docs/11-routing.md)：
//! 用另一 mock 发送端验证「聚合别名绑定一项」「代表性显式组/嵌套组映射多项」
//! 「各次尝试单 slot」；同产品两条连接都有 `fast`，聚合的两个公开别名分别指到 A 与 B；
//! 删除 A 的别名或轮换 A，与 B 的 Key 和直接选择无关；模拟源版本变化与在途请求；
//! 先核对假上游接收的 `(routeRev, settingId, bindingId, operation, credentialRev,
//! providerModelId)` 与请求实际路径。版本只作测试侧关联证据，不发给任何供应商。
//!
//! mock 发送端只走 KeyNexus 的公开入口：准备尝试、核验连接、准入取 key，然后把一次
//! 「请求」交给按目标地址区分的假上游。组的成员由发送端按外部策略（这里取顺序策略
//! 的首个可用成员）选定，KeyNexus 只复核所选叶子。只使用合成 key。

#[path = "route_fake_data_plane/cc_switch.rs"]
mod cc_switch;
mod common;

use std::collections::BTreeMap;

use common::direct_evidence;
use keynexus_core::{AuthBuffer, SecretInput};
use keynexus_host::{
    LocalNexusRuntime, LocalSettingSpec, LocalSlotAdmin, ModelSpec, NexusBuilder, SelectionSpec,
    VerifiedConnection, compile_route_projection,
};
use keynexus_types::limits::MAX_API_KEY_LEN;
use keynexus_types::{
    AllowedOperations, ApplicationId, AuthMode, BindingId, CanonicalDestination, DisplayLabel,
    EgressNetworkPolicy, EndpointId, IntegrationLevel, OperationKind, ProfileId, ProviderBinding,
    ProviderId, ProviderModelId, RouteAdapterId, RouteAliasDef, RouteAliasTarget, RouteDraft,
    RouteGroupDef, RouteGroupId, RouteGroupMemberRef, RouteId, RouteLeafTarget, RouteMode,
    RoutePolicyKind, SettingId, SlotAccessPolicy, VersionLabel,
};

const AGGREGATION: RouteId = RouteId::from_bytes([0x51; 16]);
const GROUPS: RouteId = RouteId::from_bytes([0x52; 16]);
const POOL: RouteGroupId = RouteGroupId::from_bytes([0x61; 16]);
const OUTER: RouteGroupId = RouteGroupId::from_bytes([0x62; 16]);
const A: usize = 0;
const B: usize = 1;
const C: usize = 2;

/// 假上游收到的一次请求：测试侧关联证据、实际目标与交出的 key。
#[derive(Clone, Debug, Eq, PartialEq)]
struct Delivery {
    route_rev: Option<u64>,
    setting_id: SettingId,
    binding_id: BindingId,
    operation: OperationKind,
    credential_rev: u64,
    provider_model_id: String,
    destination: String,
    key: Vec<u8>,
}

/// 按目标地址记录收到的请求。每个地址对应一个供应商连接。
#[derive(Default)]
struct FakeUpstream {
    received: BTreeMap<String, Vec<Delivery>>,
}

impl FakeUpstream {
    fn accept(&mut self, delivery: Delivery) {
        self.received
            .entry(delivery.destination.clone())
            .or_default()
            .push(delivery);
    }

    fn total(&self) -> usize {
        self.received.values().map(Vec::len).sum()
    }
}

struct Leaf {
    target: RouteLeafTarget,
    destination: CanonicalDestination,
    host: &'static str,
    model: &'static str,
    admin: LocalSlotAdmin,
}

struct Plane {
    runtime: LocalNexusRuntime,
    profile: ProfileId,
    leaves: Vec<Leaf>,
    upstream: FakeUpstream,
}

fn synthetic_key(leaf: usize, generation: u32) -> Vec<u8> {
    format!("kf-fake-plane-{}-{generation}", ["a", "b", "c"][leaf]).into_bytes()
}

/// 三条连接：A、B 同为 `fast`（同产品两条连接），C 为 `slow`。各设一把合成 key。
fn start() -> Plane {
    let profile = ProfileId::new("fake-plane").unwrap();
    let mut builder = NexusBuilder::new(ApplicationId::new("fake-route-plane").unwrap());
    builder
        .register_profile(profile.clone(), DisplayLabel::new("Fake Plane").unwrap())
        .unwrap();
    let specs = [
        (0x71u8, "a.upstream.invalid", "fast"),
        (0x72, "b.upstream.invalid", "fast"),
        (0x73, "c.upstream.invalid", "slow"),
    ];
    let mut registered = Vec::new();
    for (seed, host, model) in specs {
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
                    label: DisplayLabel::new("Fake Connection").unwrap(),
                    slot_label: None,
                    binding: binding.clone(),
                    access_policy: SlotAccessPolicy::private(),
                    initial_models: vec![ModelSpec {
                        provider_model_id: ProviderModelId::new(model).unwrap(),
                        label: DisplayLabel::new("Model").unwrap(),
                        operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                        enabled: true,
                    }],
                },
            )
            .unwrap();
        registered.push((reg, binding.binding_id, destination, host, model));
    }
    let runtime = builder.start_local().unwrap().runtime;
    let leaves = registered
        .into_iter()
        .enumerate()
        .map(|(i, (reg, binding_id, destination, host, model))| {
            let admin = runtime.local_admin(reg.slot_id).unwrap();
            admin
                .set_local(0, SecretInput::from_bytes(&synthetic_key(i, 1)).unwrap())
                .unwrap();
            Leaf {
                target: RouteLeafTarget {
                    setting_id: reg.setting_id,
                    model_entry_id: reg.model_entry_ids[0],
                    binding_id,
                    operation: OperationKind::OpenAiResponses,
                    is_gateway_entry: false,
                    opaque_downstream_accepted: false,
                },
                destination,
                host,
                model,
                admin,
            }
        })
        .collect();
    Plane {
        runtime,
        profile,
        leaves,
        upstream: FakeUpstream::default(),
    }
}

fn alias(name: &str, target: RouteAliasTarget) -> RouteAliasDef {
    RouteAliasDef {
        wire_model_id: ProviderModelId::new(name).unwrap(),
        target,
        is_explicit_default: false,
        enabled: true,
    }
}

impl Plane {
    fn leaf(&self, i: usize) -> RouteLeafTarget {
        self.leaves[i].target
    }

    fn draft(
        &self,
        route: RouteId,
        mode: RouteMode,
        version: &str,
        aliases: Vec<RouteAliasDef>,
        groups: Vec<RouteGroupDef>,
    ) -> RouteDraft {
        RouteDraft {
            route_id: route,
            profile_id: self.profile.clone(),
            adapter_id: RouteAdapterId::from_bytes([0x41; 16]),
            source_version: VersionLabel::new(version).unwrap(),
            mode,
            verification_level: IntegrationLevel::RouteEgress,
            allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
            aliases,
            groups,
            uninterpreted_semantics: Vec::new(),
            pure_preference_only: false,
            estimated_projection_bytes: 0,
        }
    }

    /// 聚合路由：`fast-a` → A，`fast-b` → B（`with_a` 为假时删去 A 的别名）。
    fn aggregation(&self, version: &str, with_a: bool) -> RouteDraft {
        let mut aliases = Vec::new();
        if with_a {
            aliases.push(alias("fast-a", RouteAliasTarget::Leaf(self.leaf(A))));
        }
        aliases.push(alias("fast-b", RouteAliasTarget::Leaf(self.leaf(B))));
        self.draft(
            AGGREGATION,
            RouteMode::Aggregation,
            version,
            aliases,
            Vec::new(),
        )
    }

    /// 组路由：`pool` = {A, B}，`outer` = {pool, C}。
    fn groups(&self, version: &str) -> RouteDraft {
        let group = |id, members| RouteGroupDef {
            group_id: id,
            public_alias: None,
            enabled: true,
            policy_kind: RoutePolicyKind::Order,
            members,
        };
        self.draft(
            GROUPS,
            RouteMode::Group,
            version,
            vec![
                alias("pool", RouteAliasTarget::Group(POOL)),
                alias("outer", RouteAliasTarget::Group(OUTER)),
            ],
            vec![
                group(
                    POOL,
                    vec![
                        RouteGroupMemberRef::Leaf(self.leaf(A)),
                        RouteGroupMemberRef::Leaf(self.leaf(B)),
                    ],
                ),
                group(
                    OUTER,
                    vec![
                        RouteGroupMemberRef::NestedGroup(POOL),
                        RouteGroupMemberRef::Leaf(self.leaf(C)),
                    ],
                ),
            ],
        )
    }

    /// 以当前路由代际审批并在发送端安装一份草稿，返回安装后的 `routeRev`。
    fn install(&self, draft: RouteDraft) -> u64 {
        let route = draft.route_id;
        let (rev, intent) = self
            .runtime
            .route_projection_snapshot(&self.profile, route)
            .map_or((0, 0), |s| (s.active_route_rev, s.route_intent_gen));
        let ticket = self
            .runtime
            .approve_route_draft(draft.clone(), rev, intent, 1_000, 10_000)
            .expect("合法草稿须获批");
        let prepared = compile_route_projection(&draft).unwrap();
        self.runtime
            .publish_route_projection(ticket, prepared, 1_100)
            .expect("获批草稿须能安装");
        self.route_rev(route)
    }

    fn route_rev(&self, route: RouteId) -> u64 {
        self.runtime
            .route_projection_snapshot(&self.profile, route)
            .unwrap()
            .active_route_rev
    }

    /// mock 发送端：经路由 `route` 以 `wire` 名称请求叶子 `i`，成功时把请求交给假上游。
    fn send(&mut self, route: RouteId, wire: &str, i: usize) -> Option<Delivery> {
        let leaf = &self.leaves[i];
        let wire = ProviderModelId::new(wire).unwrap();
        let attempt = self
            .runtime
            .prepare_route_attempt(&self.profile, route, Some(&wire), leaf.target)
            .ok()?;
        let conn = VerifiedConnection::verify_route_with_egress_policy(
            &attempt,
            &direct_evidence(&leaf.destination, leaf.host),
            &EgressNetworkPolicy::public_direct(),
        )
        .expect("目标与绑定一致，连接核验须通过");
        let mut buf = AuthBuffer::<MAX_API_KEY_LEN>::new();
        let admitted = self
            .runtime
            .admit_route_attempt_into(&attempt, &conn, &mut buf);
        let delivery = admitted.ok().map(|d| Delivery {
            route_rev: Some(attempt.route_rev()),
            setting_id: d.setting_id,
            binding_id: attempt.binding_id(),
            operation: d.operation,
            credential_rev: d.admission.credential_rev,
            provider_model_id: d.provider_model_id.as_str().to_owned(),
            destination: d.destination.to_string(),
            key: buf.as_bytes().to_vec(),
        });
        if delivery.is_none() {
            assert!(buf.is_empty(), "准入被拒时不得留下 key");
        }
        buf.clear();
        attempt.finish();
        if let Some(d) = &delivery {
            self.upstream.accept(d.clone());
        }
        delivery
    }

    /// 不经路由的直接选择：宿主确认选择叶子 `i` 后派发。
    fn send_direct(&mut self, i: usize, expected_selection_rev: u64) -> Delivery {
        let leaf = &self.leaves[i];
        self.runtime
            .confirm_selection(
                expected_selection_rev,
                SelectionSpec {
                    profile_id: self.profile.clone(),
                    setting_id: leaf.target.setting_id,
                    model_entry_id: Some(leaf.target.model_entry_id),
                    operation: OperationKind::OpenAiResponses,
                },
            )
            .expect("直接选择须成功");
        let attempt = self
            .runtime
            .prepare_selected_dispatch(&self.profile)
            .unwrap();
        let conn = VerifiedConnection::verify_with_egress_policy(
            &attempt,
            &direct_evidence(&leaf.destination, leaf.host),
            &EgressNetworkPolicy::public_direct(),
        )
        .unwrap();
        let mut buf = AuthBuffer::<MAX_API_KEY_LEN>::new();
        let d = self
            .runtime
            .admit_prepared_auth_into(&attempt, &conn, &mut buf)
            .expect("直接选择须准入");
        let delivery = Delivery {
            route_rev: None,
            setting_id: d.setting_id,
            binding_id: leaf.target.binding_id,
            operation: d.operation,
            credential_rev: d.admission.credential_rev,
            provider_model_id: d.provider_model_id.as_str().to_owned(),
            destination: d.destination.to_string(),
            key: buf.as_bytes().to_vec(),
        };
        buf.clear();
        attempt.finish();
        self.upstream.accept(delivery.clone());
        delivery
    }

    /// 叶子 `i` 在给定路由代际、凭证代际与 key 代数下应有的投递。
    fn expected(
        &self,
        i: usize,
        route_rev: Option<u64>,
        credential_rev: u64,
        generation: u32,
    ) -> Delivery {
        let leaf = &self.leaves[i];
        Delivery {
            route_rev,
            setting_id: leaf.target.setting_id,
            binding_id: leaf.target.binding_id,
            operation: OperationKind::OpenAiResponses,
            credential_rev,
            provider_model_id: leaf.model.to_owned(),
            destination: leaf.destination.to_string(),
            key: synthetic_key(i, generation),
        }
    }

    /// 轮换叶子 `i` 的 key，返回新的凭证代际。
    fn rotate(&self, i: usize, if_rev: u64, generation: u32) -> u64 {
        self.leaves[i]
            .admin
            .set_local(
                if_rev,
                SecretInput::from_bytes(&synthetic_key(i, generation)).unwrap(),
            )
            .expect("轮换须成功")
    }
}

#[test]
fn aliases_and_groups_each_reach_one_slot_with_matching_evidence() {
    let mut p = start();
    let agg_rev = p.install(p.aggregation("1.0.0", true));
    let grp_rev = p.install(p.groups("1.0.0"));

    // 聚合别名各绑一项，假上游收到的关联证据逐项对得上。
    assert_eq!(
        p.send(AGGREGATION, "fast-a", A),
        Some(p.expected(A, Some(agg_rev), 1, 1))
    );
    assert_eq!(
        p.send(AGGREGATION, "fast-b", B),
        Some(p.expected(B, Some(agg_rev), 1, 1))
    );
    assert_eq!(p.send(AGGREGATION, "fast-a", B), None, "聚合别名只绑一项");

    // 显式组映射多项：外部策略可选组内任一成员，每次尝试只到一个 slot。
    assert_eq!(
        p.send(GROUPS, "pool", A),
        Some(p.expected(A, Some(grp_rev), 1, 1))
    );
    assert_eq!(
        p.send(GROUPS, "pool", B),
        Some(p.expected(B, Some(grp_rev), 1, 1))
    );
    assert_eq!(p.send(GROUPS, "pool", C), None, "组外叶子不得放行");

    // 嵌套组：outer 展开为 A、B、C。
    for i in [A, B, C] {
        assert_eq!(
            p.send(GROUPS, "outer", i),
            Some(p.expected(i, Some(grp_rev), 1, 1))
        );
    }

    // 每个假上游只收到自己那把 key，没有跨 slot 投递。
    for (destination, deliveries) in &p.upstream.received {
        let owner = p
            .leaves
            .iter()
            .position(|l| l.destination.to_string() == *destination)
            .unwrap();
        for d in deliveries {
            assert_eq!(
                d.key,
                synthetic_key(owner, 1),
                "{destination} 收到了其他 slot 的 key"
            );
        }
    }
    assert_eq!(p.upstream.total(), 7);
}

#[test]
fn rotating_or_unaliasing_a_leaves_b_and_its_direct_selection_untouched() {
    let mut p = start();
    let agg_rev = p.install(p.aggregation("1.0.0", true));
    let grp_rev = p.install(p.groups("1.0.0"));

    let b_alias = p.send(AGGREGATION, "fast-b", B).unwrap();
    let b_group = p.send(GROUPS, "pool", B).unwrap();
    let b_direct = p.send_direct(B, 0);
    assert_eq!(b_direct, p.expected(B, None, 1, 1));

    // 轮换 A：A 的下一次请求带新 key 与新凭证代际；B 的三条路径完全不变。
    let a_rev = p.rotate(A, 1, 2);
    assert_eq!(
        p.send(AGGREGATION, "fast-a", A),
        Some(p.expected(A, Some(agg_rev), a_rev, 2))
    );
    assert_eq!(
        p.send(GROUPS, "pool", A),
        Some(p.expected(A, Some(grp_rev), a_rev, 2))
    );
    assert_eq!(p.send(AGGREGATION, "fast-b", B).as_ref(), Some(&b_alias));
    assert_eq!(p.send(GROUPS, "pool", B).as_ref(), Some(&b_group));
    assert_eq!(p.send_direct(B, 1), b_direct);

    // 删除 A 的别名：fast-a 不再放行；fast-b 只多了新的路由代际，其余不变。
    let new_rev = p.install(p.aggregation("1.0.0", false));
    assert!(new_rev > agg_rev, "结构变化后路由代际须前进");
    assert_eq!(
        p.send(AGGREGATION, "fast-a", A),
        None,
        "已删除的别名不得放行"
    );
    assert_eq!(
        p.send(AGGREGATION, "fast-b", B),
        Some(Delivery {
            route_rev: Some(new_rev),
            ..b_alias
        })
    );
    assert_eq!(
        p.send(GROUPS, "pool", B).as_ref(),
        Some(&b_group),
        "另一条路由不受影响"
    );
    assert_eq!(p.send_direct(B, 2), b_direct);
}

#[test]
fn an_admitted_request_keeps_its_credential_and_the_next_one_gets_the_new_one() {
    let mut p = start();
    let agg_rev = p.install(p.aggregation("1.0.0", true));

    // 在途请求：已准入的一次带走当时的 key；轮换后下一次才拿新 key。
    let in_flight = p.send(AGGREGATION, "fast-a", A).unwrap();
    let a_rev = p.rotate(A, 1, 2);
    assert_eq!(in_flight, p.expected(A, Some(agg_rev), 1, 1));
    assert_eq!(
        p.send(AGGREGATION, "fast-a", A),
        Some(p.expected(A, Some(agg_rev), a_rev, 2))
    );
}

#[test]
fn a_source_version_change_moves_the_evidence_to_the_new_route_rev() {
    let mut p = start();
    let first = p.install(p.aggregation("1.0.0", true));
    assert_eq!(
        p.send(AGGREGATION, "fast-a", A),
        Some(p.expected(A, Some(first), 1, 1))
    );

    let second = p.install(p.aggregation("1.1.0", true));
    assert!(second > first, "源版本变化后路由代际须前进");
    let snapshot = p
        .runtime
        .route_projection_snapshot(&p.profile, AGGREGATION)
        .unwrap();
    assert_eq!(snapshot.source_version.as_str(), "1.1.0");
    assert_eq!(
        p.send(AGGREGATION, "fast-a", A),
        Some(p.expected(A, Some(second), 1, 1))
    );
    assert_eq!(
        p.send(AGGREGATION, "fast-b", B),
        Some(p.expected(B, Some(second), 1, 1))
    );
}
