//! 路由图结构规则的独立核对。
//!
//! 预期来自 [11 号路由文档](../../../Docs/11-routing.md)，不取自 SDK 常量：
//! - 「初版候选限额」：每 profile 至多 128 个组、单组 64 个直接成员、深度 8、
//!   每个组展开最多 256 个不同叶子、总边数（候选）1024，另有投影字节预算；
//!   「超限拒绝受影响的结构化发布，不截断后运行」。
//! - 「验证和发布」：冷路径检查别名冲突、重复成员、缺失引用、嵌套环与深度。
//! - `RouteAlias`：每个已发布别名只能指到一个目标；不按大小写猜目标。
//!
//! 被测入口是公开的纯函数 `keynexus_host::compile_route_projection`：对一份草稿做
//! 结构校验并编译投影，不需要运行中的宿主。每项都在限额处（须接受）与超出 1 处
//! （须拒绝）各测一次。文档只写「拒绝」，未规定错误种类，所以拒绝只断言 `Err`。

use keynexus_host::compile_route_projection;
use keynexus_types::{
    AllowedOperations, BindingId, IntegrationLevel, ModelEntryId, OperationKind, ProfileId,
    ProviderModelId, RouteAdapterId, RouteAliasDef, RouteAliasTarget, RouteDraft, RouteGroupDef,
    RouteGroupId, RouteGroupMemberRef, RouteId, RouteLeafTarget, RouteMode, RoutePolicyKind,
    SettingId, VersionLabel,
};

const GROUPS_PER_PROFILE: usize = 128;
const DIRECT_MEMBERS: usize = 64;
const DEPTH: usize = 8;
const EXPANDED_LEAVES: usize = 256;
const TOTAL_EDGES: usize = 1024;

/// 第 `n` 个合成叶子：同一绑定与操作下，按 `n` 区分设置与模型条目。
fn leaf(n: u32) -> RouteLeafTarget {
    let mut id = [0u8; 16];
    id[..4].copy_from_slice(&n.to_be_bytes());
    let mut model = id;
    model[15] = 0x4d;
    RouteLeafTarget {
        setting_id: SettingId::from_bytes(id),
        model_entry_id: ModelEntryId::from_bytes(model),
        binding_id: BindingId::from_bytes([0x42; 16]),
        operation: OperationKind::OpenAiResponses,
        is_gateway_entry: false,
        opaque_downstream_accepted: false,
    }
}

fn group_id(n: u32) -> RouteGroupId {
    let mut id = [0x47u8; 16];
    id[..4].copy_from_slice(&n.to_be_bytes());
    RouteGroupId::from_bytes(id)
}

fn group(n: u32, members: Vec<RouteGroupMemberRef>) -> RouteGroupDef {
    RouteGroupDef {
        group_id: group_id(n),
        public_alias: None,
        enabled: true,
        policy_kind: RoutePolicyKind::Order,
        members,
    }
}

fn leaves(range: std::ops::Range<u32>) -> Vec<RouteGroupMemberRef> {
    range.map(|n| RouteGroupMemberRef::Leaf(leaf(n))).collect()
}

fn alias(name: &str, target: RouteAliasTarget) -> RouteAliasDef {
    RouteAliasDef {
        wire_model_id: ProviderModelId::new(name).unwrap(),
        target,
        is_explicit_default: false,
        enabled: true,
    }
}

fn draft(aliases: Vec<RouteAliasDef>, groups: Vec<RouteGroupDef>) -> RouteDraft {
    RouteDraft {
        route_id: RouteId::from_bytes([0x52; 16]),
        profile_id: ProfileId::new("sdk-check").unwrap(),
        adapter_id: RouteAdapterId::from_bytes([0x41; 16]),
        source_version: VersionLabel::new("0.0.0").unwrap(),
        mode: RouteMode::Group,
        verification_level: IntegrationLevel::RouteEgress,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        aliases,
        groups,
        uninterpreted_semantics: Vec::new(),
        pure_preference_only: false,
        estimated_projection_bytes: 0,
    }
}

fn accepts(d: &RouteDraft) -> bool {
    compile_route_projection(d).is_ok()
}

/// `count` 个互不嵌套的组，每组一个独立叶子。
fn flat_groups(count: u32) -> RouteDraft {
    let groups = (0..count).map(|n| group(n, leaves(n..n + 1))).collect();
    draft(Vec::new(), groups)
}

/// `levels` 层的嵌套链：组 0 含组 1，……，最内层含一个叶子。
fn nested_chain(levels: u32) -> RouteDraft {
    let groups = (0..levels)
        .map(|n| {
            let members = if n + 1 == levels {
                leaves(0..1)
            } else {
                vec![RouteGroupMemberRef::NestedGroup(group_id(n + 1))]
            };
            group(n, members)
        })
        .collect();
    draft(Vec::new(), groups)
}

/// 根组含若干子组，子组共展开出 `total` 个不同叶子（每个子组至多 64 个）。
fn expanded(total: u32) -> RouteDraft {
    let mut groups = Vec::new();
    let mut root = Vec::new();
    let mut next = 0;
    let mut child = 1;
    while next < total {
        let end = (next + DIRECT_MEMBERS as u32).min(total);
        groups.push(group(child, leaves(next..end)));
        root.push(RouteGroupMemberRef::NestedGroup(group_id(child)));
        next = end;
        child += 1;
    }
    groups.push(group(0, root));
    draft(Vec::new(), groups)
}

/// 共 `total` 条边：若干组各至多 64 个直接成员，叶子互不重复。
fn edges(total: u32) -> RouteDraft {
    let mut groups = Vec::new();
    let mut next = 0;
    let mut n = 0;
    while next < total {
        let end = (next + DIRECT_MEMBERS as u32).min(total);
        groups.push(group(n, leaves(next..end)));
        next = end;
        n += 1;
    }
    draft(Vec::new(), groups)
}

#[test]
fn groups_per_draft_stop_at_128() {
    assert!(
        accepts(&flat_groups(GROUPS_PER_PROFILE as u32)),
        "128 个组须接受"
    );
    assert!(
        !accepts(&flat_groups(GROUPS_PER_PROFILE as u32 + 1)),
        "129 个组须拒绝"
    );
}

#[test]
fn direct_members_stop_at_64() {
    let at = draft(Vec::new(), vec![group(0, leaves(0..DIRECT_MEMBERS as u32))]);
    let over = draft(
        Vec::new(),
        vec![group(0, leaves(0..DIRECT_MEMBERS as u32 + 1))],
    );
    assert!(accepts(&at), "64 个直接成员须接受");
    assert!(!accepts(&over), "65 个直接成员须拒绝");
}

#[test]
fn nesting_depth_stops_at_8() {
    assert!(accepts(&nested_chain(DEPTH as u32)), "8 层嵌套须接受");
    assert!(!accepts(&nested_chain(DEPTH as u32 + 1)), "9 层嵌套须拒绝");
}

#[test]
fn nesting_depth_is_enforced_when_inner_groups_are_expanded_first() {
    // 把组 ID 倒过来编号：最外层 ID 最大，最内层 ID 最小。按 ID 顺序校验时会先展开内层，
    // 外层只能复用已展开的子树；深度仍须按整条链计算，不能因展开顺序而漏算。
    for levels in [DEPTH as u32, DEPTH as u32 + 1] {
        let mut d = nested_chain(levels);
        for g in &mut d.groups {
            let n = u32::from_be_bytes(g.group_id.as_bytes()[..4].try_into().unwrap());
            g.group_id = group_id(levels - 1 - n);
            for m in &mut g.members {
                if let RouteGroupMemberRef::NestedGroup(child) = m {
                    let c = u32::from_be_bytes(child.as_bytes()[..4].try_into().unwrap());
                    *child = group_id(levels - 1 - c);
                }
            }
        }
        assert_eq!(
            accepts(&d),
            levels as usize <= DEPTH,
            "内层先展开时 {levels} 层嵌套的判定与外层先展开时不同"
        );
    }
}

#[test]
fn expanded_distinct_leaves_stop_at_256() {
    assert!(
        accepts(&expanded(EXPANDED_LEAVES as u32)),
        "展开 256 个不同叶子须接受"
    );
    assert!(
        !accepts(&expanded(EXPANDED_LEAVES as u32 + 1)),
        "展开 257 个不同叶子须拒绝"
    );
}

#[test]
fn repeated_leaves_count_once_toward_the_expanded_limit() {
    // 「256 个不同叶子」按去重计：根组下 4 个子组共列出 256 个不同叶子，第 5 个子组
    // 重复其中 64 个。引用共 320 个，不同叶子仍为 256 个，须接受。
    let mut d = expanded(EXPANDED_LEAVES as u32);
    d.groups.push(group(100, leaves(0..DIRECT_MEMBERS as u32)));
    let root = d
        .groups
        .iter_mut()
        .find(|g| g.group_id == group_id(0))
        .unwrap();
    root.members
        .push(RouteGroupMemberRef::NestedGroup(group_id(100)));
    assert!(accepts(&d), "重复叶子只计一次");
}

#[test]
fn total_edges_stop_at_1024() {
    assert!(accepts(&edges(TOTAL_EDGES as u32)), "1024 条边须接受");
    assert!(!accepts(&edges(TOTAL_EDGES as u32 + 1)), "1025 条边须拒绝");
}

#[test]
fn an_oversized_projection_estimate_is_refused() {
    // 文档只说有字节预算、未给数值；任何预算都不应接受 usize::MAX 的估计。
    let mut d = draft(Vec::new(), vec![group(0, leaves(0..1))]);
    d.estimated_projection_bytes = usize::MAX;
    assert!(!accepts(&d), "超出任何预算的投影估计须拒绝");
}

#[test]
fn cycles_duplicates_and_missing_references_are_refused() {
    let cycle = draft(
        Vec::new(),
        vec![
            group(0, vec![RouteGroupMemberRef::NestedGroup(group_id(1))]),
            group(1, vec![RouteGroupMemberRef::NestedGroup(group_id(0))]),
        ],
    );
    assert!(!accepts(&cycle), "嵌套环须拒绝");

    let self_loop = draft(
        Vec::new(),
        vec![group(
            0,
            vec![
                RouteGroupMemberRef::Leaf(leaf(0)),
                RouteGroupMemberRef::NestedGroup(group_id(0)),
            ],
        )],
    );
    assert!(!accepts(&self_loop), "组包含自身须拒绝");

    let mut duplicate_members = leaves(0..2);
    duplicate_members.push(RouteGroupMemberRef::Leaf(leaf(0)));
    assert!(
        !accepts(&draft(Vec::new(), vec![group(0, duplicate_members)])),
        "重复成员须拒绝"
    );

    let missing_nested = draft(
        Vec::new(),
        vec![group(
            0,
            vec![
                RouteGroupMemberRef::Leaf(leaf(0)),
                RouteGroupMemberRef::NestedGroup(group_id(9)),
            ],
        )],
    );
    assert!(!accepts(&missing_nested), "引用不存在的组须拒绝");

    let missing_alias_target = draft(
        vec![alias("fast", RouteAliasTarget::Group(group_id(9)))],
        vec![group(0, leaves(0..1))],
    );
    assert!(!accepts(&missing_alias_target), "别名指向不存在的组须拒绝");
}

#[test]
fn each_alias_names_one_target_and_case_is_not_folded() {
    let one = RouteAliasTarget::Leaf(leaf(0));
    let other = RouteAliasTarget::Leaf(leaf(1));

    let conflict = draft(vec![alias("fast", one), alias("fast", other)], Vec::new());
    assert!(!accepts(&conflict), "同一别名指向两个目标须拒绝");

    // 不按大小写猜目标：大小写不同的两个别名是两个独立名字，各指一个目标。
    let distinct_case = draft(vec![alias("fast", one), alias("Fast", other)], Vec::new());
    assert!(accepts(&distinct_case), "大小写不同的别名须视为不同名字");
}

#[test]
fn an_accepted_draft_compiles_to_a_stable_digest() {
    // 同一草稿两次编译须得到同一摘要；改动一个成员须改变摘要。
    let d = expanded(EXPANDED_LEAVES as u32);
    let first = compile_route_projection(&d).unwrap();
    let second = compile_route_projection(&d).unwrap();
    assert_eq!(first.digest, second.digest, "同一草稿的摘要须稳定");

    let mut changed = d.clone();
    changed.groups[0].members[0] = RouteGroupMemberRef::Leaf(leaf(10_000));
    let third = compile_route_projection(&changed).unwrap();
    assert_ne!(first.digest, third.digest, "成员变化须改变摘要");
}
