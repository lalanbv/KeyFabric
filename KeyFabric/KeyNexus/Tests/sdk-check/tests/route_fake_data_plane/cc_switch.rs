//! CC Switch 的名字映射对照。
//!
//! `FakeSwitch` 按 CC Switch v4.0.47 与 v4.0.63 的 `mode/stack.rs` 独立写成：保留前缀的名字
//! 只解析到仍在名单里的那家，解不出就报错；没有前缀的名字归默认那家。它既产生交给映射的
//! 名单，也充当真正选路的一方。
//!
//! 核对两件事：KeyNexus 放行的，必须正是 CC Switch 选中的那家；名单里有的名字必须放行。

use std::collections::BTreeMap;

use keynexus_host::route_compat::cc_switch::{
    ClientName, Mode, NameTarget, PreparedRoute, ProviderModel, RouteOwner, SourceView, Surface,
    prepare_route_draft,
};
use keynexus_types::NexusError;

use super::*;

const ROUTE: RouteId = RouteId::from_bytes([0x53; 16]);
const CARDS: [&str; 3] = ["card-a", "card-b", "card-c"];

#[derive(Clone)]
struct FakeSwitch {
    surface: Surface,
    aggregation: bool,
    /// 名单里的供应商。
    members: Vec<usize>,
    default: usize,
    /// 故障转移队列；空表示关闭。
    queue: Vec<usize>,
    version: &'static str,
}

impl FakeSwitch {
    fn new(surface: Surface) -> Self {
        Self {
            surface,
            aggregation: true,
            members: vec![A, B, C],
            default: C,
            queue: Vec::new(),
            version: "c1",
        }
    }

    /// 每家的 key 永久登记，移出名单后仍占着位置。
    fn reserved_name(&self, i: usize, model: &str) -> String {
        let key = ["a", "b", "c"][i];
        match self.surface {
            Surface::ClaudeCode => format!("ccs-claude-{key}--{model}"),
            Surface::Codex => format!("ccs-{key}/{model}"),
        }
    }

    /// 收到名字后选中哪几家，按先后次序；空表示报错。
    fn resolve(&self, wire: &str) -> Vec<usize> {
        let split = match self.surface {
            Surface::ClaudeCode => wire
                .strip_prefix("ccs-claude-")
                .map(|rest| rest.split_once("--")),
            Surface::Codex => wire
                .strip_prefix("ccs-")
                .filter(|rest| rest.contains('/'))
                .map(|rest| rest.split_once('/')),
        };
        let Some(parts) = split else {
            return if self.aggregation || self.queue.is_empty() {
                vec![self.default]
            } else {
                self.queue.clone()
            };
        };
        let Some((key, _model)) = parts.filter(|_| self.aggregation) else {
            return Vec::new();
        };
        let found = ["a", "b", "c"].iter().position(|known| *known == key);
        found
            .filter(|i| self.members.contains(i))
            .into_iter()
            .collect()
    }

    /// 客户端已知的名字。
    fn names(&self, plane: &Plane) -> Vec<String> {
        let mut names = vec!["claude-sonnet".to_string(), "gpt".to_string()];
        if self.aggregation {
            for &i in &self.members {
                let name = self.reserved_name(i, plane.leaves[i].model);
                if self.surface == Surface::ClaudeCode {
                    names.push(format!("{name}[1m]"));
                }
                names.push(name);
            }
        }
        names
    }

    fn view(&self, plane: &Plane) -> SourceView {
        let card = |i: usize| ProviderModel {
            provider_id: CARDS[i].into(),
            upstream_model: plane.leaves[i].model.into(),
        };
        let names = self.names(plane).into_iter().enumerate();
        SourceView {
            product_version: "4.0.63".into(),
            source_version: VersionLabel::new(self.version).unwrap(),
            surface: self.surface,
            mode: if self.aggregation {
                Mode::Aggregation
            } else {
                Mode::Routing
            },
            names: names
                .map(|(n, wire)| ClientName {
                    target: if self.aggregation || self.queue.is_empty() {
                        NameTarget::One(card(self.resolve(&wire)[0]))
                    } else {
                        NameTarget::Queue {
                            group_id: RouteGroupId::from_bytes([n as u8 + 1; 16]),
                            members: self.resolve(&wire).into_iter().map(card).collect(),
                        }
                    },
                    wire_model_id: ProviderModelId::new(wire).unwrap(),
                })
                .collect(),
        }
    }

    fn map(&self, plane: &Plane, active: Option<&RouteDraft>) -> PreparedRoute {
        let owner = RouteOwner {
            route_id: ROUTE,
            profile_id: plane.profile.clone(),
            adapter_id: RouteAdapterId::from_bytes([0x42; 16]),
        };
        let leaves: BTreeMap<_, _> = (0..CARDS.len())
            .map(|i| {
                let card = ProviderModel {
                    provider_id: CARDS[i].into(),
                    upstream_model: plane.leaves[i].model.into(),
                };
                (card, plane.leaf(i))
            })
            .collect();
        prepare_route_draft(&owner, &self.view(plane), &leaves, active)
    }

    fn install(&self, plane: &Plane) -> RouteDraft {
        let draft = self.map(plane, None).draft;
        plane.install(draft.clone());
        draft
    }

    /// 逐个名字、逐个叶子核对放行结果，返回放行次数。
    fn check(&self, plane: &mut Plane) -> usize {
        let listed = self.names(plane);
        let mut wires = listed.clone();
        for i in [A, B, C] {
            for surface in [Surface::ClaudeCode, Surface::Codex] {
                let other = Self {
                    surface,
                    ..self.clone()
                };
                wires.push(other.reserved_name(i, plane.leaves[i].model));
                wires.push(other.reserved_name(i, "not-in-catalog"));
                wires.push(other.reserved_name(i, plane.leaves[i].model).to_uppercase());
            }
        }
        wires.extend(
            ["ccs-claude-z--fast", "ccs-z/fast", "ccs-claude-a", "other"].map(String::from),
        );
        let mut admitted = 0;
        for wire in &wires {
            let chosen = self.resolve(wire);
            for i in [A, B, C] {
                let delivery = plane.send(ROUTE, wire, i);
                if let Some(delivery) = &delivery {
                    admitted += 1;
                    assert!(chosen.contains(&i), "{wire} 不归 {}", CARDS[i]);
                    assert_eq!(delivery.key, synthetic_key(i, 1));
                    assert_eq!(delivery.provider_model_id, plane.leaves[i].model);
                }
                if listed.contains(wire) {
                    assert_eq!(
                        delivery.is_some(),
                        chosen.contains(&i),
                        "{wire} {}",
                        CARDS[i]
                    );
                }
            }
        }
        admitted
    }
}

#[test]
fn every_admission_agrees_with_what_cc_switch_resolves() {
    for (surface, names) in [(Surface::ClaudeCode, 8), (Surface::Codex, 5)] {
        let mut plane = start();
        let switch = FakeSwitch::new(surface);
        switch.install(&plane);
        // 名单在核对表里出现两次：一次是名单本身，一次是拼出的保留名字。
        assert_eq!(switch.check(&mut plane), names + 3);
    }
}

#[test]
fn a_withdrawn_member_is_refused_and_not_sent_to_the_default() {
    let mut plane = start();
    let mut switch = FakeSwitch::new(Surface::ClaudeCode);
    switch.install(&plane);
    let name = switch.reserved_name(A, "fast");
    assert!(plane.send(ROUTE, &name, A).is_some());

    switch.members = vec![B, C];
    switch.version = "c2";
    switch.install(&plane);
    switch.check(&mut plane);
    for i in [A, B, C] {
        assert!(plane.send(ROUTE, &name, i).is_none());
    }
}

#[test]
fn a_new_default_moves_plain_names_and_leaves_reserved_ones() {
    let mut plane = start();
    let mut switch = FakeSwitch::new(Surface::Codex);
    switch.install(&plane);
    let reserved = switch.reserved_name(A, "fast");
    assert!(plane.send(ROUTE, "gpt", C).is_some());

    switch.default = B;
    let draft = switch.map(&plane, None).draft;
    plane
        .runtime
        .approve_route_draft(draft.clone(), 1, 1, 1_000, 10_000)
        .unwrap();
    // 获批而未安装：旧的默认项不再放行，新的也还没有生效。
    for i in [B, C] {
        assert!(plane.send(ROUTE, "gpt", i).is_none());
    }
    plane.install(draft);
    assert!(plane.send(ROUTE, "gpt", B).is_some());
    assert!(plane.send(ROUTE, "gpt", C).is_none());
    assert!(plane.send(ROUTE, &reserved, A).is_some());
    switch.check(&mut plane);
}

#[test]
fn leaving_aggregation_ends_all_reserved_names() {
    let mut plane = start();
    let mut switch = FakeSwitch::new(Surface::ClaudeCode);
    switch.install(&plane);
    switch.aggregation = false;
    switch.install(&plane);
    // 只剩两个普通名字，各归默认那家。
    assert_eq!(switch.check(&mut plane), 2);
}

#[test]
fn a_reordered_queue_keeps_serving_and_a_smaller_one_does_not() {
    let mut plane = start();
    let mut switch = FakeSwitch::new(Surface::Codex);
    switch.aggregation = false;
    switch.queue = vec![A, B];
    let active = switch.install(&plane);
    assert_eq!(switch.check(&mut plane), 2 * 2);

    switch.queue = vec![B, A];
    let reordered = switch.map(&plane, Some(&active)).draft;
    assert!(reordered.pure_preference_only);
    plane
        .runtime
        .approve_route_draft(reordered.clone(), 1, 1, 1_000, 10_000)
        .unwrap();
    assert!(
        plane.send(ROUTE, "gpt", A).is_some(),
        "只改次序不得中断服务"
    );
    plane.install(reordered.clone());
    assert_eq!(switch.check(&mut plane), 2 * 2);

    switch.queue = vec![B];
    let smaller = switch.map(&plane, Some(&reordered)).draft;
    assert!(!smaller.pure_preference_only);
    plane.install(smaller);
    assert!(plane.send(ROUTE, "gpt", A).is_none());
    assert!(plane.send(ROUTE, "gpt", B).is_some());
}

#[test]
fn the_host_refuses_a_draft_with_anything_unexplained() {
    let plane = start();
    let switch = FakeSwitch::new(Surface::Codex);
    let mut view = switch.view(&plane);
    view.product_version = "4.0.99".into();
    let owner = RouteOwner {
        route_id: ROUTE,
        profile_id: plane.profile.clone(),
        adapter_id: RouteAdapterId::from_bytes([0x42; 16]),
    };
    let draft = prepare_route_draft(&owner, &view, &BTreeMap::new(), None).draft;
    assert_eq!(
        draft.uninterpreted_semantics.len(),
        1 + view.names.len(),
        "版本与每个没有对应叶子的名字都要列出"
    );
    let refused = plane
        .runtime
        .approve_route_draft(draft, 0, 0, 1_000, 10_000);
    assert_eq!(refused.unwrap_err(), NexusError::InvalidArgument);
}
