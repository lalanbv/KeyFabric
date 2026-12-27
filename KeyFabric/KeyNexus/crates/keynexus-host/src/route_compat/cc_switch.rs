//! CC Switch: names of its Aggregation ("Stack") and Routing modes.
//!
//! The caller is the adapter inside CC Switch. It passes the names clients may send together
//! with what CC Switch itself resolves them to; nothing here takes a name apart to find a
//! provider. The naming rules below were read in the sources of [`VERIFIED_VERSIONS`].
//!
//! CC Switch also sends *any* other name without its reserved prefix to the default provider.
//! That open rule is deliberately not mapped, since a host default would also catch reserved
//! names that were withdrawn. Names that are not listed are refused.

use std::collections::{BTreeMap, BTreeSet};

use keynexus_types::{
    AllowedOperations, DisplayLabel, IntegrationLevel, ProfileId, ProviderModelId, RouteAdapterId,
    RouteAliasDef, RouteAliasTarget, RouteDraft, RouteGroupDef, RouteGroupId, RouteGroupMemberRef,
    RouteId, RouteLeafTarget, RouteMode, RoutePolicyKind, UninterpretedSemantic, VersionLabel,
};

/// Releases whose naming rules were checked. Others need a new check first.
pub const VERIFIED_VERSIONS: [&str; 2] = ["4.0.47", "4.0.63"];

/// The client application. Others name their models differently and are not mapped yet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Surface {
    ClaudeCode,
    Codex,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    /// Every name stands for one provider. No failover.
    Aggregation,
    /// Every name goes to the routed provider, or to the failover queue if that is on.
    Routing,
}

/// A provider card and the model name CC Switch sends to it.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ProviderModel {
    /// The stable card ID, not its display name.
    pub provider_id: String,
    pub upstream_model: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NameTarget {
    One(ProviderModel),
    /// The failover queue, first choice first. The ID must stay the same for the same name.
    Queue {
        group_id: RouteGroupId,
        members: Vec<ProviderModel>,
    },
    /// CC Switch serves this name without KeyNexus, for instance with an official login.
    Unmanaged,
}

/// One exact name a client may send. A model that clients name in several ways, such as with
/// and without `[1m]`, needs one entry for each.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientName {
    pub wire_model_id: ProviderModelId,
    pub target: NameTarget,
}

/// The state of one client application in CC Switch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceView {
    /// Release of CC Switch, without a leading `v`.
    pub product_version: String,
    /// Identifies this state of its configuration.
    pub source_version: VersionLabel,
    pub surface: Surface,
    pub mode: Mode,
    pub names: Vec<ClientName>,
}

/// The host route a draft is for.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteOwner {
    pub route_id: RouteId,
    pub profile_id: ProfileId,
    pub adapter_id: RouteAdapterId,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedRoute {
    /// The host refuses it while `uninterpreted_semantics` is not empty.
    pub draft: RouteDraft,
    /// Names left out on request. Show them: a managed route refuses them.
    pub unmanaged: Vec<ProviderModelId>,
}

/// Maps `view` to a draft for host approval.
///
/// `leaves` holds the settings and models the host has approved for provider cards. Only exact
/// matches count: the same model name on two cards stays two targets. Whatever cannot be mapped
/// is listed in the draft, which makes the host refuse all of it rather than run a part.
///
/// `active` is the draft that is installed now. If nothing but the order inside queues differs,
/// the new one is marked as a mere preference, which the host checks again.
///
/// The draft claims [`IntegrationLevel::RouteEgress`], so the adapter must run in the process
/// that sends to the provider and have every single attempt admitted there.
#[must_use]
pub fn prepare_route_draft(
    owner: &RouteOwner,
    view: &SourceView,
    leaves: &BTreeMap<ProviderModel, RouteLeafTarget>,
    active: Option<&RouteDraft>,
) -> PreparedRoute {
    let mut draft = RouteDraft {
        route_id: owner.route_id,
        profile_id: owner.profile_id.clone(),
        adapter_id: owner.adapter_id,
        source_version: view.source_version.clone(),
        mode: match view.mode {
            Mode::Aggregation => RouteMode::Aggregation,
            Mode::Routing => RouteMode::Group,
        },
        verification_level: IntegrationLevel::RouteEgress,
        allowed_operations: AllowedOperations::empty(),
        aliases: Vec::with_capacity(view.names.len()),
        groups: Vec::new(),
        uninterpreted_semantics: Vec::new(),
        pure_preference_only: false,
        estimated_projection_bytes: 0,
    };
    let mut unmanaged = Vec::new();
    if !VERIFIED_VERSIONS.contains(&view.product_version.as_str()) {
        report(&mut draft, "unverified-version", &view.product_version);
    }
    // 在分离未受管名字前按原始字节去重，防止两个清单分别通过而含义冲突。
    // 仅在配置转换时借用名字，不在逐次发送路径维护索引。
    let mut seen = BTreeSet::new();
    for name in &view.names {
        let wire = name.wire_model_id.as_str();
        if !seen.insert(wire) {
            report(&mut draft, "duplicate-wire-name", wire);
            continue;
        }
        match reserved(view.surface, wire) {
            Some(false) => report(&mut draft, "malformed-reserved-name", wire),
            // CC Switch refuses these itself unless Aggregation is on.
            Some(true) if view.mode == Mode::Routing => {
                report(&mut draft, "reserved-name-outside-aggregation", wire);
            }
            _ => {}
        }
        let target = match &name.target {
            NameTarget::One(model) => {
                find_leaf(&mut draft, leaves, model, wire).map(RouteAliasTarget::Leaf)
            }
            NameTarget::Queue { group_id, members } => {
                if view.mode == Mode::Aggregation {
                    report(&mut draft, "queue-in-aggregation", wire);
                }
                let members = members
                    .iter()
                    .filter_map(|model| find_leaf(&mut draft, leaves, model, wire))
                    .map(RouteGroupMemberRef::Leaf)
                    .collect();
                draft.groups.push(RouteGroupDef {
                    group_id: *group_id,
                    public_alias: None,
                    enabled: true,
                    policy_kind: RoutePolicyKind::Order,
                    members,
                });
                Some(RouteAliasTarget::Group(*group_id))
            }
            NameTarget::Unmanaged => {
                unmanaged.push(name.wire_model_id.clone());
                None
            }
        };
        if let Some(target) = target {
            draft.aliases.push(RouteAliasDef {
                wire_model_id: name.wire_model_id.clone(),
                target,
                is_explicit_default: false,
                enabled: true,
            });
        }
    }
    draft.pure_preference_only = active.is_some_and(|active| differs_in_order_only(active, &draft));
    PreparedRoute { draft, unmanaged }
}

/// Whether CC Switch treats `name` as reserved, and then whether it has both a key and a model.
fn reserved(surface: Surface, name: &str) -> Option<bool> {
    let (rest, separator) = match surface {
        Surface::ClaudeCode => (name.strip_prefix("ccs-claude-")?, "--"),
        // Without the separator Codex names are ordinary ones.
        Surface::Codex => (
            name.strip_prefix("ccs-")
                .filter(|rest| rest.contains('/'))?,
            "/",
        ),
    };
    let parts = rest.split_once(separator);
    Some(parts.is_some_and(|(key, model)| !key.is_empty() && !model.is_empty()))
}

fn find_leaf(
    draft: &mut RouteDraft,
    leaves: &BTreeMap<ProviderModel, RouteLeafTarget>,
    model: &ProviderModel,
    wire: &str,
) -> Option<RouteLeafTarget> {
    let leaf = leaves.get(model).copied();
    match leaf {
        Some(leaf) => draft.allowed_operations = draft.allowed_operations.with(leaf.operation),
        None => report(draft, "no-approved-leaf", wire),
    }
    leaf
}

fn report(draft: &mut RouteDraft, code: &str, subject: &str) {
    let label = |text: &str| DisplayLabel::new(text).ok();
    let summary = label(subject).or_else(|| label("(cannot be shown)"));
    if let (Some(code), Some(summary)) = (label(code), summary) {
        draft
            .uninterpreted_semantics
            .push(UninterpretedSemantic { code, summary });
    }
}

/// Whether two drafts are the same apart from the source version and the order of members.
fn differs_in_order_only(active: &RouteDraft, new: &RouteDraft) -> bool {
    let plain = |draft: &RouteDraft| {
        let mut draft = draft.clone();
        draft
            .aliases
            .sort_by(|a, b| a.wire_model_id.cmp(&b.wire_model_id));
        draft.groups.sort_by_key(|group| group.group_id);
        for group in &mut draft.groups {
            group.members.sort_unstable();
        }
        draft.source_version = new.source_version.clone();
        draft.pure_preference_only = false;
        draft
    };
    plain(active) == plain(new)
}

#[cfg(test)]
mod tests {
    use keynexus_types::{BindingId, ModelEntryId, NexusError, OperationKind, SettingId};

    use super::*;
    use crate::compile_route_projection;

    const GROUP: RouteGroupId = RouteGroupId::from_bytes([9; 16]);

    fn card(provider_id: &str) -> ProviderModel {
        ProviderModel {
            provider_id: provider_id.into(),
            upstream_model: "fast".into(),
        }
    }

    fn leaf(seed: u8, operation: OperationKind) -> RouteLeafTarget {
        RouteLeafTarget {
            setting_id: SettingId::from_bytes([seed; 16]),
            model_entry_id: ModelEntryId::from_bytes([seed; 16]),
            binding_id: BindingId::from_bytes([seed; 16]),
            operation,
            is_gateway_entry: false,
            opaque_downstream_accepted: false,
        }
    }

    /// Cards `a` and `b` offer the same model name through different operations.
    fn leaves() -> BTreeMap<ProviderModel, RouteLeafTarget> {
        BTreeMap::from([
            (card("a"), leaf(1, OperationKind::AnthropicMessages)),
            (card("b"), leaf(2, OperationKind::OpenAiResponses)),
        ])
    }

    fn view(surface: Surface, mode: Mode, names: &[(&str, NameTarget)]) -> SourceView {
        SourceView {
            product_version: "4.0.63".into(),
            source_version: VersionLabel::new("c1").unwrap(),
            surface,
            mode,
            names: names
                .iter()
                .map(|(wire, target)| ClientName {
                    wire_model_id: ProviderModelId::new(*wire).unwrap(),
                    target: target.clone(),
                })
                .collect(),
        }
    }

    fn map(view: &SourceView, active: Option<&RouteDraft>) -> PreparedRoute {
        let owner = RouteOwner {
            route_id: RouteId::from_bytes([7; 16]),
            profile_id: ProfileId::new("p").unwrap(),
            adapter_id: RouteAdapterId::from_bytes([8; 16]),
        };
        prepare_route_draft(&owner, view, &leaves(), active)
    }

    fn one(provider_id: &str) -> NameTarget {
        NameTarget::One(card(provider_id))
    }

    fn queue(members: &[&str]) -> NameTarget {
        NameTarget::Queue {
            group_id: GROUP,
            members: members.iter().map(|id| card(id)).collect(),
        }
    }

    /// <summary>精确名字只能声明一次，受管与不受管项的次序不能改变拒绝结果。</summary>
    #[test]
    fn duplicate_wire_names_reject_the_whole_draft_in_either_order() {
        for pair in [
            [one("a"), NameTarget::Unmanaged],
            [NameTarget::Unmanaged, one("a")],
            [NameTarget::Unmanaged, NameTarget::Unmanaged],
            [one("a"), one("b")],
        ] {
            let [first, second] = pair;
            let names = [("ok", one("b")), ("x", first), ("x", second)];
            let draft = map(&view(Surface::Codex, Mode::Routing, &names), None).draft;
            assert_eq!(
                compile_route_projection(&draft),
                Err(NexusError::InvalidArgument)
            );
            assert_eq!(
                draft.uninterpreted_semantics[0].code.as_str(),
                "duplicate-wire-name"
            );
        }
    }

    #[test]
    fn names_map_to_their_own_card_and_never_to_an_open_default() {
        let names = [
            ("ccs-claude-a--fast", one("a")),
            ("ccs-claude-b--fast", one("b")),
            ("claude-sonnet", one("b")),
            ("claude-opus", NameTarget::Unmanaged),
        ];
        let route = map(&view(Surface::ClaudeCode, Mode::Aggregation, &names), None);
        let draft = route.draft;
        assert!(compile_route_projection(&draft).is_ok());
        let targets: Vec<_> = draft
            .aliases
            .iter()
            .map(|alias| {
                assert!(alias.enabled && !alias.is_explicit_default);
                (alias.wire_model_id.as_str(), alias.target)
            })
            .collect();
        let [a, b] = [card("a"), card("b")].map(|card| RouteAliasTarget::Leaf(leaves()[&card]));
        assert_eq!(
            targets,
            [
                ("ccs-claude-a--fast", a),
                ("ccs-claude-b--fast", b),
                ("claude-sonnet", b),
            ]
        );
        assert_eq!(route.unmanaged[0].as_str(), "claude-opus");
        assert_eq!(route.unmanaged.len(), 1);
        for operation in [
            OperationKind::AnthropicMessages,
            OperationKind::OpenAiResponses,
        ] {
            assert!(draft.allowed_operations.contains(operation));
        }
        let gemini = OperationKind::GeminiGenerateContent;
        assert!(!draft.allowed_operations.contains(gemini));
    }

    #[test]
    fn what_cannot_be_mapped_is_named_and_makes_the_host_refuse_it_all() {
        use Mode::{Aggregation, Routing};
        use Surface::{ClaudeCode, Codex};
        let good = ("plain", one("a"));
        for (surface, mode, wire, target, code) in [
            (
                ClaudeCode,
                Aggregation,
                "x",
                one("gone"),
                "no-approved-leaf",
            ),
            (
                ClaudeCode,
                Routing,
                "x",
                queue(&["a", "gone"]),
                "no-approved-leaf",
            ),
            (
                ClaudeCode,
                Aggregation,
                "x",
                queue(&["a"]),
                "queue-in-aggregation",
            ),
            (
                ClaudeCode,
                Aggregation,
                "ccs-claude-a",
                one("a"),
                "malformed-reserved-name",
            ),
            (
                ClaudeCode,
                Aggregation,
                "ccs-claude---m",
                one("a"),
                "malformed-reserved-name",
            ),
            (
                Codex,
                Aggregation,
                "ccs-a/",
                one("a"),
                "malformed-reserved-name",
            ),
            (
                ClaudeCode,
                Routing,
                "ccs-claude-a--m",
                one("a"),
                "reserved-name-outside-aggregation",
            ),
            (
                Codex,
                Routing,
                "ccs-a/m",
                one("a"),
                "reserved-name-outside-aggregation",
            ),
        ] {
            let draft = map(&view(surface, mode, &[good.clone(), (wire, target)]), None).draft;
            let found: Vec<_> = draft
                .uninterpreted_semantics
                .iter()
                .map(|item| (item.code.as_str(), item.summary.as_str()))
                .collect();
            assert_eq!(found, [(code, wire)]);
            assert_eq!(
                compile_route_projection(&draft),
                Err(NexusError::InvalidArgument)
            );
        }
        // Not reserved for the client in question.
        for (surface, wire) in [
            (Codex, "ccs-a"),
            (Codex, "ccs-claude-a--m"),
            (ClaudeCode, "ccs-a/m"),
        ] {
            let draft = map(&view(surface, Routing, &[(wire, one("a"))]), None).draft;
            assert!(draft.uninterpreted_semantics.is_empty(), "{wire}");
        }
    }

    #[test]
    fn an_unchecked_release_is_refused_and_long_names_are_still_reported() {
        let mut other = view(Surface::Codex, Mode::Aggregation, &[("x", one("a"))]);
        for version in ["4.0.48", "v4.0.63", "4.0.63-beta", ""] {
            other.product_version = version.into();
            let draft = map(&other, None).draft;
            let found = &draft.uninterpreted_semantics;
            assert_eq!(found.len(), 1, "{version}");
            assert_eq!(found[0].code.as_str(), "unverified-version");
        }
        let long = "x".repeat(200);
        let long = view(Surface::Codex, Mode::Aggregation, &[(&long, one("gone"))]);
        let draft = map(&long, None).draft;
        assert_eq!(draft.uninterpreted_semantics.len(), 1);
    }

    #[test]
    fn only_a_new_order_inside_queues_is_a_preference() {
        let routing = |names: &[(&str, NameTarget)]| view(Surface::Codex, Mode::Routing, names);
        let old = map(
            &routing(&[("m", queue(&["a", "b"])), ("n", one("a"))]),
            None,
        )
        .draft;
        assert!(!old.pure_preference_only);
        let is_preference = |view: &SourceView| map(view, Some(&old)).draft.pure_preference_only;

        let mut reordered = routing(&[("n", one("a")), ("m", queue(&["b", "a"]))]);
        reordered.source_version = VersionLabel::new("c2").unwrap();
        assert!(is_preference(&reordered));
        let draft = map(&reordered, Some(&old)).draft;
        assert_eq!(draft.source_version.as_str(), "c2");
        let first = RouteGroupMemberRef::Leaf(leaves()[&card("b")]);
        assert_eq!(draft.groups[0].members[0], first);

        for names in [
            vec![("m", queue(&["a"])), ("n", one("a"))],
            vec![("m", queue(&["a", "b"])), ("n", one("b"))],
            vec![("m", queue(&["a", "b"]))],
            vec![("m", queue(&["a", "b"])), ("N", one("a"))],
        ] {
            assert!(!is_preference(&routing(&names)));
        }
    }
}
