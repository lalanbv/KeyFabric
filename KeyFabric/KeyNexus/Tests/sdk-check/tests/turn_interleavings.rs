//! KF-16 可控回合的随机交错对照。
//!
//! 依据 [21 号对话文档 §3、§4](../../../Docs/21-conversation-continuity.md) 与
//! [07 号验收文档的 G19 场景](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/07-validation.md#在途模型与对话路由验收)
//! 另写一个小模型，与真实宿主执行同一串随机操作：开轮、发送、工具登记与结算、取消、投递未知、
//! 换 Key、组成员改序与增删、同意、改选和检查点确认。每步核对三件事：
//!
//! - 操作是否获准与模型一致，被拒绝时不得留下 key；
//! - 假上游收到的请求只来自开轮时固定的叶子，并且只带开轮时那一版 key；
//! - 对话的状态、阻断原因、历史版本和选择版本与模型一致。
//!
//! 随机数由固定种子产生，失败信息给出种子和步数，可直接复现。只使用合成 key。

mod common;

use common::direct_evidence;
use keynexus_core::{AuthBuffer, SecretInput};
use keynexus_host::{
    LocalNexusRuntime, LocalSettingSpec, LocalSlotAdmin, ModelSpec, NexusBuilder, PreparedAttempt,
    VerifiedConnection,
};
use keynexus_types::limits::MAX_API_KEY_LEN;
use keynexus_types::{
    AllowedOperations, ApplicationId, AuthMode, BindingId, CanonicalDestination, ConversationId,
    ConversationLeaf, ConversationTargetMode, DisplayLabel, EgressNetworkPolicy, EndpointId,
    MigrationContextPolicy, MigrationProposalId, OperationKind, ProfileId, ProviderBinding,
    ProviderId, ProviderModelId, RouteGroupId, RouteGroupSnapshot, RouteMemberUseId,
    SlotAccessPolicy, ToolActionId, ToolActionOutcome, TurnBlockedReason, TurnId, TurnState,
};

const SEEDS: u64 = 2_000;
const STEPS: usize = 250;
const LEAVES: usize = 3;
const OPERATION: OperationKind = OperationKind::OpenAiResponses;

/// SplitMix64，只求可复现。
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }
}

fn synthetic_key(leaf: usize, version: u64) -> String {
    format!("kf-turn-check-{leaf}-{version}")
}

struct Leaf {
    id: ConversationLeaf,
    binding: BindingId,
    destination: CanonicalDestination,
    model: String,
    admin: LocalSlotAdmin,
    /// 当前 key 的版本，与 slot 的 `rev` 同步递增。
    key: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Target {
    Fixed(usize),
    Follow,
}

/// 同意与改选所绑定的精确接收方。任何一项变化都使旧同意失效。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Recipient {
    leaf: usize,
    key: u64,
    route: Option<(u64, RouteMemberUseId)>,
}

struct Attempt {
    prepared: PreparedAttempt,
    route_rev: u64,
    admitted: bool,
}

struct Turn {
    id: TurnId,
    recipient: Recipient,
    sealed: Option<TurnBlockedReason>,
    either_reason: bool,
    attempts: Vec<Attempt>,
    open_tools: Vec<ToolActionId>,
    settled_tools: Vec<ToolActionId>,
}

struct Proposal {
    id: MigrationProposalId,
    target: Target,
    recipient: Recipient,
    history: u64,
    selection: u64,
    keeps_history: bool,
    consent: bool,
}

struct Conversation {
    id: ConversationId,
    target: Target,
    history: u64,
    selection: u64,
    /// 当前上游上下文属于谁：叶子与 key 版本。
    context: Option<(usize, u64)>,
    consent: Option<Recipient>,
    proposal: Option<Proposal>,
    old_proposal: Option<MigrationProposalId>,
    blocked: Option<TurnBlockedReason>,
    turn: Option<Turn>,
    /// 已结束的轮次及其工具，用来重放迟到的回调。
    old_turns: Vec<(TurnId, Option<ToolActionId>)>,
}

/// 各类结果出现的次数，防止用例因为从未走到某条路径而空过。
#[derive(Default, Debug)]
struct Seen {
    delivered: usize,
    turns: usize,
    completed: usize,
    completed_after_loss: usize,
    tools: usize,
    after_reorder: usize,
    stale_route: usize,
    key_changed: usize,
    member_removed: usize,
    sealed_send: usize,
    late_callback: usize,
    needs_consent: usize,
    crossed_with_consent: usize,
    stale_consent: usize,
    busy_switch: usize,
    pending_switch: usize,
    switched: usize,
    stale_switch: usize,
    unknown: usize,
}

struct World {
    runtime: LocalNexusRuntime,
    profile: ProfileId,
    leaves: Vec<Leaf>,
    group: RouteGroupId,
    /// 组内成员按先后次序：叶子与使用权标识。
    members: Vec<(usize, RouteMemberUseId)>,
    route_rev: u64,
    conversations: Vec<Conversation>,
    seen: Seen,
}

fn start() -> World {
    let label = |text| DisplayLabel::new(text).unwrap();
    let mut builder = NexusBuilder::new(ApplicationId::new("turn-check").unwrap());
    let profile = builder
        .register_profile(ProfileId::new("turns").unwrap(), label("Turns"))
        .unwrap();
    let registered: Vec<_> = (0..LEAVES)
        .map(|i| {
            let destination =
                CanonicalDestination::parse_https(&format!("https://up-{i}.turn.invalid/v1"))
                    .unwrap();
            let binding = BindingId::from_bytes([0x30 + i as u8; 16]);
            let model = format!("model-{i}");
            let setting = builder
                .register_local_setting(
                    &profile,
                    LocalSettingSpec {
                        label: label("Connection"),
                        slot_label: None,
                        binding: ProviderBinding {
                            binding_id: binding,
                            provider_id: ProviderId::new("openai").unwrap(),
                            endpoint_id: EndpointId::new("primary").unwrap(),
                            destination: destination.clone(),
                            auth_mode: AuthMode::ApiKey,
                            allowed_operations: AllowedOperations::single(OPERATION),
                        },
                        access_policy: SlotAccessPolicy::private(),
                        initial_models: vec![ModelSpec {
                            provider_model_id: ProviderModelId::new(&*model).unwrap(),
                            label: label("Model"),
                            operations: AllowedOperations::single(OPERATION),
                            enabled: true,
                        }],
                    },
                )
                .unwrap();
            (setting, binding, destination, model)
        })
        .collect();
    let runtime = builder.start_local().unwrap().runtime;
    let leaves: Vec<_> = registered
        .into_iter()
        .map(|(setting, binding, destination, model)| Leaf {
            id: ConversationLeaf {
                setting_id: setting.setting_id,
                model_entry_id: setting.model_entry_ids[0],
                operation: OPERATION,
            },
            binding,
            destination,
            model,
            admin: runtime.local_admin(setting.slot_id).unwrap(),
            key: 0,
        })
        .collect();
    let mut world = World {
        runtime,
        profile,
        leaves,
        group: RouteGroupId::from_bytes([0; 16]),
        members: Vec::new(),
        route_rev: 0,
        conversations: Vec::new(),
        seen: Seen::default(),
    };
    for leaf in 0..LEAVES {
        world.change_key(leaf);
    }
    let ids = world.leaves.iter().map(|leaf| leaf.id).collect();
    let group = world.runtime.register_route_group(&world.profile, ids);
    let group = group.unwrap();
    world.group = group.group_id;
    world.adopt(&group);
    for target in [Target::Fixed(0), Target::Follow, Target::Follow] {
        let mode = world.mode(target);
        let id = world.runtime.create_conversation(&world.profile, mode);
        world.conversations.push(Conversation {
            id: id.unwrap(),
            target,
            history: 0,
            selection: 0,
            context: None,
            consent: None,
            proposal: None,
            old_proposal: None,
            blocked: None,
            turn: None,
            old_turns: Vec::new(),
        });
    }
    for conversation in &mut world.conversations {
        let state = world.runtime.conversation_state(conversation.id).unwrap();
        conversation.selection = state.selection_rev;
        assert_eq!(state.settled_history_rev, 0);
    }
    world
}

impl World {
    fn mode(&self, target: Target) -> ConversationTargetMode {
        match target {
            Target::Fixed(leaf) => ConversationTargetMode::FixedLeaf(self.leaves[leaf].id),
            Target::Follow => ConversationTargetMode::FollowRouteGroup {
                group_id: self.group,
            },
        }
    }

    /// 此刻开新轮会选中的接收方。
    fn recipient(&self, target: Target) -> Recipient {
        let (leaf, route) = match target {
            Target::Fixed(leaf) => (leaf, None),
            Target::Follow => (self.members[0].0, Some((self.route_rev, self.members[0].1))),
        };
        Recipient {
            leaf,
            key: self.leaves[leaf].key,
            route,
        }
    }

    /// 原轮资格失效的原因；空表示仍然有效。
    fn lost(&self, turn: &Turn) -> Vec<TurnBlockedReason> {
        let mut reasons = Vec::new();
        if self.leaves[turn.recipient.leaf].key != turn.recipient.key {
            reasons.push(TurnBlockedReason::KeyRotated);
        }
        let member = turn.recipient.route.map(|(_, member)| member);
        if member.is_some_and(|member| self.members.iter().all(|(_, id)| *id != member)) {
            reasons.push(TurnBlockedReason::AuthorityRevoked);
        }
        reasons
    }

    fn change_key(&mut self, leaf: usize) {
        let state = &mut self.leaves[leaf];
        let key = synthetic_key(leaf, state.key + 1);
        let secret = SecretInput::from_bytes(key.as_bytes()).unwrap();
        state.key = state.admin.set_local(state.key, secret).unwrap();
    }

    fn adopt(&mut self, group: &RouteGroupSnapshot) {
        self.route_rev = group.route_rev;
        let leaf_of = |id| self.leaves.iter().position(|leaf| leaf.id == id).unwrap();
        let members = group.members.iter();
        self.members = members
            .map(|member| (leaf_of(member.leaf), member.member_use_id))
            .collect();
    }

    fn change_group(&mut self, random: &mut Random) {
        let missing = (0..LEAVES).find(|leaf| self.members.iter().all(|(id, _)| id != leaf));
        let before = self.members.clone();
        let old_rev = self.route_rev;
        match (random.below(4), missing) {
            (0, _) if self.members.len() > 1 => {
                let (_, member) = self.members[random.below(self.members.len())];
                let group = self
                    .runtime
                    .remove_route_group_member(&self.profile, self.group, member)
                    .unwrap();
                self.adopt(&group);
                assert!(self.members.iter().all(|(_, id)| *id != member));
            }
            (1, Some(leaf)) => {
                let priority = random.below(4) as u32;
                let id = self.leaves[leaf].id;
                let (member, group) = self
                    .runtime
                    .add_route_group_member(&self.profile, self.group, id, priority)
                    .unwrap();
                self.adopt(&group);
                assert!(self.members.contains(&(leaf, member)));
                assert_eq!(self.members.len(), before.len() + 1);
            }
            _ if self.members.len() > 1 => {
                let mut order: Vec<_> = self.members.iter().map(|(_, id)| *id).collect();
                order.rotate_left(1 + random.below(self.members.len() - 1));
                let group = self
                    .runtime
                    .reorder_route_group_preferences(&self.profile, self.group, &order)
                    .unwrap();
                self.adopt(&group);
                let after: Vec<_> = self.members.iter().map(|(_, id)| *id).collect();
                assert_eq!(after, order, "改序须保留使用权标识");
            }
            _ => return,
        }
        assert!(self.route_rev > old_rev, "组变化须推进版本");
    }

    fn open(&mut self, c: usize) {
        let recipient = self.recipient(self.conversations[c].target);
        let conversation = &mut self.conversations[c];
        let result = self.runtime.open_conversation_turn(conversation.id);
        if conversation.turn.is_some() || conversation.blocked.is_some() {
            assert!(result.is_err(), "未结束或已阻断时不得开轮");
            return;
        }
        if conversation.proposal.is_some() {
            assert!(result.is_err(), "改选待确认时不得开轮");
            self.seen.pending_switch += 1;
            return;
        }
        let consent = conversation.consent.take();
        let same = conversation
            .context
            .is_none_or(|(leaf, _)| leaf == recipient.leaf);
        let same_key = conversation
            .context
            .is_none_or(|(_, key)| key == recipient.key);
        let allowed = consent.map_or(same && same_key, |given| given == recipient);
        if !allowed {
            assert!(result.is_err(), "未取得匹配的同意时不得开轮");
            if consent.is_some() {
                self.seen.stale_consent += 1;
            } else if !same {
                self.seen.needs_consent += 1;
            }
            conversation.blocked = Some(if same && !same_key {
                TurnBlockedReason::KeyRotated
            } else {
                TurnBlockedReason::MigrationPendingConfirmation
            });
            return;
        }
        let binding = result.unwrap();
        assert_eq!(binding.binding_id, self.leaves[recipient.leaf].binding);
        assert_eq!(binding.credential_rev, recipient.key);
        assert_eq!(binding.conversation_selection_rev, conversation.selection);
        assert_eq!(
            binding.route_rev.zip(binding.route_member_use_id),
            recipient.route
        );
        assert!(
            conversation
                .old_turns
                .iter()
                .all(|(id, _)| *id != binding.turn_id)
        );
        self.seen.turns += 1;
        self.seen.crossed_with_consent += usize::from(!same);
        conversation.turn = Some(Turn {
            id: binding.turn_id,
            recipient,
            sealed: None,
            either_reason: false,
            attempts: Vec::new(),
            open_tools: Vec::new(),
            settled_tools: Vec::new(),
        });
    }

    /// 准备一步或登记一个工具。两者的资格条件相同。
    fn derive_work(&mut self, c: usize, tool: bool) {
        let conversation = &self.conversations[c];
        let Some(turn) = &conversation.turn else {
            return;
        };
        let (id, turn_id) = (conversation.id, turn.id);
        let lost = self.lost(turn);
        let allowed = turn.sealed.is_none() && lost.is_empty();
        let route_rev = self.route_rev;
        if tool {
            if turn.open_tools.len() + turn.settled_tools.len() >= 32 {
                return;
            }
            let action = self.runtime.register_turn_tool_action(id, turn_id);
            assert_eq!(action.is_ok(), allowed, "工具登记");
            if let Ok(action) = action {
                self.seen.tools += 1;
                self.turn(c).open_tools.push(action);
            }
        } else {
            let step = self.runtime.prepare_turn_step(id, turn_id);
            assert_eq!(step.is_ok(), allowed, "准备步骤");
            if let Ok(prepared) = step {
                self.turn(c).attempts.push(Attempt {
                    prepared,
                    route_rev,
                    admitted: false,
                });
            }
        }
        if !allowed {
            self.seal(c, &lost);
        }
    }

    fn turn(&mut self, c: usize) -> &mut Turn {
        self.conversations[c].turn.as_mut().unwrap()
    }

    /// 原轮失去资格后须封闭。
    fn seal(&mut self, c: usize, lost: &[TurnBlockedReason]) {
        let turn = self.turn(c);
        if turn.sealed.is_none() {
            turn.sealed = Some(lost[0]);
            turn.either_reason = lost.len() > 1;
            self.settle(c);
        }
    }

    /// 已封闭的轮在途清空后转为阻断。
    fn settle(&mut self, c: usize) {
        let conversation = &mut self.conversations[c];
        let done = conversation.turn.take_if(|turn| {
            turn.sealed.is_some() && turn.attempts.is_empty() && turn.open_tools.is_empty()
        });
        if let Some(turn) = done {
            conversation.blocked = turn.sealed;
            if turn.either_reason && turn.sealed != Some(TurnBlockedReason::DeliveryUnknown) {
                // 换 key 与失去授权同时成立时，文档没有规定先后，以宿主所报为准。
                let state = self.runtime.conversation_state(conversation.id).unwrap();
                let revoked = TurnBlockedReason::AuthorityRevoked;
                if state.turn_state == (TurnState::Blocked { reason: revoked }) {
                    conversation.blocked = Some(revoked);
                }
            }
            let tool = turn.settled_tools.last().copied();
            conversation.old_turns.push((turn.id, tool));
        }
    }

    /// 发送端：核验连接、准入取 key，成功即视为假上游收到一次请求。
    fn send(&mut self, c: usize, random: &mut Random) {
        let Some(turn) = &self.conversations[c].turn else {
            return;
        };
        if turn.attempts.is_empty() {
            return;
        }
        let picked = random.below(turn.attempts.len());
        let lost = self.lost(turn);
        let attempt = &turn.attempts[picked];
        let leaf = &self.leaves[turn.recipient.leaf];
        let route_changed = turn.recipient.route.is_some() && attempt.route_rev != self.route_rev;
        let sealed = turn.sealed.is_some();
        let already_admitted = attempt.admitted;
        let allowed = !sealed && lost.is_empty() && !route_changed && !already_admitted;
        assert_eq!(attempt.prepared.is_cancelled(), sealed, "封闭信号");

        let connection = VerifiedConnection::verify_with_egress_policy(
            &attempt.prepared,
            &direct_evidence(&leaf.destination, leaf.destination.tls_server_name()),
            &EgressNetworkPolicy::public_direct(),
        );
        let mut key = AuthBuffer::<MAX_API_KEY_LEN>::new();
        let admitted = connection.and_then(|connection| {
            self.runtime
                .admit_prepared_auth_into(&attempt.prepared, &connection, &mut key)
        });
        assert_eq!(admitted.is_ok(), allowed, "准入");
        if let Ok(admitted) = admitted {
            let expected = synthetic_key(turn.recipient.leaf, turn.recipient.key);
            assert!(
                key.as_bytes() == expected.as_bytes(),
                "不是开轮时那一版 key"
            );
            assert_eq!(admitted.provider_model_id.as_str(), leaf.model);
            key.clear();
            self.seen.delivered += 1;
            let first = self.members[0].0;
            let moved = turn.recipient.route.is_some() && first != turn.recipient.leaf;
            self.seen.after_reorder += usize::from(moved);
            self.turn(c).attempts[picked].admitted = true;
            return;
        }
        assert!(key.is_empty(), "准入被拒时不得留下 key");
        let seen = &mut self.seen;
        seen.sealed_send += usize::from(sealed);
        seen.stale_route += usize::from(!sealed && lost.is_empty() && route_changed);
        seen.key_changed += usize::from(lost.contains(&TurnBlockedReason::KeyRotated));
        seen.member_removed += usize::from(lost.contains(&TurnBlockedReason::AuthorityRevoked));
        // 最终准入发现失权或换 key 时，当场封闭原轮。
        if !lost.is_empty() && !already_admitted {
            self.seal(c, &lost);
        }
    }

    fn finish_attempt(&mut self, c: usize, random: &mut Random) {
        if let Some(turn) = &mut self.conversations[c].turn {
            if !turn.attempts.is_empty() {
                let picked = random.below(turn.attempts.len());
                turn.attempts.swap_remove(picked).prepared.finish();
                self.settle(c);
            }
        }
    }

    fn settle_tool(&mut self, c: usize, random: &mut Random) {
        let conversation = &mut self.conversations[c];
        let Some(turn) = &mut conversation.turn else {
            return;
        };
        if let Some(done) = turn.settled_tools.last() {
            let again = self.runtime.settle_turn_tool_action(
                conversation.id,
                turn.id,
                *done,
                ToolActionOutcome::Succeeded,
            );
            assert!(again.is_err(), "工具不得重复结算");
        }
        if turn.open_tools.is_empty() {
            return;
        }
        let action = turn
            .open_tools
            .swap_remove(random.below(turn.open_tools.len()));
        let outcome = match random.below(12) {
            0 => ToolActionOutcome::Unknown,
            1 => ToolActionOutcome::Failed,
            2 => ToolActionOutcome::NotExecuted,
            _ => ToolActionOutcome::Succeeded,
        };
        self.runtime
            .settle_turn_tool_action(conversation.id, turn.id, action, outcome)
            .expect("已登记的工具须能按原轮结算");
        turn.settled_tools.push(action);
        if outcome == ToolActionOutcome::Unknown {
            self.seen.unknown += 1;
            turn.sealed = Some(TurnBlockedReason::DeliveryUnknown);
        }
        self.settle(c);
    }

    fn stop_turn(&mut self, c: usize, unknown: bool) {
        let conversation = &mut self.conversations[c];
        let Some(turn) = &mut conversation.turn else {
            return;
        };
        if unknown {
            let result = self
                .runtime
                .mark_turn_delivery_unknown(conversation.id, turn.id);
            result.unwrap();
            // 未知优先于其他原因。
            turn.sealed = Some(TurnBlockedReason::DeliveryUnknown);
            self.seen.unknown += 1;
        } else if turn.sealed.is_none() {
            let result = self
                .runtime
                .cancel_conversation_turn(conversation.id, turn.id);
            result.unwrap();
            turn.sealed = Some(TurnBlockedReason::Cancelled);
        }
        self.settle(c);
    }

    fn complete(&mut self, c: usize) {
        let Some(turn) = &self.conversations[c].turn else {
            return;
        };
        let lost = !self.lost(turn).is_empty();
        let conversation = &mut self.conversations[c];
        let Some(turn) = &conversation.turn else {
            return;
        };
        let clear = turn.attempts.is_empty() && turn.open_tools.is_empty();
        let allowed = clear && turn.sealed.is_none();
        let result = self
            .runtime
            .complete_conversation_turn(conversation.id, turn.id);
        assert_eq!(result.is_ok(), allowed, "完成回合");
        if allowed {
            let turn = conversation.turn.take().unwrap();
            conversation.history += 1;
            conversation.context = Some((turn.recipient.leaf, turn.recipient.key));
            let tool = turn.settled_tools.last().copied();
            conversation.old_turns.push((turn.id, tool));
            self.seen.completed += 1;
            // 换 key 或移除成员后若没有新工作触发复核，宿主仍允许完成并推进历史。文档没有
            // 明说这一点，这里按现状接受；下一轮仍须通过上面的接收方与 key 版本核对。
            self.seen.completed_after_loss += usize::from(lost);
        }
    }

    /// 旧轮的迟到回调全部无效，不影响当前轮。随后的状态对照会发现任何改动。
    fn replay_old_turn(&mut self, c: usize, random: &mut Random) {
        let conversation = &self.conversations[c];
        if conversation.old_turns.is_empty() {
            return;
        }
        let picked = random.below(conversation.old_turns.len());
        let (turn, tool) = conversation.old_turns[picked];
        let (host, id) = (&self.runtime, conversation.id);
        assert!(host.prepare_turn_step(id, turn).is_err());
        assert!(host.register_turn_tool_action(id, turn).is_err());
        assert!(host.complete_conversation_turn(id, turn).is_err());
        let _ = host.cancel_conversation_turn(id, turn);
        let _ = host.mark_turn_delivery_unknown(id, turn);
        if let Some(tool) = tool {
            let unknown = ToolActionOutcome::Unknown;
            assert!(
                host.settle_turn_tool_action(id, turn, tool, unknown)
                    .is_err()
            );
            if let Some(current) = &conversation.turn {
                let mixed = host.settle_turn_tool_action(id, current.id, tool, unknown);
                assert!(mixed.is_err(), "旧工具不得结算到新轮");
            }
        }
        self.seen.late_callback += 1;
    }

    fn acknowledge(&mut self, c: usize, random: &mut Random) {
        let fresh = random.chance(50);
        let conversation = &mut self.conversations[c];
        let result = self
            .runtime
            .acknowledge_blocked_turn_checkpoint(conversation.id, None, fresh);
        assert_eq!(result.is_ok(), conversation.blocked.is_some(), "检查点确认");
        if conversation.blocked.take().is_some() {
            conversation.consent = None;
            conversation.old_proposal = conversation.proposal.take().map(|old| old.id);
            if fresh {
                conversation.context = None;
            }
        }
    }

    fn give_consent(&mut self, c: usize, random: &mut Random) {
        let recipient = self.recipient(self.conversations[c].target);
        let shown = if random.chance(80) {
            recipient.leaf
        } else {
            random.below(LEAVES)
        };
        let conversation = &mut self.conversations[c];
        let waiting = matches!(
            conversation.blocked,
            None | Some(TurnBlockedReason::MigrationPendingConfirmation)
        );
        let allowed = conversation.turn.is_none()
            && conversation.proposal.is_none()
            && waiting
            && shown == recipient.leaf;
        let leaf = &self.leaves[shown];
        let result = self.runtime.approve_next_turn_recipient_consent(
            conversation.id,
            leaf.id.setting_id,
            leaf.id.model_entry_id,
            leaf.binding,
            OPERATION,
        );
        assert_eq!(result.is_ok(), allowed, "接收方同意");
        if allowed {
            conversation.consent = Some(recipient);
            conversation.blocked = None;
        }
    }

    fn propose(&mut self, c: usize, random: &mut Random) {
        let target = match random.below(LEAVES + 1) {
            LEAVES => Target::Follow,
            leaf => Target::Fixed(leaf),
        };
        let (keeps_history, consent) = (random.chance(60), random.chance(75));
        let policy = if keeps_history {
            MigrationContextPolicy::ApprovedLocalSummary {
                approved_categories: vec!["summary".into()],
            }
        } else {
            MigrationContextPolicy::EmptyContext
        };
        let mode = self.mode(target);
        let recipient = self.recipient(target);
        let conversation = &mut self.conversations[c];
        let proposal = self
            .runtime
            .propose_conversation_switch(conversation.id, mode, policy, consent)
            .unwrap();
        // 新提议替换旧提议，并撤销先前取得的同意。
        conversation.consent = None;
        let old = conversation.proposal.replace(Proposal {
            id: proposal.proposal_id,
            target,
            recipient,
            history: conversation.history,
            selection: conversation.selection,
            keeps_history,
            consent,
        });
        conversation.old_proposal = old.map(|old| old.id).or(conversation.old_proposal);
    }

    fn apply(&mut self, c: usize) {
        if let Some(old) = self.conversations[c].old_proposal {
            let id = self.conversations[c].id;
            assert!(self.runtime.apply_conversation_switch(id, old).is_err());
        }
        let Some(proposal) = &self.conversations[c].proposal else {
            return;
        };
        let current = self.recipient(proposal.target);
        let conversation = &mut self.conversations[c];
        let id = conversation.proposal.as_ref().unwrap().id;
        let result = self.runtime.apply_conversation_switch(conversation.id, id);
        if conversation.turn.is_some() || conversation.blocked.is_some() {
            assert!(result.is_err(), "未到安全边界不得改选");
            self.seen.busy_switch += 1;
            return;
        }
        let proposal = conversation.proposal.take().unwrap();
        conversation.old_proposal = Some(id);
        let unchanged = proposal.recipient == current
            && proposal.history == conversation.history
            && proposal.selection == conversation.selection;
        let carries = proposal.keeps_history && conversation.history > 0;
        let allowed = unchanged && (!carries || proposal.consent);
        assert_eq!(result.is_ok(), allowed, "改选");
        self.seen.stale_switch += usize::from(!unchanged);
        if allowed {
            self.seen.switched += 1;
            conversation.target = proposal.target;
            conversation.selection += 1;
            conversation.consent = carries.then_some(current);
            if !proposal.keeps_history {
                conversation.context = None;
            }
        }
    }

    fn compare(&self) {
        for conversation in &self.conversations {
            let state = self.runtime.conversation_state(conversation.id).unwrap();
            let expected = match (&conversation.turn, conversation.blocked) {
                (Some(turn), _) if turn.sealed.is_some() => {
                    TurnState::Draining { turn_id: turn.id }
                }
                (Some(turn), _) => TurnState::Active { turn_id: turn.id },
                (None, Some(reason)) => TurnState::Blocked { reason },
                (None, None) => TurnState::Idle,
            };
            assert_eq!(state.turn_state, expected);
            assert_eq!(state.settled_history_rev, conversation.history);
            assert_eq!(state.selection_rev, conversation.selection);
            assert_eq!(state.target_mode, self.mode(conversation.target));
            assert_eq!(
                state.pending_proposal.map(|proposal| proposal.proposal_id),
                conversation.proposal.as_ref().map(|proposal| proposal.id)
            );
        }
    }

    fn step(&mut self, random: &mut Random) {
        let c = random.below(self.conversations.len());
        match random.below(100) {
            0..=15 => self.open(c),
            16..=31 => self.derive_work(c, false),
            32..=47 => self.send(c, random),
            48..=59 => self.finish_attempt(c, random),
            60..=65 => self.derive_work(c, true),
            66..=73 => self.settle_tool(c, random),
            74..=79 => self.complete(c),
            80 => self.stop_turn(c, false),
            81 => self.stop_turn(c, true),
            82..=83 => self.change_key(random.below(LEAVES)),
            84..=86 => self.change_group(random),
            87..=90 => self.acknowledge(c, random),
            91..=93 => self.give_consent(c, random),
            94..=95 => self.propose(c, random),
            96..=97 => self.apply(c),
            _ => self.replay_old_turn(c, random),
        }
    }
}

/// 出错时报出种子与步数。
struct Position(u64, usize);

impl Drop for Position {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("种子 {}，第 {} 步", self.0, self.1);
        }
    }
}

#[test]
fn random_interleavings_agree_with_the_written_rules() {
    let mut total = Seen::default();
    for seed in 0..SEEDS {
        let mut position = Position(seed, 0);
        let mut random = Random(seed);
        let mut world = start();
        world.seen = std::mem::take(&mut total);
        for step in 0..STEPS {
            position.1 = step;
            world.step(&mut random);
            world.compare();
        }
        total = std::mem::take(&mut world.seen);
    }
    println!("{total:?}");
    let Seen {
        delivered,
        turns,
        completed,
        completed_after_loss,
        tools,
        after_reorder,
        stale_route,
        key_changed,
        member_removed,
        sealed_send,
        late_callback,
        needs_consent,
        crossed_with_consent,
        stale_consent,
        busy_switch,
        pending_switch,
        switched,
        stale_switch,
        unknown,
    } = total;
    for (name, count) in [
        ("送达", delivered),
        ("开轮", turns),
        ("完成", completed),
        ("失去资格后完成", completed_after_loss),
        ("工具", tools),
        ("改序后仍走原成员", after_reorder),
        ("路由版本过时", stale_route),
        ("换 key 后拒绝", key_changed),
        ("成员移除后拒绝", member_removed),
        ("封闭后拒绝", sealed_send),
        ("旧轮回调", late_callback),
        ("缺少同意", needs_consent),
        ("同意后换接收方", crossed_with_consent),
        ("同意已过时", stale_consent),
        ("未结清时改选", busy_switch),
        ("改选待确认时开轮", pending_switch),
        ("改选成功", switched),
        ("提议已过时", stale_switch),
        ("结果未知", unknown),
    ] {
        assert!(count >= 100, "{name} 只出现 {count} 次，不足以说明问题");
    }
}
