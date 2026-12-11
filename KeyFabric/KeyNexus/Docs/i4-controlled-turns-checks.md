# I4 · KF-16 可控回合与对话连续性复跑说明（G19）

本页记录 A 线 **KF-16（可控回合 / G19）** 在 `KeyFabric/KeyNexus/` 独立仓库内的实现范围与复跑命令，对应 [对话固定与热路由](21-conversation-continuity.md) 与 [G19 验收条件](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/07-validation.md#在途模型与对话路由验收)。

## 已实现范围

- **三层分离与不可伪造标识（`keynexus-types`）**
  - 新增 `ConversationId`、`TurnId`、`ToolActionId`、`RouteGroupId`、`RouteMemberUseId`、`MigrationProposalId`，以及 `ConversationLeaf`、`ConversationTargetMode`（`FixedLeaf` / `FollowRouteGroup`）、`RouteGroupMember`、`RouteGroupSnapshot`、`TurnState`（`Idle` / `Active` / `Draining` / `Blocked`）、`TurnBlockedReason`、`ToolActionOutcome`、`TurnBindingSnapshot`、`MigrationContextPolicy`、`MigrationProposal` 与 `ConversationUiState`。
  - 工作区默认选择、每对话选择范围与单轮实际绑定三者彻底解耦，不包含密钥或对话正文。
- **核心非秘密开轮核验（`keynexus-core`）**
  - 新增 `SlotCore::verify_turn_credential_state`，在 `profile 锁 → 单 slot 锁 → 短许可` 下核验活跃 `credentialRev` 与可选的同 slot 依赖 grant 有效性，不复制密钥字节也不推进 `last_admitted_credential_rev`。
- **对话回合状态机与路由组成员代际（`keynexus-host`）**
  - `LocalNexusRuntime` 新增路由组管理（`register_route_group`、`reorder_route_group_preferences`、`remove_route_group_member`、`add_route_group_member`）与可控回合管理（`create_conversation`、`open_conversation_turn`、`prepare_turn_step`、`register_turn_tool_action`、`settle_turn_tool_action`、`cancel_conversation_turn`、`mark_turn_delivery_unknown`、`complete_conversation_turn`、`acknowledge_blocked_turn_checkpoint`、`approve_next_turn_recipient_consent`、`propose_conversation_switch`、`cancel_conversation_switch`、`apply_conversation_switch`）。
  - 严格锁序 `ConversationManager → ProfileDirectory → 单 SlotCore → CommitPermit(s)`：
    - `FixedLeaf` 对话跨多轮保持固定叶子，不受工作区默认切换与显示名修改影响。
    - `FollowRouteGroup` 在纯偏好重排时保留 `RouteMemberUseId`，当前回合（含工具往返与后续模型调用）继续留在原叶子，下一新用户回合在获得明确数据迁移同意后才切向新首选成员；移除后重加成员签发全新 `RouteMemberUseId`，旧回合立即阻断。
    - 回合内换 Key 立即阻断后续模型步骤与工具登记（含已准备但未准入的步骤），进入 `Blocked(KeyRotated)`，下一回合须经宿主明确确认。
    - 取消与投递未知先封闭入口进入 `Draining`，仅结算已登记工具且拒绝重复结算，完成后落入 `Blocked(Cancelled | DeliveryUnknown)` 而非已完成或可迁移检查点。

## 复跑命令

```bash
# 在 KeyFabric/KeyNexus 目录执行（支持独立克隆）
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo test --locked --test controlled_turns
cargo test --locked --release --test zero_alloc_admission
```

## 边界说明

- 本切片完成原生直连多对话与宿主可控路由组的 G19 语义闭环（使用合成密钥与双假上游计数验收），不引入外部路由引擎，也不修改 `keyfabric/0` 线协议。
- 第三方网关（magpie / CC Switch）真实版本接线与跨进程条件发送仍由 B 线及后续联调验收。
