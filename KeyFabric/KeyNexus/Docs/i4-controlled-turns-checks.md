# I4 · KF-16 可控回合与对话连续性复跑说明（G19）

本页记录 A 线 **KF-16（可控回合 / G19）** 在 `KeyFabric/KeyNexus/` 独立仓库内的实现范围与复跑命令，对应 [对话固定与热路由](21-conversation-continuity.md) 与 [G19 验收条件](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/07-validation.md#在途模型与对话路由验收)。

## 已实现范围

- **三层分离与宿主标识（`keynexus-types`）**
  - 新增 `ConversationId`、`TurnId`、`ToolActionId`、`RouteGroupId`、`RouteMemberUseId`、`MigrationProposalId`，以及 `ConversationLeaf`、`ConversationTargetMode`（`FixedLeaf` / `FollowRouteGroup`）、`RouteGroupMember`、`RouteGroupSnapshot`、`TurnState`（`Idle` / `Active` / `Draining` / `Blocked`）、`TurnBlockedReason`、`ToolActionOutcome`、`TurnBindingSnapshot`、`MigrationContextPolicy`、`MigrationProposal` 与 `ConversationUiState`。
  - 工作区默认选择、每对话选择范围与单轮实际绑定三者彻底解耦，不包含密钥或对话正文。
- **核心非秘密开轮核验（`keynexus-core`）**
  - `SlotCore::lock_for_turn_commit`（取得回合提交守卫）保持单槽锁与宿主短许可，涉及租约或依赖授权时同时持有控制短许可。守卫只公开凭证版本，直到状态写入结束才释放。原有 `verify_turn_credential_state`（核验凭证状态）复用该路径。两者都不复制密钥或推进首次发送观测。
- **对话回合状态机与路由组成员代际（`keynexus-host`）**
  - `LocalNexusRuntime` 新增路由组管理（`register_route_group`、`reorder_route_group_preferences`、`remove_route_group_member`、`add_route_group_member`）与可控回合管理（`create_conversation`、`open_conversation_turn`、`prepare_turn_step`、`register_turn_tool_action`、`settle_turn_tool_action`、`cancel_conversation_turn`、`mark_turn_delivery_unknown`、`complete_conversation_turn`、`acknowledge_blocked_turn_checkpoint`、`approve_next_turn_recipient_consent`、`propose_conversation_switch`、`cancel_conversation_switch`、`apply_conversation_switch`）。
  - 严格锁序 `ConversationManager → ProfileDirectory → 单 SlotCore → CommitPermit(s)`：
    - `FixedLeaf` 对话跨多轮保持固定叶子，不受工作区默认切换与显示名修改影响。
    - `FollowRouteGroup` 在纯偏好重排时保留 `RouteMemberUseId`，当前回合（含工具往返与后续模型调用）继续留在原叶子，下一新用户回合在获得明确数据迁移同意后才切向新首选成员；移除后重加成员签发全新 `RouteMemberUseId`，旧回合立即阻断。
    - 回合内换 Key 立即阻断后续模型步骤与工具登记（含已准备但未准入的步骤），进入 `Blocked(KeyRotated)`，下一回合须经宿主明确确认。
    - 取消与投递未知先封闭入口进入 `Draining`，仅结算已登记工具且拒绝重复结算，完成后落入 `Blocked(Cancelled | DeliveryUnknown)` 而非已完成或可迁移检查点。

## 迁移与确认的有效范围

宿主为回合、工具动作和提议分配带运行期前缀的单调序号，耗尽后拒绝继续签发。调用者仍须核对所属对话和回合。提议的公开字段保持原样，宿主另存设置、模型、操作、绑定、槽、凭证版本、派发版本、使用权身份及适用的路由组、版本和成员身份。

| 操作 | 允许条件和失败处理 |
|---|---|
| 提议切换 | 目标必须已应用、可用且有有效凭证。选择空上下文时免除传递历史的同意，仍需核验目标。新提议替换旧提议，并撤销先前取得的下一轮同意。 |
| 应用提议 | 只处理匹配的提议。设有截止时间时须提供单调时间，达到截止时间或漏传时间都会清除提议。活动或排空中返回 `Busy`（忙）并保留未过期的提议。进入空闲边界后只核验一次，历史、选择或目标版本变化，目标失效或缺少必要同意时保留原选择与历史，重新迁移须再提议。 |
| 直接批准 | 仅接受空闲或等待迁移确认的对话，且没有待决提议。批准对象须是当前固定目标或组首选。批准不能解除取消、未知投递或换钥阻断。 |
| 开轮 | 在槽内复核一次性同意。换钥、停用后重新启用、成员移除后同名重加都会使旧同意失效。上轮同一接收方换钥优先返回 `Conflict`（版本冲突），须确认新上下文。跨接收方缺少匹配的同意时返回 `Forbidden`（拒绝），进入等待迁移确认。 |

## 工具与关停

开轮前预留每轮 32 个动作的位置。后续模型步骤和工具登记都复核原成员、派发版本、使用权、绑定、模型、目的地及凭证。纯偏好重排不改变本轮实际成员。工具在真实出口的独立权限与外部副作用由可信适配器负责。

每个成功登记的工具占用一个宿主登记，直到调用方按原对话、回合和动作报告终态。重复结算不会归还其他动作的登记。已结算动作仍计入本轮累计上限，第 33 个动作返回 `LimitExceeded`（超过上限）。停止请求立即封闭新工作并清退条件票据，尚有未结算动作时限时等待返回 `ShutdownTimeout`（关停超时）。调用方应继续结算并再次等待。未知结果优先于取消，排空后保持阻断，禁止自动重放。

## 复跑命令

```bash
# 在 KeyFabric/KeyNexus 目录执行（支持独立克隆）
cargo fmt --manifest-path Cargo.toml --all --check
cargo clippy --manifest-path Cargo.toml --locked --workspace --all-targets -- -D warnings
cargo clippy --manifest-path Cargo.toml --locked --workspace --all-targets --all-features -- -D warnings
cargo test --manifest-path Cargo.toml --locked --workspace
cargo test --manifest-path Cargo.toml --locked --workspace --all-features
cargo test --manifest-path Cargo.toml --locked -p keynexus-core turn_commit_guard
cargo test --manifest-path Cargo.toml --locked --test controlled_turns
cargo test --manifest-path Cargo.toml --locked --workspace --release --all-features \
  --test controlled_turns --test zero_alloc_admission --test zero_alloc_route_admission \
  --test runtime_barriers_g16_g17 --test persistence_projection_route_turn_hardening \
  --test security_egress_projection_and_audit
cargo test --manifest-path Tests/runtime/Cargo.toml --locked
cargo test --manifest-path Tests/sdk-check/Cargo.toml --locked
```

## 边界说明

- controlled_turns（可控回合）用合成凭证核对目标、模型、工具结算和准入。并发 loopback HTTPS 用例在两条固定对话上完成本机 TLS 握手与请求交接，记录各上游收到的路径、认证标头和正文，并确认分块 SSE 内容只回到对应调用，每个对话发送一个模型步骤。另一个回合往返用例在同一轮先后向 A 路由发送两个 HTTPS 请求，中间由夹具模拟工具解析、执行计数与宿主结算；偏好重排后，后续步骤仍由 A 路由接收。该轮结束后，测试确认切至 B 路由前必须取得下一轮接收方同意，并核对 B 实际收到的请求。请求正文由测试传入，工具行为由夹具模拟。zero_alloc_admission（准入分配检查）另验租约与依赖授权下的两级许可归还和守卫取用分配。开轮准备和工具表预留不在零分配承诺内。
- 两项新增屏障用例在 TLS 握手完成后、HTTP 请求交接前变更路由状态。纯偏好重排会使旧准备返回 `Conflict`，上游没有记录到 HTTP 请求；同一活动回合重新准备后仍只向已固定的 A 发送。移除本轮固定成员后，旧准备返回 `Forbidden` 并将回合阻断为 `AuthorityRevoked`，两条假上游都没有记录到 HTTP 请求。这里的零收件仅指夹具未收到 HTTP 请求，TLS 握手本身已连接到假上游。
- 宿主侧已有调用签名、`keyfabric/0` 线协议、固定向量和 C 接口不变。调用者需适配更严格的目标核验与工具排空，升级前确认所有工具退出路径都会报告终态。
- 这些 loopback 测试证明宿主准备步骤、验证过的 TLS 连接、准入交接、并发 SSE 隔离、夹具驱动下的工具动作结算与下一轮同意切路由，以及上述两种 TLS 完成至 HTTP 请求交接间的路由竞态。它们没有验证产品 HTTP 适配器、真实工具解析或副作用、由真实工具结果生成的同轮续派、跨进程发送、G19 全部竞态向量或完整回合边界矩阵。完整 G19 仍待这些适用验收完成。[回环交接测试](i0-runtime-checks.md#rt-02--https-准入与交接)继续单独验证既有传输行为。
- 第三方网关（magpie / CC Switch）真实版本接线与跨进程条件发送仍由 B 线及后续联调验收。
