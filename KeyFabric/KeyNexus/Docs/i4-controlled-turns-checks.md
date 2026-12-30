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
    - `FollowRouteGroup` 在纯偏好重排时保留 `RouteMemberUseId`，当前回合（含工具往返与后续模型调用）继续留在原叶子，下一新用户回合在获得明确数据迁移同意后才切向新首选成员。移除后重加成员签发全新 `RouteMemberUseId`，旧成员资格立即失效，后续核权发现变化时封闭旧轮。
    - 回合内换钥立即禁止后续模型步骤与工具登记（含已准备但未准入的步骤）。后续核权发现换钥时封闭原轮，排空后进入 `Blocked(KeyRotated)`，下一回合须经宿主明确确认。
    - 取消与投递未知先封闭入口进入 `Draining`，仅结算已登记工具且拒绝重复结算，完成后落入 `Blocked(Cancelled | DeliveryUnknown)` 而非已完成或可迁移检查点。

## 条件票据的兼容边界

两种旧签名都缺少对端地址、代理、重定向与连接池证据，保留原有的一次消费、版本复核和目的地与证书检查。以下两项分别评估，均未标记弃用。

| 原入口 | 迁移选择与复验 |
|---|---|
| `admit_conditional_turn_ticket_into` | 仅核对准入结果、不依赖后续登记时，可改用 `admit_conditional_turn_ticket_with_egress_into`。两者在返回时均已归还尝试登记。不能据此判断后续交接已排空。 |
| `admit_conditional_turn_ticket_guarded_into` | 有交接或排空责任时改用 `admit_conditional_turn_ticket_with_egress_guarded_into`。从同一次握手取得证据，保留返回的尝试直到交接或取消、清空缓冲及清理传输资源。核对取消、错误端口、重复消费、拒绝后空缓冲及登记归还。 |

见[票据用例](../crates/keynexus-host/tests/controlled_turns/tickets.rs)和[回环交接](../crates/keynexus-host/tests/controlled_turns/https.rs)。已消费的票据不能因核验失败而重用。撤回调用方迁移时也须保留原有登记期限，不可将无策略入口作为出网拒绝后的重试路径。改变旧签名或准入语义仍需另行评审。

## 工作区默认与固定对话

[固定对话用例](../crates/keynexus-host/tests/controlled_turns/fixed.rs)覆盖新增的宿主 Rust 入口 `LocalNexusRuntime::create_conversation_from_selection`（从工作区选择快照创建固定对话）。沿用原显式创建入口、线协议、插件与 C 接口。两种创建路径都先取得运行期内不复用的对话标识，按对话锁、配置锁、宿主短许可的顺序登记。关闭后用相同默认值重建，旧标识和迟到取消都不能作用于新轮。

| 场景 | 复核结果 |
|---|---|
| 无受管选择、跨运行期、改动快照内的操作、来源切换中、目标停用 | 分别拒绝为空选择、错误目标、版本冲突、忙和模型已停用。失败不占用对话名额。 |
| 两个对话先采用 A，默认改 B 后创建第三个对话 | 前两个对话各在 A 完成两轮，期间修改设置与模型显示名。第一条对话以空上下文改选 B 后，第二条仍留在 A，第三条两轮都用 B。A、B 各收到 5、3 次请求，按序核对路径、合成认证、完整正文和分块响应。 |
| 工作区独立请求在握手后经历 A → B → A | 最初的选择快照不能建对话，旧准备与续试均返回版本冲突。A 确认零应用字节，只有从最新快照建立的对话成功交接。 |
| 回合请求握手后重建设置的请求投影 | 尚未发布时返回不可用，已发布时返回版本冲突。A 均未收到应用字节，原轮排空后阻断且历史不变。B 的独立对话正常发送，A 在发布并明确确认检查点后重新开轮。 |

原实现用工作区版本填充回合尝试，工作区改选后同轮续试曾把对话版本 0 报成 1。现在回合步骤与续试的 `selection_rev()`（选择版本）取自开轮绑定，最终准入按所属对话复核。工作区独立派发仍使用工作区版本。选择快照只指明用户选择，不能固定旧投影或充当发送许可。

### 对话登记的容量与分配

每个宿主在构造时为 64 个对话预留记录槽和有序索引。创建前在对话锁与配置锁内准备记录和索引位置，取得宿主短许可后最多移动 63 个索引项并发布一条记录，不扩容、不逐项分配。停止先关闭许可时，即使表已满也返回 `RuntimeStopping`；未发布记录在归还许可后、原运行登记结束前清理。查找按完整对话标识二分定位。关闭时在解锁前清理记录、迁移提议和票据，之后才允许其他调用复用容量；槽号不是对外身份。

从独立的 `KeyNexus` checkout 复跑，Rust 1.88.0 或更新版本：

```bash
cargo test --manifest-path Cargo.toml --locked --release -p keynexus-host --test conversation_registration_alloc
cargo test --manifest-path Cargo.toml --locked --release -p keynexus-host --all-features --test conversation_registration_alloc
cargo test --manifest-path Cargo.toml --locked --release -p keynexus-host --lib compare_conversation_table_layouts -- --ignored --nocapture --test-threads=1
```

分配探针分开记录 `alloc`、`alloc_zeroed`、`realloc`，并用各一次的正对照校准。计数限候选准备后的整个提交调用和已配置宿主的三个创建场景（显式固定、跟随路由组、从工作区快照固定），覆盖空表、满额拒绝及复用。不包括宿主初始化、关闭、其他线程或操作系统分配；不作全进程零分配承诺。

固定槽把内存成本提前到宿主启动。[正式构建的布局核对](https://github.com/lalanbv/KeyFabric/issues/170#issuecomment-7869362936)在 macOS arm64 的两个 Rust 版本上均得到每宿主 2,592 B 内联表和 64,000 B 记录区，对照旧空表的 24 B；不含分配器开销、其他宿主字段或实际驻留内存。容器量测比较逆序登记、密集查找及关闭后复用，不设耗时断言；它在测试构建中运行，包含仅供测试的提议析构观测字段，同机的固定槽布局为 67,616 B，不能用于估算正式构建。[正式 API 的单线程量测](https://github.com/lalanbv/KeyFabric/issues/170#issuecomment-7869188254)另行保留建立、查询、关闭及拒绝的结果，不将纳秒级差异或本机分配探针作为目标平台性能或 G19 放行证据。

## 迁移与确认的有效范围

宿主为回合、工具动作和提议分配带运行期前缀的单调序号，耗尽后拒绝继续签发。调用者仍须核对所属对话和回合。提议的公开字段保持原样，宿主另存设置、模型、操作、绑定、槽、凭证版本、派发版本、使用权身份及适用的路由组、版本和成员身份。

| 操作 | 允许条件和失败处理 |
|---|---|
| 提议切换 | 目标必须已应用、可用且有有效凭证。选择空上下文时免除传递历史的同意，仍需核验目标。新提议替换旧提议，并撤销先前取得的下一轮同意。 |
| 应用提议 | 只处理匹配的提议。设有截止时间时须提供单调时间，达到截止时间或漏传时间都会清除提议。活动或排空中返回 `Busy`（忙）并保留未过期的提议。进入空闲边界后只核验一次，历史、选择或目标版本变化，目标失效或缺少必要同意时保留原选择与历史，重新迁移须再提议。 |
| 直接批准 | 仅接受空闲或等待迁移确认的对话，且没有待决提议。批准对象须是当前固定目标或组首选。批准不能解除取消、未知投递或换钥阻断。 |
| 开轮 | 在槽内复核一次性同意。换钥、停用后重新启用、成员移除后同名重加都会使旧同意失效。上轮同一接收方换钥优先返回 `Conflict`（版本冲突），须确认新上下文。跨接收方缺少匹配的同意时返回 `Forbidden`（拒绝），进入等待迁移确认。 |

选择和已结算历史各自保留 `u64::MAX`，最后一个可提交版本是 `u64::MAX - 1`。检查点改选耗尽时返回 `Unavailable`（不可用），目标、版本、阻断原因和待决提议均不变；不改选仍可明确确认。历史版本耗尽后不再开轮，避免执行工具后无法提交新的历史版本。原对话仍可关闭。复跑 `cargo test --manifest-path Cargo.toml --locked -p keynexus-host --lib exhaustion_`，用合成对话分别核对最后一次提交和下一次拒绝。

检查点改选按对话锁、配置锁、宿主提交许可的顺序核验并发布，不再用锁外快照决定是否允许改选。停用先提交时保留原阻断与提议；改选先提交时，随后停用仍会在开轮时阻止使用新目标。确认检查点不授予发送权。

## 工具与关停

`close_conversation`（关闭对话）只回收空闲或已阻断的对话。刚开轮和两次调用之间即使没有在途工作，关闭仍返回 `Busy`（忙），原轮和未过期的票据继续有效。正常完成回合后可关闭。取消后须等在途步骤和工具全部结清，转为阻断后可关闭，历史版本不增加。重复关闭返回 `NotFound`（未找到）。

开轮前预留每轮 32 个动作的位置。后续模型步骤和工具登记都复核原成员、派发版本、使用权、绑定、模型、目的地及凭证。纯偏好重排不改变本轮实际成员。工具在真实出口的独立权限与外部副作用由可信适配器负责。

每个成功登记的工具占用一个宿主登记，直到调用方按原对话、回合和动作报告终态。重复结算不会归还其他动作的登记。已结算动作仍计入本轮累计上限，原轮仍有效时第 33 个动作返回 `LimitExceeded`（超过上限）。工具满额不能掩盖换钥或成员失效。停止请求立即封闭新工作并清退条件票据，尚有未结算动作时限时等待返回 `ShutdownTimeout`（关停超时）。调用方应继续结算并再次等待。未知结果优先于取消，排空后保持阻断，禁止自动重放。

最终准入发现路由准备过时时仍复核原成员、配置与槽。仅重排时返回版本冲突，允许同一叶子重新准备；同时停用配置或换钥时封闭原轮，已有步骤退出后分别以撤权或换钥阻断。此处不复制认证，不产生新发送。

`complete_conversation_turn`（完成回合）是提交历史，不是归还在途登记。必须在对话锁内取得宿主提交许可后才能推进历史。停止先关闭许可时，即使原轮尚未被排空逻辑封闭，或完成调用已登记，也返回 `RuntimeStopping`（运行期正在停止），不改变历史、回合及票据；这些票据由关停路径清退。登记满额返回 `CapacityExhausted`（容量耗尽），回合保持原状。已经登记的工具仍可向原轮结算，不需要新的提交许可。

在 `KeyFabric/KeyNexus/` 下分别复跑两组提交顺序。

- `cargo test --manifest-path Cargo.toml --locked -p keynexus-host --test controlled_turns settled_turn_records_original_recipient_once_without_renewing_authority`。A 已收到请求，随后换钥或移除 A，期间没有新准备、工具登记或最终准入触发封闭。尚有在途步骤时完成返回 `Busy`（忙）。原步骤结清后，原轮按原目标和原凭证版本提交一次，重复完成、旧轮准备和工具登记均被拒绝。下一轮遇到同一目标换钥时以版本冲突阻断，改投 B 而未获同意时以等待迁移确认阻断。历史版本保持为 1。
- `cargo test --manifest-path Cargo.toml --locked -p keynexus-host --lib turn_completion_cannot_advance_history_after_host_gate_stops`。先完成只推进一次历史。先停止宿主门控则保留回合和票据，随后关停清退票据而不提交第二轮。

停止已关闭宿主许可但尚未封闭对话时，先前已登记的步骤准备、工具登记与票据签发若收到 `RuntimeStopping`，不会把原轮误记为撤权或提前清退其未过期票据。由宿主关停统一通知原尝试和清退票据，已登记的工具仍按原回合结算。仅控制代际停止不适用此规则。复跑命令：`cargo test --manifest-path Cargo.toml --locked -p keynexus-host --lib turn_rechecks_leave_sealing_to_host_shutdown`。

回合依赖控制授权时，控制就绪检查也可能先看到宿主门控关闭。三个入口仍应返回 `RuntimeStopping`，由宿主封闭回合。若仅控制代际停止而宿主继续运行，依赖该授权的回合返回 `Forbidden`（拒绝），清退该轮票据并按 `AuthorityRevoked`（授权已撤销）排空；原工具仍可结算，两种顺序都不提交历史。用本地合成凭证与实际登记的合成授权复跑：`cargo test --manifest-path Cargo.toml --locked -p keynexus-host --features control --lib grant_dependent_turn_rechecks -- --test-threads=1`。

已准备的步骤在最终认证准入时也按相同规则处理。宿主许可与控制许可都可能返回 `RuntimeStopping`，此时不复制认证、不更新准入观测。宿主先停止时，原轮和未过期票据由宿主统一封闭和清退；仅控制期停止时，依赖该授权的回合仍以撤权原因排空。原工具只能结算，不提交历史。以合成连接证据复跑：`cargo test --manifest-path Cargo.toml --locked -p keynexus-host --features control --lib turn_admission -- --test-threads=1`。

控制期登记满额时，步骤准备、工具登记和票据签发返回 `CapacityExhausted`（容量耗尽），保留原轮、未过期票据及已准备步骤。归还名额后要重新核验；满额既不是撤权，也不代表权限已通过。复跑 `cargo test --manifest-path Cargo.toml --locked -p keynexus-host --features control --lib grant_dependent_turn_rechecks_preserve_turn_on_control_capacity`，核对拒绝不增加在途登记、名额归还后三入口成功、原票据仍可单次准入，以及原轮只提交一次历史。

消费票据发生在准备步骤之前。若此时控制登记满额，这张票据已经按单次使用被消费，但没有认证或工作发出；调用方必须按当前回合重新签发。既有未过期票据不由满额失败清退或重放。

## 条件票据签发复核

`LocalNexusRuntime::issue_conditional_turn_ticket` 在持有对话锁和槽内回合提交守卫时，按活动回合的固定绑定重新核验目标、模型、设置投影、使用权身份与实时授权、路由组成员身份及槽内凭证版本。偏好重排后仍按原成员签发，并把当前路由版本写入新票据。核验发现目标失效或授权撤销时封闭该轮并清除该轮既有票据；凭证版本变化时以 `Conflict`（版本冲突）封闭该轮并清除票据。

票据容量检查发生在上述核验之后。有效回合遇到容量耗尽时返回 `CapacityExhausted`（容量耗尽），保留活动回合及其已有票据；容量限制不会掩盖失权或换钥。移除后重加的路由成员不能为旧轮续发票据。

签发和消费须取自同一单调时钟。宿主仅在内部票据表记录签发时刻，消费时要求 `issued_at_ms <= now_ms < deadline_ms`。样本早于签发或不早于截止时拒绝并清退原票据，不留在途登记。此检查不证明调用方时间源可信，也不改变公开票据格式。

在 `KeyFabric/KeyNexus/crates/keynexus-host/` 目录复跑签发边界用例：

```bash
cargo test --manifest-path ../../Cargo.toml --locked --test controlled_turns tickets:: -- --test-threads=1
```

票据表在对话管理器建立时预留固定容量，并以顺序表保存未过期票据。签发和各类回合封闭路径先清理过期或同轮票据，再执行容量或状态变更。票据正文和存储副本在取得槽内短许可前完成，槽内阶段只做凭证核验、票据移动和结果记录。消费时按票据标识定位并移除存储副本，随后再次按完整正文校验，过期或不匹配的票据不能被使用。

签发用例同时覆盖条件票据在回环 HTTPS 上的守卫式消费：首次消费只发送一笔；同一票据重放、组偏好变化后的旧路由版本均由接收端以正常 TLS 关闭确认零应用字节。按当前路由版本重新签发仍向原成员发送，只核对合成认证、路径和正文。另在准入后、写入前取消，关闭对话仍返回忙，原登记覆盖连接清理，随后完成排空而不提交历史。这是同进程、独立回环连接的证据，不验证跨进程传递票据或第三方网关出口。

同进程争用用例同时放行两个调用者消费同一张票据，并保留胜出的守卫直到两次准入都返回。仅一方取得正确版本的合成认证；另一方返回 `Forbidden`（拒绝）且缓冲为空。在途登记恰好增加一个，提交历史返回 `Busy`（忙）且不改版本；释放后登记复原、旧票据仍拒绝，原轮可以提交。此用例直接核对宿主准入，不模拟并发 TLS 写入。

[双连接争用用例](../crates/keynexus-host/tests/controlled_turns/tickets.rs)让两个客户端在同一目的地各自完成 TLS 握手，再互相放行，使用同一张票据和不同的正文哨兵。[回环上游](../crates/keynexus-host/tests/controlled_turns/https.rs)不按连接顺序指定胜者。它确认一条连接正常关闭且没有应用字节，另一条收到完整请求，才回送首段并暂停。超时、连接重置、正文截断或两端都发出应用数据都会使测试失败。实际收件的路径、合成认证和正文必须与唯一成功的客户端对应，另一方须返回 `Forbidden`。

| 取消时点 | 上游收件 | 宿主结算 |
|---|---|---|
| 握手后、消费票据前 | 零应用字节 | 直接阻断，消费被拒绝，没有新增登记。 |
| 准入后、写入前 | 零应用字节 | 保留登记至连接清理结束，再以取消原因阻断。 |
| 双连接争用，已回送首段 | 一笔，不能撤回 | 胜出尝试仍占一个登记，关闭对话返回忙；原流结清后阻断，历史不推进。 |
| 双连接争用，不取消 | 一笔 | 原流结束前不能提交历史，登记归还后可提交一次。 |

在 `KeyFabric/KeyNexus/` 下运行 `cargo test --manifest-path Cargo.toml --locked --test controlled_turns tickets::guarded_ticket -- --test-threads=1`。测试线程数只限制并行用例数，不串行化用例内的两个客户端。本组证据限于同进程的回环连接，不证明跨进程条件发送、生产适配器或第三方网关行为。

## 回环 HTTPS 交接与流中变更

[可控回合测试](../crates/keynexus-host/tests/controlled_turns.rs)使用[专用夹具](../crates/keynexus-host/tests/controlled_turns/https.rs)在本机启动 A、B 两台假上游。两端都使用本机主机名，端口和测试信任根各自独立。按实际拨号目标验证连接。即使 B 的证书可验证，把 A 的准备交给 B 也会返回 `DestinationMismatch`（目标不匹配）。

客户端可在 TLS（传输层安全协议）握手完成后、准入成功且尚未构造请求时分别暂停。流中由 A 在收到完整请求、写出第一段 SSE（服务器发送事件）后暂停，等待宿主变更和状态断言完成再写尾段。屏障等待有时限，任一端提前退出都会使测试失败。

| 宿主操作 | 握手后、准入前 | 准入后、写入前 | A 已收到请求并写出首段后 |
|---|---|---|---|
| 将 B 排到首位 | 旧准备返回 `Conflict`（版本冲突）。同一回合用新尝试重新准备，只有 A 收到新请求。 | 原尝试没有取消。请求、工具结果及续派仍交给 A。 | 流未结束时完成回合返回 `Busy`（忙）。原流、模拟工具结果和续派仍走 A。只有新轮确认接收方后才向 B 发送。另测工具登记后、结算前重排。 |
| 移除 A | 旧准备返回 `Forbidden`（拒绝）。 | 工具登记先发现成员失权并封闭回合，客户端停止交接。 | 移除后立即重加 A，成员标识已改变。旧回合仍不能登记工具，排空后以 `AuthorityRevoked`（授权已撤销）阻断。 |
| 同槽换钥 | 旧准备返回版本冲突，两版凭证都没有发出。 | 工具登记先发现版本冲突并封闭回合，客户端停止交接。 | A 只收到一次使用原版本的请求，后续动作受阻，排空后以 `KeyRotated`（已换钥）阻断。 |
| 取消回合 | 已准备的请求被拒绝。 | 客户端观察到回合取消并清空认证缓冲，A 收到零应用字节。 | A 收到的请求无法撤回。原尝试清理后以 `Cancelled`（已取消）阻断。 |

准入拒绝和已准入后取消分别断言错误码和成功准入的凭证版本。两种情况都由客户端核对认证缓冲为空并正常关闭 TLS。上游确认没有读到应用数据后回送关闭通知，客户端读到对端关闭后才释放连接。双方都拒绝把超时、连接中止或应用数据当作正常关闭。握手已发生。流中移除或换钥的用例先由工具登记复核并封闭原轮，取消用例由宿主直接封闭。测试随后故意让旧流返回完整尾段，核对它只能结算原尝试，不能派生新工具、推进已封闭回合的历史或直接开新轮。B 在这三类场景中均无收件。

### 交接前的取消信号

[交接测试](../crates/keynexus-host/tests/controlled_turns/handoff.rs)核对直接发送与插件回调。每轮在开轮时预留独立信号，封闭后保持生效。`PreparedAttempt::is_cancelled`（检查尝试是否已取消）同时读取单次取消和所属回合封闭状态。插件在回调内通过 `PluginCancellationToken`（取消令牌）观察同一变化。单独取消一个尝试不波及同轮其他步骤，封闭回合也不影响同槽其他对话或确认恢复后的新轮。

主动取消、报告投递未知和请求宿主停止时，宿主封闭原轮。换钥或撤销成员的用例由下一次工具登记复核发现变化后封闭，不能据此推断配置一变所有旧传输就会收到通知。回合信号不会释放在途登记，也不能代替最终准入。调用方仍须在交接前检查可见取消，清理或结算原尝试。最后检查与实际写入之间仍有时间差，已交接或投递未知时不能据此推断对端零收件。

[分配计数用例](../crates/keynexus-host/tests/zero_alloc_route_admission.rs)分别量测已准备回合步骤的记录准入、封闭与取消读取及清理、拒绝同轮待发步骤。开轮、准备、网络和响应不在计数区内。

## 投递结果与迁移确认

[故障与恢复用例](../crates/keynexus-host/tests/controlled_turns/recovery.rs)先核对 A 收到一次完整请求，再按客户端实际读到的内容区分四种结果。夹具用正常的 TLS 关闭固定截断位置，读超时、握手失败和报文格式错误不能代替预期的中断。

| 客户端观测 | 调用方在清理原尝试前的处理 | 排空后 |
|---|---|---|
| 未收到状态行 | 先报告投递未知，再取消 | 保留投递未知 |
| 收到首段，缺少传输结束块 | 先取消，再报告投递未知 | 保留投递未知 |
| 收到传输结束块，但缺少夹具约定的 `[DONE]`（事件流结束标记） | 先取消，再报告投递未知 | 保留投递未知 |
| 收到完整的 429（限流）空响应 | 由夹具明确取消，不推断上游未收到请求 | 保留取消 |

四种情况下都在原路由版本再次尝试准入。已准入的原尝试返回 `AlreadyExists`（已存在），同轮未准入的另一个准备返回 `Forbidden`（拒绝）。A 逐次验证两次握手后均无应用数据。排空前不能确认检查点，排空后把 B 排首也不能自动开轮，历史版本保持不变，B 没有收件。

明确未交接的用例在原尝试准入后、构造请求前取消单个尝试。A 验证 TLS 正常关闭且没有读到应用字节。原尝试不能再用来准备续试，同一回合可重新准备独立步骤。分别在偏好不变和写入前将 B 排首两种情况下，A 只收到一次请求，B 零收件，原轮只提交一次历史。适配器须先确认原尝试未交接；取消信号本身不能证明这一点。

工具回调和切换确认按两种顺序执行，每种顺序都覆盖成功和未知结果。确认先到时，仍在执行的工具使切换返回忙，提议保留。工具成功并完成原轮后，历史版本已变化，旧提议发生冲突。工具结果未知时，原轮阻断，不能迁移。重新开轮后，旧工具回调不能改变新轮状态。

同名模型用例在 A 的请求中放入合成的远端状态标识、工具标识与私有结果。缺少同意时拒绝摘要迁移，首选从 B 改成 A 再改回 B 后也拒绝旧确认。新提议生效后，夹具根据空上下文或已批准摘要重建正文，B 只收到自己的认证、新消息及适用的摘要。若在握手后移除再重加 B，旧请求不会交接。测试按独立预期比对完整正文，并拒绝重复或混用两种认证标头。

## 受控工具的实际副作用

[本地工具用例](../crates/keynexus-host/tests/controlled_turns/tool_flow.rs)只在测试时创建独立临时文件，每次动作追加一个合成字节。工具从文件回读条数和末值，接收端按独立预期核对正文。文件路径由夹具产生，不由上游指定；文件不含认证或对话正文。

| 顺序 | 核对结果 |
|---|---|
| 已执行后重复结算 | 一次追加，原登记只释放一次，完成后拒绝旧回报。 |
| A 返回完整指令，写入 73，B 改为首选 | A 第二次收到 `record-1-73` 与自己的合成认证；B 零收件。 |
| 写入前或写入后取消 | 执行方在可撤回点检查原轮。分别保留零或一个字节；两者都等待原登记结算，均不续派或提交历史。 |
| 写入后结果未知与取消交错 | 两种顺序均保留一个字节，旧准备停止，排空后未知阻断，不自动重放。 |
| 旧事件及回报在恢复后到达 | 旧指令 95 不写入，旧回报不释放新登记，文件仅含新轮的 12。 |

这是进程内受控工具与回环上游的证据。宿主不执行文件操作，也不能替代执行方检查工具权限、决定是否仍可取消或核对外部执行结果。不能据此推断任意外部工具具备恰好一次执行能力。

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
# 单独复核默认快照、多轮固定、单个改选和请求投影更新
cargo test --manifest-path Cargo.toml --locked --test controlled_turns fixed:: -- --test-threads=1
# 单独复核交接取消、插件回调、作用域隔离及仅改变偏好的正向路径
cargo test --manifest-path Cargo.toml --locked --test controlled_turns handoff:: -- --test-threads=1
# 单独复核故障、工具结算和切换确认
cargo test --manifest-path Cargo.toml --locked --test controlled_turns recovery:: -- --test-threads=1
cargo test --manifest-path Cargo.toml --locked --test controlled_turns tool_flow:: -- --test-threads=1
cargo test --manifest-path Cargo.toml --locked --workspace --release --all-features \
  --test controlled_turns --test zero_alloc_admission --test zero_alloc_route_admission \
  --test runtime_barriers_g16_g17 --test persistence_projection_route_turn_hardening \
  --test security_egress_projection_and_audit
cargo test --manifest-path Tests/runtime/Cargo.toml --locked
cargo test --manifest-path Tests/sdk-check/Cargo.toml --locked
```

## 边界说明

- 并发固定对话分别向 A、B 发送一次，核对实收路径、合成认证、正文哨兵和分块响应隔离。工具往返用例核对 A 两次、B 一次收件及一次模拟执行。请求正文由测试传入，工具解析、执行计数和结算由夹具驱动。投递结果由调用方在释放尝试前显式报告。摘要选择和正文重建仅示范可信调用方的职责，宿主不读取或过滤正文。
- 现有宿主调用签名、`keyfabric/0` 线协议、固定向量和 C 接口不变。调用者需适配更严格的目标核验与工具排空，升级前确认所有工具退出路径都会报告终态。准入零分配用例另验租约与依赖授权下的两级许可归还和守卫取用分配。开轮准备和工具表预留不在零分配承诺内。
- G19 仍待完整验收。本组用例没有覆盖取消检查和实际写入之间的全部交错、产品 HTTP 适配器、生产工具的权限与外部副作用、跨进程条件发送或全部迁移竞态。[回环交接测试](i0-runtime-checks.md#rt-02--https-准入与交接)单独核对传输交接窗口。第三方网关（magpie / CC Switch）的真实版本接线仍由 B 线及后续联调验收。
