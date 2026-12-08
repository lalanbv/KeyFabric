# 22 · CC Switch 动态路由、模型切换与对话连续性

**状态：上游源码调研与 KeyFabric 接入草案，未实现、未联调。** 推荐默认固定具体模型到对话结束；用户明确选择跟随外部路由时，下一用户回合才消费新路由，本轮仍用原来获准的实际目标。CC Switch 决定怎样选路和转发，宿主决定对话、回合、工具与上下文的边界。仅连接原版网关，不能同时承诺「跟随它的动态路由」和「本轮每次发送都给同一真实目标」。

## 1. 发布版行为和源码证据

2026-12-04 核对 [CC Switch v4.0.47](https://github.com/farion1231/cc-switch/releases/tag/v4.0.47)（[`95d4ce7`](https://github.com/farion1231/cc-switch/commit/95d4ce7bfdd1814b239ec8961d6dd29cc69e4945)）及主分支快照 [`8355116`](https://github.com/farion1231/cc-switch/commit/8355116bf61a68617d3e90a58ee0418757416c07)。以下以发布版为基线；「测试」指阅读上游测试源码，未运行制品或测试。未核实对外的回合固定、条件发送或 KeyScout 接入合同，不采用内部界面命令作为公开 API。

| 模式 | 谁发送，修改立即改变什么 | 对现有对话意味着什么 |
|---|---|---|
| **Direct** | 客户端直发；CC Switch 变更客户端的连接相关设置。OpenCode、OpenClaw、Hermes、Pi、MiniMax Code 等 `Coexist` 客户端可保留多个 provider，由应用选择，不走聚合代理。[切换手册](https://github.com/farion1231/cc-switch/blob/95d4ce7bfdd1814b239ec8961d6dd29cc69e4945/docs/user-manual/en/2-providers/2.2-switch.md#L3-L23) | 保存成功不证明运行实例已采用 B，也不证明已有对话保留 A。原生固定需要宿主逐次绑定，不能用全局配置写入模拟。 |
| **Routing** | CC Switch 代理发往上游；关闭故障转移时只选当前 provider，开启时按应用的队列和熔断状态选候选，有账号、方言等限制。只换上游、客户端契约不变时不改客户端文件；新请求走更新后的选路，在途请求不因设置变更被改派。[路由手册](https://github.com/farion1231/cc-switch/blob/95d4ce7bfdd1814b239ec8961d6dd29cc69e4945/docs/user-manual/en/4-proxy/4.2-routing.md#L140-L152) · [选路源码](https://github.com/farion1231/cc-switch/blob/95d4ce7bfdd1814b239ec8961d6dd29cc69e4945/src-tauri/src/proxy/provider_router.rs#L94-L151) · [同契约不写文件测试](https://github.com/farion1231/cc-switch/blob/95d4ce7bfdd1814b239ec8961d6dd29cc69e4945/src-tauri/src/mode/controller/mode_tests.rs#L294-L335) | 假如 A 已生成工具调用，工具结果提交是另一个 HTTP 请求；仅凭这项热切换行为，不能保证后一个请求仍用 A。无客户端重启 ≠ 无会话影响。 |
| **Aggregation / Stack** | 合并模型列表，每次请求只路由到选中的成员；支持的表面以保留别名选择非默认 provider，普通无前缀名走当时的默认 provider。Stack 不启用 Routing 的故障转移队列。[默认与别名](https://github.com/farion1231/cc-switch/blob/95d4ce7bfdd1814b239ec8961d6dd29cc69e4945/docs/user-manual/en/4-proxy/4.6-aggregation.md#L74-L106) · [单成员测试](https://github.com/farion1231/cc-switch/blob/95d4ce7bfdd1814b239ec8961d6dd29cc69e4945/src-tauri/src/proxy/handlers.rs#L6087-L6142) | 显式别名可比默认项稳定，但仍取决于有效映射、目标绑定和模型。改默认 A → B 后，旧对话发送原无前缀模型名也可能命中 B。聚合不是负载均衡、并行推理或跨模型续写。 |

- **别名报错有具体范围。** [Stack 解析](https://github.com/farion1231/cc-switch/blob/95d4ce7bfdd1814b239ec8961d6dd29cc69e4945/src-tauri/src/mode/stack.rs#L848-L905) 对无法解码、关 Stack、未知或已删除的 provider、已撤下的成员及不匹配的 Antigravity 方言返回拒绝，不落到默认。但仍在名单的 provider 只删掉自己目录中的一个模型时，普通带前缀解析可继续把模型名发给该 provider，由上游判断。**参考目录缺项不是派发禁令。** KeyFabric 的受管适配须独立识别明确停用或撤下的别名、模型和绑定，不能把缓存目录或上游能解析当作使用许可。
- **写回栅栏不是发送栅栏。** [请求完成处理](https://github.com/farion1231/cc-switch/blob/95d4ce7bfdd1814b239ec8961d6dd29cc69e4945/src-tauri/src/proxy/forwarder.rs#L648-L695) 与 [故障转移写回](https://github.com/farion1231/cc-switch/blob/95d4ce7bfdd1814b239ec8961d6dd29cc69e4945/src-tauri/src/mode/controller.rs#L1830-L1859) 检查路由代际或模式，[测试](https://github.com/farion1231/cc-switch/blob/95d4ce7bfdd1814b239ec8961d6dd29cc69e4945/src-tauri/src/mode/controller/mode_tests.rs#L623-L642) 防止迟到的故障转移覆盖手动选择。这不证明旧请求在每次出网前重核权，也不保证无重试；例如 [超时重放测试](https://github.com/farion1231/cc-switch/blob/95d4ce7bfdd1814b239ec8961d6dd29cc69e4945/src-tauri/src/proxy/forwarder/tests.rs#L5022-L5064) 在启用候选回退时允许超时后再次提交。Stack 无队列回退也不等于所有传输或兼容处理只发送一次。KeyFabric 不以没收到首包为未投递证明。
- **主分支还在演进。** 主分支的 [请求上下文](https://github.com/farion1231/cc-switch/blob/8355116bf61a68617d3e90a58ee0418757416c07/src-tauri/src/proxy/handler_context.rs#L121-L148) 通过 [DAO](https://github.com/farion1231/cc-switch/blob/8355116bf61a68617d3e90a58ee0418757416c07/src-tauri/src/database/dao/failover.rs#L165-L184) 在读取故障转移时从同一数据库快照取当前卡与队列；不等于跨客户端、对话和权限原子发布。主分支 [传输层](https://github.com/farion1231/cc-switch/blob/8355116bf61a68617d3e90a58ee0418757416c07/src-tauri/src/proxy/forwarder/send.rs#L65-L139) 又增加了特定系统代理建连失败时换客户端续试的路径。只在上层 `send_upstream` 调用前放一次准入钩子，不足以证明覆盖每次实际发送。

### 客户端加载边界

依据发布版[切换手册](https://github.com/farion1231/cc-switch/blob/95d4ce7bfdd1814b239ec8961d6dd29cc69e4945/docs/user-manual/en/2-providers/2.2-switch.md#L84-L118)与[聚合手册](https://github.com/farion1231/cc-switch/blob/95d4ce7bfdd1814b239ec8961d6dd29cc69e4945/docs/user-manual/en/4-proxy/4.6-aggregation.md#L90-L106)，以下是上游声明，不是 KeyFabric 支持矩阵：

| 客户端 | 需独立复验的退出条件 |
|---|---|
| Claude Code | 直连配置和聚合列表按手册支持热加载，重写后可能需重选模型；会话内选聚合模型按手册核对 `2.1.243+`。验证当前流、工具结果回送和后续新轮，不从 `/model` 可选推断已完成切换。 |
| Codex CLI / 桌面 / 编辑器 | 仅改路由上游和改模型目录分开。目录或连接契约变更需按实际客户端重载：共享 CLI daemon、桌面进程、IDE 窗口各验；重启共享 daemon 中断其他活动任务，不由 SDK 自动执行。首批只验 HTTP Responses，不把 [WebSocket 拒绝路径](https://github.com/farion1231/cc-switch/blob/95d4ce7bfdd1814b239ec8961d6dd29cc69e4945/src-tauri/src/proxy/handlers.rs#L1190-L1201) 当作流式续接。 |
| Gemini CLI / Grok Build | Direct 和 Routing 分别验客户端配置重启边界；不因路由可用就标支持 Stack。 |
| Antigravity / Claude Desktop | [Antigravity Stack](https://github.com/farion1231/cc-switch/blob/95d4ce7bfdd1814b239ec8961d6dd29cc69e4945/docs/user-manual/en/4-proxy/4.6-aggregation.md#L149-L156) 受默认成员的方言、认证和 CA 限制，CLI 新会话与桌面重启分验；Claude Desktop [Model Mapping](https://github.com/farion1231/cc-switch/blob/95d4ce7bfdd1814b239ec8961d6dd29cc69e4945/docs/user-manual/en/2-providers/2.6-claude-desktop.md#L19-L39) 没有同样的三模式入口，不能凭共享 Stack 源码认定其三模式已发布。 |

上游允许 Codex 官方账号仅作 Stack 的默认项，Claude 官方订阅不参加 Stack；这些产品原有路径保留，不纳入首版受管 API Key。[账号限制](https://github.com/farion1231/cc-switch/blob/95d4ce7bfdd1814b239ec8961d6dd29cc69e4945/docs/user-manual/en/4-proxy/4.6-aggregation.md#L74-L82)

## 2. 对话固定与动态路由

**与 magpie 的差别。** CC Switch 的代理固定的是当前尝试，热换的是应用级路由目标或队列；Stack 提供精确成员选择而非 magpie 的策略组。magpie 在所核对的[组更新测试](https://github.com/yetone/magpie/blob/8c00b130f546e2a1aacc2987fa8bd150f8792f54/internal/gateway/reroute_breaks_stick_test.go#L11-L26)中，默认亲和的组在后续轮从 A 转 B，`Session` 在同场景保留 A；其[严格亲和测试](https://github.com/yetone/magpie/blob/8c00b130f546e2a1aacc2987fa8bd150f8792f54/internal/gateway/strict_affinity_test.go#L71-L110)中，原账号 429 时 `Strict` 报错而不改派。借鉴「保留或跟随」的意图，不把两者的队列、会话标记或亲和算法互换，也不从某个上游观察 API 推导逐次准入。[统一回合合同](../KeyNexus/Docs/21-conversation-continuity.md)

| A 已在用，此时改用 B | 推荐的受管行为 |
|---|---|
| 改工作区默认或调整聚合列表；本对话固定具体 A | 只要 A 的设置、实际接受者、模型与授权仍可验证，所有原对话继续 A，新对话才用新默认；多个对话可独立改选。精确 Stack 映射可以作为候选实现。无前缀默认名是动态入口，须在开对话时解析为可约束的精确目标，不能保存名字就当已固定。 |
| 本对话已选择跟随，运营方只改获准成员之间的偏好 | 例如 A 流中把 B 排首：当前流和本轮工具结果回送仍给 A，每一步在真实出口复核 A；新用户回合读取已经应用的路由，CC Switch 可以选 B。在确定 B 的权限与上下文适配前不发送，不能用 B 补 A 的流。 |
| Routing 关闭故障转移，手动将唯一目标由 A 改为 B | **不自动算纯偏好变更。** 要让 A 继续，真实发送端必须还能约束到当前仍获准、未撤下的精确 A（例如独立保留其已批准的固定路径，或合作网关证明 A 仍具备同一成员资格）。缺少这项证据，已准入尝试可按合同结算，封闭受影响的后续动作；不能用旧投影或查到的旧 Key 强发 A，也不能自动直连或把工具结果送给 B。 |
| A 被停用、撤权、到期或急停 | 硬失效立即阻断相关新准入，尽力取消；已经外发的内容与副作用不可撤回。A 若换钥，旧轮不再启动后续动作，获准的独立新请求可使用新版本；不以新 Key 证明是原账号。 |
| 用户明确让本对话改用 B | 到当前回合已结算的安全边界再切；跨接收方由用户另外批准传哪些历史，并重建兼容的上游上下文。未知投递不重放，不能搬运远端会话句柄和未结算工具状态。[恢复规则](../KeyNexus/Docs/21-conversation-continuity.md#4-安全切换与恢复) |

只保护当前 SSE 会漏掉多步工具调用；按旧版本冻结整个网关会挡住合法热更新，并错误延长旧钥或旧资格寿命。选择固定的是**对话目标或跟随意图**，回合内固定的是**可验证的实际目标**，每次请求仍以当前授权为准。如果 A 被禁用或上游故障，给出「暂停／已结算后改选／新开分支」而不是承诺一定跑完。已有选择的模型并不保证其浮动版本或可用容量永远不变。

## 3. Rust 接入与权限

| 计划路径 | 接入点与不作出的承诺 |
|---|---|
| **CC Switch 作控制器**（`SCOUT_CONTROLLER` 候选） | 由 Rust 后端装载 KeyScout。按配对确认的宿主实例、profile、slot 各建 `TargetSession`；可为同目标建立多条设置，每条保持零到多个独立模型引用。多个控制应用各用独立 grant 与自己的设置；预览、共用、复用和复制按各自 ACL，不编辑他人对象或复制 Key。既有切换器保留为非受管功能；同一受管路径不同时写客户端文件。宿主留有本地自设、查看、选择和停用权。 |
| **Direct 的 Agent 作宿主**（`NEXUS_HOST` 候选） | 在客户端自身的实际发送层接 KeyNexus；绑定精确配置与模型，客户端直发，不把 CC Switch 变成必选依赖。未接线的客户端维持 `MANUAL` 或实测后的 `BRIDGE`，写文件不等于宿主已采用或会话固定。 |
| **CC Switch 代理作宿主**（`NEXUS_HOST` / `ROUTE_EGRESS` 候选） | Rust 数据面先按自己的 Routing/Stack 选中实际成员，完成模型改写与连接准备；仅在每次真实发送时复核该成员的 `ProviderBinding` 并调用准入。入口 Key 与上游 Key 分槽，`PROXY_MANAGED` 不是真实 Key，不导入、不用于认证。Raw Hyper、池化 reqwest、传输重试和转换导致的重发须各自覆盖，未接线的路径不能用受管值。[发布版发送层](https://github.com/farion1231/cc-switch/blob/95d4ce7bfdd1814b239ec8961d6dd29cc69e4945/src-tauri/src/proxy/forwarder/send.rs#L56-L127) |
| **仅经现有代理入口**（`GATEWAY` 候选） | 仅在有获准 HTTPS 与独立受限入口认证、且明确接受下游不透明时启用；默认本机 HTTP 与占位 Key 不满足。只证明首跳与提交的别名，不能暴露内部 slot、宣称上游受管或承接既有历史/工具状态；可保留用户原路径或使用隔离的新请求。 |

- **映射不复制路由算法或秘密。** 在已核实的实例、profile、客户端表面及操作内投影 `RouteEntry`、`RouteAlias` 与叶子。叶子引用精确的 `(settingId, modelEntryId, operation)` 和认证绑定；同 Base URL、同模型名不合并账号。别名按原产品规则映射，不在 SDK 里猜前缀或拆字符串来配对；明确撤下的别名不改绑到新接收者。上游若没有正式入口或相容的版本前置条件，保持只读、手工或仅首跳。不读私有数据库、配置中的旧钥或登录态，不把 OAuth、官方订阅或客户端会话材料转成 v0 Key。[路由投影](../KeyNexus/Docs/11-routing.md#2-rust-宿主模型与适配器)
- **只在经验证的出口用 Key。** 核对最终认证受众、实际连接、方言、操作、路由代际及 `use`；受管分支不先从旧卡片或入站 Header 补出认证，再尝试覆盖。不给未核准的系统代理、重定向或连接复用透传任何 Key；同叶子允许续试时也须独立准入，路由或授权拒绝不触发自动回退。控制器的写入、共享或受批准的 `GetKey` 不授予选路、发请求或迁移上下文；调用数据面从不依赖 `GetKey`。[认证绑定](../KeyNexus/Docs/16-provider-catalog.md#认证绑定) · [访问策略](15-visibility-getkey-sharing-hotreload.md)
- **宿主与合作代理共同验证回合。** 在跨进程接入时，先通过独立入口认证获得短时、单次的无正文候选；可信宿主核对回合的准确成员、版本、操作及数据范围后才发允许的数据。代理每次真实出口必须验证该条件、身份及请求作用域，过时或不能约束到精确成员就拒绝。下一新轮才让 CC Switch 自己重新选路，不由 KeyFabric 代选；代理不保留旧钥或整份旧路由表来维持会话。HTTP 会话头、路由观察和事后日志不具备授权效力。首版受保护路径不接需要另选模型的子 Agent、审核模型或其他未接线出口；上游已有的这些设置保持原行为，不能据此扩大首批支持范围。[条件发送合同](../KeyNexus/Docs/21-conversation-continuity.md#2-上游实证与兼容等级)

## 4. 生效、异常与退场

1. **显示实际进度。** 独立报告「原厂配置已提交」「代理按哪一版选路」「客户端目录是否已加载」「本轮实际目标或未验证」。客户端契约未变更且发送端确认时才标新尝试热应用；需重启或不明就分别标记。候选、已保存、写文件成功、`/models` 和 CC Switch 的 UI 选中态，都不代替实际发送证据。
2. **按实际发送版本提交。** 无钥投影在锁外准备；只有约束与范围不变且发送端能执行条件交换的偏好，才可在准备期沿用活动投影。真实出口在安装时检查 `routeIntentGen`、`routeRev` 和源版本；原版写回检查或客户端 ACK 不能代替。开轮与逐次发送按 `profile 配置锁 → 单 slot 锁` 核权，不在锁内调用代理或做 I/O。撤下成员或改权限在发送权威域封闭，不依赖异步通知。外部更新与本地轮换不承诺跨进程原子；回执不明时按原意图读回，晚到的回执或业务结果不能打开门控、推进新轮或迁移旧会话。[应用与准入](../KeyNexus/Docs/11-routing.md#3-应用准入与并发)
3. **停机不偷换来源。** 原版代理正常退出可能恢复直连配置，下次启动再接回，见[上游限制](https://github.com/farion1231/cc-switch/blob/95d4ce7bfdd1814b239ec8961d6dd29cc69e4945/docs/user-manual/en/4-proxy/4.6-aggregation.md#L158-L165)。受管路径须独立封闭登记、取消未发送动作、排空原流后再退场；失败时不隐式用直连。旧客户端若无法阻止自身直连或不能排空，不开启受保护模式。重启重新核对真实来源与运行代际，不恢复旧 grant、活动 Key 或未结算回合；用户确认后才切回获准的旧路径。
4. **量测而不承诺全链路零分配。** 候选和目录有界、会话至多一个活动回合，热路径只校验已解析引用。Rust 核心无追踪式 GC，已初始化准入以零堆分配为门槛；网关的投影编译、会话登记、传输和延迟单独量测。受管新路径未通过时关闭该适配，不为了保住性能数字而省掉核权。[性能预算](07-validation.md#性能预算待实测)

## 5. 分期与验收

1. **先冻结测试资料。** 用公开手册和固定版本提取无秘密的客户端契约、模式、别名与默认项；不复制用户配置。基准先在 KeyFabric 用假 HTTPS 上游 A/B 验原生 Direct、原有配置独立及多控制方。从 Rust 控制器独立验证定向配对、多配置和撤权，不要求 CC Switch 代理同时改造。
2. **再验证窄代理路径。** 待上游合作，先接 Claude Code Messages 的明确 API Key、单成员、HTTPS 路径，随后单验 Codex HTTP Responses；先禁用受管路径的隐式重放和未接线的传输，保留非受管基线。用 G14/G15 核对 Routing 与精确 Stack 的真实出口、旧目录与热更新，再扩展方言、探测和表面。
3. **最后验整轮和迁移。** 用可控工具与合作假网关过 G19，再按产品制品验真实客户端的回合传递和准确出口。未证实只能标候选或仅首跳；每次上游更新先复跑相同向量，保存源提交、适配器/制品、客户端、模式、操作、平台与证据等级。[发布门禁](07-validation.md#在途模型与对话路由验收)

以下是新增的 CC Switch 专项向量，属于既有门禁，不代表已通过。用合成 Key、两台独立假 HTTPS 上游、有序屏障及可控时钟；判据是实际接收方、模型、Key 代际、请求次数、工具执行次数和正文哨兵，不靠 UI 观察。

| 向量 | 必须观察到的结果 |
|---|---|
| CS1 · 同契约换路由（G15） | 流 A 开始后换 B，客户端契约不变、无需重启；A 流单独归账，之后独立新请求走 B。再改连接或目录契约，分别核对实际客户端加载，而非把发布时刻等同重载。 |
| CS2 · 显式别名与默认改动（G14/G19） | A/B 同模型名，换默认后固定 A 仍命中获准 A；无法精确指定时不给固定保证。旧保留别名、模型明确停用、移除成员、切离 Stack、协议不符均不得命中另一家。仅刷新目录缺项不等于停用。 |
| CS3 · 工具往返与唯一目标（G15/G19） | 相同获准成员只改偏好，工具回送留在 A；新轮经授权可跟随 B。再切换到只允许 B 的投影，后续 A 动作被拒、B 收不到旧历史。竞态检查旧回执与迟到的故障转移均不能覆盖新选择。 |
| CS4 · 失败、重试和旁路（G4/G15/G19） | A 已收到请求但首包超时、流已开始或结果未知，不向 B 重放。授权失效、过期候选、换代理、重连或转换后再次发送须拒绝或单独核权，未接线分支不能取得 Key；受管 Stack 默认单次实际发送。 |
| CS5 · 加载与退场（G9/G15/G16） | `attached`、客户端目录、发送代际分别变化；旧 Codex daemon 的目录不会因 UI 更新而自动刷新。代理崩溃或退出后无受管请求静默回直连；旧流排空与迟到结果按原代际结算，旧客户端保持其明确标注的原生边界。 |
| CS6 · 多设置与安全隔离（G7/G10/G12/G19） | 一个 Scout 在同宿主各自管理 A/B，另一个 Scout 只预览或按自身 grant 写其授权对象；本地仍可选原有、私有自设或受管来源。错误账号、同名目标、未知协议、未经批准的接收方均收到零旧正文和零外部 Key；源 Key 不出现在占位、预览、路由回执及诊断。 |
