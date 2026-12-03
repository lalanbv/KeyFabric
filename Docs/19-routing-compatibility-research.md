# 19 · 路由、聚合与路由组调研

**核对日期：2026-12-03。** CC Switch 和 magpie 对照固定源码快照与同快照手册；其他项目对照一手文档。表中「拟接入」是设计，不是实测、已发布功能或第三方认可。不重复计入 [66 个开源样本](01-research-open-source.md) 或 [34 个商业案例](02-research-commercial.md)。规范与验收以 [11 · 原生路由兼容](11-routing.md) 和 [07 · 发布门禁](07-validation.md) 为准。

## CC Switch：三个模式，不是三个名称

核对源码 [`96baeb6`](https://github.com/farion1231/cc-switch/commit/96baeb6eb7b390a5e8d3fdb4cabe4a18b11870c1)：[切换手册](https://github.com/farion1231/cc-switch/blob/96baeb6eb7b390a5e8d3fdb4cabe4a18b11870c1/docs/user-manual/en/2-providers/2.2-switch.md) · [路由](https://github.com/farion1231/cc-switch/blob/96baeb6eb7b390a5e8d3fdb4cabe4a18b11870c1/docs/user-manual/en/4-proxy/4.2-routing.md) · [故障转移](https://github.com/farion1231/cc-switch/blob/96baeb6eb7b390a5e8d3fdb4cabe4a18b11870c1/docs/user-manual/en/4-proxy/4.3-failover.md) · [聚合](https://github.com/farion1231/cc-switch/blob/96baeb6eb7b390a5e8d3fdb4cabe4a18b11870c1/docs/user-manual/en/4-proxy/4.6-aggregation.md)。

| 模式 | 上游行为与证据 | KeyFabric 拟接入 |
|---|---|---|
| Direct | 客户端直接发送；切 provider 改连接相关配置。`Switch` 类只有一个活动 provider；`Coexist` 类可保留多个，由应用自行选择，两者都不等于聚合代理。 | 已接入应用中的可信选择和逐次准入，或保留旧配置。CC Switch 集成 Scout 后可为该应用分别建档、设值，不改写受管应用的私有文件，不以 CC Switch 的 provider 卡片证明应用已使用。 |
| Routing | CC Switch 本地代理发送上游请求。客户端可能收到 `PROXY_MANAGED` 占位值；上游真实 Key 由代理使用。按应用分开保存直连项、路由目标与故障转移队列。路由器可转换方言，支持时按队列及熔断选择；不是所有认证或客户端都参加。[路由器](https://github.com/farion1231/cc-switch/blob/96baeb6eb7b390a5e8d3fdb4cabe4a18b11870c1/src-tauri/src/proxy/provider_router.rs) · [发送层](https://github.com/farion1231/cc-switch/blob/96baeb6eb7b390a5e8d3fdb4cabe4a18b11870c1/src-tauri/src/proxy/forwarder/send.rs) | 网关入口与上游分槽。对代理本身的上游 Key 原生管理必须在 Rust 发送层接 Nexus，覆盖真实重试、特殊传输和重连；Scout 只管理获准的 slot，不编辑活动队列。占位值不是独立网关凭证，不导入为 Key。 |
| Aggregation（源码称 Stack） | 客户端的模型列表合并多 provider；已选模型分发到指定成员，不按队列故障转移。特定表面的非默认成员有保留前缀；无前缀到默认 provider，已删除或无法解析的保留别名报错而不降级到默认项。[发布与解析](https://github.com/farion1231/cc-switch/blob/96baeb6eb7b390a5e8d3fdb4cabe4a18b11870c1/src-tauri/src/mode/stack.rs) · [请求处理](https://github.com/farion1231/cc-switch/blob/96baeb6eb7b390a5e8d3fdb4cabe4a18b11870c1/src-tauri/src/proxy/handlers.rs#L215) | 保存精确外部别名与独立模型身份，区分显式默认规则与缺项。原生验证指定别名到对应绑定与 Key；旧别名和冲突不落到另一家。不能把聚合当作负载均衡、并发请求或拼接模型输出。 |

- **不能用一张产品级开关承诺所有客户端。** 同一快照的手册明确列出 Claude Code、Codex、Antigravity 聚合，Gemini CLI、Grok Build 可路由但不聚合；Antigravity 聚合还受默认卡方言、API Key 与 CA 设置限制。README 表较旧，Claude Desktop 写的是 Model Mapping；同快照的 [`AppType::spec`](https://github.com/farion1231/cc-switch/blob/96baeb6eb7b390a5e8d3fdb4cabe4a18b11870c1/src-tauri/src/app_config.rs) 和 Stack 处理代码已经出现其成员映射。Claude Desktop 的发布版、配置入口与实际路径仍列待确认，不用 `stack: true` 直接认定公开可用。
- **单独记录发送端和模型选择器的代际。** 手册区分仅改代理上游时的新请求生效，以及客户端模型目录变化时的 reload/restart（如 Codex CLI 的 daemon、桌面和扩展的启动面不同）。`AppModeView` 也区分意图模式与 `attached`。[模式控制](https://github.com/farion1231/cc-switch/blob/96baeb6eb7b390a5e8d3fdb4cabe4a18b11870c1/src-tauri/src/mode/controller.rs#L2086) 上游退出代理可能恢复直连文件；Nexus 受管选择不继承这项隐式恢复，代理失效只阻断该选择。

## magpie：路由策略与可选模型组

核对源码 [`6869bb1`](https://github.com/yetone/magpie/commit/6869bb1cb0dce24ee3fa83da2eda1e05cb7b5fe2)：[路由组手册](https://github.com/yetone/magpie/blob/6869bb1cb0dce24ee3fa83da2eda1e05cb7b5fe2/docs/reference.md#routing-groups) · [网关运行路径](https://github.com/yetone/magpie/blob/6869bb1cb0dce24ee3fa83da2eda1e05cb7b5fe2/docs/subsystems/gateway-routing.md#runtime-path) · [Agent 配置](https://github.com/yetone/magpie/blob/6869bb1cb0dce24ee3fa83da2eda1e05cb7b5fe2/docs/subsystems/agent-wiring.md#runtime-path)。

| 能力 | 上游行为与证据 | KeyFabric 拟接入 |
|---|---|---|
| 直接模型与上游选择 | Agent 可以选择 `provider/model`，通常仍由 magpie 网关转发；选 provider 模型不表示 Agent 与供应商网络直连。网关按实际请求方言解析、选择 Key 或账号，必要时转换协议。 | 在宿主页区分供应商直连与「经过 magpie 的单模型」。如果只有网关入口证据，就不声称知道上游 Key 或成员。 |
| 手工组、发现组与嵌套 | 手工组 `group/<id>` 是可选模型；成员可跨 provider，亦可引用其它组。发现组由 magpie 推导，公开 ID 可为 `auto/<model>`，有旧 ID 兼容；用户组的可用性受插件状态等影响。源码有成员、停用、策略、权重和规则；组保存检查环。[组模型与验证](https://github.com/yetone/magpie/blob/6869bb1cb0dce24ee3fa83da2eda1e05cb7b5fe2/internal/provider/group.go) | 保存上游不透明组 ID、别名及获准成员关系，区分手工与发现组。不开启时不发布，自动成员变化须重验；不按同名跨提供方合并或补发 Key。不支持的表达式、节点或操作保留在 magpie，只读或走不透明入口。 |
| 策略、会话与故障转移 | 手册提供 `order`、`weight`、`manual`、额度/用量/速度等策略，以及会话亲和、暂停和回退。逐次候选会受成员状态、账号、网关 Key 允许范围等过滤；文档描述只在尚未向调用端送出回复时回退。[失败边界](https://github.com/yetone/magpie/blob/6869bb1cb0dce24ee3fa83da2eda1e05cb7b5fe2/docs/subsystems/gateway-routing.md#constraints-and-failure-behavior) | 可核对顺序、权重、显式成员与策略标签，不移植调度算法。无下游响应不等于未向上游提交或计费；每次选中并真正发送都复核独立绑定，流开始后不拼流。 |
| 发送进程、权限与生效 | 网关在 Go 进程内 `serve` / `forwardOnce` 发送；可能由独立服务运行。内部文件缓存随变化重读，部分网关设置按请求读取；写 Agent 配置、刷新目录与客户端重启是不同动作。[发送源码](https://github.com/yetone/magpie/blob/6869bb1cb0dce24ee3fa83da2eda1e05cb7b5fe2/internal/gateway/gateway.go) · [文件读取](https://github.com/yetone/magpie/blob/6869bb1cb0dce24ee3fa83da2eda1e05cb7b5fe2/internal/filememo/filememo.go) | Scout C ABI 接控制器，Nexus C ABI 接实际服务进程；两角色独立，Go 的内存和 GC 不计入 Rust 指标。不把文件编辑、路由视图或网关模型列表当成授权、准入或生效凭据。 |

## 其他开源与官方实现

| 一手来源 | 机制差异 | 转成什么设计或回归 |
|---|---|---|
| [LiteLLM Router](https://docs.litellm.ai/docs/routing) | 同 `model_name` 的 deployments 可负载均衡；部署可用不同 endpoint 和 Key；重试、冷却、fallback 另配。 | 对外别名、真实部署与凭证分离；测试同名模型不同上游。跨模型 fallback 不等同于组内选部署。 |
| [Portkey Gateway 配置](https://portkey.ai/docs/product/ai-gateway/configs) | `strategy` 与 `targets` 表示条件、负载均衡或 fallback；可给 API Key 设默认配置，也有从请求解析 provider 的 passthrough。 | 不接收整份任意路由 JSON 或把头部当作授权。只认批准的路由入口和绑定，证明不能由模型字段切到其他受众。 |
| [Envoy AI Gateway API](https://theagentrouter.ai/docs/api/) | `AIGatewayRoute` 引用 `AIServiceBackend`；`BackendSecurityPolicy` 是独立的上游鉴权资源。 | 区分匹配、后端及鉴权；控制与请求分别验收，不以路由对象存在证明后端已接通。 |
| [Kong AI Proxy Advanced](https://developer.konghq.com/plugins/ai-proxy-advanced/) | 多 target 可按权重、连接数、时延、优先级或语义选路，fallback 和协议支持随版本变化。 | 不把策略名译成另一产品的枚举。逐版本验证方言、能力与失败条件，没有等价语义就不发布结构化改写能力。 |
| [OpenRouter Provider Routing](https://openrouter.ai/docs/guides/routing/provider-selection) | 提供 `order`、`only`、隐私/参数约束；部分 API 的 `allow_fallbacks` 默认开启。 | 用户只批准特定提供方或隐私范围时，要能验证有效约束，不把优先级、模型名或一次成功当作强制隔离。 |
| [Azure API Management 后端池](https://learn.microsoft.com/en-us/azure/api-management/backends#load-balanced-pool) | 后端级凭证与池分开；支持加权、优先级、熔断；分布式网关的负载均衡和熔断是近似的。 | 不以本机 `routeRev` 声称所有网关实例均生效。池成员证据与单次请求观察分开记。 |
| [Amazon Bedrock 跨区推理](https://docs.aws.amazon.com/bedrock/latest/userguide/cross-region-inference.html) | Geographic 和 Global inference profile 决定可选区域；同模型/入口不固定处理区。 | 声明数据边界取服务侧策略，而非 Base URL 推断。需要区域限制却不能核实时拒绝；IAM/SigV4 不被折成 v0 Key。 |
| [Cloudflare AI Gateway 动态路由](https://developers.cloudflare.com/ai-gateway/features/routing/dynamic-routing/) | 独立发布路由版本，节点能按条件、百分比、额度与预算选择。 | 显示「已保存」「发送端已加载」「实际请求」三种证据；独立数据面的发布不推进本地 slot `rev`。 |

## 取舍与未决实证

1. **推荐原生模型与发送适配，不嵌入外部路由引擎。** 仅允许手输 Base URL 最便宜，但失去模型身份、聚合默认项、组成员和生效状态；重实现各产品算法则会在亲和、重试、协议和客户端特例上产生第二套行为。统一宿主选择、类型化投影与准入，外部保留策略权威。[实施合同](11-routing.md)
2. **两条互操作路径不能混报。** 宿主可用已验证的网关入口，证明首跳；若要管理内部成员的 Key，必须在发送上游请求的网关进程接 Nexus 或让实际宿主直接集成。拥有网关管理 API、支持模型别名、导出路由组均不证明已接 Scout。重试采用 [RFC 9110 §9.2.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.2.2) 的保守前提，非幂等请求不能仅因未看到回复就自动重放；供应商计费和会话状态另验。
3. **第一批实证。** 先用两台逻辑独立的假 HTTPS 上游复验默认项、显式别名、组成员、方言、回退阶段及多 Key。再向两个项目提出最小发送钩子，按制品、客户端表面和操作核对：CC Switch 的 Claude Code/Codex 与 Antigravity 差异，magpie 的手工/发现组、嵌套、策略和后台服务。没有合规认证入口、版本来源或发送证据时维持候选，不降级安全要求。
