# 16 · Base URL、协议测试与模型目录

**状态：适配设计和公开文档调研，未实现或实测。** 能力由 KeyNexus 的可选 Rust `keynexus-ai` 或宿主自有适配器提供。KeyNexus 核心只管授权与凭证准入；KeyScout 可以预览授权后的无密钥设置，不直接探测网络或代宿主选路。

## 认证绑定

`ProviderBinding` 是宿主批准的不可变描述，至少包含独立 `bindingId`、提供方、规范化 Base URL（scheme / host / port / prefix）、API 方言与版本、认证方案、组织或项目作用域、允许的操作/路径模板、TLS 和出网策略。请求适配器按这组信息和实际连接发起单次尝试。模型列表与生成使用各自的操作权限和路径，但使用**该条目对应的 Key**，不暗中拿另一把 Key 做测试。`endpointId` 只是展示标签，不作为校验凭据。

- **确认与发送使用同一规范表示。** 用户可选厂商默认端点或自定义 Base URL。由同一解析规则生成不可变的 scheme、ASCII 主机、端口和路径，确认页展示实际受众。拒绝 userinfo、fragment、Base URL 内 query、反斜杠及存在二次解析歧义的地址；域名按固定 IDNA 规则，网络策略按解析后的 IP 类型及地址核对，含 IPv6 和 IPv4 映射形式。保留获准的路径前缀（如 `v1beta/openai/`），不重复加版本路径。只按方言的相对模板构造请求：模型 ID、API 版本与分页 token 只作类型化数据；协议定义的多段资源名按其固定语法编码。拒绝编码或解码后可能改变 authority、越出已批准前缀或在后续层二次解释的输入。
- **先固定传输，再附 Key。** 从已核验的 DNS 结果内选一个获准地址，将实际拨号、对端地址和 TLS 验证绑定到该次尝试；SNI/Host 使用批准的名称，不用 DNS 结果改写名称。多地址切换或重拨是新尝试，须重新验证。连接池只复用精确匹配安全绑定、实际对端仍符合当前策略且不缓存认证的连接；验证依据失效时不复用。禁用环境代理、自动重定向、认证补全或隐式重放。使用代理时另验实际终止边界和目标约束；目标无法验证时不能用供应商 Key，可以由用户另选获准的网关绑定和专用入口 Key。只有 URL 回调、不能核对实际连接的适配器不用于受管请求。
- **准入指向已核验的那次传输。** 发送钩子复核实际对端和对应拨号结果；不能只在连接前验一次 DNS，再允许客户端自行解析、换连接或回池重发。若准备好的连接在附 Key 前失效，清理该次认证缓冲；重新选路或建立代理隧道属于新尝试，重新核验实际受众并准入。投递结果未知时不自动重试可能计费的操作。[尝试与交接](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/27-runtime-lifecycle-contract.md#3-准入不是送达)
- Key 只写到指定请求头，不放 query、默认 Header 或连接状态。参考切片先用 HTTPS/HTTP/1.1；扩到 HTTP/2 或 HTTP/3 时须验证所有承载 Key 的头都不进动态压缩表，并禁用跨认证绑定的连接合并和认证请求早期数据。安全策略不接受证书校验降级或未经批准的代理/私网目标；批准代理时须向用户说明是否终止 TLS。显式 `NoAuth` 是不携带任何认证的本地来源，可单独验收 loopback HTTP；不自动从 HTTPS 降级、不接受缺失 `api-key` 的条目转成无认证。[保密边界](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/05-security.md)
- 更改认证受众（包括可能改变接收者的路径前缀、云资源或 TLS 终点）、认证方案或方言时，由宿主核准新绑定，创建匹配的凭证入口并重新授权。默认保留旧条目且不搬运 Key、不迁移旧 grant，用户明确选择何时切换。KeyScout 可提供配置提议，不能直接改活动凭证的发送目的地。[数据面边界](11-routing.md)
- 路由、聚合及组不共享隐式认证。网关入口的 TLS 对端与入口 Key 独立，实际供应商 Key 只在批准的上游发送边界使用。公开别名、代理占位值、同机监听和 `NoAuth` 均不能冒充受管认证；转协议不能继承另一方言的动作或凭证。[模式与接入点](11-routing.md#1-模式与接入点)

## 官方合同对比

截至 2026-12-03 按可核对的官方文档比较接口。路径为示意；应明确 SDK、API 版本、认证方案与测试覆盖后才标记支持。以下不构成各厂商已接入的声明。

| 提供方或协议 | 端点与目录差异 | 设计与验收结论 |
|---|---|---|
| [OpenAI Models](https://developers.openai.com/api/reference/resources/models/methods/list/) · [Responses](https://developers.openai.com/api/reference/resources/responses/methods/create/) | `https://api.openai.com/v1`，Bearer，`models` 返回模型 ID 和基本信息；`responses` 与 `chat/completions` 是不同操作。 | 模型名和 ID 不是某项 API 可用的证明；分别测试两种方言。 |
| [Anthropic API](https://platform.claude.com/docs/en/api/overview) · [List Models](https://platform.claude.com/docs/en/api/models/list) | `https://api.anthropic.com`，`/v1/messages` 和 `/v1/models`。锁定 API 版本与其规则支持的 API Key header。列表支持 `after_id` / `has_more`，可能返回能力与生命周期字段。 | 不因模型可列表就声明可推理；按所选版本选择认证头和分页方式，而非照抄 OpenAI 适配器或 Claude Code 登录方式。 |
| [Gemini Lists](https://aistudio.google.com/api-reference/models/list-models) · [API Key](https://ai.google.dev/gemini-api/docs/api-key) | 原生 `v1beta/models` 用 `pageToken` / `nextPageToken`；`name`、`supportedGenerationMethods` 供判断生成或嵌入等候选能力。 | SDK 验证适用的 `x-goog-api-key` header 路径，不采纳把 Key 放在 query 的示例；Vertex 的 ADC 另议。 |
| [Gemini 的 OpenAI 兼容入口](https://aistudio.google.com/docs/openai#list-models) | `https://generativelanguage.googleapis.com/v1beta/openai/` 使用 Bearer，文档单列兼容的 `models` 与 Chat Completions。 | 与原生 Gemini 分两个绑定验证；不可去掉前缀或把 Gemini Key 发至 OpenAI。不同 API 版本的 Responses 等操作另按文档和实测确认。 |
| [DeepSeek Models](https://api-docs.deepseek.com/api/list-models) · [Mistral Models SDK](https://github.com/mistralai/client-python/blob/main/docs/sdks/models/README.md#list) | DeepSeek 列出每协议能力字段；Mistral 提供当前用户的模型列表。 | 按各自官方 Base URL 和 API 版本验收，认识供应商元数据但不让它改变请求目标。 |
| [OpenRouter 用户过滤目录](https://openrouter.ai/docs/api/api-reference/models/list-models-filtered-by-user-provider-preferences-privacy-settings-and-guardrails) | 区分全局目录与过滤用户偏好、隐私和 guardrails 的 `models/user`。文档显示不同响应可能受凭证权限约束。 | 有受限目录且当前 Key 被获准时才用它；否则显示认证不可验证或仅全局参考。不会为查模型换成管理 Key。 |
| [Azure OpenAI REST](https://learn.microsoft.com/en-us/azure/ai-foundry/openai/reference) | 区分 Azure 资源、认证方式、API 版本和 deployment。部署名未必等于公开模型 ID。 | 有对应数据面查询才列为可动态获取；否则支持显式配置部署名。不借用 ARM 管理权限；Entra 不作为 API Key 管理。 |
| [Ollama 兼容性](https://docs.ollama.com/api/openai-compatibility) · [vLLM 服务](https://docs.vllm.ai/en/latest/serving/online_serving/openai_compatible_server/) | 本地或自管服务对 OpenAI 接口的实现是子集；Ollama 例如只支持无状态 Responses。 | 同品牌也按部署、auth 和操作独立校验。没有可信列表接口时可手工登记模型；无认证不能算 Key 验证成功。 |

## 测试接口与结果

所有方法由可信宿主调用，不新增 Scout 远端探测 RPC。输入是显式条目和绑定；只有适用的方法才要求指定方言、操作或模型。所有网络探测复核当前绑定、实际目的地、派发代际及组织策略；只有确需认证的操作才捕获凭证代际并走真实请求的凭证准入。`TestBaseUrl` 不读取、不发送 Key，也不依赖有活动凭证；显式 `NoAuth` 不经过取钥。结果为阶段、固定结果码、适用的无密钥版本及耗时，`FetchModels` 另返回有界的类型化目录。错误不回显异常链、原始响应、URL 查询或认证字段。关闭隐式重试、方言猜测、故障转移和真实提示词探测。候选预算：整个宿主同时 4 个探测/刷新、每 profile 最多 2 个、每条目最多 1 个刷新；单页 5 秒、最多 256 项及 1 MiB 解码数据，整轮最多 30 秒/8 页；整个宿主的参考目录缓存上限 8 MiB，可逐出非权威页面，不逐出手工模型或权限。命中上限标部分；主动继续加载须复核相同版本和新预算。推理测试使用独立小输入/输出与时限，不参加轮询。

| 方法 | 测什么 | 成功含义 |
|---|---|---|
| `TestBaseUrl` | 无凭证检查目标、DNS、TLS，适配器有公开探测时再验证固定路径。 | 目标与传输符合绑定；不判断 Key。 |
| `TestAuthentication` | 对已知低影响且要求认证的操作使用该条目的 Key。没有适用操作则不盲发，返回 `Unsupported`；已知公开、有可能忽略认证或无法证明已认证时为 `AuthUnverified`。 | 仅确认该次操作认证通过，不证明 Key 的其他权限；HTTP 200 本身不是认证证据。 |
| `TestProtocol` | 执行所指方言的低影响专用探测并验证请求/响应形状。 | 仅被测试的操作和方言得到验证；若没有专用探测，标为不支持或提示用户显式发起推理测试。 |
| `FetchModels` / `TestModelList` | 用当前 Base URL、方言和对应认证读取目录；已知公开目录不附 Key，仅作参考。测试默认只取受限样本，不自动完成所有分页。 | 当前查询成功，不等于全部模型获权或推理可用。 |
| `TestInference` | 用明确指定的模型发一次最小的合成输入。 | 当前 Key、目的地、方言、模型与操作在该次测试成功；可能计费，需用户确认，不自动触发。 |

错误分开记录：无有效 Key、绑定不符、传输失败、意外重定向、认证被拒（有提供方证据时细分 401/403）、协议不兼容、模型/部署不存在、模型权限未知或拒绝、限流、响应超限、取消。验证媒体类型、定型响应和必需字段；HTTP 200 的 HTML 不是协议成功，认证可能被忽略时成功列表只作目录证据。一次 401 不吊销源 Key、不更换来源。证据按 `bindingId`、认证代际、操作、模型和检测时点隔离；用状态及时间显示历史，不承诺当前额度或可用性。

网关可以列出聚合别名或组，但这只是**该入口、该 Key 和该方言**的目录，不证明成员配置、各成员可用或准入状态。探测已接入的上游成员须明确选定其绑定与 Key；不会为「测试组」而依次请求各成员。对组入口发计费探测须单独确认可到达的范围，并能限定所验尝试；否则只做已有的低影响目录/连接查询或标不支持。路由映射相关证据加 `routeId` / `routeRev`、边界和实际可证的叶子；换代后迟到结果不能覆盖当前证据。

## 零到任意数量的模型

同一宿主可并列多条配置，每条可不关联模型，模型数量不设固定基数。持久化的用户模型定义、上游返回的目录、实际可用性证据分开管理；复用模型定义不复制该 Key 的访问证据。宿主同时提供分页、搜索、手填模型和刷新，始终保留原有、自设、外部及共享条目的选择。外部配置可改变候选项，不替用户修改当下选择。[多配置与模型身份](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/17-multi-config-catalog.md#2-对象与身份)

| 层 | 状态或保证 |
|---|---|
| 目录源 | 手动配置、公开参考、当前 Key 查询到、已按特定模型和操作探测；列表可能被组织策略、余额、区域或部署限制，仍不代替推理证据。 |
| 完整性 | 区分未加载、加载中、部分/截断、失败、不支持、完整空目录、完整非空、旧版本；没有有效目录不等于 Key 无效。 |
| 隔离键 | `(hostRunId, profileId, settingId, sourceId, bindingId, dispatchRev, authGeneration, refreshGeneration, queryScope)`；Nexus 的 `authGeneration` 是该运行 slot 的 `credentialRev`，其他本地来源由宿主提供可复核的代际。即使同 Base URL 和模型 ID 也不跨条目复用证据；无法复核的旧来源仅作参考。`NoAuth` 用来源代际但不声称 Key 已验证。 |
| 分页与回收 | 上游 token 绑定查询与版本，不当成 URL，不对外返回原 token；逐页重新准入，检测重复 token；限制并发、每页与缓存预算。超限标部分，不声称无模型。SDK 不将目录内嵌进 slot；热路径只核对已选模型与绑定。 |

分两步发布刷新：按捕获的完整代际逐页准入并准备有界结果，再验证相同组合和任务身份，发布无密钥目录引用。切换 Key、删除、重绑或停机后，迟到页不能接入新版目录。共用条目必须在「profile 配置锁 → slot 锁」下复核具体 `use` 及其依赖 grant；撤权后即使源凭证版本相同，迟到页不发布为当前，已显示的证据也不再表示当前获准。其他既有来源无法在提交与读取复核凭证代际时只发布参考目录。上游响应及模型字段均不可信；只抽取所需类型字段、限制长度、不渲染 HTML，不把抓取的原字符串直接转发给 Scout 或遥测。外部仅看获准的配置投影及有限状态。目录缺项不撤销模型；明确禁用才阻断所选组合。默认不发测试推理，用户可单独启用有界自动刷新，并可取消单个任务。[使用权](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/15-visibility-getkey-sharing-hotreload.md#多-keyscout-共享与独立编辑) · [热更新合同](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/15-visibility-getkey-sharing-hotreload.md#通知与热更新)

交付顺序：先以假 HTTPS 端点分别覆盖 OpenAI、Anthropic、Gemini 主要路径及分页，再增设兼容服务、自定义端点和明确的本地无密钥模式。公开文档能定义候选配置；真实厂商的支持状态仍需各操作的 opt-in 验测，日常回归只用合成 Key。[验证矩阵](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/07-validation.md) · [宿主接入](13-native-ai-onboarding.md)
