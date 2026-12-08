# 06 · 接入等级、平台矩阵与扩展

**状态：候选清单，当前仓库无已验证第三方集成。** 上游文档描述的是上游能力，不能当作 KeyFabric 的「已支持」声明。维护者是否接受集成也需单独确认。

## 兼容等级

| 等级 | 定义 | 验收边界 |
|---|---|---|
| `NEXUS_HOST` | 软件在真实请求边界直接集成 KeyNexus。 | 验证本地取钥、当前策略、逐次准入、来源隔离、多方授权、并发与重启。重试和流式重连按声明验证，不纳入未接线表面。 |
| `SCOUT_CONTROLLER` | 外部产品直接集成 KeyScout，按目标和独立 grant 使用 `TargetSession`。 | 独立互操作验证同应用内多配置的逐条管理、实例区分、定向配对、共享/复制、显式取钥、冲突、结果未知与撤销。 |
| `WIRE_COMPATIBLE` | 独立实现公开的 `keyfabric/0` wire 和安全合同。 | 只证明指定版本可以互操作，不等于官方 SDK、UI 或平台支持。 |
| `BRIDGE` | 有明确授权，通过上游公开管理 API 或支持的配置入口，为指定实例/配置档案配置后续使用。 | 需版本/平台用例标注 `restartRequired` 或已实测的重载条件；不能声称获得 `NEXUS_HOST` 或 `SCOUT_CONTROLLER` 的事务和撤销语义。 |
| `GATEWAY` | 用户在支持自定义 HTTPS 网关的应用内配置受限网关凭证；网关按自己的接口管理后续上游。 | 只观测到获准网关边界；不能把未集成的应用显示为 KeyNexus 实时发现，也不能把网关路由称为 KeyScout 接管。 |
| `MANUAL` / `OUT` | 只能指导用户使用上游的正常配置方式，或无合规入口。 | 不提供一键接管、不读取现有凭证、不替换授权模式，不使用不受支持的私有 API。 |

额外能力按操作标记：`MODEL_CATALOG` 要有当前绑定和凭证来源的目录证据，但不承诺特定模型可推理；`HOST_NATIVE_HOT` 要验证无需重启的下一次新请求，`BRIDGE_HOT` 需证实公开 reload 改变发送端。仅启动时读取配置才标 `restartRequired`；明确无入口标不支持，拿不到生效证据标未知，不混用。`NoAuth` 只标已验的本地场景，不算 Key 验证成功。[端点与模型](../KeyNexus/Docs/16-provider-catalog.md) · [热更新](15-visibility-getkey-sharing-hotreload.md#通知与热更新)

路由能力与等级正交，按逐版本、模式及表面列明：`ROUTE_PROJECTION` 证明模型、聚合别名或组的获准结构可以正确显示与应用；`ROUTE_EGRESS` 要进一步证明真实发送链路中，已选叶子每次独立准入；`ROUTE_HOT` 要证明新尝试读取新投影，明确发送端与客户端模型目录各自的重载条件。只验证 `GATEWAY` 首跳不得给内部成员标 `ROUTE_EGRESS`。不把这些本地验收标记作为 wire grant 或能力位。[模式、绑定与热应用](../KeyNexus/Docs/11-routing.md)

报告对话固定或外部组逐轮生效前，须额外验证宿主回合边界、发送端的准确叶子约束及上下文切换。只验证 `ROUTE_HOT` 或 `GATEWAY` 首跳，不作回合内版本一致、工具链连续或跨供应商状态可迁移的承诺。[对话连续性与兼容范围](../KeyNexus/Docs/21-conversation-continuity.md#2-上游实证与兼容等级)

需要本地自设与请求准入的应用装载 KeyNexus，按需启用对外管理；只需要接管别的应用的管理器装载 KeyScout。不同管理应用各自集成 KeyScout、持有独立身份，不能借同名应用或另一个管理器的授权接入。一个产品可承担两个角色，但要分别验证。只启用本地模式的宿主与未集成 KeyNexus 的应用都不出现在原生发现列表；桥接和网关不改变这个边界。

## 新应用与既有配置的接入顺序

1. **尚无 AI：新增宿主请求适配。** 先做本地设置、查看、选 Key/模型、假上游验证，并补齐 Base URL、协议测试与目录。按需开启策略，验证两方接管和热更新。[原生 AI 接入](../KeyNexus/Docs/13-native-ai-onboarding.md)
2. **已有 AI：保留原路径，增设 Nexus 来源。** 复用旧设置、存储及允许的模型客户端；统一呈现多条配置和各自模型。用户可批准 Scout 新增多条独立配置，或明确把受支持的原有条目采用为 Nexus slot；真正发送进程逐次准入。[既有应用接入](14-existing-app-integration.md) · [多配置建档](17-multi-config-catalog.md)
   已有路由、聚合或组选择器时，保留其策略权威，接可选 `route_compat` 投影及准入；未支持的高级规则留在上游配置，不扁平化成另一套语义。
3. **没有请求钩子时，查支持的版本、管理 API 或重载入口。** 优先公开的仅提交新值操作、状态接口和服务端版本比较。验证旧 UI 与外写竞争；若没有上游共用 CAS，标注存在独立写者，不能宣称无冲突或强制撤销。只在确知热重载边界时报告已应用，否则明确「待重载」「需重启」或「无法确认」。
4. **无安全写入入口但支持网关时，保留用户自设。** 让用户通过官方设置绑定 HTTPS 网关及只具推理权限的专用凭证，验证 API 方言、缓存、重试和策略；不读或迁移用户原 key。无法建立这条边界时保留 `MANUAL`，不做配置扫描、登录态接管或进程注入。

## 用户点名及优先候选

| 产品 / 依据 | 路径候选 | 主要限制或应取得的证据 |
|---|---|---|
| [CC Switch](https://github.com/farion1231/cc-switch) | `CANDIDATE`。Rust 后端拟装载 KeyScout 管理已接入的 Agent；若要开放代理的上游 Key，再在真实发送层接 Nexus。 | 按表面、协议和操作验证直连、路由、聚合与重载；既有文件路径与受管路径不双写，不导入占位 Key。回合内固定另验宿主与准确出口，不由代理热切换推断。[专项设计](22-cc-switch-continuity.md) |
| [magpie](https://github.com/yetone/magpie) | `CANDIDATE`。Go 控制器可接 Scout C ABI，实际运行的 gateway/daemon 可独立接 Nexus C ABI。 | 区分 `provider/model`、手工组、发现组和所用的账号；验证嵌套、重载和每次上游发送。仅接外部 HTTPS 网关不证明成员受管。两项目均尚未接 Scout，不能据现有配置能力发现 KeyNexus。[上游来源与差异](19-routing-compatibility-research.md) |
| [CC GUI Desktop](https://github.com/zhukunpenglinyutong/desktop-cc-gui) / [JetBrains CC GUI](https://github.com/zhukunpenglinyutong/jetbrains-cc-gui) | 控制器目标为 `SCOUT_CONTROLLER`；其自有请求引擎另行评估 `NEXUS_HOST`。 | 前端与真正发送请求的引擎分开；插件环境先验证不继承敏感 IPC 或授权。 |
| [T3 Code](https://github.com/pingdotgg/t3code) / [Orca](https://github.com/stablyai/orca) | `SCOUT_CONTROLLER` 候选，或需要其子 Harness 协作的接入。 | 分别追踪 provider instance、worktree、Agent 进程；不把界面选择当作正在使用。 |
| [Claude Code](https://code.claude.com/docs/en/settings) / [官方网关入口](https://code.claude.com/docs/en/llm-gateway-connect) | 自愿宿主接入目标为 `NEXUS_HOST`；官方 API key 设置和获准的网关入口可评估 `BRIDGE` / `GATEWAY`。 | 检查组织优先级并区分 API key、订阅和云身份。`apiKeyHelper` 有缓存、经命令 stdout 取值；不作为受管供应商 key 的原生交付方式，不能按下一请求热切换标记。 |
| [Codex](https://learn.chatgpt.com/docs/config-file/config-reference) / [网关要求](https://learn.chatgpt.com/docs/enterprise/gateway-compatibility) | 可评估公开 provider 设置路径、满足 Responses 合同的 `GATEWAY`；原生须接真正的请求层。 | `env_key` 是变量名不是密钥；不写环境或读登录存储。通过 Chat Completions 不代表 Responses、流、会话续接和工具调用可用，各客户端表面分别实测。 |
| [Pi](https://github.com/earendil-works/pi) / [OpenCode](https://opencode.ai/docs/providers/) | 优先寻找首个开源 `NEXUS_HOST` 合作方；可先使用假上游。 | 验证 SDK 对重试/流使用的认证入口，避免仅通过持久化配置冒充热切换。 |
| [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness) / [PenguinHarness](https://github.com/Prism-Shadow/penguin-harness) | `NEXUS_HOST` 提案或受支持的 provider/profile 入口 `BRIDGE`。 | 区分多个 profile、实际请求引擎、框架扩展和管理配置；文件变化不推断所有在途请求生效。 |
| [OmO](https://ohmyopenagent.com/docs) / [Dela](https://github.com/Chang-Yo/Dela) | 明确 OmO Native、面向其他 Harness 的发行面及 Dela/Pi 的运行层。 | 认证模式与扩展版本分别查证，不访问学校/订阅登录，不照搬其他产品的实验配方。 |
| [AtomCode](https://atomcode.atomgit.com/) / [Hermes Agent](https://github.com/NousResearch/hermes-agent) | 对原生/官方扩展点设计自愿接入。 | 划分 profile 与实例；AtomCode 在公开写入/重载契约尚未核定前只列候选。 |
| [Kilo Code](https://github.com/Kilo-Org/kilocode) / [Cline](https://github.com/cline/cline) / [Goose](https://github.com/aaif-goose/goose) | 按 IDE、CLI、桌面各自的 provider 入口评估。 | 同品牌的不同二进制不共享结论；不得绕过编辑器的秘密存储实现。 |
| [LobeHub](https://github.com/lobehub/lobehub) | `NEXUS_HOST` 候选只用于自托管部署的可信服务组件；其控制面另评估 `SCOUT_CONTROLLER`。 | 浏览器不是本机 IPC 客户端；云服务没有本机接管权，商业 re-distribution 单独核定许可。 |
| [Cursor](https://cursor.com/help/models-and-usage/api-keys) | 默认 `MANUAL`；未来以公开 BYOK 支持范围为前提。 | 已有 BYOK 可能经 Cursor 后端转发；不读内部状态、不替换托管路由、不承诺所有产品能力可用。 |
| [CiteBox](https://github.com/xuzhougeng/citebox) | 参考本地保存与配置不回显；其 Notion/MCP 授权在 v0 外。 | 若其日后提供自有推理 API key slot，单独审核；现有 MCP OAuth 不算接入。 |
| [Gemini CLI](https://github.com/google-gemini/gemini-cli) / [GitHub Copilot](https://docs.github.com/en/copilot) | 仅评估产品官方支持的 API key / BYOK 表面。 | 区分 Google/企业登录、订阅与明确自带密钥。提供方或企业策略优先。 |

`BRIDGE` 不进入 v0 原生 SDK 核心。选公开管理 API 优于编辑文件。若上游支持配置导入，仅支持用户点选的私有目标和非秘密字段或公开定义的安全引用；不得为桥接读取旧密钥，也不把新密钥写入明文文件、环境、日志、命令 stdout 或私有内部秘密库。只改受管字段；提交前检查版本，冲突停止，不写回整份旧文件。文件比较不能对不协作写者提供 CAS。适配器必须给出重载条件、回退前置条件及可复验的生效证据；没有证据时如实标未知。配置文件可被外部产品维护，但“配置已改变”不能推导“KeyNexus 目标已发现”或“请求已使用新值”。

## 上游平台不是认证协议

| 上游 | 单独验证的认证/协议维度 | v0 建议 |
|---|---|---|
| [OpenAI](https://platform.openai.com/docs/api-reference/authentication) | 项目 API key/Bearer，Responses 与 Chat Completions 的路由以及重试各异。 | 第一个 HTTPS/Bearer 假上游；正式产品接入须验证具体 SDK 版本。 |
| [Anthropic](https://platform.claude.com/docs/en/api/overview) | API key header 与 API 版本、Messages/SSE；Claude Code 登录是另一种模式。 | 第二个假上游合同；不复用 OpenAI header/请求体。 |
| [Gemini Developer API](https://ai.google.dev/gemini-api/docs/api-key) / [Vertex ADC](https://cloud.google.com/docs/authentication/application-default-credentials) | Gemini Developer API API key、Vertex 的身份链及各具体产品认证入口。 | 只候选官方 API key 入口，避免 URL query 泄密；不经 slot 管理 ADC 或服务账号。 |
| [Azure OpenAI](https://learn.microsoft.com/en-us/azure/ai-foundry/openai/reference) | Azure 资源与 deployment、API key 与 Microsoft Entra 模式。 | 按具体部署和 API 版本测试，认证目的地不可与 OpenAI 互换。 |
| [Amazon Bedrock](https://docs.aws.amazon.com/bedrock/latest/userguide/api-keys.html) | IAM/SigV4、AWS 短/长期 Bedrock API key 是不同路径。 | 首版不处理 SigV4 或身份交换；Bedrock API key 也是单独候选，不假设通用支持。 |
| [DeepSeek](https://api-docs.deepseek.com/) / [OpenRouter](https://openrouter.ai/docs/) / [Mistral](https://docs.mistral.ai/) | Provider 各有官方端点、模型能力、鉴权与数据策略。 | 各自为独立 `endpointId`，不因形似 OpenAI API 就跨 origin 重用密钥或转换流式工具调用。 |
| [Ollama](https://docs.ollama.com/) / [vLLM](https://docs.vllm.ai/) | 本机或自管服务可无凭证，也可有独立的 HTTPS/鉴权配置。 | 发现可显示无认证，不注入 `none`；服务若允许密钥须以独立 provider 配置验收。 |

## 对外兼容承诺的最小证据

每个候选变为「已验证」须记录：产品及版本、平台和 CPU、制品来源、请求进程、提供方/API 方言、操作与客户端版本、适用的 wire/SDK 版本、已验用例和回归责任人。原生宿主至少观察变更前后各一次假上游尝试；仅开启本地时不宣称发现或接管能力。已有应用须核对未启用时的原行为与受管分支的隔离。第三方控制器至少通过逐目标和同 slot 多方 [验收](07-validation.md)，并用独立实现交叉验证协议。流式、重试、重载、桥接和网关只报告各自验证的行为；双角色分别验收，禁用适配器不删除用户原配置。

路由证据额外登记模式、入口鉴权、适配器/源版本、是否能验证实际成员、客户端模型表版本、目标进程版本与回退语义。已应用不由设置页、配置文件或 `/models` 单独证明。上游升级先跑同一组合成 golden 向量与真实发送回归；版本或调度语义不明时，不开放结构化写入或为未经验证的叶子准入。[G14/G15](07-validation.md#正确性故障与兼容)

Rust 为参考实现。Windows x64 与 Linux x64 首验，macOS arm64 后续验收。按「本地模式、控制传输、AI 方言及操作、安全存储、ABI」独立列能力；不能用一个平台可编译推导全部可用。C/C++、Go、.NET、Swift 可评估 C ABI，Node 用 Node-API，Python 用 wheels；非 Rust 管理器也可验证独立 wire。每个绑定公布最低 OS/架构、句柄、取消、卸载与分配边界。移动端和沙箱先评估本应用内装载；跨 APP 发现、容器、WSL、远程、跨用户或跨进程共享一个 slot 另立 RFC。
