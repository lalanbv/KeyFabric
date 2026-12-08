# 01 · 开源生态与设计依据

快照：2026-11-30。以下按不同仓库去重：**35 个高星开源项目（GitHub 星标 ≥ 10,000）＋ 31 个不与前组重叠的开源工程参考**。GitHub 官方仓库及其 README、文档或包许可证是证据入口；星标按千位约数表示，只用于说明关注度，不代表安全审计、市场份额、支持状态或推荐引入依赖。许可是所列仓库或具名包的观察值，二次分发前必须按锁定版本检查文件和传递依赖。

2026-12-03 设计审查保留上述历史样本，不刷新星标或把后续补充链接重复计数。复核时分别记录「上游如何配置」「实际发送在哪」「如何生效」「谁有权限用或读 Key」「何处能撤销」；产品文档缺项只记未知。转为依赖或接入候选后，须记录锁定版本、具体配置/发送入口、许可证和可复验用例，不能从分支主页推导当前发布版行为。

## 高星开源项目：35 个

| ID | 官方仓库 | 约千星 / 许可 | 机制与 KeyFabric 取舍 |
|---|---|---|---|
| H01 | [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness) | 289 / MIT | Harness 有独立的模型与工程运行时配置；接入以具名 profile 为界，不把一个 profile 的更新广播给其他配置或工作进程。 |
| H02 | [Hermes Agent](https://github.com/NousResearch/hermes-agent) | 267 / MIT | 有 Agent、网关和 profile 等入口；发现应区分运行实例和配置档案，不能仅展示一个产品级开关。 |
| H03 | [OpenCode](https://github.com/anomalyco/opencode) | 230 / MIT | Model/provider 可配置且认证种类不同；先接入明确选择的 API key provider，不把所有 provider 归一成字符串密钥。 |
| H04 | [Ollama](https://github.com/ollama/ollama) | 189 / MIT | 本地模型可不需要 API key；发现模型入口不等于发现可接管凭证，`none` 不显示接管按钮。 |
| H05 | [CC Switch](https://github.com/farion1231/cc-switch) | 158 / MIT | 多 Agent 的 provider 管理说明统一入口有价值；配置文件适配及本地代理是旁路能力，不等同于宿主按请求确认的新凭证。 |
| H06 | [LangChain](https://github.com/langchain-ai/langchain) | 150 / MIT | Provider 集成分包；可给各适配器独立测试和版本范围，不让核心引入整个 Agent 框架。 |
| H07 | [Orca](https://github.com/stablyai/orca) | 146 / MIT | Worktree 和 Agent 会话并存；用户界面须展示准确的实例归属，不能因仓库名称相同就合并授权。 |
| H08 | [Codex](https://github.com/openai/codex) | 137 / Apache-2.0 | 自定义 provider 和公开 app-server 适合作为独立兼容面；保存配置不自动承诺旧线程更新或可绕过管理员策略。 |
| H09 | [Pi](https://github.com/earendil-works/pi) | 125 / MIT | Agent 循环、CLI、模型接口分层；优先寻找请求构建边界，不修改工具循环或提示词。 |
| H10 | [Browser Use](https://github.com/browser-use/browser-use) | 122 / MIT | Agent 可访问不可信网页；控制凭证的接口不得注册为模型工具，也不应让网页文本驱动授权。 |
| H11 | [Gemini CLI](https://github.com/google-gemini/gemini-cli) | 109 / Apache-2.0 | API key、Google 登录和云端认证模式并存；检测类型不明时拒绝写入，不改当前登录方式。 |
| H12 | [vLLM](https://github.com/vllm-project/vllm) | 98 / Apache-2.0 | OpenAI-compatible 服务端与真正的 OpenAI provider 是两个对象；接口形状相同不允许跨域转移 API key。 |
| H13 | [OpenHands](https://github.com/OpenHands/OpenHands) | 95 / MIT | Agent/runtime 可跨进程、容器运行；本机发现以 OS 用户和执行环境为界，不穿透容器。 |
| H14 | [T3 Code](https://github.com/pingdotgg/t3code) | 84 / MIT | GUI 可以管理多个底层 Harness；按实际发送模型请求的 backend 报告生效状态，GUI 不能替 backend 作保证。 |
| H15 | [Cline](https://github.com/cline/cline) | 72 / Apache-2.0 | 有编辑器和 CLI 表面；通过公开 provider/扩展点接入，分别检验产品形态和版本。 |
| H16 | [Open Interpreter](https://github.com/openinterpreter/openinterpreter) | 69 / Apache-2.0 | 自然语言可触发代码执行；控制平面与 Agent 工具进程隔离，不能向子进程继承授权。 |
| H17 | [CrewAI](https://github.com/crewAIInc/crewAI) | 61 / MIT | 多角色同跑；授权归属为宿主选择的一条 provider slot，不是给每个 Agent 自动复制密钥。 |
| H18 | [Goose](https://github.com/aaif-goose/goose) | 57 / Apache-2.0 | Provider 和扩展是不同配置域；扩展启用不授予读写 provider 凭证的权力。 |
| H19 | [Cherry Studio](https://github.com/CherryHQ/cherry-studio) | 54 / AGPL-3.0 | 桌面端汇集多个 provider；可参考独立设置体验，保留 SDK 许可和运行时边界，不照搬 UI 代码。 |
| H20 | [LlamaIndex](https://github.com/run-llama/llama_index) | 53 / MIT | 工作流可能同时调用推理与嵌入；建立用途层面的 slot，不能把 embedding 与 chat 当作同一权限。 |
| H21 | [Aider](https://github.com/Aider-AI/aider) | 50 / Apache-2.0 | CLI 管理模型和会话；可受控启动自有子进程，但外改启动参数不应称为热切换。 |
| H22 | [magpie](https://github.com/yetone/magpie) | 43 / MIT | [参考手册](https://github.com/yetone/magpie/blob/main/docs/reference.md) 区分文件配置、热重读和重启；可参考适配矩阵。其网关、转协议、订阅路由不纳入 KeyFabric 核心。 |
| H23 | [Continue](https://github.com/continuedev/continue) | 37 / Apache-2.0 | IDE 与 CLI 配置场景并存；把 workspace 内不可信配置和用户级控制授权分开。 |
| H24 | [Tokio](https://github.com/tokio-rs/tokio) | 34 / MIT | 异步 I/O、限流和取消适合控制面；凭证读取与写入的临界区不跨 `await`。 |
| H25 | [OpenAI Python SDK](https://github.com/openai/openai-python) | 32 / Apache-2.0 | 有同步/异步客户端、重试和流；验收时覆盖实际重试路径，不能假设客户端构造后会重新读取凭证。 |
| H26 | [OpenAI Agents SDK](https://github.com/openai/openai-agents-python) | 31 / MIT | 模型 provider 与 tracing 可分别配置；密钥与控制面载荷不进入 tracing、工具上下文或错误详情。 |
| H27 | [Semantic Kernel](https://github.com/microsoft/semantic-kernel) | 29 / MIT | AI connector 与编排分离，可在 connector 边界实现宿主适配；不把凭证控制注册为插件函数。 |
| H28 | [Kilo Code](https://github.com/Kilo-Org/kilocode) | 28 / MIT | 同一品牌有多个执行表面；发布能力按表面、版本、provider 分开记录。 |
| H29 | [A2A](https://github.com/a2aproject/A2A) | 27 / Apache-2.0 | 能力描述与任务调用是独立概念；可借鉴 capability 声明，但不把 Agent Card 当作配对凭据。 |
| H30 | [Roo Code](https://github.com/RooCodeInc/Roo-Code) | 24 / Apache-2.0 | 可参考模式与 provider 的实现资料；独立验证维护状态及现行发布版，不因高星默认安排接入。 |
| H31 | [SOPS](https://github.com/getsops/sops) | 24 / MPL-2.0 | 加密配置与密钥管理服务结合；适用于源文件静态保护，不以 SOPS 解密文件作为运行时发现或导出来源。 |
| H32 | [Pydantic AI](https://github.com/pydantic/pydantic-ai) | 21 / MIT | 类型化 provider/model 边界；Python 封装必须验证型别并避免把密钥纳入对象序列化。 |
| H33 | [SWE-agent](https://github.com/SWE-agent/SWE-agent) | 21 / MIT | Agent 配置和执行评价可独立；可用固定环境与假模型做适配回归，而不是只测试 UI 配置写入。 |
| H34 | [PyO3](https://github.com/PyO3/pyo3) | 16 / Apache-2.0 | Rust/Python 边界可稳定复用核心；动态语言对象和 FFI 成本必须单列，不能承诺整体 0GC。 |
| H35 | [Portkey Gateway](https://github.com/Portkey-AI/gateway) | 13 / MIT | 网关面向路由和故障转移；KeyFabric 不转发推理流量，也不把凭证撤销解释为网关自动换供应商。 |

## 独立工程参考：31 个

| ID | 官方项目 / 许可 | 用于决策的实践与局限 |
|---|---|---|
| O01 | [Desktop CC GUI](https://github.com/zhukunpenglinyutong/desktop-cc-gui) · MIT | 多引擎桌面入口适合放配对 UI；桌面入口不能替未接入的 CLI 宣称运行时接管。 |
| O02 | [JetBrains CC GUI](https://github.com/zhukunpenglinyutong/jetbrains-cc-gui) · MIT | 插件和 CLI 的生命周期不同；测试 IDE 退出、重启及断开时如何把持有者状态显示给用户。 |
| O03 | [PenguinHarness](https://github.com/Prism-Shadow/penguin-harness) · Apache-2.0 | 可配置模型和 project；按实际 project/profile 的运行实例登记，不让自动优化循环修改凭证权限。 |
| O04 | [Dela](https://github.com/Chang-Yo/Dela) · GPL-3.0 系列 | 基于 Pi 的 Harness；复用公开协议可能性，独立测试学校登录及上游 Pi 兼容性，不移植受 GPL 约束源码。 |
| O05 | [Anthropic Python SDK](https://github.com/anthropics/anthropic-sdk-python) · Apache-2.0 | 消息和流式客户端给出 Anthropic API 测试入口，单独验证 `x-api-key` 与重试。 |
| O06 | [Google Gen AI Python SDK](https://github.com/googleapis/python-genai) · Apache-2.0 | 一个 SDK 有 Gemini Developer API 和 Vertex AI 后端；根据运行模式而非包名选择认证能力。 |
| O07 | [AWS SDK for Go v2](https://github.com/aws/aws-sdk-go-v2) · Apache-2.0 | 凭证链和签名请求说明动态认证有独立生命周期；不将 SigV4 简化成 Bearer。 |
| O08 | [Azure SDK for Rust](https://github.com/Azure/azure-sdk-for-rust) · MIT | Endpoint 与凭证抽象分离；把 Azure 资源、deployment 与 KeyFabric slot 分开建模。 |
| O09 | [Agent Client Protocol](https://github.com/agentclientprotocol/agent-client-protocol) · Apache-2.0 | 编辑器连接 Agent 的协议；可以共存，不在该通道自动赋予凭证管理权。 |
| O10 | [aws-vault](https://github.com/99designs/aws-vault) · MIT | 原生存储及短期会话是独立分发模式；仅借鉴生命周期，不兼容其 AWS 凭证格式或自动读其密钥库。 |
| O11 | [SPIRE](https://github.com/spiffe/spire) · Apache-2.0 | 以工作负载身份作为机器信任的先决条件；未来企业模式另行评审，不把同 UID 等同于工作负载授权。 |
| O12 | [OpenBao](https://github.com/openbao/openbao) · MPL-2.0 | Secret 引用与租约管理已有成熟系统；将其作为未来 controller 的凭证来源，而非自己另造保险库。 |
| O13 | [Secrets Store CSI Driver](https://github.com/kubernetes-sigs/secrets-store-csi-driver) · Apache-2.0 | 外部更新与应用重读有不同生命周期；验证实际请求的版本，不只看存储已经刷新。 |
| O14 | [Loom](https://github.com/tokio-rs/loom) · MIT | 枚举小规模 Rust 并发交错；覆盖 revoke/rotate/admit，不把模型结果说成整个系统无竞态。 |
| O15 | [Proptest](https://github.com/proptest-rs/proptest) · Apache-2.0 | 生成状态序列并收缩反例；将失败序列固化为回归用例。 |
| O16 | [nix](https://github.com/nix-rust/nix) · MIT | Unix 系统调用封装可缩小 `unsafe` 边界；Linux/macOS 对端身份与路径仍需各自测试。 |
| O17 | [GitHub App Token Action](https://github.com/actions/create-github-app-token) · MIT | 安装令牌可限制目标仓库与权限；镜像发布不使用个人长期 PAT。 |
| O18 | [TypeChat](https://github.com/microsoft/TypeChat) · MIT | 结构验证有用但不等于授权；模型输出通过 schema 也不能代替用户批准。 |
| O19 | [OpenTelemetry Specification](https://github.com/open-telemetry/opentelemetry-specification) · Apache-2.0 | 将 trace/metric 当独立数据出口；只白名单记录结果码和耗时，不采集控制消息体。 |
| O20 | [serde_json](https://github.com/serde-rs/json) · Apache-2.0 / MIT | 适合冷路径协议原型；实现必须拒绝重复字段，防止含秘密的临时 `Value` 树或 `Debug` 输出。 |
| O21 | [maturin](https://github.com/PyO3/maturin) · Apache-2.0 / MIT | 可构建多平台 wheels；Python 包须单列 wheel、ABI、解释器与平台矩阵。 |
| O22 | [Spin](https://github.com/spinframework/spin) · Apache-2.0 | 可借鉴宿主提供受限接口的模型；不假设 WASM guest 有本机 IPC 或应直接访问凭证。 |
| O23 | [Docker credential helpers](https://github.com/docker/docker-credential-helpers) · MIT | 按平台委托给原生存储；KeyFabric 不照搬 helper 的 `get` 导出语义。 |
| O24 | [keyring-rs](https://github.com/open-source-cooperative/keyring-rs) · MIT / Apache-2.0 | 将安全存储封装为后端能力；无可用后端时不默默写文件。 |
| O25 | [ArcSwap](https://github.com/vorner/arc-swap) · MIT / Apache-2.0 | 原子快照适合读多写少；引用延迟回收与撤销边界复杂，先选可验证的每 slot 短临界区。 |
| O26 | [RustCrypto zeroize](https://github.com/RustCrypto/utils/tree/master/zeroize) · MIT / Apache-2.0 | 显式清理自有缓冲区；不会清掉库、内核、转储或 FFI 已产生的所有副本。 |
| O27 | [http](https://github.com/hyperium/http) · MIT / Apache-2.0 | 类型化 URI、HeaderName 和 HeaderValue；标记敏感 header 并另行验证各 HTTP 传输路径无回显。 |
| O28 | [hyper-rustls](https://github.com/rustls/hyper-rustls) · Apache-2.0 / ISC / MIT | 将上游 HTTPS 配置放在可信适配器；不复用上游 HTTP TLS 配置去验证本机控制身份。 |
| O29 | [Criterion.rs](https://github.com/bheisler/criterion.rs) · Apache-2.0 / MIT | 对独立 Rust 热路径做基准和回归；竞争、尾延迟、IPC 和绑定需要独立负载测量。 |
| O30 | [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) · MIT / Apache-2.0 | 针对帧解析与状态机输入做模糊测试；仅用无真实凭证的合成语料。 |
| O31 | [Rust bindgen](https://github.com/rust-lang/rust-bindgen) · BSD-3-Clause | 外部 ABI 绑定需要版本和目标架构；导出句柄与缓冲区所有权，不跨 ABI 传递 Rust 类型。 |

## 点名与相邻产品：独立列举，不计入 66 个

| 参考 | 观察与可迁移机制 | 不可推出 |
|---|---|---|
| [LobeHub](https://github.com/lobehub/lobehub) | 多 provider 的账户配置与产品管理体验；[社区许可证](https://github.com/lobehub/lobehub/blob/HEAD/LICENSE) 有附加商业条件。 | 不计入开源样本；不据此复用代码或声称支持。 |
| [Claude Code](https://code.claude.com/docs/en/settings) / [官方仓库](https://github.com/anthropics/claude-code) | 关注 settings 优先级、受管理配置与 API key 入口。 | 公共仓库不表示整个产品开源；订阅登录不等于 API key。 |
| [OmO / Oh My OpenAgent](https://ohmyopenagent.com/docs) | 区分 Native `omo` 与面向 OpenCode、Codex 的版本；provider 工具链随发行面变化。 | 不将其中一个配置入口推广给所有版本；仓库许可未按版本核定，不计数。 |
| [AtomCode](https://atomcode.atomgit.com/) | 有 CLI/Harness 产品入口；magpie 记录它的 provider 适配，作为调研线索。 | 无已核验的 KeyFabric 接入契约，不以第三方配置写法推断官方 SLA。 |
| [Cursor BYOK](https://cursor.com/help/models-and-usage/api-keys) | 支持的 BYOK 请求仍经过 Cursor 后端，产品功能和模型范围有限制。 | 不能保证密钥不经过供应商基础设施或接管所有模型/功能。 |
| [CiteBox](https://github.com/xuzhougeng/citebox) | 原文档说明 Notion MCP OAuth 和 API token 本地保存、设置接口不回显令牌。 | 借鉴无回显，不把 Notion OAuth 纳入模型 API key v0；未核定许可，不计数。 |
| [LiteLLM](https://github.com/BerriAI/litellm) / [Dify](https://github.com/langgenius/dify) | 前者的模型网关、后者的应用编排用于比较产品边界。 | 未按发行版拆分其许可和商业组件，不计数、不作为依赖选型。 |

## 横向结论

| 方案 | 优势 | 代价 / 不覆盖 | 决策 |
|---|---|---|---|
| 本机配置管理（H05、H22） | 不改现有应用，接入名单扩展快。 | 多配置优先级、旧会话缓存、并发写与恢复因版本而异。 | 可做显式、单独标注的兼容桥；不是 v0 的正确性依赖。 |
| 集中网关（H22、H35） | 集中管理路由、成本和凭证，上游多样。 | 增加推理数据路径、延迟、协议翻译和信任范围。 | 外部可选；本项目控制面不默认接入推理流量。 |
| 原生宿主适配（H09、H25、H27） | 知道请求何时读新版本，可约束旧版本的生命周期。 | 需要宿主开发、每种 SDK/重试路径实测。 | **主线**：按实例和 slot 授权，交付请求级生效证据。 |
| 托管秘密与工作负载身份（H31、O11、O12、O13） | 适合组织权限、短期身份和存储政策。 | 与本机接管不是同一事务，增加运营与恢复复杂度。 | v0 将其留在宿主或控制方；未来作为独立扩展。 |

各方向分别解决不同问题：用配置管理改善多账号与模型选择（见 [多配置调研](17-multi-config-catalog.md#1-调研与选型)），用原生适配证明热更和撤销，用已有系统安全存储处理可选的本地保存。为兼容不同数据面，独立比较聚合目录、路由组、后端绑定和策略版本（见 [路由专项](19-routing-compatibility-research.md)），不把这些机制并成一个全权限服务。专项不重复计数。这些来源不构成第三方认可；实际兼容性以 [接入验证](06-integration.md) 为准，论文、标准和平台文档见 [技术参考](09-references.md)。
