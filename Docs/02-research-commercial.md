# 02 · 商业采用案例与产品定位

核对日期：2026-11-30。纳入 **34 个不同组织的具名案例**（Cursor 19、GitHub 8、Anthropic 4、OpenAI 3）。下表的「采用事实」来自发布者案例；「对 KeyFabric 的启示」是本项目推论。供应商报道有选择偏差：它们证明有公开报告的产品采用或成果，不证明因果，也没有证明这些公司采用、需要或背书 KeyFabric。数字不用于估算本项目性能或收益。

| ID | 一手案例 | 公开采用事实 | 对 KeyFabric 的具体启示 |
|---|---|---|---|
| C01 | [Navan · Cursor](https://cursor.com/blog/navan) | 厂商报道一项涉及 8 个应用、15 个库的迁移约一周完成，未冻结开发。 | 支持逐实例上线，把新旧配置并存作为测试场景，不要求一次全局切换。 |
| C02 | [Grab · Cursor](https://cursor.com/blog/grab) | 扩展到设计、运营和工程。 | 配对确认需要非工程人员看得懂的目标、权限、时效和撤销入口。 |
| C03 | [Basis · Cursor](https://cursor.com/blog/basis) | 工程团队使用 Cursor 构建长时程会计 Agent。 | 研发工具和被研发的 Agent 是不同信任主体；长任务测试要涵盖凭证更新及过期。 |
| C04 | [Nokia · Cursor](https://cursor.com/blog/nokia) | 用于大型代码库分析和故障诊断等工作。 | 诊断只需要版本、结果码和时延；不上传工作区路径、提示词或凭证内容。 |
| C05 | [IMDEX · Cursor](https://cursor.com/blog/imdex) | 重建地学数据平台及旧应用。 | 兼容桥和原生接管可以并行试点，但不能为了覆盖旧应用牺牲授权边界。 |
| C06 | [Vercel · Cursor](https://cursor.com/blog/vercel) | 用于开发 Vercel Queues。 | 接管排队要有上限与背压，凭证更新的成功不能从队列入队推断。 |
| C07 | [Coinbase · Cursor](https://cursor.com/blog/coinbase) | 在大型工程团队采用 Agent-first 工作方式。 | 默认隔离开发任务和凭证管理权限，避免自动化任务获得跨 profile 授权。 |
| C08 | [Wayfair · Cursor](https://cursor.com/blog/wayfair) | 通过 Agent 执行 ML 实验并比较大量模型变体。 | 模型实验、供应商路由和 API key 轮换独立，不能用换 provider 的方式掩盖失效凭证。 |
| C09 | [Faire · Cursor](https://cursor.com/blog/faire) | 用 Cloud Agents 替换自建后台 Agent；厂商报道 PR 吞吐翻倍。 | 云端和本地主机分别登记；本机发现不对云端生效。 |
| C10 | [PayPal · Cursor](https://cursor.com/blog/paypal) | 包括大规模 Java 应用升级和高频交付团队。 | 自动化部署须可审阅、分批、撤销；凭证写入不拥有部署权限。 |
| C11 | [National Australia Bank · Cursor](https://cursor.com/blog/nab) | 比较多款工具后在工程团队使用 Cursor 进行现代化迁移。 | 保留可替换的控制方，采购或管理员限制优先于个人 override。 |
| C12 | [Amplitude · Cursor](https://cursor.com/blog/amplitude) | 使用 Cursor 搭建自动化研发流水线。 | 运行任务身份与批准人分开；任务启动或提示词不应自动发放控制权限。 |
| C13 | [Money Forward · Cursor](https://cursor.com/blog/money-forward) | 将 coding agents 扩展到产品、设计与 QA。 | 预设按角色展示可用权限，不用复制和粘贴厂商密钥作为常规协作流程。 |
| C14 | [PlanetScale · Cursor Bugbot](https://cursor.com/blog/planetscale) | 采用自动化代码审查保护生产可靠性。 | 给接管协议加负向测试和安全审查；生产敏感操作不能由 Agent 审查结果授权。 |
| C15 | [Stripe · Cursor](https://cursor.com/blog/stripe) | 标准化开发机上的初始体验。 | “已安装”不等于“已批准接管”；提供一致的默认关闭和显式启用流程。 |
| C16 | [Box · Cursor](https://cursor.com/blog/box) | 选型重视安全、质量和企业控制。 | 把可禁用、授权可查、禁止明文降级写进验收，不只比较功能覆盖。 |
| C17 | [NVIDIA · Cursor](https://cursor.com/blog/nvidia) | 覆盖代码生成、测试、调试与部署等流程。 | 分开命令、请求、会话和发布指标，不给一组开发凭证所有用途。 |
| C18 | [Dropbox · Cursor](https://cursor.com/blog/dropbox) | 用代码索引和 Agent 工具改造研发流程。 | “发现”仅枚举显式登记的实例，不需要扫描仓库、进程、日志或索引内容。 |
| C19 | [Salesforce · Cursor](https://cursor.com/blog/salesforce) | 报道了研发使用率、周期及质量的改进。 | 试点要测用户完成配对和回收的成功率，而不直接套用其他产品的生产率数据。 |
| C20 | [AMD · GitHub](https://github.com/customer-stories/amd) | 报道使用 GitHub Copilot 缩短开发周期。 | 兼容验证要经过实际工作流，而非停在“设置写成功”。 |
| C21 | [ASOS · GitHub](https://github.com/customer-stories/asos) | 使用 GitHub Copilot 支持交付。 | 不将工具使用状态、用户选择状态与真实生效状态混为一栏。 |
| C22 | [Accenture · GitHub](https://github.com/customer-stories/accenture) | 大范围采用 GitHub 平台和 Copilot。 | 面向大量用户提供无密钥联调包、版本矩阵与标准化回归报告。 |
| C23 | [Duolingo · GitHub](https://github.com/customer-stories/duolingo) | 用 GitHub Copilot 放大工程领域专长。 | 参考低摩擦体验，但管理能力仍须由用户主动授予而非提示词引导。 |
| C24 | [Grupo Boticário · GitHub](https://github.com/customer-stories/grupoboticario) | 案例记录 GitHub Copilot 的采用。 | 对不同环境逐步放行；不在研发环境成功后默认开启所有团队。 |
| C25 | [Cathay · GitHub](https://github.com/customer-stories/cathay) | 采用 GitHub 的 AI 研发流程并强调安全交付。 | 提供有界、可区分的撤销与失败结果，支持安全团队验收。 |
| C26 | [Mercedes-Benz · GitHub](https://github.com/customer-stories/mercedes-benz) | 报道基于 GitHub 的开发体验和平台标准化。 | 主库收口和镜像自动发布适合统一开发体验；产品许可仍按分发对象判断。 |
| C27 | [WEX · GitHub](https://github.com/customer-stories/wex) | 在 GitHub 上标准化开发。 | 共享控制协议不等于共享密钥；各团队保留单独授权与访问范围。 |
| C28 | [Rakuten · Anthropic](https://claude.com/customers/rakuten) | Anthropic 报道 Rakuten 将 Claude Code 用于研发。 | 多运行时和旧会话下先验证生效范围，再宣传跨工具兼容。 |
| C29 | [Travelers · Anthropic](https://claude.com/customers/travelers) | Claude Code 用于风险经验相关业务。 | 区分企业选用的认证和个人 API key，禁止桥接替换组织管理的凭证。 |
| C30 | [Zendesk · Anthropic](https://claude.com/customers/zendesk) | 使用 Bedrock 上的 Claude Platform；厂商报道自定义 Agent 七周内执行 100 万次。 | 模型家族相同不代表渠道、凭证类型或数据路径相同。 |
| C31 | [Zapier · Anthropic](https://claude.com/customers/zapier) | 使用 Claude Enterprise 和内部 Agent。 | 同组织的 Agent 也不应共享全局 lease；允许按实例明确授权。 |
| C32 | [Braintrust · OpenAI](https://openai.com/index/braintrust/) | 工程师使用 Codex 将客户需求转成实验与代码。 | 用同一场景对比接管前后行为，保留版本和可重复的实验数据。 |
| C33 | [Cisco · OpenAI](https://openai.com/index/cisco/) | 用 Codex 扩展工程实践并自动化缺陷修复。 | 即使工程自动化广泛部署，管理面也应与 Agent 的代码执行面隔离。 |
| C34 | [NTT DATA · OpenAI](https://openai.com/index/ntt-data/) | 使用 ChatGPT Enterprise 和 Codex 辅助事故分析与工作自动化。 | 运维必须能区分本地接管失败、平台认证失败和业务请求失败，并有独立回收路径。 |

## 产品验证，而非市场背书

| 从案例中观察到的需求 | KeyFabric 差异化假设 | 试点检验 |
|---|---|---|
| 多工具、多团队与多会话并存（C01、C07、C09、C13）。 | 一个协议可服务多个宿主和控制方；授权仍限定实例与 slot。 | 两个独立控制实现对同版宿主过契约测试；做一次多实例选错目标的负向测试。 |
| 安全治理、标准化与受管理部署（C11、C15、C16、C29、C34）。 | 用户可解释的授权、撤销和可信生效状态能降低采用阻力。 | 记录配对、撤销、无法接管的任务完成率和误操作；指标不上传秘密。 |
| 长运行与故障处置（C03、C06、C12、C14、C33）。 | 一个明确的版本切换点，优于修改配置后猜测旧进程状态。 | 中途轮换、Scout 断连、宿主重启、流式请求等注入测试；比较真正承诺的生效行为。 |
| 云服务、平台与模型提供方不是一回事（C09、C11、C30、C31）。 | 本机优先不阻碍后续企业 provider，但必须把远端信任另做设计。 | v0 无需平台登录与组织凭证；首批企业接入另做许可与安全审查。 |

[官方网关与路由机制](19-routing-compatibility-research.md#其他开源与官方实现) 用于比较首跳、下游与数据驻留，不是新的具名客户案例。若试点经过网关，分别核对谁接收 Key、正文、计费和处理区；无法核实的下游标未知，不以网关或厂商的成功案例替代客户侧的约束验证。

先验证 [原生接管闭环](07-validation.md)，再征集 CC Switch、magpie 或其他控制方维护者参与互操作；在公开确认前只写「接入候选」。这 34 例不直接证明对密钥接管的付费需求、兼容性或安全性。试点应保留未启用时的行为基线，记录目标选错能否及时发现、撤销后下一次新请求是否阻断、误报生效率及长任务中断的处理体验；报告场景和样本规模，不收真实 Key、提示词或上游响应。没有这些证据，不把案例的收益写进 SDK 发布承诺。
