# KeyFabric · 调研、设计与交付文档

KeyNexus 是 API Key 配置「插座」：应用可独立自设 Key、选择模型并接入 AI，也可选择开放独立受管入口。KeyScout 是用户授权的「插头」：同一个 Scout 可在同一应用内配置多条设置、每条含零到多个模型；也可管理多个实例。多个控制方可以各自配对同一 slot，而每个 slot 同一时刻只使用一个凭证版本。规划原生支持外部直连、路由、中转、聚合和路由组的配置与发送适配，不接替实际调度或转发。项目处于设计阶段。这套文档分析了 35 个高星开源项目、另外 30 个开源工程参考和 34 个具名商业采用案例，并列出协议、平台和论文来源。

建议先读 [统一设计与实施基线](23-integrated-baseline.md)，再按 [全库复审与冻结产物](24-implementation-contract-audit.md) 和 [验收门禁](07-validation.md) 进入专项。资料和示例不代表第三方背书；SDK、互操作和性能仍需实测。

组件开发分别从 [KeyNexus 文档](../KeyNexus/Docs/README.md) 和 [KeyScout 文档](../KeyScout/Docs/README.md) 进入。I0 的协议文字、机器可读文件和复跑步骤见 [协议契约候选](Contracts/0/README.md) 与 [公共契约验收](i0-contract-checks.md)。

| 文档 | 回答的问题 |
|---|---|
| [01 · 开源生态](01-research-open-source.md) | 如何区分配置管理、网关、原生适配、身份和密钥基础设施？ |
| [02 · 商业案例](02-research-commercial.md) | 哪些采用事实能支持产品假设，哪些结论需要自己的试点？ |
| [03 · 架构](03-architecture.md) | 插座和插头如何分工，哪些数据经过控制面？ |
| [04 · 协议与生命周期](04-protocol.md) | 接管何时生效，如何轮换、撤销、恢复和处理并发？ |
| [05 · 威胁模型](05-security.md) | 谁能写或显式读 Key，密钥能去哪里，何时必须拒绝？ |
| [06 · 接入与兼容](06-integration.md) | Agent/Harness 和外部控制工具分别怎样接入，什么才能标为已支持？ |
| [07 · 验收与路线图](07-validation.md) | 如何以场景验证可线性化、安全、性能预算和有限的零分配目标？ |
| [08 · 镜像操作](08-mirrors.md) | 怎样从唯一主库发布并验证 KeyNexus、KeyScout 镜像？ |
| [09 · 论文与参考](09-references.md) | 哪些原始文献解释设计取舍，哪些不提供保证？ |
| [10 · 多控制方、多目标接管与同步](10-multi-control.md) | 多个管理应用如何独立授权、并发管理同一 slot，宿主怎样自设、暂停或逐个撤销？ |
| [12 · Rust SDK 与插件契约](12-rust-sdk.md) | 如何以原生 Rust、FFI 和插件方式接入多平台应用，并保持生命周期与内存边界可控？ |
| [14 · 既有应用渐进接入](14-existing-app-integration.md) | 如何保留已有 API Key 设置和模型客户端，只在获准的请求入口接管，并在同产品里独立装载两个 SDK？ |
| [15 · 访问策略、共享与热更新](15-visibility-getkey-sharing-hotreload.md) | 用户怎样切公有/私有、授权 `GetKey`、共享配置，以及在不重启时应用新版本？ |
| [17 · 单应用多配置与每条多模型](17-multi-config-catalog.md) | 同一 KeyScout 怎样新增、审批、编辑和保存多条配置，每条如何关联模型并隔离 Key、端点和请求？ |
| [18 · 实施审查与恢复](18-implementation-review.md) | 版本、锁顺序、关停与持久化如何配合，各项需求分别需要哪些测试证据？ |
| [19 · 路由、聚合与路由组调研](19-routing-compatibility-research.md) | CC Switch、magpie 及其他官方实现的模式、默认项、组、回退与加载有什么不同？ |
| [20 · 易漏边界与开工优先级](20-release-readiness.md) | 停用、撤权、取钥、恢复和过载有哪些反例？哪些须在开工前冻结，哪些另行评审？ |
| [22 · CC Switch 动态路由与对话连续性](22-cc-switch-continuity.md) | Direct、Routing、Stack 与 magpie 有何区别？如何在实际发送层接入并验收模型切换、工具回合与客户端重载？ |
| [23 · 需求整合、统一设计基线与实施规划](23-integrated-baseline.md) | 哪些需求已统一、哪些能力要分开取证、按什么依赖顺序实施和验收？ |
| [24 · 全库复审与实施契约](24-implementation-contract-audit.md) | 怎样证明关停不漏提交、断线不误写、凭证不换目的地？开工前必须冻结哪些产物？ |
| [25 · 多人开发、评审与交接](25-team-collaboration.md) | 哪些工作可以并行，怎么保护主线、交接离线工作和处理开发争用？ |
| [26 · 分工、开发顺序与滚动排期](26-delivery-schedule.md) | 各阶段谁负责、何时验收，首周如何领工，何时调整范围或排期？ |
| [27 · 运行时细化](27-runtime-lifecycle-contract.md) | 如何验证休眠到期、撤权与传输交接、登记归还、有界资源及准入零堆分配？ |
| [28 · 需求细分与领工](28-requirements-delivery-breakdown.md) | 如何将 R1–R17 映射到模块、功能、正负用例、分期与并行工作项？ |
| [29 · 两人开发与维护计划](29-two-person-development-plan.md) | A、B 各自写哪些路径，KF-01 至 KF-20 如何开工、交接和验收？ |
| [30 · 开发规范与 SDK 边界](30-development-standards.md) | 代码往哪里放、SDK 如何依赖，以及每类改动提交前要验证什么？ |
| [31 · I0 全库验收记录](31-i0-acceptance-audit.md) | 哪些检查已通过，哪些证据仍阻断冻结或生产发布？ |
| [32 · 两人协作的 AI 审查提案](32-two-person-ai-review.md) | 两侧如何独立找错、复核同一结论、按风险决定合入并验收工单？供试评，现行审批规则不变。 |

首轮以假上游验证本地设置和请求，再验证策略切换、受控明文读取、多方写入、共享关系与热更新。各真实提供方和第三方产品按实际版本及请求边界分别验收。[主仓库说明](../../README.md)
