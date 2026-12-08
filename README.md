# KeyFabric

**KeyFabric 由 KeyNexus 和 KeyScout 两个 SDK 组成，并在同一仓库开发。** Agent、CLI、Harness 和桌面应用可集成 KeyNexus，在没有 KeyScout 的情况下配置 API Key、选择模型并调用 AI；也可按需开放独立的 API Key **配置入口**，供明确配对的 KeyScout 控制器管理。

> KeyNexus defines an opt-in credential configuration slot. KeyScout discovers registered instances and manages authorized changes.

项目处于设计和验收验证阶段。当前已有协议候选、离线契约验证和宿主运行时夹具。生产 SDK 和第三方集成仍待实现与验证。

| 目录 | 职责 | 开发文档与镜像 |
|---|---|---|
| `KeyFabric/` | 总项目目录，包含两个 SDK，并承载公共协议和跨组件验证。 | [公共文档](KeyFabric/Docs/README.md) · [契约数据](KeyFabric/Contracts/keyfabric/0/) · [验证代码](KeyFabric/Tests/contract/) |
| KeyNexus | 宿主侧 SDK，负责本地设置、受控 `GetKey`、逐请求准入和可选 AI 适配。 | [KeyFabric/KeyNexus/](KeyFabric/KeyNexus/) · [开发文档](KeyFabric/KeyNexus/Docs/README.md) · [发布镜像](https://github.com/lalanbv/KeyNexus) |
| KeyScout | 控制器侧 SDK，负责发现或定向配对、管理独立的 `TargetSession` 和提交获准操作。 | [KeyFabric/KeyScout/](KeyFabric/KeyScout/) · [开发文档](KeyFabric/KeyScout/Docs/README.md) · [发布镜像](https://github.com/lalanbv/KeyScout) |

同一个 KeyScout 可以在同一应用内提议并管理多条配置，宿主按实际认证绑定逐条批准。每条配置可有零到多个模型，大目录分页处理。宿主用户统一查看原有、自设与外部条目，自选配置和模型；原配置不必迁移。原生请求路径在新准入时应用获准变更，待构建投影时阻断受影响的请求，不擅自改选。[多配置与多模型](KeyFabric/Docs/17-multi-config-catalog.md) · [既有应用](KeyFabric/Docs/14-existing-app-integration.md) · [连接测试与模型目录](KeyFabric/KeyNexus/Docs/16-provider-catalog.md)

slot 公有/私有可切换。私有不自动发现、不允许外部 `GetKey`，可按开关定向配对、查询和管理；公有也只有独立授权和当次批准才能外部取钥。多个 KeyScout 可按独立授权共用、复用、预览或复制设置，只能编辑自己的对象。同 slot 用共享版本判断写冲突，最多一个活动值。外部活动 Key 和授权不跨重启恢复；可选的本地安全保存与运行应用分开。[访问、共享与热更新](KeyFabric/Docs/15-visibility-getkey-sharing-hotreload.md) · [恢复合同](KeyFabric/Docs/18-implementation-review.md#持久化与恢复)

规划原生兼容 CC Switch 的直连、路由、聚合，以及 magpie 的路由和路由组：宿主可以选择和热应用获准的入口、别名或组，发送时按实际目标独立准入。**KeyFabric 不代替应用或外部网关选路、转协议、故障转移或转发。** 网关首跳兼容不等于内部成员受管。CC Switch 和 magpie 尚未集成 KeyScout，不能通过现有配置功能发现或完整接管 KeyNexus 目标。[路由兼容合同](KeyFabric/KeyNexus/Docs/11-routing.md) · [上游调研](KeyFabric/Docs/19-routing-compatibility-research.md)

对话默认固定已选模型；明确跟随外部路由时，普通策略变更只在下一用户回合生效。实际发送仍需逐次校验；换 Key 不续用旧凭证，撤权立即封闭受影响的新准入，不自动改派或迁移历史。[对话连续性](KeyFabric/KeyNexus/Docs/21-conversation-continuity.md)

## 文档

历史调研涵盖 66 个开源项目（含 35 个高星项目）与 34 个商业采用案例，不是兼容或背书证明。两个 SDK 计划提供原生 Rust crate 和版本化 C ABI。Rust 核心无追踪式 GC；每次零堆分配只作为已初始化准入热路径的实测门槛，不覆盖全应用。[统一设计与实施基线](KeyFabric/Docs/23-integrated-baseline.md) · [文档索引](KeyFabric/Docs/README.md) · [验收门禁](KeyFabric/Docs/07-validation.md)

## 开发和同步

代码和文档按职责归属落盘，提交前按变更范围复跑适用检查。 [开发规范与 SDK 边界](KeyFabric/Docs/30-development-standards.md)

两人团队按 [两人开发与维护计划](KeyFabric/Docs/29-two-person-development-plan.md) 认领工作、安排联调和维护交接。通用开发流程见 [参与开发](CONTRIBUTING.md) 和 [协作、评审与出行交接](KeyFabric/Docs/25-team-collaboration.md)。

开工前先核对 [M0 冻结产物](KeyFabric/Docs/24-implementation-contract-audit.md#m0-冻结产物)、[运行时细化](KeyFabric/Docs/27-runtime-lifecycle-contract.md) 和 [需求与工作项](KeyFabric/Docs/28-requirements-delivery-breakdown.md)。这些是实施与验收合同，不是已实现能力。

I0 已有八个凭证方法的请求与应答候选，包括 `GetSlot` 非秘密快照和 `GetKey` 单次读取。Rust、Python 和 C# 对照请求向量，Rust 和 Python 对照应答向量。完整 I0 冻结仍待验收。 [契约候选](KeyFabric/Docs/Contracts/0/README.md) · [公共契约复跑](KeyFabric/Docs/i0-contract-checks.md) · [宿主运行时复跑](KeyFabric/KeyNexus/Docs/i0-runtime-checks.md)

所有变更先合并到 KeyFabric 的 `main`，再以 Git subtree 快进发布到两个镜像的 `main`。Git remote 和 GitHub App 的设置步骤详见 [镜像操作手册](KeyFabric/Docs/08-mirrors.md)。

- `bash sync.sh check` 比较远端源与两个镜像的文件树。
- `bash sync.sh plan` 在本地预检两侧的快进路径。
- `bash sync.sh push` 发布并校验两个镜像，可由配置后的 Actions 执行。

发布只使用已推送到源主分支的内容。每次发布后回读两个镜像以验证最终一致性。
