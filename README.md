# KeyFabric

**KeyFabric 是 KeyNexus 和 KeyScout 的唯一开发源。** Agent、CLI、Harness 和桌面应用可集成 KeyNexus，在没有 KeyScout 的情况下配置 API Key、选择模型并调用 AI；也可按需开放独立的 API Key **配置入口**，供明确配对的 KeyScout 控制器管理。

> KeyNexus defines an opt-in credential configuration slot. KeyScout discovers registered instances and manages authorized changes.

项目处于设计阶段，当前交付调研、协议草案和镜像发布工具。SDK 和第三方集成待实现与验证。

| 组件 | 计划角色 | 开发路径 / 单向镜像 |
|---|---|---|
| KeyNexus | 插座，提供本地设置、受控 `GetKey` 和逐请求准入；可选对外管理、协议探测与模型目录。 | [KeyNexus/](KeyNexus/) · [发布镜像](https://github.com/lalanbv/KeyNexus) |
| KeyScout | 插头，发现实例或定向配对，按独立 `TargetSession` 权限预览设置、查询、取钥或管理租约。 | [KeyScout/](KeyScout/) · [发布镜像](https://github.com/lalanbv/KeyScout) |

同一个 KeyScout 可以在同一应用内提议并管理多条配置，宿主按实际认证绑定逐条批准。每条配置可有零到多个模型，大目录分页处理。宿主用户统一查看原有、自设与外部条目，自选配置和模型；原配置不必迁移。原生请求路径在新准入时应用获准变更，待构建投影时阻断受影响的请求，不擅自改选。[多配置与多模型](Docs/17-multi-config-catalog.md) · [既有应用](Docs/14-existing-app-integration.md) · [连接测试与模型目录](Docs/16-provider-catalog.md)

slot 公有/私有可切换。私有不自动发现、不允许外部 `GetKey`，可按开关定向配对、查询和管理；公有也只有独立授权和当次批准才能外部取钥。多个 KeyScout 可按独立授权共用、复用、预览或复制设置，只能编辑自己的对象。同 slot 用共享版本判断写冲突，最多一个活动值。外部活动 Key 和授权不跨重启恢复；可选的本地安全保存与运行应用分开。[访问、共享与热更新](Docs/15-visibility-getkey-sharing-hotreload.md) · [恢复合同](Docs/18-implementation-review.md#持久化与恢复)

规划原生兼容 CC Switch 的直连、路由、聚合，以及 magpie 的路由和路由组：宿主可以选择和热应用获准的入口、别名或组，发送时按实际目标独立准入。**KeyFabric 不代替应用或外部网关选路、转协议、故障转移或转发。** 网关首跳兼容不等于内部成员受管。CC Switch 和 magpie 尚未集成 KeyScout，不能通过现有配置功能发现或完整接管 KeyNexus 目标。[路由兼容合同](Docs/11-routing.md) · [上游调研](Docs/19-routing-compatibility-research.md)

对话默认固定已选模型；明确跟随外部路由时，普通策略变更只在下一用户回合生效。实际发送仍需逐次校验；换 Key 不续用旧凭证，撤权立即封闭受影响的新准入，不自动改派或迁移历史。[对话连续性](Docs/21-conversation-continuity.md)

## 文档

历史调研涵盖 66 个开源项目（含 35 个高星项目）与 34 个商业采用案例，不是兼容或背书证明。两个 SDK 计划提供原生 Rust crate 和版本化 C ABI。Rust 核心无追踪式 GC；每次零堆分配只作为已初始化准入热路径的实测门槛，不覆盖全应用。[统一设计与实施基线](Docs/23-integrated-baseline.md) · [文档索引](Docs/README.md) · [验收门禁](Docs/07-validation.md)

## 开发和同步

两人团队按 [两人开发与维护计划](Docs/29-two-person-development-plan.md) 认领工作、安排联调和维护交接。通用开发流程见 [参与开发](CONTRIBUTING.md) 和 [协作、评审与出行交接](Docs/25-team-collaboration.md)。

开工前先核对 [M0 冻结产物](Docs/24-implementation-contract-audit.md#m0-冻结产物)、[运行时细化](Docs/27-runtime-lifecycle-contract.md) 和 [需求与工作项](Docs/28-requirements-delivery-breakdown.md)。这些是实施与验收合同，不是已实现能力。

I0 已有七个凭证方法的请求与应答候选，包括 `GetSlot` 非秘密快照。Rust 和 Python 复跑相同应答向量，另有未知写入恢复与运行时验收支架。完整 I0 冻结仍待验收。 [契约候选](Contracts/keyfabric/0/) · [复跑说明](Tests/contract/)

所有变更先合并到 KeyFabric 的 `main`，再以 Git subtree 快进发布到两个镜像的 `main`。Git remote 和 GitHub App 的设置步骤详见 [镜像操作手册](Docs/08-mirrors.md)。

- `bash sync.sh check` 比较远端源与两个镜像的文件树。
- `bash sync.sh plan` 在本地预检两侧的快进路径。
- `bash sync.sh push` 发布并校验两个镜像，可由配置后的 Actions 执行。

发布只使用已推送到源主分支的内容。每次发布后回读两个镜像以验证最终一致性。
