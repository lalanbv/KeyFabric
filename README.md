# KeyFabric

**KeyFabric 是 KeyNexus 和 KeyScout 的唯一开发源。** Agent、CLI、Harness 和桌面应用可集成 KeyNexus，在没有 KeyScout 的情况下配置 API Key、选择模型并调用 AI；也可按需开放独立的 API Key **配置入口**，供明确配对的 KeyScout 控制器管理。

> KeyNexus defines an opt-in credential configuration slot. KeyScout discovers registered instances and manages authorized changes.

项目处于设计阶段，当前交付调研、协议草案和镜像发布工具。SDK 和第三方集成待实现与验证。

| 组件 | 计划角色 | 开发路径 / 单向镜像 |
|---|---|---|
| KeyNexus | 插座，提供本地凭证设置和逐请求准入；对外管理与 Rust AI 请求适配器均可选。 | [KeyNexus/](KeyNexus/) · [发布镜像](https://github.com/lalanbv/KeyNexus) |
| KeyScout | 插头，发现显式登记的目标，按获批授权建立独立 `TargetSession`，查询状态、接管、轮换或释放租约。 | [KeyScout/](KeyScout/) · [发布镜像](https://github.com/lalanbv/KeyScout) |

每个 Key 条目可关联零到多个模型，单次请求使用用户明确选择的 Key 和模型。已有 API Key 设置的应用可保留原 UI、存储和客户端，只在受管路径接入 KeyNexus，无需导入原 Key；也可另外装载 KeyScout 管理其他应用，两个角色分别授权。[既有应用接入](Docs/14-existing-app-integration.md) · [原生 AI 接入](Docs/13-native-ai-onboarding.md)

私有 Key 不对外开放，配对、写入和撤销外部 Key 不覆盖原值或自动切换选择。多个管理应用可各用自己的 KeyScout 管理同一受管 slot，分别批准与撤销，写竞争使用共享版本；每个 slot 同时最多一个生效的值，外部不能读回密钥。[多控制方接管](Docs/10-multi-control.md)

直连、路由、中转、聚合及故障转移由应用、CC Switch、magpie 或其他外部数据面决定。可选的 KeyNexus AI 适配器只执行宿主已选定的请求，不负责选路。CC Switch 和 magpie 尚未集成 KeyScout，目前无法发现或完整接管 KeyNexus 目标。第三方可集成 KeyScout SDK，或实现公开协议并通过互操作验收。

## 文档

文档涵盖 66 个开源项目（含 35 个高星项目）、34 个商业采用案例，以及架构、协议、安全、平台兼容、性能预算和发布验收。两个 SDK 均计划提供 Rust crate 和版本化 C ABI；已初始化的 Rust 准入热路径以每次零堆分配为验收目标。[调研与设计索引](Docs/README.md)

## 开发和同步

所有变更先合并到 KeyFabric 的 `main`，再以 Git subtree 快进发布到两个镜像的 `main`。Git remote 和 GitHub App 的设置步骤详见 [镜像操作手册](Docs/08-mirrors.md)。

- `bash sync.sh check` 比较远端源与两个镜像的文件树。
- `bash sync.sh plan` 在本地预检两侧的快进路径。
- `bash sync.sh push` 发布并校验两个镜像，可由配置后的 Actions 执行。

发布只使用已推送到源主分支的内容。每次发布后回读两个镜像以验证最终一致性。
