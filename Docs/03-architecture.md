# 03 · 架构与实施决策

**状态为设计草案。** 运行语义由 [v0 协议](04-protocol.md) 定义，宿主和控制方的信任假设见 [威胁模型](05-security.md)。

## 产品契约

| ID | 要求 | v0 决策与验收点 |
|---|---|---|
| R1 | 应用主动暴露 API Key 配置入口 | KeyNexus 在发起真实请求的可信适配层登记用途。宿主可自设私有 slot；仅显式开启的受管 slot 可配对。已有设置面可复用；进入 KeyNexus 管理的 slot 写入和准入不可绕过状态机。 |
| R2 | 逐应用发现和接入 | KeyScout 枚举显式登记的运行实例，经可信配对获得某个 profile 的 slot。显示名用于呈现，实例、运行代际、slot 和已验证对端身份决定授权。 |
| R3 | 多目标并行，同一目标可由多方管理 | v0 草案以 `(instanceId, epoch, profileId, slotId)` 定位目标，按控制方身份分别批准 `inspect` 或 `write` grant。各 `TargetSession` 独立；同一 slot 的写竞争用共享 `rev` 判定，最多一个活动 lease。 |
| R4 | 原生 Rust，可独立装载 | 两个 SDK 均提供 Rust crate 入口，并规划可独立装载的 C ABI 和受信插件。第三方控制器也可按公开合同实现并接受互操作检验。[Rust 契约](12-rust-sdk.md) |
| R5 | 有界生命周期，验证线性化 | 每 slot 统一序列化本地设置、授权、外部写、到期和单次请求准入。各平台单独验证停止、异常退出和恢复，以 [发布门禁](07-validation.md) 量测正确性和性能。 |
| R6 | 单一开发源 | KeyFabric `main` 是开发源，两个镜像发布各自的 subtree。配套版本从同一源变更联调，镜像分别独立构建。 |
| R7 | 适配既有应用与外部数据面 | 目的地和选路归宿主、CC Switch、magpie 或其他外部系统。KeyNexus 只为应用已选择的认证用途准入，KeyScout 操作授权及凭证变更。现有应用优先复用正式请求钩子和原设置页。[接入矩阵](06-integration.md) · [数据面边界](11-routing.md) |
| R8 | 无 KeyScout 也能接入 AI | 无 AI 能力的宿主可加装 Rust 请求适配器。本地 Key 与外部 Key 使用独立 slot，每个 Key 条目可关联零到多个模型；一次请求使用一个明确的 Key/模型组合，不随外部写入自动改选。[原生 AI 接入](13-native-ai-onboarding.md) |
| R9 | 保留既有认证与双角色集成 | 原有 API Key 和客户端默认不迁移；用户可在已验证入口切换到独立受管来源。产品可分别启用 KeyNexus 宿主和 KeyScout 控制器，配置、授权和秘密不互相传递。[既有应用接入](14-existing-app-integration.md) |

## 请求与控制边界

```mermaid
flowchart LR
    ScoutA[管理应用 A · KeyScout] -->|独立授权| Managed[KeyNexus 受管 slot]
    ScoutB[管理应用 B · KeyScout] -->|独立授权| Managed
    Settings[可信宿主设置与选择] -->|自设| Private[KeyNexus 私有 slot]
    Settings -->|提交 Key 条目与模型组合| Host[宿主请求适配器]
    Host -->|选原有来源时沿用| Existing[宿主原有认证]
    Host -->|选私有条目时逐次准入| Private
    Host -->|选受管条目时逐次准入| Managed
    Host -->|执行已选请求| Upstream[供应商或外部网关]
```

1. 宿主在设置面和真实请求层装载 KeyNexus。本地模式无需控制传输。仅可信宿主可开启指定的受管入口，为明确的控制方授权。启用失败只阻断受影响的受管入口，不把该选择偷偷改回私有条目。
2. KeyScout 从本用户目录发现候选，用经确认的配对材料验证目标。候选资料只用于定位，私有 slot 不可配对或查询。多个控制方可同时配对到同一受管 slot，各用自己的授权、序号和结果。写授权允许显式替换活动租约，不读取、不继承其他控制方的密钥或租约标识。
3. 宿主先确定 Key 条目、模型、用途和目的地。已选的原有来源仍由宿主管理，不进入 KeyNexus；选中 Nexus 条目时由可信适配器逐次准入。适配器可复用可控的宿主客户端，或使用可选 `keynexus-ai`；核心与 KeyScout 不接触推理正文。
4. `GetSlot` 的 `rev` 是同一受管 slot 各控制方共享的控制版本；`credentialRev` 和 `lastAdmittedCredentialRev` 分别标识当前凭证和最近一次成功准入使用的凭证。续租不生成新凭证版本。当前 Key 与模型选择只在可信宿主侧呈现；上游接受需独立证据。

## 标识与信任

| 对象 | 作用 |
|---|---|
| `applicationId`、`displayName` | 配对后可见的宿主自述产品和名称，供界面分组与核对。同名实例分开管理，产品标签不参与授权。 |
| `instanceId`、`epoch` | 各由本次运行随机生成。前者定位本机登记和 IPC，后者限定授权代际。重启后旧配对、缓存和待写意图终止。 |
| `profileId`、`slotId` | profile 用于该宿主实例内分组。每个 slot 归属一个 profile，并绑定一种认证用途。运行授权键是实例、epoch、profile 和 slot 的组合。 |
| `grantId`、`leaseId` | grant 绑定具体 slot、控制端证书身份、权限与时限，可由宿主逐个查看和撤销。活动 lease 绑定其中一个 grant，用于限制当前外部值的使用时窗；替换 lease 不等于撤销原 grant。 |

可信宿主登记 slot 时固化 `providerId`、`endpointId`、认证方案及该尝试适用的目的地策略。用途、受众或认证方案变化时创建新 slot 并独立授权。`endpointId` 是供呈现的标签，实际约束由能检查请求和真实传输的适配器落实。[认证入口绑定](11-routing.md)

## 实现边界

| 选型 | 取舍 |
|---|---|
| Rust 状态机加宿主内适配 | 准入直接调用库，可选控制 IPC 和 AI 请求库不进入核心。固定容量的 Rust 热路径可以逐项量测分配、时钟、锁和拷贝成本。 |
| 每 slot 短锁 | 同一临界区确定授权、有效期、版本及准入顺序。目录和选择索引可有独立锁；取得稳定句柄后释放目录锁，选中准入只按「选择锁 → slot 锁」取锁。slot 锁内只运行有界同步操作，不反向获取上层锁。 |
| 对外管理使用本机 IPC 加 TLS 1.3 | OS 对端身份限定部署范围，双向 TLS 与宿主授权共同绑定应用对端。Windows 使用 named pipe，Linux/macOS 使用路径型 Unix socket。私有模式不启动这些服务。 |
| SDK、C ABI、wire 分别版本化 | 首版 wire 使用 `keyfabric/0` 并固定 schema。Rust 与 C API 按各自合同演进，独立实现用协议向量校验。 |
| 镜像独立构建 | 源库维护协议定义和共用向量，发布时把所需定义放入各自子树并检查一致。实装所需的路径依赖须位于对应子树。[镜像操作](08-mirrors.md) |

受管请求的每次重试和重连都要重新准入，受管凭证禁止缓存到请求队列、全局客户端或连接会话。适配器负责安全发送及清理自己的副本。控制协议与平台适配职责分别见 [协议](04-protocol.md) 与 [Rust SDK 契约](12-rust-sdk.md)。
