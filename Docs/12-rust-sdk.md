# 12 · Rust SDK、动态库与插件契约

**状态：实现蓝图，尚未发布 API。** 本文把 KeyNexus 和 KeyScout 从协议草案落到可编译、可装载、可测试的 Rust 产品形态。它不把所有调用方强制到同一个异步运行时，也不把 JavaScript、Python 或网关的内存行为包装成 Rust 的性能承诺。

## 1. 发布形态

KeyFabric 是唯一开发源，但两个子目录必须能够脱离主库独立构建和发布。首个 Rust workspace 建议如下：

```text
KeyNexus/
  Cargo.toml
  crates/
    keynexus-types/       无 I/O 的 ID、标签、错误和公开快照
    keynexus-core/        Slot 状态机、访问策略、SecretBuffer、rev/seq/lease
    keynexus-host/        本地管理、配置目录、变更通知、可选控制/路由兼容
    keynexus-transport/   可选本机 IPC、TLS 1.3、keyfabric/0 帧
    keynexus-ai/          可选 AI 请求、协议测试与模型目录适配器
    keynexus-ffi/         稳定 C ABI、opaque handle、平台导出
    keynexus-plugin-api/  受信宿主插件的版本化接口

KeyScout/
  Cargo.toml
  crates/
    keyscout-types/       InstanceCandidate、TargetDescriptor、TargetHandle、结果和错误
    keyscout-core/        候选校验、pairing、TargetSession 状态机
    keyscout-transport/   本机枚举、IPC/TLS、重连、超时和有界队列
    keyscout-ffi/         稳定 C ABI 和跨语言内存边界
    keyscout-plugin-api/  控制器插件能力、取消和版本合同
    keyscout-cli/         参考 CLI，不承担密钥保险库职责
```

`types` 和 `core` 不依赖 Tokio、HTTP、平台 API 或 UI。`keynexus-host` 默认可本地运行，对外管理显式启用其 `control` 构建特性及对应运行入口，由 `keynexus-transport` 提供 OS ACL、监听和控制 TLS。`keynexus-ai` 依赖宿主准入 API，核心和宿主 crate 不反向依赖它；是否用它发送模型请求由宿主决定。[原生 AI 接入](13-native-ai-onboarding.md) 对端 SDK 不是编译时依赖；各软件可独立装载任一 SDK，也可按角色分别装载两者，不共用权限。任何 crate 都不通过跨子树或 `Docs/` 的路径依赖构建。先实现 Rust 核心与参考宿主/控制器闭环，再冻结 C ABI 与插件合同。

### 依赖分层

| 层 | 可以依赖 | 不得依赖 |
|---|---|---|
| `*-types` | 固定大小数组、错误码和无 I/O 的值类型 | 上层 SDK crate、网络、日志、任意扩展映射、秘密的 `Debug`/`Serialize` |
| `*-core` | `types`、密码摘要、单调时钟抽象 | Tokio、文件、HTTP、环境变量、进程扫描、全局 broker |
| `*-host` / `*-transport` | 宿主目录和运行协调；可选 OS IPC、rustls、受限 JSON、平台时钟 | 明文降级、默认 loopback TCP、任意 URL、把 KeyScout 当数据面 |
| `keynexus-host::route_compat` | 宿主选择、只读路由投影、绑定叶子、发送端已应用代际 | 引入任何产品网关、执行上游策略、启用控制传输或让组成为授权主体 |
| `keynexus-ai` | 宿主准入 API、被验证的方言、HTTPS 客户端 | 依赖 KeyScout、管理授权、保存长期认证头、自动选路或自动故障转移 |
| `*-ffi` | C ABI 边界和显式释放 | Rust 类型跨 ABI、panic 穿越边界、返回秘密裸指针 |
| `*-plugin-api` | 版本化 trait 或 C/wire 适配 | 未验证的 Rust ABI、隐式授权、历史密钥读取 |

依赖版本、特性和许可证在每个子库独立锁定。安全敏感依赖启用最少特性；发布生成 SBOM、锁文件、签名和可复现构建证明。

## 2. KeyNexus 应用 API

以下是拟定的默认本地 slot API，符号尚未发布。已有 AI 的宿主可 [保留原有凭证解析器与客户端](14-existing-app-integration.md#3-如何接到既有客户端)，只为选中 KeyNexus slot 的请求调用该准入合同；没有 AI 的宿主可选择 [可选请求适配器](13-native-ai-onboarding.md#7-rust-参考接入与首版范围)。

```rust
let mut builder = NexusBuilder::new(application_id).application_version(version);
let profile = builder.register_profile(profile_id, profile_label)?;
let local_slot = builder.register_slot(profile, SlotSpec {
    provider_id,
    endpoint_id,
    auth_mode: AuthMode::ApiKey,
    audience_policy,
    access_policy: SlotAccessPolicy::private(),
})?;

let runtime = builder.start_local()?;
let admin = runtime.local_admin(local_slot)?;
admin.set_local(expected_rev, SecretInput::from_bytes(key_bytes))?;
let admitter = runtime.request_admitter(local_slot)?;

{
    let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
    admitter.admit_auth_into(prepared_attempt.verified_destination(), &mut auth)?;
    let result = prepared_attempt.send_with_auth(auth.as_bytes());
    auth.clear();
    result?;
}

runtime.stop(ShutdownDeadline::from_millis(2_000))?;
```

设计约束：

- 注册声明认证用途和初始可见策略，不先持有密钥。`start_local` 不启动 IPC 或发布候选；宿主可显式启动 `start_control`。运行中以 `set_access_policy` 切换同一 slot 的访问权限。私有可启用定向配对与查询，但不会发布候选或允许外部 `GetKey`；公开登记只在公有 `discover` 开启时发布。
- 本地配置、受控查看与请求准入使用不同用途的句柄，交给各自受信调用者。`SlotSpec` 固化认证受众；已验证目的地句柄由可信传输基于本次已选并验证的连接构建，不是接受任意 URL 的公共构造器。示例中的 `prepared_attempt` 已完成传输验证，发送不得换连接或自动重试。改 Base URL、Host、代理、方言或租户须由宿主核准新绑定；Scout 可提议但不能直接改活动绑定。[传输合同](16-provider-catalog.md#认证绑定)
- `SecretInput<'a>` 借用调用者字节；不实现 `Clone`、`Debug`、`Display`、`Serialize` 或 `Deserialize`。由 SDK 持有的值进入固定容量的 `SecretBuffer`；尽可能原位初始化、不扩容，用 `zeroize` 清理已拥有的内存。
- `AuthBuffer` 只由可信请求适配器使用，应有显式 `clear` 和 Rust `Drop` 清理。准入失败后输出为空；成功返回 `{credential_rev, len}`，不返回长期持有秘密的句柄。调用者需清理输入及它自己交给客户端的可控副本。
- 设置页通过 `set_local` 写入，显式查看走可信本地 `get_key_into(expected_credential_rev, &mut RevealBuffer)`。已有应用的原设置可留在独立路径。对同一 slot 自设与外部写入共用 `SlotState`：移除活动 lease、暂停外部凭证写并保留有效 grant，`allow_external` 经本地确认恢复。Nexus 路径不使用原客户端的全局认证。
- 只有受信本地管理句柄可列出此 slot 的各 grant（身份指纹、权限、剩余时限与持有状态），可用 `remove_grant` 逐个撤销，或用 `block_and_disarm` 撤销全部并阻断准入；远端会话不提供这些方法。
- 提供 Key/模型选择的应用须使用宿主派发入口，按「profile 配置锁 → 所选 slot 锁」检查 `selectionRev`、`dispatchRev`、配置/模型有效性及具体 `use`，再调用底层 slot 准入。直接调用示例的底层 slot 函数并不能证明已验证宿主选择或使用权。配对、轮换、热更新不改 `selectionRev`。续试要重新核对原选择、运行投影与凭证版本，禁止跨来源沿用认证或上游会话。准入不证明已经发送、上游接受或仍被选中。
- `keynexus-host` 提供无密钥配置快照和本地订阅；宿主按 `changeSeq` 重取与应用，目录、对象分享和准备工作不进入凭证准入热路径。可选 `keynexus-ai` 以当前 `ProviderBinding` 提供 `TestBaseUrl`、`TestAuthentication`、`TestProtocol`、`FetchModels` 和显式 `TestInference` 的宿主调用，不代选路。[通知与热更新](15-visibility-getkey-sharing-hotreload.md#通知与热更新) · [上游接口](16-provider-catalog.md)
- 按 profile 维护多条 `SettingObject`，通过稳定 `settingId` 和 `modelEntryId` 解析待发送组合。`ApproveConfigTargets` 是本地管理协调入口，不交给请求适配器或远端。一次有界审核可按行核准新绑定、独立 slot 和 grant；每条配置的发布独立，允许零模型和初始未填 Key，不能自动移交宿主选择。[多配置流程](17-multi-config-catalog.md)

### 可选的路由适配入口

`route_compat` 不依赖 `control` 或 `keynexus-ai`；纯 Rust 宿主可用自己的数据面。接口名是实施提案，具体行为见 [路由合同](11-routing.md#3-应用准入与并发)：

| 本地能力 | 权威与约束 |
|---|---|
| `prepare_route_draft(source_view, limits)` | 受信产品适配器在锁外用版控的白名单将来源转换为无密钥草稿，报告不可解释的语义。无网络探测、无写入、无自动发布。 |
| `approve_route_draft(draft, expected_route_rev, expected_intent_gen)` | 可信宿主管理句柄核对绑定、规则、约束及确认；推进当前 `routeIntentGen`。非纯偏好更新先封闭受影响路径并设待应用代际；纯偏好保留活动投影。返回绑定宿主、路由、源、适配器、基准和期望代际、批准的投影身份及期限的单次应用票据。 |
| `publish_route_projection(ticket, prepared_projection)` | 只在可信实际发送端，在同一提交域核对运行门控、当前意图、源及依赖版本，消费票据、安装实际投影并产生回执。纯偏好在此同时推进活动 `routeRev`。关停、失权、过期、重复或冲突不得安装；观察端收到回执只更新证据，不替发送端执行提交。 |
| `admit_route_attempt(selection, prepared_attempt, &mut AuthBuffer)` | 确认已解析获准叶子、操作、版本与传输对象，在既有锁序下执行单 slot 准入。绑定传输的句柄不从原始 URL、外部模型串或 Scout 参数直接构造。 |

Rust 首验，独立 ABI 审核后再为发送适配器提供相应的 opaque handle，不用 v0 的裸 slot 函数绕开路由准入。Go 或其他运行时不能在本机调用结束后持有 Rust 借用指针、票据或秘密缓冲的未约定副本；调度、过期及退出同样要验。第三方 SDK 不能证明覆盖其所有真实尝试时，只将已接线表面列为支持。

### 不提供的 KeyNexus API

除受控查看与逐次发送的专用缓冲外，不导出密钥；不提供批量读取、历史密钥、带秘密的快照或自动复制密钥的 API。经许可复制设置只复制非秘密配置，引用关系另批。持久化使用经审查的安全存储，与运行应用分别报告。

## 3. KeyScout 应用 API

```rust
let scout = ScoutBuilder::new().runtime_limits(limits).build()?;
let discovery = scout.discover()?;
let candidate = trusted_ui.select_candidate(&discovery)?;
let pairing = scout.begin_pairing(candidate)?;
let approval = trusted_ui.exchange_and_confirm(pairing.public_offer())?;
let mut session = pairing.complete(approval)?;

let snapshot = session.get_slot()?;
let committed = session.acquire(AcquireRequest {
    if_rev: snapshot.rev,
    mode: AcquireMode::Unleased,
    ttl: LeaseTtl::seconds(60),
    secret: SecretInput::from_bytes(new_key),
})?;
```

`discover` 只返回有界 `InstanceCandidate` 列表；私有目标走可信宿主交付的定向材料。核对包括实际认证绑定的批准、双向认证并 `BindTarget` 后返回 `TargetSession`。示例用于外写已开启且无活动 lease 的入口；替换他人的 lease 用 `AcquireMode::Replace`，以最新快照和用户确认提交。SDK 分开处理「未受理」「已受理的终局理由」和「结果未知」，后者按原序号查询，不另发新写。释放使用最新快照与本会话的现存 lease，不因历史 `committed.lease_id` 即认为仍持有；释放不撤权。

`TargetSession::get_key_into(approval, &mut RevealBuffer)` 仅能用宿主当次批准，超时后不自动重试或把秘密保存在会话快照。异步 UI 必须能取消该次查看，并在实际显示前比对当前查看操作；不把密码交给无代际的回调。设置列表/预览、复制和改自己的对象分别检查目标能力和对象 ACL；`share`/`reuse` 的扩大授权由宿主确认。[取钥合同](04-protocol.md#4-getkey) · [设置所有权](15-visibility-getkey-sharing-hotreload.md#多-keyscout-共享与独立编辑)

每个 `TargetSession` 独立拥有：

- `TargetHandle`、`grantId`、本次配对的独立身份、服务端证书绑定和权限位；
- SDK 内部的 `seq` 发号器、唯一待决写入、最近的快照与重连状态；
- 固定容量的请求和响应缓冲区；仅在有界的未决期内保留重试所需的秘密输入，放弃时清理且不得继续发新写掩盖未知结果；
- 独立的连接状态和提交结果；当前凭证是否曾准入按快照判断，不用连接状态或写入回执代替。

多个 session 不共享这些资源。即使面向同一 slot，客户端缓存和 `seq` 也各自独立；它们观察同一个服务端 `rev`，不是每个会话维护自己的目标版本。`BatchController` 如需批量操作，只是有界调度器，每项以一个 `TargetSession` 提交，不实现跨目标事务、全局回滚或共用秘密缓冲区。

同一 Scout 可用本地 `ManagedApplication` 汇总一个已验证运行实例的多个目标。`ConfigDraft` 和每条 `PairingOffer` 交可信宿主逐项审批；只有对应批准已核对并完成认证，才将该 `TargetSession` 加入管理视图。凭证写针对明确绑定的会话，模型写同时携带该会话所管理的 `settingId` 和 `ifSettingRev`。关闭分组只是释放这些会话，不自动撤销其他控制方或宿主选择。[多配置流程](17-multi-config-catalog.md#3-从新增到可用)

若宿主同时装载两个 SDK，各用独立运行句柄、配对身份和秘密缓冲区；KeyNexus 本地管理句柄不能用于 KeyScout 目标会话，也不把入站 Key 用作出站默认值。两个运行期可分别停用，同进程不视为隔离沙箱。[双角色设计](14-existing-app-integration.md#5-同一个产品可同时做宿主和控制器)

## 4. C ABI 与动态库

跨语言的第一稳定边界是 C ABI，而不是 Rust ABI：

```c
#include <stddef.h>
#include <stdint.h>

typedef struct kf_nexus kf_nexus_t;
typedef struct kf_slot kf_slot_t;
typedef struct kf_local_admin kf_local_admin_t;
typedef struct kf_scout kf_scout_t;
typedef struct kf_target_session kf_target_session_t;
typedef struct kf_key_read_approval kf_key_read_approval_t;
typedef struct kf_destination kf_destination_t;
typedef uint32_t kf_status_t;

typedef struct {
    const uint8_t *ptr;
    size_t len;
} kf_bytes_view_t;

typedef struct {
    uint8_t *ptr;
    size_t capacity;
    size_t len;
} kf_auth_buffer_t;

typedef struct {
    uint8_t *ptr;
    size_t capacity;
    size_t len;
} kf_reveal_buffer_t;

typedef struct {
    uint64_t credential_rev;
} kf_admission_t;

enum {
    KF_OK = 0,
    KF_INVALID_ARGUMENT = 1,
    KF_FORBIDDEN = 2,
    KF_CONFLICT = 3,
    KF_BUSY = 4,
    KF_UNKNOWN_RESULT = 5,
    KF_UNAVAILABLE = 6,
};

kf_status_t kf_slot_admit_auth(
    kf_slot_t *slot,
    const kf_destination_t *destination,
    kf_auth_buffer_t *buffer,
    kf_admission_t *out_admission);

kf_status_t kf_local_get_key_into(
    kf_local_admin_t *admin,
    uint64_t expected_credential_rev,
    kf_reveal_buffer_t *buffer);

kf_status_t kf_scout_get_key_into(
    kf_target_session_t *session,
    const kf_key_read_approval_t *approval,
    kf_reveal_buffer_t *buffer);

kf_status_t kf_nexus_stop(kf_nexus_t *nexus, uint32_t timeout_ms);
kf_status_t kf_nexus_destroy(kf_nexus_t **owner);
void kf_auth_buffer_clear(kf_auth_buffer_t *buffer);
void kf_reveal_buffer_clear(kf_reveal_buffer_t *buffer);
void kf_slot_release(kf_slot_t **owner);
```

ABI 规则：

1. 使用 opaque handle 和 `repr(C)` POD。示例中的字节视图、缓冲和准入结果是固定布局，变更布局需换 ABI。可附加字段的参数表从 `size` / `version` 开始。不得跨边界传 Rust 容器、slice 或 allocator 所有权；状态值用固定宽度整数。
2. 输入是借用视图，调用返回前有效；输出由调用方分配并提供容量。任何返回字符串都使用调用方 buffer 和长度，不返回需要 Rust 释放的裸字符串。
3. `kf_bytes_view_t` 是写入的借用输入；普通输出只返回无密钥元数据。明文查看只能走 `kf_*_get_key_into` 的专用 `kf_reveal_buffer_t`，失败清空，不返回可持有历史值的对象。
4. `kf_auth_buffer_t` 只用于受信请求边界；`kf_reveal_buffer_t` 只用于受信查看。两者不通过通用字符串跨 ABI，调用方在使用后、取消和错误时清除。ABI 不保证清理第三方 HTTP、TLS、OS 或托管运行时的副本。
5. 库检查可验证的空指针、容量和版本；调用方保证内存、对齐、别名和句柄存活。短但有效的输出缓冲在处理前清空并返回容量不足，密钥读取不发请求；无效指针不尝试写。FFI 不能把裸指针检查当成沙箱。只捕获 Rust 可展开 panic，受影响运行期拒绝继续服务并进入清理；`panic=abort` 直接终止进程。C++ 等不得将异常展开到 Rust。
6. `stop` 封闭新操作并排空任务，超时 `BUSY`，不释放所有权；`destroy` 只在 `Stopped`、无在途调用、回调或存活子句柄时成功，并将所有者指针置空。子句柄在独占且无在途调用时释放，空所有者不操作。禁止复制原始句柄、并发释放或释放后使用。先注销回调并等既有回调退出；不得从回调等待自己或卸载库。Scout 使用同型的关闭/销毁合同。线程约束由头文件发布。

`kf_admission_t` 只记录准入结果，不是用于排空的句柄。上述签名未展示完整派发入口。受管发送所用的目的地句柄须关联一个由宿主登记的单次尝试；不得把可重用的裸目的地和 slot 句柄拼成受管派发接口。Rust 通过拥有登记的 guard 管理生命周期；C ABI 设计为宿主持有不透明尝试句柄，或提供可验证的等效登记边界，明确认证交接与业务清理完成两个时点。FFI 调用返回不会自行归还业务登记。接线无法在取消、异常和流退出时可靠完成登记的，不声明支持可排空的受管发送。需要的构造、完成和释放接口先用 Rust 参考宿主验证，再随 ABI 冻结。

动态库命名、导出符号、调用约定、平台架构、最低 OS 和 CRT 依赖写入 manifest。C ABI 只在同一主版本兼容；Rust crate 的 SemVer 不能自动代表 ABI 兼容。

## 5. 插件契约

### 5.1 控制器插件

外部控制器优先使用进程外 `keyscout-transport`，其次才是同进程受信 C ABI。插件 manifest 最少包含：

```text
pluginId, publisherId, pluginVersion
wireVersions, sdkVersions
platforms, architectures
requestedCapabilities: inspect | write | renew | preview_config | edit_own_settings | get_key
dataPlaneDeclaration: none | external
```

manifest 仅声明请求能力，不能允许明文读取。用户另行批准具体身份及 slot；`get_key` 仍需当次批准。无历史密钥、修改活动目的地或代理流量的扩展权限。校验制品签名；未知版本、能力和不匹配 publisher 拒绝加载。同进程插件必须受信，C ABI 不是沙箱。

进程外插件通过 `keyfabric/0` 做认证控制，不共享 KeyNexus 的地址空间、秘密缓冲区或锁。控制器崩溃不影响其他 grant；如果它仍是当前持有者，宿主可撤销其 grant，或由 lease 到期停止使用该值。其他获准方可在此之前显式替换，不依赖进程断开的顺序。

### 5.2 宿主插件

KeyNexus 的 provider 适配器可以以受信插件实现，但插件只能接收：

- 已验证的目的地句柄和认证模式；
- 调用方提供的固定容量输出缓冲区；
- 无密钥的 `rev`、取消信号和结果码。

它不能取得一个永久秘密句柄、修改 slot 策略、发起控制配对、创建 grant 或决定路由。适配器无法证明自己是实际请求边界时，最高只能作为 `BRIDGE`，不能标记 `NEXUS_HOST`。

## 6. 运行与卸载

本节同时定义生命周期与线性化边界；“停止”不是释放句柄后继续接受请求。

### KeyNexus 宿主与可选控制运行期

```text
Created
  -> Configured
  -> Starting
  -> Serving
  -> Draining
  -> Stopped
```

1. 宿主与控制有独立门控。宿主 `Configured` 不持有运行秘密；`Starting` 校验策略和容量；`Serving` 获得新 `hostRunId`，不要求 IPC、证书或租约时钟。控制只在宿主 `Serving` 启动，校验目录、ACL、证书、时钟及容量并准备监听；监听就绪且门控打开后才可发布候选。启动任务须登记；若停止先封住发布许可，迟到准备不能开启运行门控。已开始的清单 I/O 仍可能完成，由原登记跟踪并清理；清单从不赋予访问权。初始化失败不改本地值。
2. **先登记，再调度。** 每个运行作用域同步检查精确代际和接收位并预留在途登记；停止请求在同一同步域关接收位。任务、延迟提交和回调在排队前持有登记；向子任务移交前也要确保子任务已登记。封闭后原登记只做获准的收尾和必要清理，不能创建未登记的后台任务。清理与回调返回后才归还登记。等待不持业务锁；仅发取消信号或关闭任务追踪器不等于封闭。[排空依据](09-references.md#失效栅栏与恢复补充)
3. **登记不是提交许可。** 锁外准备时携带精确代际和资源版本。在业务锁内、最后决定前，为此次短窗口取得所依赖运行期的提交许可，再复核权威状态、版本、权限与截止时间。如果当前值或 `use` 依赖的控制期与准备阶段不同，而任务未持对应登记，拒绝本次尝试并重新准备，不能用旧登记取值。许可只覆盖有限内存变更、准入复制、秘密发送准入或本地交付，不跨业务锁等待、I/O、`await`、分配或用户回调。多个运行期按「宿主 → 控制」取得许可，Scout 按「Scout → 会话」；非阻塞试取，任一失败即释放已取许可，不进入提交。不依赖控制的本地路径不取控制登记或许可。到期不靠计时任务先运行；若 panic 可能使提交不完整，在其他线程观察状态前封闭受影响范围，不能清除锁中毒后继续使用。
4. **停止请求与最终封闭分开。** 每个作用域的停止请求与新登记、新提交许可的取得用同一原子状态转换或等效同步域排序。请求停止时禁止两者新增并进入 `Draining`；已经取得该作用域许可的短窗口可按前置条件完成或拒绝，计入旧运行期。只有最后一份短许可归还后，最终提交栅栏才算封闭；一次读到门控为开不是许可。封闭后不会再提交任何依赖该运行期的新写入、准入或交付许可。停机可在请求时发取消，不以取消作为封闭或完成证明。两个阶段的等待均不持业务锁；超时返回 `BUSY`，不声称已完成，也不重开旧代际。
5. **控制停机。** 停监听、撤清单并取消外部传输和审批；最终提交栅栏封闭后逐 slot 回收 grant、依赖它的 ACL、回执、批准和活动外部值。依赖外部 lease 或某 grant 派生 `use` 的业务，在复制凭证前还须登记到相应控制 epoch，直到认证缓冲完成交接与清理且不再持有控制资源。只停控制时保留 `baseline`、独立本地使用权和本地选择；不阻断无关本地业务。`BlockAndDisarm` 仍在原 slot 内排序，不等待控制排空、外部任务或队列。旧控制线程、回调、在途清单操作及可控秘密（含 TLS 与幂等密钥）回收后才允许新 `instanceId/epoch`。已交接且不再持有该 epoch 资源的流仍由宿主跟踪，不必为它等待整个流才重开控制。宿主 slot 和本地 `rev` 不重置，外部值、授权与临时写门控不恢复。
6. **宿主停机。** 请求封住宿主的登记与提交许可，并停控制、取消待建档、订阅、存储准备、探测和投影。业务登记随完整响应、流或取消后的清理持有，不能收到响应头就释放；传输设总时限和流空闲时限，认证缓冲只保留到实际交给传输，不在流全程保留。最终提交栅栏封闭，且相关任务、线程、回调和可控秘密资源都归还后才进 `Stopped`。超时保持 `Draining`，允许重等，不强卸载或强杀线程。不能中止的后端调用保持被跟踪；回调不得同步等待包含自身的排空。

参考实现候选：每运行期用预置的关闭位、在途登记计数和短许可计数；在同一状态上条件增加计数，关闭位置位后不可撤回，计数不回绕也不丢唤醒。额度按作用域隔离，宿主在 `Serving` 的本地急停用同步安全入口，不竞争控制任务或普通队列额度。短许可的归还晚于内存提交、早于任务登记归还。在途归零不能代替对清单、句柄及可控秘密的清理。实现须通过 G16 的搁置线程、双门控、关停重入和缺额向量；不以全局锁或持锁等待 I/O 换取正确性。[本轮复审与门禁](24-implementation-contract-audit.md)

### KeyScout

```text
Scout:   Created -> Running -> Draining -> Stopped
目标:    Candidate -> Pairing -> Paired -> Closing -> Closed
```

发现不会阻塞其他目标。已经配对的会话允许重连，也可能有独立的待决操作。请求关闭一个会话时禁止新登记和交付许可；已开始的交付只在原查看操作仍有效、期限未过时完成。最终封闭后再无本地交付许可，已登记的迟到响应只清理；关闭会话不撤销宿主上的 grant 或 lease，也不证明待决写未提交。关闭整个 Scout 使用同样的门控和排空顺序覆盖全部会话。动态库可卸载前还须注销回调并确认无在途调用，不能在加载器回调或最终器中等待卸载。无法保证安全卸载的平台在该进程存续期保持库驻留。

### 线性化点

| 操作 | 线性化点 |
|---|---|
| `SetLocal` / `ClearLocal` / `SetAccessPolicy` / `PauseExternal` / `AllowExternal` / `BlockAndDisarm` | slot 锁内提交值或门控；紧急阻断同步使全授权和活动值失效 |
| `Acquire` / `Rotate` / `Renew` / `Release` | 在同一 slot 锁内处理本 grant 的 `seq`、共享 `rev` CAS、lease 归属和操作结果；替换原子作废旧 lease |
| `admit_auth_into` | 持所需短许可，在 slot 锁内对已绑定目的地与当前状态作最终决定；仅完整复制及提交准入观测后返回成功 |
| `GetSlot` | slot 锁内形成一个完整无密钥快照的那一刻 |
| `GetKey` / `get_key_into` | slot 锁内核验版本及授权并复制到专用缓冲；外部当次批准同锁消费，另有服务端发送前及 Scout 交付前的失效栅栏。[取钥合同](04-protocol.md#4-getkey) |
| 设置编辑与本地订阅 | profile 配置锁内提交版本并复核目标 slot 权限；订阅在相应提交作用域读取快照及 `changeSeq` |
| `ApproveGrant` / `RemoveGrant` | slot 锁内提交指定身份的 grant 或单独清除；仅撤销持有者时同时移除当前外部值 |
| 受管配置建档 | 配对协调锁 → profile 配置锁 → 新 slot 锁内发布绑定、设置、slot、grant 和已用记录；材料只在提交后交付。 |
| 宿主 Key/模型选择 | 持 profile 配置锁检查 `selectionRev` 后发布完整组合；真实尝试复核配置与所选模型后，再在所选 slot 锁内复核 `use` 依赖并准入。选择不进入 wire。 |
| 路由兼容的发布与准入 | 同一发送进程的 profile 配置锁序列化意图、封闭和投影交换；纯偏好只在真实交换时推进活动 `routeRev`。独立进程须在自己的发送权威域核对并安装，SDK 本地锁不跨进程。发送前复核已应用投影、获准叶子及实际绑定，再按同一锁顺序单 slot 准入；不在锁内调度。[路由合同](11-routing.md#3-应用准入与并发) |
| 运行期关停 | 停止请求与新许可取得排序；旧短许可数归零才封闭最终栅栏，不依赖逐 slot 清理或通知到达。`Stopped` 另需完成排空。 |

时限按锁内最终决定的同一次单调时钟采样判定，不是队首时间，也不是实际写到网络的时刻。完成的内存变更在同一临界区整体可见；即使线程被抢占，也不把已许可工作误报为已发送或已经回收。线性化只覆盖本机状态和本地请求准入，不覆盖 HTTP 送达、供应商执行、网关路由、计费、流式响应或跨目标批次。

认证交接、SDK 缓冲清理与整个业务流结束是独立步骤。撤权发生在准入后、交接前时，尽力取消但不承诺拦截；控制登记只有在不再持有该期资源时归还，宿主登记覆盖整个尝试。按 [资源所有权表](27-runtime-lifecycle-contract.md#1-提交域与工作所有权) 逐个核对，不用 `drop` 信号或回调注销表示全部回收。

## 7. 0GC 与零分配目标

Rust 核心没有追踪式 GC；这不等于没有内存分配、没有副本或绝对没有秘密残留。项目采用分层承诺：

| 层 | 承诺 |
|---|---|
| `keynexus-core::Slot::admit_auth_into` | 目标门禁：已初始化、固定容量、release 构建每次 0 次堆分配；成功和失败路径均需实测。 |
| 宿主选择与可选 AI 请求适配 | 分开量测选择复核、认证准入、编码、HTTPS 和解析。不把完整 AI 请求纳入凭证热路径零分配门禁。 |
| 路由兼容投影 | 冷路径有界编译，运行复核预解析引用，不遍历组或计算策略。分开量测路由复核与投影重建，Go 网关、C ABI、网络各自报告。[门槛](07-validation.md#性能预算待实测) |
| `keynexus-core` 的状态变更 | 按实例和 slot 限额预留 grant 表、结果池和活动凭证缓冲。批准前为该 grant 预留独立结果容量；超过上限拒绝，不隐式扩容。准入不查询各 grant 的结果池；到期结算的额外开销单独实测。 |
| IPC/TLS/JSON | 可以分配；单独报告上限、握手和序列化尾延迟，不计入准入热路径的零分配门禁。 |
| C ABI、Node-API、PyO3、TS/Python | 由调用方运行时控制内存和 GC；不得宣称 0GC。绑定只承诺不把秘密写入错误、日志或自动序列化。 |
| 完整进程和 OS | 不承诺零拷贝或机器级无痕。OS 页面、TLS、HTTP client、崩溃转储和第三方 SDK 必须另行治理。 |

中止登记、清除和清理不能依赖待分配资源或外部任务池。预先限定工作表、缓冲与取消记录容量；无空间时拒绝未受理的新工作。不在热路径或锁内析构大型配置投影和传输对象；在锁外清理，未归还的资源仍计入有界预算，不因延迟回收而无限积压。登记和代际检查计入适用的准入基准。

性能测试固定 CPU、编译器、key 长度、竞争数、平台和编译 flags，报告分配次数、p50/p95/p99、锁等待、RSS、清理时间和失败路径。任何“更快”优化不得牺牲目标绑定、撤销顺序或固定上限。

预留和峰值须覆盖仍被任务引用的旧对象、清理待办和安全控制额度，不只统计当前活动条目。按 [分池估算与背压](27-runtime-lifecycle-contract.md#4-资源与性能的实施预算) 交付预算；p99 门槛是受控负载目标，不是任意调度下的最坏时延保证。

## 8. 测试和发布门禁

首个实现必须在没有真实密钥和真实供应商账号的情况下通过：

1. `keynexus-core` 的状态模型、属性测试、Loom 交错测试和秘密哨兵测试：同 slot 多 grant 竞争，只有一个活动 lease；过时写、序号回绕和错用 grant 无效，撤销后新准入拿不到撤下的值。
2. `keyscout-core` 的隔离测试：两个 instance、两个 epoch、多个 slot、一个 Scout 多 session，以及多个 Scout 的同 slot 会话。不同 slot 各有 `rev`；同 slot 共享服务端 `rev`，各 grant 的 `seq`、结果和缓冲不互通。
3. wire golden vectors：长度边界、拆包/合包、重复字段、未知字段、版本协商、TLS/ALPN、证书错误和断线未知结果。
4. 平台测试：Windows named pipe/DACL/登录会话，Linux Unix socket/UID/目录权限，macOS socket/peer identity/路径限制；休眠、锁屏、重启、kill 和异常退出。
5. FFI/插件测试：可验证的空指针、短缓冲、版本不匹配、同所有者置空后重复释放、取消、panic、插件崩溃和关闭 deadline；不向库传悬垂指针来宣称 API 可防未定义行为。检查 SDK 可控的诊断、审计和崩溃报告没有秘密哨兵。
6. 真实宿主适配测试：无控制传输的本地请求、分槽和 Key/模型切换、外部接管、轮换、撤销、控制单独停止及重启；重试、流式和重载按适配器声称的能力验证。没有真实请求证据的结果标为 `Unknown` 或 `NeedsRestart`。

发布制品需要同一源提交生成的 KeyNexus/KeyScout 版本、wire schema、测试向量、支持平台、ABI manifest、SBOM、签名和回滚说明。只可编译不能标记为支持；任何一个安全门禁失败都阻止稳定发布。

## 9. 兼容级别

| 标识 | 需要 | 可以宣称 |
|---|---|---|
| `NEXUS_HOST` | 应用直接在真实请求边界装载 KeyNexus | 按本地模式、对外管理和支持的适配器分别报告请求级准入、自设、分槽选择及撤销证据 |
| `SCOUT_CONTROLLER` | 外部产品直接装载 KeyScout 并通过逐目标及同 slot 多方验收 | 发现、独立配对、显式替换、轮换、释放和状态同步 |
| `WIRE_COMPATIBLE` | 独立实现公开 wire 和安全合同 | 可与指定版本互操作，不代表官方 SDK 支持 |
| `BRIDGE` | 官方配置 API/插件/重载入口 | 指定版本的配置写入，必须披露重启和并发限制 |
| `HOST_NATIVE_HOT` / `BRIDGE_HOT` | 可验证的运行态应用 | 按实际发送进程和操作报告生效证据，未接入热更新的明确需重启 |
| `MANUAL` | 只有用户原有设置方式 | 不承诺 KeyFabric 发现或接管 |

CC Switch、magpie、CC GUI、T3 Code、Orca、Claude Code、Codex、Pi、DeepSeek Harness、PenguinHarness、OmO、AtomCode、Cursor、Dela、Kilo、CiteBox、Hermes Agent 等项目均需要分别按产品、版本、运行表面和 provider 入口验收；它们的存在、星标、网关或配置能力不是 `NEXUS_HOST` 或 `SCOUT_CONTROLLER` 证据。
