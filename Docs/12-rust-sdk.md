# 12 · Rust SDK、动态库与插件契约

**状态：实现蓝图，尚未发布 API。** 本文把 KeyNexus 和 KeyScout 从协议草案落到可编译、可装载、可测试的 Rust 产品形态。它不把所有调用方强制到同一个异步运行时，也不把 JavaScript、Python 或网关的内存行为包装成 Rust 的性能承诺。

## 1. 发布形态

KeyFabric 是唯一开发源，但两个子目录必须能够脱离主库独立构建和发布。首个 Rust workspace 建议如下：

```text
KeyNexus/
  Cargo.toml
  crates/
    keynexus-types/       无 I/O 的 ID、标签、错误和公开快照
    keynexus-core/        Slot 状态机、SecretBuffer、rev/seq/lease
    keynexus-host/        应用注册、本地准入、可选受管生命周期
    keynexus-transport/   可选本机 IPC、TLS 1.3、keyfabric/0 帧
    keynexus-ai/          可选宿主侧 AI 请求适配器
    keynexus-ffi/         稳定 C ABI、opaque handle、平台导出
    keynexus-plugin-api/  受信宿主插件的版本化接口

KeyScout/
  Cargo.toml
  crates/
    keyscout-types/       InstanceCandidate、TargetDescriptor、TargetHandle、结果和错误
    keyscout-core/        discovery、pairing、TargetSession 状态机
    keyscout-transport/   IPC/TLS、重连、超时和有界队列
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
| `*-host` / `*-transport` | OS IPC、rustls、受限 JSON、平台时钟 | 明文 fallback、默认 loopback TCP、任意 URL、把 KeyScout 当数据面 |
| `keynexus-ai` | 宿主准入 API、被验证的方言、HTTPS 客户端 | 依赖 KeyScout、管理授权、保存长期认证头、自动选路或自动故障转移 |
| `*-ffi` | C ABI 边界和显式释放 | Rust 类型跨 ABI、panic 穿越边界、返回秘密裸指针 |
| `*-plugin-api` | 版本化 trait 或 C/wire 适配 | 未验证的 Rust ABI、隐式授权、从插件读取旧密钥 |

依赖版本、特性和许可证在每个子库独立锁定。安全敏感依赖启用最少特性；发布生成 SBOM、锁文件、签名和可复现构建证明。

## 2. KeyNexus 应用 API

以下是拟定的本地私有 slot API，符号尚未发布。已有 AI 的宿主可 [保留原有凭证解析器与客户端](14-existing-app-integration.md#3-如何接到既有客户端)，只为选中 KeyNexus slot 的请求调用该准入合同；没有 AI 的宿主可选择 [可选请求适配器](13-native-ai-onboarding.md#7-rust-参考接入与首版范围)。

```rust
let mut builder = NexusBuilder::new(application_id).application_version(version);
let profile = builder.register_profile(profile_id, profile_label)?;
let private_slot = builder.register_private_slot(profile, SlotSpec {
    provider_id,
    endpoint_id,
    auth_mode: AuthMode::ApiKey,
    audience_policy,
})?;

let runtime = builder.start_local()?;
let admin = runtime.local_admin(private_slot)?;
admin.set_local(expected_rev, SecretInput::from_bytes(key_bytes))?;
let admitter = runtime.request_admitter(private_slot)?;

{
    let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
    admitter.admit_auth_into(attempt.verified_destination(), &mut auth)?;
    let result = attempt.send_with_auth(auth.as_bytes());
    auth.clear();
    result?;
}

runtime.stop(ShutdownDeadline::from_millis(2_000))?;
```

设计约束：

- 注册仅声明认证用途，不先持有密钥。`start_local` 校验本地策略与资源，不启动 IPC、不发布候选。另由可信宿主启用 `start_control`，为指定受管 slot 初始化全新的实例及 epoch，经检查并就绪后才发布候选。私有 slot 不提供配对或外写接口，且不能原位升级成外部目标。
- 配置权和认证准入使用不同句柄，交给各自受信调用者。`SlotSpec` 固化认证受众；配对接口不能更改 URL、Host、代理、重定向策略、模型或租户。宿主可以在外部选择别的目标，但只能用与这次实际传输绑定的入口准入。
- `SecretInput<'a>` 借用调用者字节；不实现 `Clone`、`Debug`、`Display`、`Serialize` 或 `Deserialize`。由 SDK 持有的值进入固定容量的 `SecretBuffer`；尽可能原位初始化、不扩容，用 `zeroize` 清理已拥有的内存。
- `AuthBuffer` 只由可信请求适配器使用，应有显式 `clear` 和 Rust `Drop` 清理。准入失败后输出为空；成功返回 `{credential_rev, len}`，不返回长期持有秘密的句柄。调用者需清理输入及它自己交给客户端的可控副本。
- 私有 slot 的设置页面默认调用其 `set_local`；已有应用的原设置可继续留在独立路径。对同一受管 slot 显式自设时，与外部写入共用一个 `SlotState`：移除活动 lease、暂停外部写并保留有效 grant。`allow_external` 经本地确认恢复门控。受管分支禁止绕过状态机读取或更新旧客户端的全局认证。
- 只有受信本地管理句柄可列出此 slot 的各 grant（身份指纹、权限、剩余时限与持有状态），可用 `remove_grant` 逐个撤销，或用 `block_and_disarm` 撤销全部并阻断准入；远端会话不提供这些方法。
- 提供 Key/模型选择的宿主应按「选择锁 → 所选 slot 锁」在实际发送前复核选择代际并准入。首选项变更不修改 slot `rev`；轮换也不修改 `selectionRev`。选用 KeyNexus slot 的重试、重连和新流连接重新准入，同一逻辑请求的续试还须在 slot 锁内核对原凭证版本。准入只证明取到了当前许可的值，不证明发送、上游接受或仍被选中。

### 不提供的 KeyNexus API

v0 不导出 `get_key`、`list_credentials`、`export_secret`、`current_secret`、旧密钥历史、带秘密的快照、从控制器取回密钥或“自动把一个 slot 复制到另一个 slot”的方法。宿主自身若需要持久化，使用其已评审的安全存储，并把持久化与运行应用分成两步。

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

`discover` 只返回有界的 `InstanceCandidate` 列表及是否完整。完成宿主批准、双向认证和首个 `GetSlot` 后才返回 `TargetSession`；配对不由调用方自授。示例用于没有活动 lease 的入口；替换他人的 lease 须使用 `AcquireMode::Replace`，根据最新快照及用户明确确认提交，不将 `CONFLICT` 自动转为替换。写入结果未知时按原序号查询，不另发写入。仅当新快照仍显示自己持有 `committed.lease_id` 才用当前 `rev` 释放该 lease；释放不撤权。

每个 `TargetSession` 独立拥有：

- `TargetHandle`、`grantId`、本次配对的独立身份、服务端证书绑定和权限位；
- SDK 内部的 `seq` 发号器、唯一待决写入、最近的快照与重连状态；
- 固定容量的请求和响应缓冲区；仅在有界的未决期内保留重试所需的秘密输入，放弃时清理且不得继续发新写掩盖未知结果；
- 独立的连接状态和提交结果；当前凭证是否曾准入按快照判断，不用连接状态或写入回执代替。

多个 session 不共享这些资源。即使面向同一 slot，客户端缓存和 `seq` 也各自独立；它们观察同一个服务端 `rev`，不是每个会话维护自己的目标版本。`BatchController` 如需批量操作，只是有界调度器，每项以一个 `TargetSession` 提交，不实现跨目标事务、全局回滚或共用秘密缓冲区。

若宿主同时装载两个 SDK，各用独立运行句柄、配对身份和秘密缓冲区；KeyNexus 本地管理句柄不能用于 KeyScout 目标会话，也不把入站 Key 用作出站默认值。两个运行期可分别停用，同进程不视为隔离沙箱。[双角色设计](14-existing-app-integration.md#5-同一个产品可同时做宿主和控制器)

## 4. C ABI 与动态库

跨语言的第一稳定边界是 C ABI，而不是 Rust ABI：

```c
#include <stddef.h>
#include <stdint.h>

typedef struct kf_nexus kf_nexus_t;
typedef struct kf_slot kf_slot_t;
typedef struct kf_scout kf_scout_t;
typedef struct kf_target_session kf_target_session_t;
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

void kf_auth_buffer_clear(kf_auth_buffer_t *buffer);
void kf_slot_release(kf_slot_t **owner);
```

ABI 规则：

1. 使用 opaque handle 和 `repr(C)` POD。示例中的字节视图、缓冲和准入结果是固定布局，变更布局需换 ABI。可附加字段的参数表从 `size` / `version` 开始。不得跨边界传 Rust 容器、slice 或 allocator 所有权；状态值用固定宽度整数。
2. 输入是借用视图，调用返回前有效；输出由调用方分配并提供容量。任何返回字符串都使用调用方 buffer 和长度，不返回需要 Rust 释放的裸字符串。
3. `kf_bytes_view_t` 只有在进入函数时可用于提交，不会由 SDK 保存。API Key 只允许作为写入调用的短暂输入，结果只返回状态、`rev`、`leaseId` 等无密钥元数据。
4. `kf_auth_buffer_t` 的内容只在调用方声明的受信请求边界使用。SDK 提供显式 clear，但调用方必须在发送、取消和错误路径都清除。ABI 不保证清理第三方 HTTP、TLS、OS 或托管运行时已复制的值。
5. 库检查可验证的空指针、容量和版本；调用方必须保证内存可读写、对齐、无非法别名，且句柄由该库创建并保持存活。不能把对裸指针的检查当成隔离。只捕获 Rust 可展开 panic，捕获后拒绝继续操作受影响的运行期并安全停机；`panic=abort` 直接终止进程。C++ 等不得将外部异常展开到 Rust。
6. 由同一所有者释放句柄并将该指针槽置空；空所有者不操作。复制、释放后使用和并发释放不受支持。同一父对象的关闭必须先禁止新操作，确认子句柄、线程与回调均已退出后再释放；仍在排空则返回 `BUSY` 并保留所有权。线程约束随头文件发布。

动态库命名、导出符号、调用约定、平台架构、最低 OS 和 CRT 依赖写入 manifest。C ABI 只在同一主版本兼容；Rust crate 的 SemVer 不能自动代表 ABI 兼容。

## 5. 插件契约

### 5.1 控制器插件

外部控制器优先使用进程外 `keyscout-transport`，其次才是同进程受信 C ABI。插件 manifest 最少包含：

```text
pluginId, publisherId, pluginVersion
wireVersions, sdkVersions
platforms, architectures
requestedCapabilities: discover | inspect | write | renew
dataPlaneDeclaration: none | external
```

manifest 不提供读取旧密钥、修改目的地或代理流量的扩展权限。宿主用发布签名校验插件制品，用户另行批准某个会话身份及 slot；安装签名不能替代配对。未知版本、未知能力和不匹配的 publisher 签名拒绝加载。同进程插件必须是受信代码，不能把 C ABI 当成隔离不可信插件的安全沙箱。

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

1. 宿主与可选控制运行期各有独立状态及门控。宿主 `Configured` 只持有非运行配置；`Starting` 校验本地 slot 策略和容量，`Serving` 后允许本地自设和私有准入。不要求 IPC、证书或租约时钟。
2. 控制运行期只能在宿主 `Serving` 时启动。`Starting` 校验目录、ACL、证书、时钟、指定受管 slot 和资源上限；先准备监听，就绪后发布清单，成功进入 `Serving` 方可对外管理。失败时关门控、回收预备材料，本地运行不受影响；受管入口不可用，不按私有 slot 处理。
3. 每个 slot 由同一把短锁线性化写入、准入、关闭与 `rev`；受管 slot 另在同一锁下检查授权与到期。正常操作在锁内复核对应门控，先通过者按该 slot 顺序完成。锁内不等待外部 I/O、不 `await`、不回调用户。
4. 控制 `Draining` 先关受管门控，再撤下清单、关闭受管 slot 和监听、取消控制任务。仅停控制不清理私有 Key，不停止私有请求。下一次控制运行使用新实例、`epoch` 和受管句柄，从 `blocked` 且外部写关闭开始，不恢复旧选择的受管句柄。
5. 宿主 `Draining` 先关所有新准入和设置提交，停止控制运行期并取消或排空相关任务、清理私有状态。对应线程、任务、回调、会话与秘密缓冲均已退出或清理后才进入 `Stopped`。超出调用方等待期限返回 `BUSY`，仍处于 `Draining`；再次等待可确认停止，整个宿主未停止前不得卸载动态库。

### KeyScout

```text
Scout:   Created -> Running -> Draining -> Stopped
目标:    Candidate -> Pairing -> Paired -> Closing -> Closed
```

发现不会阻塞其他目标。已经配对的会话允许重连，也可能有独立的待决操作。关闭一个会话只释放本会话资源，不撤销宿主上的 grant 或 lease；关闭整个 Scout 时先停止新操作，再排空所有会话。动态库可卸载前还须注销回调并确认无在途调用，不能在加载器回调或最终器中等待卸载。无法保证安全卸载的平台在该进程存续期保持库驻留。

### 线性化点

| 操作 | 线性化点 |
|---|---|
| `SetLocal` / `AllowExternal` / `BlockAndDisarm` | slot 锁内提交自设或门控变化；紧急阻断同时清空全部 grant 与活动值 |
| `Acquire` / `Rotate` / `Renew` / `Release` | 在同一 slot 锁内处理本 grant 的 `seq`、共享 `rev` CAS、lease 归属和操作结果；替换原子作废旧 lease |
| `admit_auth_into` | 目的地已绑定且当前状态通过检查后，将当前秘密复制到调用方 buffer 的那一刻 |
| `GetSlot` | slot 锁内形成一个完整无密钥快照的那一刻 |
| `ApproveGrant` / `RemoveGrant` | slot 锁内提交指定身份的 grant 或单独清除；仅撤销持有者时同时移除当前外部值 |
| 宿主 Key/模型选择 | 持选择锁检查 `selectionRev` 后发布完整选择；真实尝试持选择锁复核，再在所选 slot 锁内准入。选择不进入 wire。 |

线性化只覆盖本机状态和本地请求准入，不覆盖 HTTP 送达、供应商执行、网关路由、计费、流式响应或跨目标批次。

## 7. 0GC 与零分配目标

Rust 核心没有追踪式 GC；这不等于没有内存分配、没有副本或绝对没有秘密残留。项目采用分层承诺：

| 层 | 承诺 |
|---|---|
| `keynexus-core::Slot::admit_auth_into` | 目标门禁：已初始化、固定容量、release 构建每次 0 次堆分配；成功和失败路径均需实测。 |
| 宿主选择与可选 AI 请求适配 | 分开量测选择复核、认证准入、编码、HTTPS 和解析。不把完整 AI 请求纳入凭证热路径零分配门禁。 |
| `keynexus-core` 的状态变更 | 按实例和 slot 限额预留 grant 表、结果池和活动凭证缓冲。批准前为该 grant 预留独立结果容量；超过上限拒绝，不隐式扩容。准入不查询各 grant 的结果池；到期结算的额外开销单独实测。 |
| IPC/TLS/JSON | 可以分配；单独报告上限、握手和序列化尾延迟，不计入准入热路径的零分配门禁。 |
| C ABI、Node-API、PyO3、TS/Python | 由调用方运行时控制内存和 GC；不得宣称 0GC。绑定只承诺不把秘密写入错误、日志或自动序列化。 |
| 完整进程和 OS | 不承诺零拷贝或机器级无痕。OS 页面、TLS、HTTP client、崩溃转储和第三方 SDK 必须另行治理。 |

性能测试固定 CPU、编译器、key 长度、竞争数、平台和编译 flags，报告分配次数、p50/p95/p99、锁等待、RSS、清理时间和失败路径。任何“更快”优化不得牺牲目标绑定、撤销顺序或固定上限。

## 8. 测试和发布门禁

首个实现必须在没有真实密钥和真实供应商账号的情况下通过：

1. `keynexus-core` 的状态模型、属性测试、Loom 交错测试和秘密哨兵测试：同 slot 多 grant 竞争，只有一个活动 lease；过时写、序号回绕和错用 grant 无效，撤销后新准入拿不到撤下的值。
2. `keyscout-core` 的隔离测试：两个 instance、两个 epoch、多个 slot、一个 Scout 多 session，以及多个 Scout 的同 slot 会话。不同 slot 各有 `rev`；同 slot 共享服务端 `rev`，各 grant 的 `seq`、结果和缓冲不互通。
3. wire golden vectors：长度边界、拆包/合包、重复字段、未知字段、版本协商、TLS/ALPN、证书错误和断线未知结果。
4. 平台测试：Windows named pipe/DACL/登录会话，Linux Unix socket/UID/目录权限，macOS socket/peer identity/路径限制；休眠、锁屏、重启、kill 和异常退出。
5. FFI/插件测试：空指针、短 buffer、版本不匹配、双重释放、取消、panic、插件崩溃和关闭 deadline；无秘密进入返回字符串、trace、崩溃或审计。
6. 真实宿主适配测试：无控制传输的本地请求、分槽和 Key/模型切换、外部接管、轮换、撤销、控制单独停止及重启；重试、流式和重载按适配器声称的能力验证。没有真实请求证据的结果标为 `Unknown` 或 `NeedsRestart`。

发布制品需要同一源提交生成的 KeyNexus/KeyScout 版本、wire schema、测试向量、支持平台、ABI manifest、SBOM、签名和回滚说明。只可编译不能标记为支持；任何一个安全门禁失败都阻止稳定发布。

## 9. 兼容级别

| 标识 | 需要 | 可以宣称 |
|---|---|---|
| `NEXUS_HOST` | 应用直接在真实请求边界装载 KeyNexus | 按本地模式、对外管理和支持的适配器分别报告请求级准入、自设、分槽选择及撤销证据 |
| `SCOUT_CONTROLLER` | 外部产品直接装载 KeyScout 并通过逐目标及同 slot 多方验收 | 发现、独立配对、显式替换、轮换、释放和状态同步 |
| `WIRE_COMPATIBLE` | 独立实现公开 wire 和安全合同 | 可与指定版本互操作，不代表官方 SDK 支持 |
| `BRIDGE` | 官方配置 API/插件/重载入口 | 指定版本的配置写入，必须披露重启和并发限制 |
| `MANUAL` | 只有用户原有设置方式 | 不承诺 KeyFabric 发现或接管 |

CC Switch、magpie、CC GUI、T3 Code、Orca、Claude Code、Codex、Pi、DeepSeek Harness、PenguinHarness、OmO、AtomCode、Cursor、Dela、Kilo、CiteBox、Hermes Agent 等项目均需要分别按产品、版本、运行表面和 provider 入口验收；它们的存在、星标、网关或配置能力不是 `NEXUS_HOST` 或 `SCOUT_CONTROLLER` 证据。
