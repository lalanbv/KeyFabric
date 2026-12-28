# 12 · Rust SDK、动态库与插件契约

**状态：实现蓝图，尚未发布 API。** 本文把 KeyNexus 和 KeyScout 从协议草案落到可编译、可装载、可测试的 Rust 产品形态。它不把所有调用方强制到同一个异步运行时，也不把 JavaScript、Python 或网关的内存行为包装成 Rust 的性能承诺。

## 1. 发布形态

KeyFabric 是唯一开发源，但两个子目录必须能够脱离主库独立构建和发布。两个 SDK 的 Rust workspace 各自独立，规划目录如下：

```text
KeyFabric/KeyNexus/
  Cargo.toml
  crates/
    keynexus-types/       无 I/O 的 ID、标签、错误和公开快照
    keynexus-core/        Slot 状态机、访问策略、SecretBuffer、rev/seq/lease
    keynexus-host/        本地管理、配置目录、变更通知、可选控制/路由兼容
    keynexus-transport/   可选本机 IPC、TLS 1.3、keyfabric/0 帧
    keynexus-ai/          可选 AI 请求、协议测试与模型目录适配器
    keynexus-ffi/         稳定 C ABI、opaque handle、平台导出
    keynexus-plugin-api/  受信宿主插件的版本化接口

KeyFabric/KeyScout/
  Cargo.toml
  crates/
    keyscout-types/       InstanceCandidate、TargetDescriptor、TargetHandle、结果和错误
    keyscout-core/        候选校验、pairing、TargetSession 状态机
    keyscout-transport/   本机枚举、IPC/TLS、重连、超时和有界队列
    keyscout-ffi/         稳定 C ABI 和跨语言内存边界
    keyscout-plugin-api/  控制器插件能力、取消和版本合同
    keyscout-cli/         参考 CLI，不承担密钥保险库职责
```

`types` 和 `core` 不依赖 Tokio、HTTP、平台 API 或 UI。`keynexus-host` 默认可本地运行，对外管理显式启用其 `control` 构建特性及对应运行入口，由 `keynexus-transport` 提供 OS ACL、监听和控制 TLS。`keynexus-ai` 依赖宿主准入 API，核心和宿主 crate 不反向依赖它；是否用它发送模型请求由宿主决定。[原生 AI 接入](../KeyNexus/Docs/13-native-ai-onboarding.md) 对端 SDK 不是编译时依赖；各软件可独立装载任一 SDK，也可按角色分别装载两者，不共用权限。路径依赖限于各自的 SDK 子树。需要的 KeyFabric 公共制品按版本锁定。先实现 Rust 核心与参考宿主/控制器闭环，再冻结 C ABI 与插件合同。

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

宿主句柄、准入缓冲与路由 API 见 [KeyNexus 应用 API](../KeyNexus/Docs/rust-sdk.md)。

## 3. KeyScout 应用 API

发现、配对与独立会话见 [KeyScout 应用 API](../KeyScout/Docs/rust-sdk.md)。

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

64 位环境的[公共契约测试](../Tests/contract/tests/scout_header.rs)需要可通过 `gcc` 调用的 C11 编译器。[编译单元](../Tools/check_scout_contract.c)直接包含[控制器头文件](../KeyScout/crates/keyscout-ffi/include/keyscout.h)，核对共享状态码 0 到 6、字节视图和查看缓冲的类型与布局、批准借用、清空以及释放和停止的函数签名。控制器新增状态值仍待单独确认。此检查不链接库，动态调用和宿主互通另见 [Go 控制器对照](../Tests/go-scout/README.md)。可在主库根目录单独复验。

```sh
gcc -std=c11 -Wall -Wextra -Werror -pedantic -fsyntax-only KeyFabric/Tools/check_scout_contract.c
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

控制器能力声明及装载约束见 [KeyScout 控制器插件](../KeyScout/Docs/rust-sdk.md#控制器插件)。

### 5.2 宿主插件

凭证准入与适配器能力范围见 [KeyNexus 宿主插件](../KeyNexus/Docs/rust-sdk.md#宿主插件)。

## 6. 运行与卸载

本节同时定义生命周期与线性化边界；“停止”不是释放句柄后继续接受请求。

### KeyNexus 宿主与可选控制运行期

启动、控制停机和宿主排空见 [KeyNexus 运行契约](../KeyNexus/Docs/rust-sdk.md#keynexus-宿主与可选控制运行期)。

### KeyScout

客户端交付和退出顺序见 [KeyScout 运行契约](../KeyScout/Docs/rust-sdk.md#keyscout-会话与运行期)。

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
| 路由兼容的发布与准入 | 同一发送进程的 profile 配置锁序列化意图、封闭和投影交换；纯偏好只在真实交换时推进活动 `routeRev`。独立进程须在自己的发送权威域核对并安装，SDK 本地锁不跨进程。发送前复核已应用投影、获准叶子及实际绑定，再按同一锁顺序单 slot 准入；不在锁内调度。[路由合同](../KeyNexus/Docs/11-routing.md#3-应用准入与并发) |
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
