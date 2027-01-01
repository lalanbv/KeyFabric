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

跨语言接口以 C ABI 为兼容边界。下列声明用于核对候选签名。已实现的入口以[宿主头文件](../KeyNexus/crates/keynexus-ffi/include/keynexus.h)和[控制器头文件](../KeyScout/crates/keyscout-ffi/include/keyscout.h)为准，连接证据与出网策略的字段见宿主头文件。实际调用前须核对所载库的 ABI 版本。

```c
#include <stddef.h>
#include <stdint.h>

typedef struct kf_nexus kf_nexus_t;
typedef struct kf_attempt kf_attempt_t;
typedef struct kf_local_admin kf_local_admin_t;
typedef struct kf_scout kf_scout_t;
typedef struct kf_target_session kf_target_session_t;
typedef struct kf_key_read_approval kf_key_read_approval_t;
typedef struct kf_connection_evidence kf_connection_evidence_t;
typedef struct kf_egress_policy kf_egress_policy_t;
typedef uint32_t kf_status_t;

typedef struct {
    uint8_t len;
    uint8_t bytes[64];
} kf_text64_t;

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
    KF_BUFFER_TOO_SMALL = 7,
    KF_LIMIT_EXCEEDED = 8,
    KF_STOPPED = 9,
    KF_CANCELLED = 10,
    KF_EXPIRED = 11,
    KF_NOT_VERIFIED = 12,
    KF_NOT_FOUND = 13,
    KF_TIMED_OUT = 14,
    KF_WRITE_BLOCKED = 15,
    KF_CLOCK_UNAVAILABLE = 16
};

kf_status_t kf_attempt_prepare(
    kf_nexus_t *nexus,
    const kf_text64_t *profile_id,
    kf_attempt_t **out_attempt);
kf_status_t kf_attempt_admit_auth(
    kf_attempt_t *attempt,
    const kf_connection_evidence_t *evidence,
    const kf_egress_policy_t *policy,
    kf_auth_buffer_t *buffer,
    kf_admission_t *out_admission);
kf_status_t kf_attempt_cancel(kf_attempt_t *attempt);
kf_status_t kf_attempt_finish(kf_attempt_t **owner);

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
```

### 共用声明与状态码

两个 SDK 独立发布。两个头文件各自保留文件保护宏，并将相同的状态类型、0–16 枚举、字节视图、查看缓冲及共用文本类型放在逐字相同的公共声明块中，用同一个带版本的宏保护。两个方向的包含顺序、单头重复包含及声明一致性均须在主库核对。不得依赖另一 SDK 的头文件。逐字比对、两种包含顺序与重复包含见[头文件并用测试](../Tests/contract/tests/ffi_headers.rs)。宿主目前没有专有状态码。

同义状态复用同一编号。17–31 留给后续共用状态，宿主专有状态从 32 起登记。新增值要先核对两侧，调用方对未知值不得按成功处理。状态只描述调用结果，写入是否受理仍须核对写入报告及恢复状态。

| 值 | 含义 |
|---|---|
| 7 / 8 | 输出容量不足 / 超过限制 |
| 9 / 10 | 运行期正在停止、已停止或会话已关闭 / 操作已取消 |
| 11 / 12 | 已过期 / 对端或应答未通过核验 |
| 13 / 14 | 未找到 / 操作超时 |
| 15 / 16 | 会话状态阻止写入 / 时钟不可用 |

控制器列举设置和设置下的模型时，输出数组容量必须大于零。每页最多取容量与 `KF_MAX_PAGE_ITEMS`（16）中的较小值，无独立的条数参数。首请求传空指针或空游标，末页返回空游标。仅这两个接口允许输入游标和下一页游标指向同一对象。出错时有效的下一页游标会被清空，同页重试应事先保留副本。若返回 `KF_EXPIRED`，从首页重新列举。

64 位环境的[公共契约测试](../Tests/contract/tests/scout_header.rs)需要可通过 `gcc` 调用的 C11 编译器。[编译单元](../Tools/check_scout_contract.c)直接包含控制器头文件，核对 0–16、分页上限与签名、共用布局、批准借用、清空、释放和停止签名。它只编译声明。动态调用和宿主互通另见 [Go 控制器对照](../Tests/go-scout/README.md)。从主库根目录复验。

```sh
gcc -std=c11 -Wall -Wextra -Werror -pedantic -fsyntax-only KeyFabric/Tools/check_scout_contract.c
```

### 调用方与库的责任

1. 使用 opaque handle 和 `repr(C)` POD。示例中的字节视图、缓冲和准入结果是固定布局，变更布局需换 ABI。可附加字段的参数表从 `size` / `version` 开始。不得跨边界传 Rust 容器、slice 或 allocator 所有权；状态值用固定宽度整数。
2. 输入是借用视图，调用返回前有效；输出由调用方分配并提供容量。任何返回字符串都使用调用方 buffer 和长度，不返回需要 Rust 释放的裸字符串。
3. `kf_bytes_view_t` 是写入的借用输入；普通输出只返回无密钥元数据。明文查看只能走 `kf_*_get_key_into` 的专用 `kf_reveal_buffer_t`，失败清空，不返回可持有历史值的对象。
4. `kf_auth_buffer_t` 只用于受信请求边界；`kf_reveal_buffer_t` 只用于受信查看。两者不通过通用字符串跨 ABI，调用方在使用后、取消和错误时清除。ABI 不保证清理第三方 HTTP、TLS、OS 或托管运行时的副本。
5. 库检查可验证的空指针、容量和版本；调用方保证内存、对齐、别名和句柄存活。短但有效的输出缓冲在处理前清空并返回容量不足，密钥读取不发请求；无效指针不尝试写。FFI 不能把裸指针检查当成沙箱。只捕获 Rust 可展开 panic，受影响运行期拒绝继续服务并进入清理；`panic=abort` 直接终止进程。C++ 等不得将异常展开到 Rust。
6. `stop` 封闭新操作并排空任务，超时 `BUSY`，不释放所有权；`destroy` 只在 `Stopped`、无在途调用、回调或存活子句柄时成功，并将所有者指针置空。子句柄在独占且无在途调用时释放，空所有者不操作。禁止复制原始句柄、并发释放或释放后使用。先注销回调并等既有回调退出；不得从回调等待自己或卸载库。Scout 使用同型的关闭/销毁合同。线程约束由头文件发布。

### 受管发送的登记与清理

`kf_admission_t` 只记录结果。首版受管派发使用单次尝试句柄，不导出 `kf_slot_admit_auth`，不得把可重用的裸目的地和槽句柄拼成一次受管发送。

1. `kf_attempt_prepare` 根据配置准备一次 `PreparedAttempt`。拨号前先取得宿主登记、尝试名额和适用的控制期登记。失败时输出空句柄。传输层须从同一次尝试取得绑定的非秘密目的地，读取方式随宿主头一并核对。
2. 受信传输层提交实际连接证据与获准的出网策略，按 `verify_with_egress_policy` 核对后再做宿主最终准入。不得降级到无策略入口。证据不符、换钥、失权、急停或取消先行时，不得凭旧尝试取得新凭据。失败时清空有效的认证缓冲。重试和重连都须准备新尝试。
3. 准入返回与业务结束分开。取消只能阻止尚未发生的交付，无法追回已交接的内容，也不释放句柄。成功、拒绝、取消、异常和流退出均须结束在途调用、清理缓冲与传输资源，再由所有者调用 `kf_attempt_finish`。未完成时仍占用登记，停止不能提前报告排空。
4. `finish` 在独占且无在途调用时归还登记并将所有者置空。空所有者不重复释放。在途时返回 `KF_BUSY` 并保持所有权，仍可完成清理。无法保证上述顺序的接线不声明支持可排空的受管发送。

两个动态库若均导出 `kf_reveal_buffer_clear`，调用方须从相应库的句柄解析，禁止依赖全局符号查找顺序。首版不支持在同一程序同时静态链接两个 SDK。动态库并用仍须以双库装载、调用和独立排空测试验收。

**宿主对外管理的接入条件（[#345 第三部分](https://github.com/lalanbv/KeyFabric/issues/345#issuecomment-8193116322)）。** 调用方驱动监听、分步确认和按特性导出符合宿主边界。候选实现见[对外管理头文件](../KeyNexus/crates/keynexus-ffi/include/keynexus_control.h)与[复跑说明](../KeyNexus/Docs/i6-host-c-abi-checks.md#对外管理)，三种构建与两个动态库的配合见[对照程序](../Tests/ffi-control/README.md)。控制时钟由宿主提供，尚无平台时钟通过验收。以下是实现与复验要求。

- 默认 `keynexus-ffi` 仅提供本地接口，保留 Rust 1.85。只有它自身开启 `control`（Rust 1.88 起）才可导出管理函数。下层包启用同名特性不能改变默认库的导出。分别核对两种构建的头文件、动态符号和调用结果。
- 由调用方线程驱动有界监听，库不另起后台线程。先绑定本次实例与代际，监听就绪后才发布登记。启动中途失败须撤回本次发布、关闭端点并停止已创建的控制期。重开不得复用旧句柄或旧代际的确认。见[宿主身份与握手](../KeyNexus/Docs/i2-control-checks.md#kf-12-宿主身份与握手信任根)。
- 导入只生成待确认记录。可信本地页面核对目标、对端和权限后单独批准，提交时由宿主复核原确认绑定、代际、权限与截止。取消、过期、错配或撤权后不得沿用旧授权。握手成功不能替代逐请求检查。
- 关闭先封闭新受理，撤下登记、停监听并唤醒阻塞中的调用，取消待确认和传输。登记保留到相应调用、回调与资源清理结束。仅停控制不影响独立本地业务。排空超时返回 `KF_BUSY`，保留所有权供重等，禁止回调等待自身。宿主停止还须等待未结束的尝试，销毁仍要求无在途调用和存活子句柄。复验阻塞时停止、超时后重等和重开隔离。见[宿主运行契约](../KeyNexus/Docs/rust-sdk.md#keynexus-宿主与可选控制运行期)。

动态库命名、导出符号、调用约定、平台架构、最低 OS 和 CRT 依赖写入 manifest。C ABI 只在同一主版本兼容；Rust crate 的 SemVer 不能自动代表 ABI 兼容。

### 控制时钟与调用方生命周期

当前候选保留 `kf_control_options_t` 的 `clock_sample` 和 `clock_context`。宿主已有可信取时实现时可以提供给库，库不猜测平台时钟，也不自动改用墙钟或上次读数。这一接口用于验证接线，尚无平台通过[含休眠时钟验收](27-runtime-lifecycle-contract.md)。无法证明平台、休眠或虚拟机暂停期间的误差界时，不开启对外管理。

1. 同一控制期固定时基和单位。每次成功取时写回包含真实经过毫秒数的闭区间，满足 `earliest <= latest`。两个端点均为 `uint64_t`。新增期限按下界加时长并检查溢出，只有上界严格早于截止才可放行。无法给出可信区间或发现时基失信时返回非 `KF_OK`。失败或倒置区间使本次开启失败或当前控制期永久失信，不能用下一次成功取样复活它。独立本地准入和急停仍不依赖该时钟。
2. 库可能在持锁的最终决定点、在不同线程同时取样。取时必须立即返回，不等锁、不分配、不做 I/O、不重入库、不调用业务代码或跨边界展开。宿主取时接线仍须单独满足[短许可约束](27-runtime-lifecycle-contract.md)，不据此开放许可内的通用回调。回调内请求停止被拒绝时，须由回调外的所有者发起停止。
3. 调用前备好函数和上下文。开启失败返回后本次提供的时钟不再被调用。成功后，即使已经失信或停止，也要保留两者直到 `kf_control_release` 成功。停止超时保留所有权，继续清理和重等。所有者阻止新调用并等服务线程退出，再独占释放句柄。释放返回 `KF_BUSY` 时不得回收上下文或卸载库。重开使用新代际。

[调用方类型检查](../Tools/check_control_contract.c)从同一份预期分别用 C11 和 C++17 核对控制时钟、33 个宿主管理入口与两个新槽配对入口。要求 64 位及支持两种语言的 gcc 兼容编译器。相同类型参数的含义、实际导出和运行时序另由[双库对照](../Tests/ffi-control/README.md)与[宿主测试](../KeyNexus/Docs/i6-host-c-abi-checks.md)核对。从主库根目录执行下列命令。

```sh
cargo test --locked --manifest-path KeyFabric/Tests/contract/Cargo.toml --test control_header
```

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
