# I0 · 运行时切片验收

KF-03 / KF-05 的本地验收切片覆盖合成时间判定、回环 HTTPS 交接、代际隔离、资源池满额与停机排空，另附性能基线的量测方法。下列命令适用于主仓库的 `KeyFabric/KeyNexus/` 目录和独立镜像的根目录。独立运行时夹具使用 Rust 1.85+ 和 .NET 10 SDK，宿主工作区测试使用 Rust 1.88+。

```text
cargo test --manifest-path Tests/runtime/Cargo.toml --locked
dotnet run --file Tests/runtime/VerifyHttpsHandoff.cs
```

## 控制登记、配对和绑定

```text
cargo test --manifest-path Tests/runtime/Cargo.toml --locked --test control_pairing
```

确定性夹具用合成身份和可控时间检查监听就绪、候选退场、单 slot 确认占位、精确截止、批准和撤权的 `rev`、原批准重取及已用材料。连接用例覆盖预绑定满额、首个完整请求不是 `BindTarget` 时回收占位，以及认证后按精确目标和 grant 转入已绑定池。已绑定操作分别核对当前方法权限。系统目录、实际握手和对端身份由 KF-06、KF-12 验收。

```text
cargo test --manifest-path Tests/runtime/Cargo.toml --locked --test pairing_boundaries
```

`pairing_boundaries` 是 B 侧的独立对照，依据 [27 §1 的决定点](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/27-runtime-lifecycle-contract.md#登记配对和绑定的决定点)、[04 §7](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/04-protocol.md#7-初始上限与握手验收) 和 [配对候选](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/Contracts/0/pairing.md#关联与操作顺序)。两套夹具分别验证确认过期回收、有效确认不被新导入替换，以及原材料仅在相同目标、身份和当前授权下重取。B 侧另检查已用记录达到 2048 上限、两个连接池、首帧须为 `BindTarget`、停控后拒绝新决定，以及旧连接在新 epoch 不可复用。B 侧还按 [04 §3 宿主本地动作](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/04-protocol.md#宿主本地动作) 的 `ApproveGrant` 和 `RemoveGrant` 核对以下行为：成功批准和实际撤权各推进一次本 slot 的 `rev`；撤权清退本 slot 的待确认；未匹配的撤权不改变 `rev` 和确认；取消须指明精确的确认身份；迟到的批准或取消、同一提议重新导入，都不影响新的确认。批准被拒时，夹具分预检和最终提交两步核对：组织禁止、`pair` 关闭、能力不允许、缺少必需的绑定确认、提议或叶证书已用，均清退当前确认，条件恢复后也不复活；仅因容量不足或材料暂不可用，则保留确认和原截止，重试重新核对全部条件；同 slot 的授权到期时，在同次采样中合并结算并推进一次 `rev`，旧确认随之失效，须重新导入；两类原因同时成立时按清退处理。组织禁止时，夹具分开观察临时外写门控与各项批准：仅门控从开变关才推进 `rev`，待确认的配对、未消费的取钥批准和已消费未交接的读取都失效，重新允许后不恢复。内部取钥代际只在允许转为禁止时推进，重复禁止不推进；没有下一个代际时，该 slot 拒绝新的外部取钥且不回绕，其他操作和另一个 slot 不受影响。契约没有规定最后一个代际的数值，夹具不据此断言宿主。组织策略在夹具中只是每个 slot 的一个开关，不代表真实的策略来源与下发。文字未指定错误码时，只断言行为，不冻结夹具内部错误码。

## RT-01 · 可控时间

```text
cargo test --manifest-path Tests/runtime/Cargo.toml --locked --test runtime_clock
cargo test --locked --all-features -p keynexus-host --test control_admission connection_lifecycle::
```

使用显式时间区间和确定的事件顺序覆盖截止前、恰到、超过、量化误差、运算溢出、grant 截止、最小有效租期和取样后失信。依赖控制的决定在时钟失信后拒绝；显式闩锁、取样失败和期限算术失败都立即封闭当前控制期监听并进入 `Draining`，由既有 `stop` 流程在锁外完成排空和清理，超时后仍可重试。独立的本地准入与急停仍可用。

第二条命令运行宿主连接生命周期回归。用已绑定请求占住登记，分别让失信通知先到、在首次取样失败后到或始终缺席，另测握手期限溢出。检查首笔接入立即拒绝、原控制期等待清理、独立本地槽仍可准入和急停，以及旧期清理后重开。另一例在采样暂停时通知失信，再返回与先前相同的正常读数，验证该读数不能发布新连接。

核心时钟守卫也可以独立使用。处理器安装与失信在同一原子字上排序，先到者留下标记，后到者同步通知一次。重复失信、回调内再次锁存、重复安装都不应重放通知。只允许一个安装者成功。宿主在返回控制期前已安装弱引用回调，回调只请求退场，实际排空另行等待。

```sh
cargo test --locked -p keynexus-core --lib clock::tests::
cargo test --locked --release -p keynexus-core --test zero_alloc_admission
```

第二组命令的时钟分配用例预先创建手动时钟与无分配回调，分别测量正常采样、取样失败与安装的两种次序、重复失信与拒绝。每个窗口核对普通分配、清零分配和重分配，窗口外核对通知次数。计数只覆盖本线程和测试处理器，不推断任意时钟适配器、产品回调或整个退场过程的内存行为。

上述用例由手动时钟或同步屏障提供失信信号。它们只能证明宿主收到信号后的行为。实机挂起恢复后，平台能否在首个决定前提供可信信号与误差界，仍需单独验证。

## RT-02 · HTTPS 准入与交接

客户端在回环地址上建立连接，按测试信任链和 TLS 主机名验证接收方，再在同一连接交接单次合成请求。人工屏障固定撤权与交接的先后顺序。接收方记录实际收到的请求。每个用例输出一行结果和接收端观测：TLS 结果、读取如何结束、请求数、字节数、是否带认证头、是否回应答，不输出请求内容。

| 场景 | 客户端判定 | 接收端观测 |
|---|---|---|
| 准入前撤权 | 拒绝当前尝试 | 0 条 HTTP 请求 |
| 准入后、TLS 写入前撤权 | 取消当前尝试并清理认证缓冲 | 0 条 HTTP 请求 |
| TLS 写入完成后、接收方读取前撤权 | 已完成交接 | 放行读取后收到 1 条字节完全匹配的合成认证请求，返回 HTTP 204 |
| 主机名不匹配 | TLS 握手失败 | 0 条 HTTP 请求 |
| 信任链校验失败 | TLS 握手失败 | 0 条 HTTP 请求 |
| 握手完成后客户端复位连接 | TLS 握手完成 | 记为读取失败，0 条 HTTP 请求 |

回环夹具按固定长度收取合成请求。交接完成的场景中，接收端先返回 204，客户端核对完整响应后再关闭写端。接收端继续读取一个字节以确认流已结束，任何额外数据都使测试失败。该顺序兼容收到关闭通知后无法继续写入响应的 TLS 实现。未交接请求时客户端直接关闭写端，两端沿用同一场景的 15 秒截止时间。

Windows x64 回环复跑 6 项全部通过。三种撤权顺序均阻断后续尝试取得旧值。交接前取消对应夹具明确控制的写入前屏障，部分写入和 I/O 超时后的交付结果仍可能未知。

### 接收端观测

下表是假上游实际记到的内容。断言检查请求数、请求字节和成功交接后的完整响应。“握手”指接收端一侧是否完成，“读取”指握手后读取请求如何结束，两者分开记录。TLS 版本和失败时的异常类型随平台的 TLS 实现变化，只作记录。

| 用例 | 准入与交接 | 接收端 · Windows x64（Schannel） | 接收端 · Linux x64（OpenSSL） |
|---|---|---|---|
| 准入前撤权 | 未准入，`Rejected` | TLS 1.3 完成；0 个请求，0 字节 | 同左 |
| 交接前撤权 | 已准入，`CancelledBeforeTransport` | TLS 1.3 完成；0 个请求，0 字节 | 同左 |
| 交接后撤权 | 已准入，`HandedToTransport` | TLS 1.3 完成；1 个请求，120 字节，带认证头，回 204 | 同左 |
| 主机名不匹配 | 客户端拒绝握手 | TLS 1.3 完成，读取失败（`IOException`）；0 字节 | 握手失败（`AuthenticationException`）；0 字节 |
| 根证书不受信任 | 客户端拒绝握手 | TLS 1.3 完成，读取失败（`IOException`）；0 字节 | TLS 1.3 完成，读到流结束；0 字节 |
| 握手后复位 | 客户端完成握手后复位连接 | TLS 1.3 完成，读取失败（`IOException`）；0 字节 | 同左 |

三种撤权顺序下，撤权后的新尝试都取不到旧值。交接后撤权时请求已交给 TLS，假上游仍会收到并处理，这与 [27 §3](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/27-runtime-lifecycle-contract.md#3-准入不是送达) 的「已交给传输」一致：撤权不能撤回已交接的副本，也不能把结果报成未发送。客户端拒绝握手时，接收端不会收到任何 HTTP 字节。TLS 1.3 的接收端可能先完成自己一侧的握手，之后才发现客户端已拒绝，所以同一种拒绝可以表现为握手失败、读取失败或流结束。表中是一次运行的观测，同一平台再次运行也可能不同。此前的记录把握手后的读取异常也写成握手失败，已按分开后的字段更正。夹具未记录异常的具体原因，接收方不应依赖某一种表现判断客户端拒绝的原因。

上表取自候选 `05a8b4672feedaf1a03fdfd112a020202992fa73` 在 2026-12-19（北京时间）的检查，两个平台各 6 项通过：

| 列 | 运行环境 | .NET SDK | 日志 |
|---|---|---|---|
| Windows x64 | `windows-latest`（镜像 `windows-2025-vs2026` 20261213.340.1） | 10.0.405 | [Windows 日志](https://github.com/lalanbv/KeyFabric/actions/runs/50448629546/job/155661436010) |
| Linux x64 | `ubuntu-latest`（镜像 `ubuntu-26.04` 20261214.36.1） | 10.0.405 | [Ubuntu 日志](https://github.com/lalanbv/KeyFabric/actions/runs/50448629546/job/155661435806) |

同日在本机 Windows 11 x64（SDK 10.0.404）复跑，6 项的观测与 Windows 一列相同。2026-12-09 的旧记录（SDK 10.0.404，Linux 取自 [PR #14 的运行](https://github.com/lalanbv/KeyFabric/actions/runs/48252605360)）只有前 5 个用例，且没有区分握手与读取，不能用来重建上表。

## KF-03 · 发送准入与重开

```text
cargo test --manifest-path Tests/runtime/Cargo.toml --locked --test send_admission --test runtime_reopen
```

`send_admission` 用合成拨号记录检查实际对端、认证绑定、凭证版本和控制代际是否属于同一尝试。它交错撤权、最终取时、连接变化和认证缓冲交接。`runtime_reopen` 检查只重开控制期时保留本地 slot、基线、选择和 `rev`，并验证旧外部状态失效。宿主重开创建新的运行代际，旧任务只能清理原登记。真实 RSS、平台挂起误差和生产传输性能留待后续实测。

`control_pairing` 是 A 侧配对工作项的宿主夹具，此处一并作为控制门控、旧 grant 退场和新控制代际显式授权的前置回归。`pairing_boundaries` 是 B 侧独立对照，需在同一源 SHA 上单独运行。

## RT-03 至 RT-05 · 代际、容量与排空

```text
cargo test --manifest-path Tests/runtime/Cargo.toml --locked --test runtime_identity --test runtime_capacity --test lifecycle
```

| 向量 | 夹具观察 |
|---|---|
| RT-03 | 同名、同版本重建且复用池下标时，旧任务无法提交。迟到回调只归还原登记，旧引用要等最后一个持有者归还才可回收。更换宿主运行期后，旧任务不能使用编号相同的新登记。 |
| RT-04 | 已发 ID 记录耗尽时拒绝新批准，仍能查询有效 grant 的原回执。退休投影池满时暂缓发布，本地急停可独立提交。读者和清理任务以任一顺序归还后，最后一次归还才释放额度。 |
| RT-05 | 子任务须先取得宿主和控制两边的登记才能接手清理。停止请求、短许可归零和清理结束分别观察。回调可以请求停止，等待会拒绝包含自身的排空。控制域排空后，宿主可继续跟踪已完成认证交接的业务。 |

这些 Rust 夹具使用缩小的合成池和确定性事件，以有限状态探索检查登记、许可和停止的交错。完整 I0 仍需实机挂起和唤醒、实际实现的容量及性能证据、剩余 wire 契约和独立评审。 [运行时向量](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/27-runtime-lifecycle-contract.md#5-首批可复现反例) · [M0 冻结产物](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/24-implementation-contract-audit.md#m0-冻结产物)

### 同一笔提交的两级许可

```sh
cargo test --locked -p keynexus-core --test joint_permit --test shutdown_gate
cargo test --locked --release -p keynexus-core --test zero_alloc_admission joint_permit_
```

宿主与控制期为同一次提交提供许可时，用 `keynexus_core::gate::JointPermit::acquire` 依次传入这两个作用域的登记。任一门拒绝时返回原错误，自动归还已取得的宿主许可。持有守卫时只做本次有界内存决定。提交结束、拒绝或异常展开时销毁守卫，之后才能结束登记。原有 `acquire_dual_permits` 仍可分别交还两份许可，调用方自行管理各自的归还时机。

联合守卫先退控制许可，再退宿主许可。每门用自己的计数决定是否封闭，最后才逐门通知等待者。两门没有合成一个原子状态。第一把通知锁即使发生竞争，也不会再延长本次另一份许可的持有期。通知本身仍可能等待，另一侧已休眠的等待者也可能较晚醒来。封闭后仍需等登记清理才能排空。

第一条命令在测试编译单元里直接使用门控源码，取通知锁前记录两侧状态，并以原有独立许可和多等待者用例复核兼容性。第二条命令对实际库分别计量首次取得与归还、停机通知和再次尝试，含控制拒绝后的宿主回滚。只计当前线程窗口内的普通分配、清零分配和重分配，建门、登记和最终清理在窗外。

取锁两次不能说明两个门都收到了通知。`joint_permit` 在标准库广播返回后按条件变量的身份分别计数，只观察当前线程归还联合许可的过程。两门都在停止且本次各归还最后一份许可时，宿主和控制期应各广播一次，先后不限。仅一侧停止时只有该侧广播，两侧都在服务时均不广播。异常展开时若宿主还有另一份许可，只有控制期广播。此处核对广播调用，等待线程何时恢复由调度决定。

同一测试还按实际互斥量的身份记录成功取锁，再与紧随其后的广播逐次配对。即使两边的取锁和广播总数都正确，互换等待锁、使用无关锁或先广播后取锁也应失败。控制期或双方还有其他旧许可时，只有归还本门最后一份旧许可才触发该门的停机通知。原登记仍阻止排空。观察只在当前测试线程生效，嵌套观察会在写入前被拒绝，异常退出也会清理记录。等待线程仅在首次进入条件变量时报告就绪，若先返回或展开则撤销尚未使用的报告通道。

上述第一条命令还让宿主和控制期各有一个等待封闭的线程和一个等待排空的线程。四个线程在持有各自的等待锁、首次进入标准库条件变量时报告就绪。分别在宿主或控制期保留另一笔许可，正常归还联合守卫或在异常展开中归还。先等没有额外许可的一侧封闭，清理它的登记并确认排空，再释放另一侧的许可。后者此时只能封闭，最后一份登记结束后才可排空。超时只用于检出未完成的测试，不能据此推算时延。

仅在主仓库根目录执行下列模型检查，复核控制期已停时的回滚以及联合许可成功后的通知。

```sh
cargo test --manifest-path KeyFabric/Tests/model/loom/Cargo.toml --locked --test runtime_gate joint_rollback_wakes_the_stopping_host_before_cleanup -- --exact
cargo test --manifest-path KeyFabric/Tests/model/loom/Cargo.toml --locked --test runtime_gate joint_retirement_wakes_both_waiters_before_cleanup -- --exact
cargo test --manifest-path KeyFabric/Tests/model/loom/Cargo.toml --locked --test runtime_gate concurrent_joint_retirements_wake_each_last_gate -- --exact
```

宿主可能先拒绝，也可能已取得许可而在控制期被拒绝。宿主等待封闭的线程必须在任何一方清理登记之前返回，以免最后一次登记广播掩盖回滚漏报。第二条命令在同一笔联合提交中分别等待两门封闭，双方都已返回才清理登记。第三条命令让两笔联合许可并发归还，分别运行等待宿主和等待控制期的场景。每门必须按自己的计数决定通知，即使另一门的最后一份许可由另一笔提交归还。

模型直接编译门控源码，在两次抢占界限内探索交错。它不涉及准入时的槽锁和复核队列。

### 租约准入期间停止与重试

```sh
cargo test --locked --release -p keynexus-core --test zero_alloc_admission leased_admission_shutdown_and_clock_failure_do_not_allocate -- --exact
```

使用实际槽、合成凭证和可控时钟，在宿主与控制期各持有一份短许可时，只停止宿主、只停止控制期或同时停止两者。每种情况下，普通租约和需要共享使用授权的租约分别返回有效采样或时钟失信，共 12 组。有效采样使用空输出，可发现漏写。失信场景在计数前用成功准入填满输出，可发现拒绝后残留旧值。

每组分别计量本次准入与停止后的重试，共 24 个当前线程分配窗口。有效采样允许已有许可完成交付，失信须拒绝并清空输出。重试须在再次取时前拒绝并清空输出。每次返回均检查短许可已归零、只有停止侧封闭且原登记仍在。最后请求两侧停止，归还登记后才可排空。建槽、配对、写入、预填与最后清理在窗口外。此处不测通知锁的等待时间或竞争时延。

### 回调复入与线程隔离

```sh
cargo test --locked -p keynexus-core --test shutdown_gate callback_
cargo test --locked --release -p keynexus-core --test zero_alloc_admission callback_
```

每个线程在固定空间中记录前四个同时活动的不同门控。同步复入已记录的门控时，外层标记一直有效，内层退出不清除它。四个是固定空间容量，调用深度不受此数限制。第五个不同门控进入后启用可增长的后备向量，直到后备层全部退出前仍逐层登记，避免在每次进入时扫描整个向量。只复用自等检查标记，不合并回调执行、运行时登记或短许可。只有未退出的标记参与判定。

第一条命令覆盖同门复入、跨门深层嵌套、其他线程、异常展开后继续调用和最终停止。在内联刚满和后备层已启用时分别捕获内层异常，核对外层仍拒绝等待自身，已退出的内层可以再次进入。

第二条命令保留四层回调的首次与重复检查，并按[工作单 #325](https://github.com/lalanbv/KeyFabric/issues/325)用四个新线程分别验证一至四个门控交错进入 64 层。首次和重复进入分开计数，包含查询、拒绝等待自身和标记归还，另用故意分配核对计数器。记录本线程通过 Rust 全局分配器发起的普通分配、清零分配和重分配。门控构造、线程启动、系统线程局部存储、任意用户回调、异常及超过四个不同门控后的扩容不在零分配结论内。

## 性能基线方法

```text
cargo test --manifest-path Tests/runtime/Cargo.toml --locked --release --lib --test perf_method
cargo run --manifest-path Tests/runtime/Cargo.toml --locked --release --example perf_alloc
cargo run --manifest-path Tests/runtime/Cargo.toml --locked --release --example perf_latency
```

两个示例在命令末尾加 `-- --quick` 可做冒烟运行。轮数、样本数、预热次数和线程数可用 `--rounds`、`--samples`、`--ops`、`--warmup`、`--threads`、`--per-thread` 调整。每个参数只能给一次，重复（包括 `--quick`）、缺值、非正整数和未知参数都在量测开始前以非零状态退出。线程限定 1–64，时延单轮各线程合计最多 100 万个样本。所有线程完成预热后才计量；启动或准备失败时不进入量测，轮次失败不输出成功结论。输出为 Markdown 表格，不输出 Key 或缓冲内容。

上述 I0 命令量测的是标定用的 `StandInSlot`。它取 slot 锁、读真实单调时钟、检查撤权、空值和到期，把 Key 拷入调用方缓冲，更新一次观测计数。它不是 KeyNexus，数字只反映支架和本机的开销，不能当作 `admit_auth_into` 的结果。

量测实际 KeyNexus 时，从同一目录运行下面两个全功能 Release（优化构建）示例。命令末尾加 `-- --quick` 仅用于快速复跑，不能代替全量结果。[生产性能复跑说明](i7-release-and-perf-checks.md#复跑命令)另列实测环境与覆盖范围。

```text
cargo run --locked --release -p keynexus-host --all-features --example perf_nexus_alloc
cargo run --locked --release -p keynexus-host --all-features --example perf_nexus_latency
```

| 环节 | 做法 |
|---|---|
| 场景 | 成功覆盖 256 字节和最长的 4096 字节 Key，拒绝覆盖空值、已到期和已撤权；另测 8 线程竞争同一 slot。每次操作都核对结果，场景出错时直接失败，避免把错误路径当成更快的结果。 |
| 分配计数 | `perf_alloc` 安装计数分配器，按线程分别统计 `alloc`、`alloc_zeroed` 和 `realloc`，`dealloc` 只报告。预热后每次操作单独计数，任一次不为零即不通过。报告含分配的操作数、单次最多分配次数和首个分配的零基索引（并发按线程结果合并顺序，不是墙钟顺序），不取平均。运行前先确认计数器已生效，再用每次分配一次的对照确认能检出。量测对象若把工作交给其他线程，那些线程的分配须另行计入。 |
| 时延 | `perf_latency` 不安装计数分配器，与分配计数分开运行。每轮重建 slot 并先预热；样本缓冲事先分配，记录过程中不扩容。单线程和同 slot 竞争各跑多轮。锁等待另设轮次，因为额外取时会拉长持锁时间，影响整次时延。 |
| 统计 | 用最近秩法取百分位，rank = ⌈p × n⌉，不插值，因此报告值都是实际样本。每轮报告样本数、p50、p95、p99 和最大值；对照候选阈值时取各轮 p99 的最大值，不取平均。 |
| 环境 | 报告自动记录系统、CPU、逻辑处理器数、运行时 `rustc -V` 和是否 release 构建。电源计划、频率策略、后台负载、是否固定核心和虚拟化须手工补记。调试构建的结果不能作为基线。 |
| 计时对照 | 报告给出空操作计时分布和最小非零读数。与空操作处于同一数量级的结果不可据此精确比较。最小读数是当次报告的观测下限，不能证明计时粒度或可信误差界；生产实现另行实测。 |

`perf_method` 检查支架本身：三种分配逐一计数、一万次中仅一次的分配也会被报出、预热不计入、空量测不算通过、其他线程的分配不计入当前窗口，以及最近秩边界、记录时不分配、缓冲不足时拒绝运行。它也检查标定对象在各场景和竞争下逐次零分配。

CI 在 Windows 和 Linux 上配置 release 支架测试及两个 `--quick` 冒烟；不以托管 runner 的时延作发布门槛。另可手动运行[双连接池满载时的轮转基线](i7-release-and-perf-checks.md#双连接池满载时的轮转基线)，记录进程内公平轮转、排队时延和吞吐。以上均不能替代 RSS 峰值与回落、实际控制面吞吐与往返（`GetSlot` p99 ≤5 ms）、撤权到提交的时延、满池和慢连接对比、1 小时长跑或 Linux 实机数据。 [性能预算](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/07-validation.md#性能预算待实测) · [零分配与延迟门禁](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/27-runtime-lifecycle-contract.md#4-资源与性能的实施预算)
