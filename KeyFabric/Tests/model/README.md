# KF-07 · G1 顺序模型

本目录提供 [G1](../../Docs/07-validation.md#正确性故障与兼容) 的有限状态模型，供 I0 冻结复核和 KF-08 宿主状态核实现时对照。

## 复跑

使用 Java 11 或更新版本及 [TLA+ 工具 v1.7.4（TLC 2.19）](https://github.com/tlaplus/tlaplus/releases/tag/v1.7.4)。将 `tla2tools.jar` 保存到仓库外。原始 JAR 的 SHA-256 为 `936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`。

从本目录运行，将 JAR 和状态目录替换为本地绝对路径。

```text
java -XX:+UseParallelGC -cp <JAR> tlc2.TLC -workers 2 -metadir <状态目录> -config KeyFabricI0.cfg KeyFabricI0.tla
```

## 状态空间与边界

模型分别遍历写入、发送和受控取钥三个场景。每步只推进当前场景中的一个事件，时钟推进与业务决定可以交错。宿主时钟和客户端查看时钟分别推进，截止归一为从 `0` 到 `1`，不推定真实时长。终态允许无下一步，配置关闭死锁检查，当前只验证安全性及指定本地动作的可执行性。

- 写入使用两个 slot、三个 grant，其中两个指向同一个 slot。每个 grant 最多一项写意图，序号 `1` 代表已到序号上界，允许两次恢复查询及一次等价重发。原写和重发可任一先到，回执可在 grant 仍有效时失效。原序号仍保留已受理标记，刷新确认后该序号仍耗尽。slot 版本上限缩小为 `2`，碰到上限关闭该槽作用域。替换路径覆盖占有条件和触顶关闭，成功替换及连续多写由后续模型或夹具验证。
- 发送使用一个外部值和一个独立的本地值，一次保留一个准备项。最终决定、短许可归还、认证交接和清理可与选择变更、模型停用、换值、撤权、到期和停止交错。控制期排空后，当前仍匹配的本地项可准备、取许可并准入。全宿主与控制双门控、重开和跨任务竞争由对应运行时夹具及后续并发验证覆盖。
- 受控取钥使用一份批准。宿主在消费批准及交传输前复核，客户端交付前检查本地查看开关和截止。允许对同一批准再次准备，验证重复消费会被拒绝。认证连接、目标关联、响应解码和缓冲清理由对应夹具及真实双进程验收覆盖。

## 首次结果

2026-12-09（北京时间），Windows x64 build 19045、Temurin `21.0.13.1+2`、TLC `2.19`，两个工作线程。完整搜索生成 **1,529,882** 个状态，发现 **345,864** 个不同状态，最大深度 **29**，队列归零，无反例。模型与配置由本次提交一并固定。

另在临时副本中单独更改以下规则，每次均用同一命令得到预期反例。

| 临时更改 | 报告的性质 |
|---|---|
| 去掉 `CommitSend` 中的 `CurrentSelection` | `StepSafety`，陈旧选中版本获得准入。 |
| 去掉 `SealControl` 中的 `~ControlPermitHeld` | `StopSafety`，旧短许可尚未归还即封闭。 |
| 去掉 `ConsumeReadApproval` 中的 `read.approvalUses = 0` | `SingleRead`，同一批准被重复消费。 |
| 将 `HandleWrite` 的 `op.commits = 0` 改成 `op.receipt = "none"` | `SingleCommit`，原回执过期后，同一序号又被受理。 |
| 将 `PrepareSend` 的 `send.selected = 2 \/ ControllerAccepting` 改成 `ControllerAccepting` | `LocalReadyAfterStop`，控制期完全排空后仍选中的本地来源无法准备。 |

对应的恢复与取钥 Rust 夹具 20 项、宿主运行时夹具 35 项均已复跑通过。

## 对应实现

| 场景 | 核对的宿主或客户端决定点 |
|---|---|
| 受理与恢复 | 当前目标、grant、CAS 和写序号的锁内决定。原结果随业务提交登记，丢失回执后查询和同意图重发共享该记录。 [恢复候选](../../Docs/Contracts/0/write-recovery.md) |
| 准入和交付 | 以最终样本复核授权、凭证、选择和模型。将可清理的旧登记、已经作出的决定和交付区分。 [最终取时](../../Docs/27-runtime-lifecycle-contract.md#2-到期时间与平台合同) · [准入与交接](../../Docs/27-runtime-lifecycle-contract.md#3-准入不是送达) |
| 停止与回收 | 屏障分别卡在登记、短许可、决定、许可归还和任务清理。控制期停止时另测无关本地操作。 [RT-01 至 RT-05](../../Docs/27-runtime-lifecycle-contract.md#5-首批可复现反例) · [宿主夹具](../../KeyNexus/Docs/i0-runtime-checks.md) |

生产 Rust 实现仍须通过 Loom、属性测试和受控屏障对照模型。实际平台时钟、连接握手、秘密缓冲和性能由各自的实测验收覆盖。

## KF-08 验收夹具

冻结候选增加两组可独立复跑的 Rust 夹具，对应 KF-08 的 F01、F03 和 G1、G16、G17。 [工作项与验收追踪](../../Docs/28-requirements-delivery-breakdown.md#4-冻结与可分派切片)

从仓库根目录本机复跑，需 Rust 1.85 或更新版本。运行以下完整矩阵前，为默认和 `1.85.0` 工具链安装 `rustfmt` 与 `clippy`。远端 `msrv (Rust 1.88)` 作业中的独立工具步骤以 Rust 1.85 运行锁定测试，不运行 1.85 格式或 Clippy 检查。Loom 夹具使用锁定的 `loom 0.7.2`。

```powershell
$local = 'KeyFabric/Tests/model/local-slot/Cargo.toml'
$loom = 'KeyFabric/Tests/model/loom/Cargo.toml'
foreach ($manifest in $local, $loom) {
    cargo fmt --manifest-path $manifest --check
    cargo clippy --manifest-path $manifest --locked --all-targets -- -D warnings
    cargo test --manifest-path $manifest --locked
    cargo +1.85.0 fmt --manifest-path $manifest --check
    cargo +1.85.0 clippy --manifest-path $manifest --locked --all-targets -- -D warnings
    cargo +1.85.0 test --manifest-path $manifest --locked
}
```

| 夹具 | 验收判据 |
|---|---|
| 本地状态（9 项） | 空槽清除和急停也推进 `rev`，使之前准备的设值失败。设值先提交时，清除或急停撤下值并使旧准入失效。旧 `ClearLocal` 版本拒绝，另一槽仍可独立准入。版本耗尽后关闭槽，固定缓冲拒绝超长输入。相同字节重设推进 `credentialRev`，旧版本查看及短输出失败时清空输出，只有完整认证复制更新准入观测。 [宿主本地动作](../../Docs/04-protocol.md#宿主本地动作) · [G17 场景](../../Docs/07-validation.md#新增失效与过载向量) |
| Loom 关停（5 项） | 停止请求与新登记、短许可取得排序。已有许可可完成决定，许可归还前不能封闭。双等待者用例要求两个等待者都在最后一份许可归还后观察到封闭，并在最后一个任务清理后观察到排空。条件检查和广播通知共用等待锁。双运行期用例覆盖控制停止与第二份许可竞争、拒绝后归还宿主许可、无部分提交，以及控制期关闭时独立本地决定仍可用。 [运行时所有权](../../Docs/27-runtime-lifecycle-contract.md#1-提交域与工作所有权) · [关停可观察点](../../Docs/24-implementation-contract-audit.md#关停可观察点) |

2026-12-09（北京时间），Windows x64 build 19045，Rust 1.100.1 和 1.85.0 各通过 9 项本地状态和 5 项 Loom 检查，以及格式和 Clippy 检查。临时副本中，跳过空槽清除的版本推进或允许旧许可未归还就封闭，均触发预期断言。双运行期负向副本中，遗漏宿主许可归还或在控制许可拒绝时仍提交，也分别触发预期断言。双等待者用例的两份变体分别只唤醒一个等待者或在等待锁外通知，Loom 均报告关停死锁。Windows 上可用 `-- --nocapture` 读取死锁诊断。

本地状态夹具使用合成值和确定的 slot 锁内事件，假定外围政策、登记、选择和连接已核对。独立 Loom 模型 `stop_gate.rs` 覆盖单运行期登记/许可、两个并行停止等待者，以及宿主与控制两个独立门控的短许可排序；不建模生产锁、时钟、回调、I/O，也未穷举生产清理线程。双等待者用例将抢占边界限制为两次以保持本地复跑可控，保留了通知丢失的关键交错。实际 KeyNexus 开发时需把同一判据应用于宿主入口，另测生产线程、多等待者、清理与固定容量，以及已初始化 release 路径的成功和失败分配。 [Rust 线性化点](../../Docs/12-rust-sdk.md#线性化点) · [逐池预算](../../Docs/Contracts/0/runtime-budgets.md) · [性能预算](../../Docs/07-validation.md#性能预算待实测)

## G1 · 同源宿主门控

[同源测试](loom/tests/runtime_gate.rs)直接编译 [KeyNexus 门控](../../KeyNexus/crates/keynexus-core/src/gate.rs)，使用同次检出的 `keynexus-types`。项目级对照须在主库运行。独立 SDK 只用标准库同步类型，不引入 Loom 或测试开关。上面的全量命令同时运行原 5 项独立模型和以下 5 项同源测试。从仓库根目录执行以下命令可单独核对同源场景与原生门控。

```sh
cargo test --manifest-path KeyFabric/Tests/model/loom/Cargo.toml --locked --test runtime_gate
cargo test --manifest-path KeyFabric/KeyNexus/Cargo.toml --locked -p keynexus-core --test shutdown_gate
```

| 同源场景 | 必须成立的结果 |
|---|---|
| 本地登记已持有，控制登记与停止竞争 | 两组都不能在停止后取得新许可；未提交的分组预留最终归还。 |
| 两组竞争同一份总登记额度 | 只有一方成功，另一方因满额失败，释放后失败方可重新登记。 |
| 已有短许可，停止后等待封闭和排空 | 许可归还前不能封闭；等待者确认封闭且尚未排空后，才释放最后登记，防止排空通知掩盖封闭通知缺失。 |
| 两个调用者分别等待封闭与排空 | 最后许可归还时，即使排空方先醒，封闭方也须能返回。主线程确认封闭方返回后才归还最后登记，排空方此后才能返回。 |
| 控制停止与双许可竞争 | 成功时两个门控均持有许可；失败须立即归还宿主许可，独立本地决定仍可用。 |

含主线程在内，分别等待封闭与排空的场景有三个线程，其余各两个。从初始调度探索至多两次抢占。同源夹具不继承 Loom 的时长、排列数或断点文件设置。Loom 0.7.2 调度状态字、分组计数、等待锁和条件变量。门控编号、`Arc` 引用计数、线程局部回调栈和 `Instant` 仍用标准库。Loom 的条件变量不模拟超时唤醒，等待用例只检查正常通知，真实超时由第二条原生测试命令另验。该范围不涵盖任意数量的等待者、全宿主调用、属性测试、平台调度或时延，不作为 I0 冻结或发行放行。

在临时副本中只把 `RuntimeGate::wake_waiters` 持锁时的 `notify_all()` 改成 `notify_one()`，可以检查两个等待条件是否都得到通知。若只唤醒排空方，它仍需等待最后登记归还，而主线程正在等待封闭方返回。此时新增用例应报告死锁。原先由同一调用者依次等待两个阶段的用例无法单独检出这一改动。

## RT-01 · 时钟失信通知

[时钟交接夹具](loom/tests/clock_notification.rs)直接编译[宿主通知实现](../../KeyNexus/crates/keynexus-core/src/clock/notification.rs)。从仓库根目录执行以下命令。上面的 Loom 全量命令也运行这两项。

```sh
cargo test --locked --manifest-path KeyFabric/Tests/model/loom/Cargo.toml --test clock_notification
```

- 一方发布处理器，另一方锁存失信。两个事件各写入同一原子字的一位。读到只有另一位置位的调用者负责通知，处理器应能看到两方交接前写入的观测值。两个观测值自身用宽松顺序读写，避免测试额外建立同步。
- 安装完成后两个报告者同时锁存失信，要求失信位保持且只通知一次。在临时副本将报告侧的相等判断改为仅检查安装位，第二项应检出重复通知。将两处交接的读改写改为宽松顺序，第一项应检出缺少发布保证。

两项各使用两个线程，不设抢占次数上限。Loom 调度状态字和测试观测，标准库的 `OnceLock`、引用计数及处理器内部行为不在调度模型内。安装者竞争、迟到安装和重入另用[原生时钟测试](../../KeyNexus/Docs/i0-runtime-checks.md#rt-01--可控时间)核对。宿主在公开控制期前装好处理器。这里验证独立时钟守卫的并发调用，未模拟平台失信信号的及时性。
