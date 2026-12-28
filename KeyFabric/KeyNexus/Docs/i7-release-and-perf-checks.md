# I7 · KF-20 宿主过载调度、安全哨兵、多线程屏障与生产性能核对（G4 / G16 / G17 / G18）

本页记录 A 线在 `KeyFabric/KeyNexus/` 独立工作区内完成的 **G18 过载公平调度、G4 全链路秘密哨兵审计、G16/G17 真实多线程屏障交错** 及 **KF-20 生产级 Release 零分配与分轮时延核对**，对应 [验证门禁](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/07-validation.md) 与 [两人开发计划](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/29-two-person-development-plan.md)。

## 已实现与优化范围

- **G18 控制面过载、单连接在途守卫与按 grant 公平轮转（`keynexus-host::control`）**
  - 新增 `BoundRequestGuard` 与 `ControlRuntime::begin_bound_request` / `in_flight_bound_request_count`，严格执行每已绑定连接至多 1 项未完成请求（重入返回 `Busy` 且不关闭连接或撤权），并在占位前按保守区间时钟核对服务端处理截止（超期返回 `Busy` 且不消耗 `seq`），同时持有宿主与控制双运行期登记直至归还。
  - 新增有界 `ControlFairScheduler<T>`（上限 `MAX_BOUND_CONNECTIONS = 12`，每 grant 1 槽），按 grant 严格轮转出队并自动清理断开或超期请求，保证单 grant 高频轮询或占满 8 槽回执池时其他就绪 grant 零饥饿。
  - 新增 `tests/control_overload_g18.rs`，覆盖预绑定（4）/已绑定（12）分池饱和、重复连接拒绝、满池不撤权、公平轮转无饥饿、处理截止保序与丢应答恢复，以及满控制过载下独立本地准入与急停 `block_and_disarm` 即时提交。
- **G4 全链路秘密哨兵审计与 G16/G17 真实多线程屏障交错**
  - 新增 `tests/secret_sentinel_audit.rs`，使用高辨识度合成哨兵遍历本地自设、控制 `Acquire`/`GetKey`、快照、错误（`Debug`/`Display`）、目录、探测、路由投影、插件派发、订阅水位与持久化元数据/恢复报告，验证零哨兵泄露及短缓冲失败清零。
  - 新增 `tests/runtime_barriers_g16_g17.rs`，以真实 `std::thread` + `Barrier` 覆盖 `GetKey` 双栅栏并发切私有/轮换/撤权/停控制、已交接长流释放控制资源后停控重开与宿主等待回调排空、8 线程并发准入与 `block_and_disarm` 竞态、空槽 `clear_local` 推进 `rev` 阻断迟到 `set_local`、共用槽 `use` 依赖撤权不改 `credentialRev` 与宿主局部模型阻断抗重建。
- **热路径零分配与安全前缀清零优化（`keynexus-core` / `keynexus-host`）**
  - 在 `keynexus-host` 新增零分配引用核验路径（`resolve_leaf_ref_in_profile` / `resolve_current_selection_ref`）与 `LocalNexusRuntime::admit_prepared_auth_record_into` / `admit_prepared_auth_record_with_rev_into`，消除 `admit_prepared_auth_into` 失败路径原有 4 次堆分配，使 `admit_prepared_auth_record_into` 成功/失败路径均达到严格 0 堆分配。
  - 在 `keynexus-core` 的 `SecretBuffer` / `AuthBuffer` / `RevealBuffer` 上维持私有后备数组 `bytes[len..] == 0` 强不变量，`clear()` 对活动前缀 `..len` 执行 `zeroize()`（保留全缓冲区清零不变量），消除空缓冲与槽锁内无谓全容量 4096 B volatile 循环，单线程 256 B 生产准入 p99 从 ~6.83 μs 降至 0.12 μs。
- **KF-20 生产级 Release 性能与零分配基准（替换 I0 `StandInSlot` 标定对象）**
  - 新增 `examples/perf_nexus_alloc.rs` 与 `examples/perf_nexus_latency.rs`（均支持 `--quick` 纳入 CI 冒烟），对真实 `SlotCore`、`RequestAdmitter`、`LocalNexusRuntime`、G18 过载控制、本地急停及 64 路由 × 64 成员投影准入进行独立分轮实测。

## 复跑命令

```bash
# 在 KeyFabric/KeyNexus 目录执行（支持独立克隆）
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-features
cargo test --locked --all-features --test control_overload_g18
cargo test --locked --all-features --test secret_sentinel_audit
cargo test --locked --all-features --test runtime_barriers_g16_g17
cargo test --locked --release --test zero_alloc_admission
cargo test --locked --release --test zero_alloc_route_admission
cargo run --locked --release --all-features --example perf_nexus_alloc
cargo run --locked --release --all-features --example perf_nexus_latency
```

## 控制期和宿主退场时的分配

从 KeyNexus 根目录运行，分别使用稳定版和 Rust 1.88.0。保留默认构建的本地停机用例，显式加 `control` 再核对控制期。只指定默认特性会漏掉后者。

```sh
cargo test --manifest-path Cargo.toml --locked --release -p keynexus-host --test zero_alloc_route_admission -- --test-threads=1
cargo test --manifest-path Cargo.toml --locked --release -p keynexus-host --features control --test zero_alloc_route_admission -- --test-threads=1
cargo test --manifest-path Cargo.toml --locked -p keynexus-host --all-features --lib shutdown_snapshot_unlocks_before_cleanup_and_releases_failed_batch
```

- [调用线程计数](../crates/keynexus-host/tests/zero_alloc_route_admission.rs)只覆盖已构建对象上的同步调用。空、单槽和满 64 槽分别请求宿主停止，保留一份回调登记，以零等待核对超时、归还、重试和重复停止。宿主完成后逐槽检查阻断、版本推进、凭证清空及拒绝再操作。另测控制期失信后保留连接、归还两级登记、旧期重试、新期重开及宿主联动停止。已绑定查询用例同时检查带授权和连接的停止。
- [清理快照](../crates/keynexus-host/src/shutdown.rs)在目录读锁内复制最多 64 个槽引用，锁外逐槽清理，按原顺序归还引用。引用数组在 64 位目标为 512 字节，不含其他栈帧。超限会在首次清理前失败。独立失败回归还检查清理过程中可以改动目录、出错不发布停止、引用均释放、重试取新快照。
- 在 Apple 目标上，门控、完成通知、配置排空和订阅的相关同步对象在构造时准备，首次通知发生在对象发布前。初始化开销计入构造。测试统计 `alloc`、`alloc_zeroed` 和 `realloc`，不计释放。未涵盖其他线程、实际等待、网络收发、适配器回调或任意业务对象的析构，也不证明整进程零分配。

## 准入样本的有效条件

时延和分配示例都使用夹具给定的宿主、目标槽、写入次序和输入长度校验准入记录。固定值的单线程、八线程、宿主选择、同叶直连与路由时延在清理前取得实际输出长度，保留清理计时，停止单项计时后再判定记录与长度。单线程槽、普通八线程槽和宿主选择还在预热时核对合成值。分配示例的成功复制在计数窗口内逐项比较全部字节，失败诊断不打印缓冲内容。八读一写沿用下文单独的计时口径。

| 拒绝场景 | 必须返回 | 额外核对 |
|---|---|---|
| 空槽 | `NoCurrentValue` | 单线程时延与分配均检查 |
| 错绑定、版本冲突、短缓冲 | 依次为 `DestinationMismatch`、`Conflict`、`BufferTooSmall` | 前两组首项各接手非空输出 |
| 路由急停 | `NoCurrentValue` | 满环测试后先恢复同一叶子，用单独尝试成功准入。另备新尝试再急停，核对版本推进、阻断与凭证版本移除 |
| 租约到期、八项授权同时到期 | `NoCurrentValue` | 拨钟前有租约，采样后已阻断、版本推进且无凭证版本 |

每次拒绝都要求可读输出为空。路由急停与租约到期的分配测量保留前一次成功输出供第一次拒绝清理。到期分配一行只在首次请求结算到期，其余请求测已阻断的重复拒绝。八项同时到期的时延每次重建夹具。拨钟前核对八项授权在用，准入计时结束后、读取槽快照和停机前核对授权占用已归零，槽版本必须恰好前进一步。拒绝检查在优化构建也生效，错场景时整次运行作废。

分配计数只在当前线程开启，嵌套进入会在重置计数前失败，正常返回和异常展开均关闭窗口。准备夹具、运行前置探针、检查状态快照和打印结果在单项计时及分配计数之外。新增核对会改变相邻操作间隔与调度，按源版本分开留样。这里只验证观测到的输出和状态，不能单凭输出为空推断后备存储清零。

核心准入回归与宿主分配示例复用 `Tests/support/allocation.rs`。核心的八名同槽读者、示例的主线程及八名同槽读者各自在本线程用三个独立窗口校准普通分配、清零分配和重分配。每个窗口要求目标入口恰好一次、其余两项均为零。示例另保留普通分配的 100 次对照。若优化或标准库改变实际入口，须先核实校准失败原因，整次运行不能作为零分配证据。校准在业务采样前完成，时延示例不装载计数器。

## 量测失败与线程回收

`cargo test --locked --release -p keynexus-core --test zero_alloc_admission` 覆盖两种八方会合。正常时每个读者独立核对 1,000 次准入记录、完整合成值及清理窗口的读数。容量降至 7 时，登记失败必须唤醒已就绪的读者，向调用端传播容量错误，归还全部登记与许可，并允许下一批重新占用全部 7 个名额。

`cargo test --locked --all-features` 同时运行分配与时延示例的场景判定、计数恢复与线程回归，默认构建仍跳过要求 `control` 的示例。快速运行不是这些断言的替代。核心同槽回归、分配和时延示例共用可关闭的阶段会合，只有本阶段全员到达才继续，正常离场不撤销已经完成的阶段。创建中断、登记或采样异常导致本轮失败，作用域回收已启动线程，不把不完整的样本记入分位数或零分配结论。过载负载在量测展开时也会收到停止信号并逐一回收。进程非零退出时整次输出作废。

协调与回收在单项计时和线程分配计数窗口之外。更换会合实现可能改变线程起步分布，须按源版本分别留样，不把新旧数据合池。上述保证限于可展开的异常和能够返回的操作，不保证中止进程或永久阻塞的外部调用可恢复，也不表示完整进程零分配。

KF-20 的两项 G18 过载时延场景使用固定两个工作线程。主线程在采样前用同一个 5 秒等待预算等两线程各自正确完成一次实际操作并报告就绪；即使通知已排队，就绪时戳也必须早于共同截止。就绪和预热不充当采样证据。进入采样状态后，每个线程另外记录一项预期操作的单调开始与完成时刻；主线程关闭采样状态后逐一回收线程，并要求 `窗口开始 ≤ 操作开始 ≤ 操作完成 < 窗口结束`。宿主选择场景要求满预绑定池的 `accept_connection` 返回 `ConnectionClosed`，且绑定连接上的 `get_slot` 返回与目标实例、代际、配置档和槽标识一致的快照。合成控制槽须为 `Blocked`、无凭证版本、无租约，且能力仅为检查。急停场景要求满池拒绝，并在每次 `block_and_disarm` 后核对版本推进与槽状态为 `Blocked`。

选择复核与准入的无控制、空闲控制、过载三组对照，以及过载下本地急停，采用相同的每轮工作量。原来的短窗口可能在线程再次获调度前就结束。按 [#177](https://github.com/lalanbv/KeyFabric/issues/177) 固定以下样本数，开窗前一次预留整轮的时延数组。所有操作连续执行并全部纳入统计，不用睡眠延长窗口，不等待见证后追加样本，也不因结果无效重试。

| 模式 | 轮数 | 每轮每场样本数 | 单轮时延数组占用 | 原每轮样本数（选择 / 急停） |
|---|---:|---:|---:|---:|
| 快速 | 2 | 16,384 | 128 KiB | 500 / 100 |
| 全量 | 5 | 50,000 | 400,000 字节 | 5,000 / 1,000 |

这是控制对照的工作量，表头的单线程和八线程样本数适用于槽准入。选择预热仍为快速 50 次、全量 500 次。路由与同叶直连仍为每轮 500 或 5,000 次。同槽竞争、急停的计时边界与原先一致。核对报告中每条场景行的样本数，旧版和新版分开留档。工作量加大仍无法保证调度进展。

任一轮缺少见证，整组不输出时延分位数。全量模式以非零退出；`--quick` 将该场标为「无有效汇总」，按原轮次保留已有的负载见证和无效原因，可继续冒烟检查。保留的见证仅供诊断，不改变整组判定。操作结果不符、线程启动失败或线程异常在两种模式下都失败，不得按缺见证忽略。若返回的摘要与约定样本数不符，或负载记录与场景不匹配，两种模式也都以非零退出。

见证用每线程固定槽位和一个可关闭的原子阶段值，不在主线程单项计时区间内引入协调锁或分配。报告每轮窗口长度和两个线程见证操作的起止偏移。急停单项计时包含取得成功版本并传入 `black_box`，结束计时后才核对版本推进及快照。见证时钟读取和这些计时外的核对仍可能改变并发调度和采样间隔。见证只证明采样窗口内各有一项完整控制操作，不保证每个时延样本都与负载重叠，也不模拟 IPC、TLS 或真实外部连接。空闲控制与无控制对照不要求负载见证。不得把这组观察外推为整进程零堆分配、锁等待时长或平台发行验收。

整组有效时，标准错误另列每轮「控制分段」。宿主按原始样本序号分八段，快速每段 2,048 项，全量每段 6,250 项。宿主在相邻段之间读一次时钟并发布新阶段，不等待控制线程。每个控制线程仅为实际观察到的每个新阶段记录第一项正确操作的起止，最多八项。跳过的阶段留空。若第一项跨段但完整落在整窗内，原见证仍有效。两次读钟和阶段发布会改变节奏，跨版本分开记录。

从左至右读取第 1 到第 8 段。只有本阶段的实际起止满足「段首 ≤ 开始 ≤ 结束 < 下一段首或关窗」才记 1。「同段」取两串的逐位交集。0 代表缺少证据，不能推断线程停工。此处按**样本数**分段，与八读交集按**时间**等分的含义不同。

回收后、排序前定位首个最大值的「峰值段」，按 1 起算。「毫秒项」包括所有至少 1,000,000 ns 的宿主操作，「双见证段毫秒项」只数所在段有两条完整见证的部分。即使两数相等，也不能推断每次尖峰与两项控制操作同时发生。结果不改变取样、整组有效性和时延预算。

整组有效时，同一轮的「控制尾部（ns）」将双见证段的宿主样本计入「有证项」，其余段全部计入「其余项」。两组分别报告实际项数、最近秩 p99 和最大值。双见证段数为零时仍可有有效的整窗见证，此时所有样本归入其余项。按位图重算的样本数、两组总量或最大值与原表不符时整轮失败。缺少整窗见证的组不发布控制尾部分组。具体字段见[同轮尾延迟核对](#同轮尾延迟核对)。

从仓库根目录分别在 stable 与最低支持 Rust 1.88.0 上运行示例回归及优化版 quick/full 时延量测：

```sh
for toolchain in stable 1.88.0; do
  cargo +"$toolchain" test --locked --manifest-path KeyFabric/KeyNexus/Cargo.toml \
    -p keynexus-host --all-features --example perf_nexus_alloc --example perf_nexus_latency || exit 1
  cargo +"$toolchain" run --locked --release --manifest-path KeyFabric/KeyNexus/Cargo.toml \
    -p keynexus-host --all-features --example perf_nexus_latency -- --quick || exit 1
  cargo +"$toolchain" run --locked --release --manifest-path KeyFabric/KeyNexus/Cargo.toml \
    -p keynexus-host --all-features --example perf_nexus_alloc || exit 1
  cargo +"$toolchain" run --locked --release --manifest-path KeyFabric/KeyNexus/Cargo.toml \
    -p keynexus-host --all-features --example perf_nexus_latency || exit 1
done
```

记录源 SHA、工具链、平台与 CPU、电源／调度条件、模式及完整输出。quick 仅验证运行链路；共享机器上的时延不作发行门槛判定。full 结果仍是本机合成控制负载下的参考数据，不能替代独立平台复验。

## 路由与同叶直连的分轮对照

从本 SDK 根目录执行。复核最低工具链时用 `+1.88.0`。第一条用固定输入验证计算方法，第二条跑全量时延；后者加 `-- --quick` 仅用于快速检查，不以共享机器上的时延判定检查成败。

```sh
cargo +stable test --locked --all-features -p keynexus-host --example perf_nexus_latency
cargo +stable run --locked --release --all-features -p keynexus-host --example perf_nexus_latency
```

- 每轮在同一宿主安装 64 条路由，每组分别取 1 或 64 个成员。直连选择与最后一条路由均使用该组最后一个叶子的配置、模型、绑定、操作和同一份 256 B 合成值。另列的无控制、空闲控制与过载三组宿主选择测试保持独立，不作为路由的直连基线。
- 相邻两对样本交替采用直连优先、路由优先的顺序。两侧均在尝试准备、目的地核对后开始计时，包含准入、结果观测和输出缓冲清理。全量模式 5 轮，每轮预热 500 对，计量 5,000 对；快速模式 2 轮，每轮预热 50 对，计量 500 对。
- 每轮分别按最近秩报告两条路径的 p50、p95、p99 和最大值（μs，显示到 0.001 μs，不代表时钟精度）。对每个规模先按轮计算 `路由 p99 − 同叶直连 p99`，再取最大值（有符号 ns）。这不是两边各自最差轮相减，也不是逐次时延差的 p99。负值保留，不据此断言路由更快。候选上限 5 μs 即 5,000 ns。
- 单列 256 B 单线程和 8 线程同槽竞争的最差轮 p99，对照 5 μs 和 30 μs 候选值。时延不能证明算法复杂度或零分配；冷编译、发布、重建、网络与网关调度另测。新口径及结果见[工作单 #132](https://github.com/lalanbv/KeyFabric/issues/132)。

## 同一版本的重复准入

[工作单 #270](https://github.com/lalanbv/KeyFabric/issues/270) 只允许无同槽授权依赖、已成功观测当前凭证版本的本地值共享槽读锁。每次仍先清空输出、核对宿主与目标，持锁取得宿主短许可，复核组织开关、期望版本、尝试状态和缓冲容量后才复制。首次成功交付在独占锁内推进观测。租约和依赖授权仍在独占锁内按原顺序取双许可、读时钟并结算到期。

共享尝试未命中时，普通准入先释放读锁，再排队复核一次。仍不符合共享条件就独占重查，等待期间不持有短许可。轮换、撤权、急停和关槽直接申请独占，不经过准入队列。读者看到等待中的独占请求会让行。已取得的读锁仍保护当次复制，操作系统的唤醒顺序和最长等待时间需要单独量测。

[工作单 #323](https://github.com/lalanbv/KeyFabric/issues/323) 将普通槽快照和状态版本查询纳入同一排队顺序。这两项只读取非秘密状态，不结算到期，不记录首次准入，也不能用作发送许可。一次查询在同一把槽锁内复制所有动态值，锁外取得不可变标签引用。两次查询之间允许发生轮换。

没有等待的独占请求时先尝试共享读取。未命中时在槽锁外与普通准入共用排队入口，轮到后再尝试一次。仍未命中就沿用独占顺序，锁失信返回 `Unavailable`（不可用）。多名观察者不会各自同时登记独占意图。与已登记的写入并发时，观察结果按实际持锁顺序判定，不假定操作系统按登记次序唤醒。下文分阶段探针中的快照从本版起也能共享读取，跨版本比较须注明源提交。

在本 SDK 根目录复跑并行读取、关槽排队、首次观测、换代、清除、锁失信及分配计数。八个新读线程各查 1,000 次带非空标签的快照与状态版本，一个写线程轮换 1,000 次。九个线程分别计数，包含快照归还与写准备，排除构造、线程启动、校准及会合。核对最终版本 1,001、版本不倒退、登记与许可归零。会合不保证每项均与写入重叠。

```sh
cargo test --manifest-path Cargo.toml --locked -p keynexus-core --lib slot_observ
cargo test --manifest-path Cargo.toml --locked --release -p keynexus-core --test zero_alloc_admission slot_observ
```

从本 SDK 根目录复跑首次观测、同一尝试重放与取消、拒绝清零、换代、共享读取和独占等待。另跑租约到期与零分配检查。

```sh
cargo test --locked -p keynexus-core --lib repeated_admission
cargo test --locked --release -p keynexus-core --test zero_alloc_admission
cargo run --locked --release --all-features -p keynexus-host --example perf_nexus_alloc
```

对照时分别构建基线和候选，使用独立的 `CARGO_TARGET_DIR` 并核对二进制摘要。交替先后顺序，保留下文全量、八读一写和过载的每一轮及最大值。虚拟机启动后的首个进程单列。可将同轮八个读者窗内完整操作数之和除以共同窗口时长，另报该窗口的吞吐，不能据此推算整场吞吐。同步记录槽对象大小、对齐和平台。内部 128 字节对齐以额外空间换取竞争时的吞吐，不提供固定布局或跨平台性能承诺。

## 八线程同槽竞争的交叉复跑

快速和全量模式同时改变了预热量和采样量。为分开观察这两个因素，从本 SDK 根目录运行 [#134](https://github.com/lalanbv/KeyFabric/issues/134) 的四种固定次序，无须修改源码。每次启动只选一个次序，不能与 `--quick` 混用。无参数仍跑全量；未知选项、缺值或非单个数字 `0` 至 `3` 的次序均以非零状态退出。

```sh
cargo +stable test --locked --all-features -p keynexus-host --example perf_nexus_latency
for order in 0 1 2 3; do
  cargo +stable run --locked --release --all-features -p keynexus-host \
    --example perf_nexus_latency -- --contention-order "$order" || exit 1
done
```

| 次序 | 第 1 场 | 第 2 场 | 第 3 场 | 第 4 场 |
|---|---|---|---|---|
| 0 | A | B | D | C |
| 1 | B | C | A | D |
| 2 | C | D | B | A |
| 3 | D | A | C | B |

- 字母表示每线程的预热次数／采样次数：A 为 200／500，B 为 200／10,000，C 为 5,000／500，D 为 5,000／10,000。四个次序中各场在每个位置出现一次，每种不同场景的前后相邻组合也只出现一次。比较首批效应时还要跨批轮换第一个进程的次序。
- 每进程先单线程空计时 80,000 次，仅供参考，不从时延中扣除。每场新建槽与八个线程，共用同一 256 B 合成输入。各线程完成登记、预热和样本空间预留后在屏障会合；屏障不保证预热同时开始，也不保证测量期间线程始终同时运行。
- 计时包括准入、结果观测及输出清理。只合并同场八个线程的 4,000 或 80,000 个样本，按最近秩列出 p50、p95、p99 及最大值，单位 **ns**，不同于全量和快速表的 μs。逐场对照候选 p99 ≤ 30,000 ns，保留所有超出记录，不跨场合池、不按时延判退出状态。
- 最低工具链用 `+1.88.0` 替换 `+stable`。交接记录源 SHA、工具链、平台、CPU、电源和调度条件、批次、启动顺序、空闲后或连续运行及各场原表。未测条件记为未知。本机结果不能定位锁等待或调度原因，也不替代目标平台独立验收。

### 判断八个读者是否在同一窗口内有进展

快速、全量与 `--contention-order` 每场在标准错误单独写一行「同槽采样」。原表仍写入标准输出。以场次、每线程预热和每线程采样匹配两份记录。标准错误也可能包含构建信息，须同时检查退出状态。可用下面的命令在标准输出查看原表，将诊断单独保存。

```sh
cargo +stable run --locked --release --all-features -p keynexus-host \
  --example perf_nexus_latency -- --contention-order 0 2>reader-progress.log
```

- 每个读者用首项开始和末项结束标出自己的采样范围。以所有读者最早的首项开始为零点，按纳秒报告最晚开始和最早结束，逆序时保留原值。只有 `最晚开始 ≤ 操作开始 ≤ 操作结束 < 最早结束` 才算一次窗内完整操作。低分辨率下允许同刻起止，与最早结束同刻的完成不计入。
- 「窗内完整」按线程创建顺序列出八个计数。八个计数都非零才标「已观察」。区间空、相接、逆序或任一读者计数为零时标「未证实」。即使区间为正，横跨整个区间的一次操作也不足以证明该读者在其中完成了完整操作。超过 30,000 纳秒的**单项**按窗内和其余分别计数，跨界项归入其余。两数之和是全场慢项数，与候选 p99 判定分开。
- 「未证实」时原表仍描述八个读者发起的全部调用，不能据此声称观察到八方共同进展。即使「已观察」，也不能证明某一时刻八个线程都在运行、持续争锁或某一次准入等待了多久。两种结果均不增补、删除或重跑样本，不改变候选值或退出条件。缺线程、样本数不符、项内或线程内时钟倒退会中止量测。
- 每项仍只读钟两次。线程会合前一次预留时刻对数组，全部回收后换算时延并复用原有合池统计。时刻对占用取决于目标平台，若每对 32 字节，长场 80,000 项共 2,560,000 字节，另有 640,000 字节的合池时延数组。时刻写入、延迟换算及场间输出会影响调度，前后版本分开留样。该诊断不适用于分阶段快照、八读一写、控制过载或分配示例。

#### 区分起步错峰、运行中断与单项尖峰

「八段最少」把实际交集按时间八等分，每段仍用左闭右开边界，只统计起止都落在同一段内的操作，再取该段八个读者中的最小计数。某段为零表示该段没有全员完整操作的证据。全窗已观察仍可能有零段。空窗报告八个零。分段边界用原始纳秒偏移乘八后除以跨度，避免整除截尾。

「毫秒项」按窗内与其余分别统计耗时至少 1,000,000 ns 的操作。「毫秒空档」和「最大空档ns」取同一读者相邻两项的前次结束到下次开始，不含首项起步偏移。空档包括校验、记录、调度及可能的段间会合。单项也可能包含调度延迟，两者都不能单独定位锁等待。

`--quick` 在原表与候选对照后固定追加下列「同槽对照」到标准错误，各两轮，每轮新建槽与八个读者，每人预热 200 次。每轮独立给出样本总数、最近秩分位数、最大值和实际共同进展，单位为 ns。原自由短场保留，不因成败补采，不把对照合入原表。

| 对照 | 每人采样 | 会合位置 | 能回答的问题 |
|---|---:|---|---|
| 分段短场 | 500 | 每 125 项一段，每段开始前会合 | 原样本数下，限制先行者提前离场后能否观察到交错。等待在单项计时外，不能据此推断自然竞争时延 |
| 连续长场 | 800,000 | 仅起步前一次 | 延长采样后能否自然观察到共同进展，哪些时间段仍缺证 |

即使会合成功也要核对实际交集。每轮回收后确认登记和短提交许可归零，发出停止请求后检查已排空。按每对时刻 32 字节估算，连续长场每轮时刻数组和合池时延数组合计 256,000,000 字节，逐轮释放。它们属于量测程序的存储，计时与分配检查仍分开运行。

#### 同轮尾延迟核对

按[工作单 #348](https://github.com/lalanbv/KeyFabric/issues/348)，快速和全量的候选值对照另列原始同槽八方共同进展的轮数。分母含所有原始轮，不含分段和连续对照。保留原表全部样本及最差轮。即使 p99 不超过 30 μs，缺证轮也不能支持持续竞争达标的结论。

同时保留标准错误。按模式和场次配对「同槽采样」或「同槽对照」与「同槽尾部（ns）」。原始、分段短场、连续长场分别编号。`--contention-order` 同样按原始模式和场次配对。仅当八名读者在共同窗口内各有完整项时才列两组分布。「有证项」为八人窗内完整计数之和，「其余项」包含跨界、起步前后错峰和离场后的项。任一人计数为零，只报「八方未证实，不报告分组」，保留原各线程计数。

同槽和过载的分组分别使用时间交集和样本段，不混合。两者均按以下规则核对。

- 两组项数之和等于全轮总数。组内 p99 取升序第 `ceil(99 × 项数 / 100)` 项。空组以 `—` 表示缺少分位数和最大值，实际为零的观测仍显示 0。
- 「峰值归属」表示全轮最大值来自有证项、其余项或两组均有。并列时保留原控制分段的首次峰值。跨界停顿可能比整个交集更长，必须同时看原总表和其余项。不得用两组分位数相减估计等待时间。
- 所有工作线程回收并完成按原顺序的检查后，复用同一时延数组原地分组，再对完整数组计算原分位数。每次准入的读钟、会合与样本数不变。附加处理和输出会影响后续轮的启动时机，跨版本记录分开保留。该诊断不覆盖八读一写、锁阶段探针或分配示例。

## 八读一写的同槽竞争

[工作单 #243](https://github.com/lalanbv/KeyFabric/issues/243) 单列本地写入期间的准入分布。从本 SDK 根目录先跑原全量，再单独启动写竞争。最低工具链将 `+stable` 替换为 `+1.88.0`。新参数不能附带次序或其他模式。

```sh
cargo +stable test --locked --all-features -p keynexus-host --example perf_nexus_latency
cargo +stable run --locked --release --all-features -p keynexus-host --example perf_nexus_latency
cargo +stable run --locked --release --all-features -p keynexus-host --example perf_nexus_latency -- --contention-writes
```

每轮新建一个槽，初始版本 1。八个读者和一个写入者各登记一次，各预热 5,000 次并预留样本空间，全部会合后各连续计时 50,000 次。固定五轮，不等特定版本、不补采。所有操作使用 256 字节合成值，重复编码当前版本。线程退出后复核最终状态、版本 55,001 和内容，确认写入池、登记及短许可已归还，停止宿主门控。

- 读计时从调用 `admit_auth_into` 前开始，包含核对宿主、槽、记录长度、版本对应的全部内容及清理输出。写计时包括生成下一版、校验输入、`prepare_local_set` 与 `set_local` 返回前的清理。计时结束后保存样本，检查每个读者的版本不倒退、写入恰好前进一版。预热结束时槽版本为 5,001，写入样本从 5,002 到 55,001。
- 设八个读者的最大首版为 L、最小末版为 U。单一连续写入者在每个读者的首次与末次准入决定之间都提交了 (L, U] 内的版本。必须有 L < U。仅各自看到变化仍可能没有共同提交。任一轮缺见证时报告轮号和两个边界，整组不出分位数并非零退出。线程异常、操作失败、内容或计数不符也使整次结果作废。
- 每轮八行读、一行写、末行为同轮全部 400,000 个读样本。合池行的首末版列为 L 和 U，**没有按版本截取样本**。按最近秩列出 p50、p95、p99 与最大值，单位 ns。只在采样后分配合池数组和输出，单轮九组时延数组共 3,600,000 字节，合池另需 3,200,000 字节，下一轮只保留已完成轮的摘要。
- 记录源提交、平台、工具链、处理器、电源和调度条件及完整输出。共同提交数 U − L 不能证明每项操作都遇到写入、实际持锁时间或调度公平。此模式有额外核对和独立工作量，另报观察值，原准入竞争的 30 μs 候选门槛和平台验收不变。分配须另测。

### 九方共同时间窗口

[#340](https://github.com/lalanbv/KeyFabric/issues/340) 的隔离对照发现，写完后才开始的读项可能占全轮读样本的九成以上。这样即使有大量共同提交，全轮读合池的 p99 也可能比共同窗口内低很多。评估混写改动时先保留上述原表，再单独运行下列命令。两次启动的调度条件可能不同，必须在同一次诊断、同一轮内比较分组和全轮。

```sh
cargo +stable run --locked --release --all-features -p keynexus-host --example perf_nexus_latency -- --contention-writes-window
```

- 只有这个参数会按线程预留时刻数组。读写、预热、会合、采样次数和计时起止与原模式相同，耗时和两个时刻在单项计时结束后保存。无新增读钟、阶段会合或重试。额外存储会影响缓存和调度。原模式不分配时刻数组。
- 确认最终版本、内容、写入池、登记、许可与停止后，在排序前取九方最晚首项开始至最早末项完成的左闭右开区间。开始和结束都在区间内才是完整项，恰好在右端完成的项不计入。除了原首末版条件，九方必须各有至少一个完整项。任何一轮缺证则整组非零退出，只有诊断，没有分位数。保持失败及标准错误，不能靠替换轮次补齐。
- 先输出本次诊断的全轮表，再输出分组表。跨度与窗内每读者最少项数均描述同一轮交集。交集读、写完后读（开始不早于写者最后一项结束）、其余读（包括起步和跨界）互斥，合计 400,000。交集写是完整落窗的写样本，原表仍含全部 50,000 次写。各组按原始耗时取最近秩，空组显示 0 项和破折号。比较候选时同时保留样本量、窗口跨度、共同提交数、读写各轮 p99 和最大项。
- 每轮额外保存 450,000 对 `Instant`。分组数组总共至多 450,000 个 `u64`，在原表归并前释放。只保留每轮摘要。共同窗口不能证明每次读都与写调用重叠，也不能推断持锁、调度公平或硬实时上限。混写与纯读候选门槛分开，分配仍单独测量。

## 八线程同槽准入的阶段探针

在 [#134](https://github.com/lalanbv/KeyFabric/issues/134) 的固定次序上，用示例的显式 `--contention-locks` 入口分开观察线程起步、同槽锁探测和整项准入。一次进程只选 `0` 至 `3` 中一个次序；与快速、全量或 `--contention-order` 互斥。以下命令先跑原口径，再跑探针，结果分别保存。

```sh
for order in 0 1 2 3; do
  cargo +stable run --locked --release --all-features -p keynexus-host \
    --example perf_nexus_latency -- --contention-order "$order" || exit 1
  cargo +stable run --locked --release --all-features -p keynexus-host \
    --example perf_nexus_latency -- --contention-locks "$order" || exit 1
done
```

- 每场共用一个含 256 B 合成输入的槽和八个线程。每阶段先预分配样本空间、预热，全员会合后各线程立即读取单调时刻 `Instant`，再开始逐项采样。**所有线程完成准入采样后才允许任何线程预热快照**，快照采样前再次会合。
- 每场八行，行号是线程创建请求的顺序，不代表调度顺序。每行的准入起步与探测起步分别为该线程从对应屏障返回后读到的时刻减去同场同阶段最早读数（ns）。每列至少一个零，允许并列，不含首项耗时，也不代表从屏障内部释放到实际运行的绝对等待时间。
- 整项准入包括结果观测和输出清理；快照是同一槽上另一次 `SlotCore::snapshot` 调用，包含元数据复制。两列各按本线程本阶段的全部样本计算最近秩分位数，排序和输出在采样结束后。**快照不等于 `admit_auth_into` 内部的锁等待或持锁时间**，不能相减推算。探针不扣除时钟开销，屏障、调度和缓存状态都可能影响结果。[内部锁区间仍待独立验证](https://github.com/lalanbv/KeyFabric/issues/143)。
- 保留原快速与全量入口、`--contention-order` 的场景和样本量。未知或冲突参数退出非零。本机或正式平台均须记录源 SHA、工具链、CPU、电源和调度条件，分别报告原口径与探针；探针结果不能调整 30 μs 候选门槛、证明真实业务能力或替代 B／平台验收。

## 双连接池满载时的轮转基线

### 就绪队列的容量与退出

[`ControlFairScheduler`](../crates/keynexus-host/src/control.rs) 构造时一次预留 `MAX_BOUND_CONNECTIONS` 个请求位置。目前最多 12 项，每项包含目标、授权、连接、可选期限和按值存放的载荷。按授权查找、取消和一次出队都至多检查一圈。忙项移到队尾，其他就绪项继续轮转。中间删除会移动元素，大载荷可传入已准备好的句柄。满队清理使用固定长度的标记数组，核对期间取时失败时保留原队列与计数，标记完成后从后往前删除，幸存项次序不变。

队列由调用方持有，排队不授予请求处理权。调度器在协调锁外取时，单次取时占用一个宿主控制组登记和一个控制期登记。登记不足会拒绝本次取时。停止须等正在执行的时钟回调返回。入队在取时和旧载荷析构后重新核对运行期和绑定。出队借用队首，取得在途守卫后才交付载荷。时钟失信或取时展开后，原控制期退场，调用方可以用 `cancel_connection` 取回保留项。应用应按控制期分开持有队列，在断开时取消，退出时清空或释放，不跨代沿用连接编号。

从本 SDK 根目录分别用稳定版和 `+1.88.0` 复跑。须启用 `control` 才会编译轮转用例。

```sh
cargo +stable test --manifest-path Cargo.toml --locked --release -p keynexus-host --features control \
  --test control_overload_g18 --test zero_alloc_route_admission -- --test-threads=1
```

- [调度回归](../crates/keynexus-host/tests/control_overload_g18.rs)覆盖重复、重连、截止、回调内断开、停止和异常展开。分别在宿主与控制期同步停止时挂住取时，检查零等待超时、排空、重试和取消。
- [分配回归](../crates/keynexus-host/tests/zero_alloc_route_admission.rs)在两个槽上绑定 12 个只读授权，分别统计首次入队、填满与拒绝重复、64 圈查询与重新排队、断开与到期混合清理、忙项让行与取消、满队清理取时失败与停机。六个窗口都要求调用线程堆分配为零。只使用整数载荷和合成时钟，不计构造、配对、其他线程或任意用户回调的开销。下方吞吐量测不启用分配计数器。

### 轮转时延与公平性

从 `KeyFabric/KeyNexus` 目录运行；复核最低支持工具链时用 `cargo +1.88.0`。报告随 [G18 工作单](https://github.com/lalanbv/KeyFabric/issues/123) 记录源 SHA、工具链、OS、CPU 和负载。此项不随普通测试运行，不以时延或吞吐设通过门槛。

```sh
cargo test --locked --release --all-features -p keynexus-host --test control_overload_g18 g18_measure_ready_rotation_under_pool_pressure -- --ignored --nocapture
```

- 每轮重建宿主，填满 4 个预绑定和 12 个已绑定名额。两槽各有 6 个合成只读授权，每个授权完成后立即重新排队。预热 100 次完整轮转，再量测 2,000 次轮转；共 5 轮，每轮 24,000 个样本。
- 每个样本始于入队前，止于同一授权完成 `GetSlot` 并归还在途守卫。报告同轮最近秩 p50/p95/p99 和最大值。吞吐用量测窗口墙钟耗时计算，含结果核对、采样和重新入队，不含宿主建立、预热、排序、表格输出和清理。
- 每轮核对轮转次序、授权与槽、每授权完成数（2,000）及连续两次服务之间最多完成的其他请求数（11）。固定合成时钟和单线程调度只说明该就绪队列有进展；不模拟慢连接、真实时限、IPC/TLS、OS 线程或端到端性能。超限、恢复及服务端写受理仍用同文件的普通 G18 回归分别核对；本量测不替代这些用例，也不是完整 G18 验收。

## 满配额内存与宿主退场对照

从本 SDK 根目录先构建测试二进制，再在两个独立进程中量测。不要对 `cargo test` 进程取峰值，否则会混入 Cargo 或编译器的开销。以下命令使用 Bash 与 Python 3，复核最低工具链时将 `+stable` 改为 `+1.88.0`。

```bash
set -o pipefail
binary=$(cargo +stable test --locked --release -p keynexus-host --features control \
  --test control_overload_g18 --no-run --message-format=json | python3 -c '
import json, sys
rows = [json.loads(line) for line in sys.stdin]
paths = [row["executable"] for row in rows if row.get("reason") == "compiler-artifact"
         and row["target"]["name"] == "control_overload_g18" and row.get("executable")]
if len(paths) != 1:
    sys.exit("expected exactly one control_overload_g18 executable")
print(paths[0])') || exit 1

for mode in baseline full_control; do
  test_name="g18_measure_resource_${mode}"
  case $(uname -s) in
    Darwin) /usr/bin/time -l "$binary" "$test_name" --exact --ignored --nocapture ;;
    Linux) /usr/bin/time -v "$binary" "$test_name" --exact --ignored --nocapture ;;
    *) printf 'Use an OS-specific peak RSS profiler for the test executable.\n' >&2; exit 1 ;;
  esac || exit 1
done
```

- 两组均启动 64 个无活动值的本地槽，做 256 轮相同的本地快照读取。满载组再持有 128 份合成只读授权、12 个已绑定和 4 个预绑定名额，每轮完成 12 次已绑定读取。只读授权没有填充写回执池；控制用固定合成时钟，不分配真实端点。
- 满载组计量无在途请求时的 `stop_control` 调用，确认两个池和所有授权已清空，私有槽仍可读且版本与状态不变；两组另计 `stop` 调用。报告时延不含外部 I/O 或已准入业务，不是分阶段的停止请求／最终封闭／完全排空量测。
- 记录源 SHA、工具链、OS、CPU、至少五对运行及两组各自的最高 RSS，统一换算为 MiB：macOS `time -l` 报字节，Linux GNU `time -v` 报 KiB。只比较同一二进制及相同环境，不吞并两组数据，不从一次差值推导分配器开销或逐池峰值。[工作单 #128](https://github.com/lalanbv/KeyFabric/issues/128)记录实测。
- OS 峰值是进程从启动到退出的水位，含测试框架和分配器，不能量出停止后的 RSS 回落。没有实际 IPC/TLS、帧缓冲、满写回执、慢连接或一小时长跑证据；不作为 16 MiB 或 2 s 的完整发布验收。

## 同一进程的稳态与退场后驻留内存

从本 SDK 根目录运行。仅适用于 macOS 或提供 `/bin/ps` 且 `rss` 单位为 KiB 的 Linux。每次只启动这一项测试，确认输出为 **1 项通过**，避免其他测试改变同一进程的内存水位。最低工具链用 `+1.88.0` 替换 `+stable`。

```bash
# 短测：五段，每段至少一秒。
env -u KEYNEXUS_G18_RSS cargo +stable test --locked --release -p keynexus-host --features control \
  --test control_overload_g18 g18_measure_resource_residency -- --exact --ignored --nocapture

# 长测：六十段，每段至少一分钟，另计装载、采样与退场时间。
KEYNEXUS_G18_RSS=hour cargo +stable test --locked --release -p keynexus-host --features control \
  --test control_overload_g18 g18_measure_resource_residency -- --exact --ignored --nocapture
```

- 先对 64 个本地槽预热 256 轮并采样，再装入与[峰值对照](#满配额内存与宿主退场对照)相同的只读负载。每轮扫描 64 个本地槽和 12 条已绑定连接，轮后等待约 10 ms。每段至少完成一轮；段末核对 128 份授权和 12+4 名额，再用 `/bin/ps -o rss= -p <测试进程 PID>` 采样。不以吞吐或时延判定通过。
- 满载累计时间取单调时钟，含采样。最长间隔按相邻两轮完成时刻计算，含跨段开销，并计入首轮前和段末至采样结束的间隔。读取总数只统计满载扫描，不含本地预热或停控后核对。记录每段时间、轮数、最长间隔及当前 RSS。固定合成业务时钟不推进授权或连接期限；若机器挂起、负载中断或输出不全，不作持续负载证据。
- 停控后核对两池和授权清空，释放控制句柄及连接记录，再扫本地槽并采样；宿主停止且测试中的宿主对象全部离开作用域后，立即及等待 5 秒后各采样一次。采样只看测试进程，包含分配器、测试框架与调用采样工具的开销，不含 Cargo 或 `ps` 进程的 RSS。采样点不是全程峰值。资源归还不保证 RSS 下降，未下降也不单独证明泄漏。
- [工作单 #130](https://github.com/lalanbv/KeyFabric/issues/130)按源 SHA、工具链、平台和负载分别登记。短测不替代一小时实测；即使长测完整，也只覆盖进程内只读负载，不含真实 IPC/TLS、慢连接、满写回执、在途 I/O 或完整发行门槛。

## 本机参考实测记录（2026-12-12）

环境：`macos/aarch64`，18 逻辑核心，`rustc 1.100.1`，默认 Release 构建（未锁定 CPU 频率或隔离系统后台负载，仅作本机参考观测，不构成硬实时或全进程 0GC 承诺）。

- **生产零分配（`perf_nexus_alloc` 全量模式）**：覆盖 `SlotCore`（空槽、256 B、4096 B、错绑定、版本冲突、短缓冲、8 线程竞争）、`RequestAdmitter`、64 路由 × 64 成员组成功与急停拒绝、`admit_prepared_auth_record_into` 宿主选择成功及 `admit_prepared_auth_into` 租约到期拒绝共 **590,000 次**操作，逐项 `alloc = 0`、`alloc_zeroed = 0`、`realloc = 0`；故意每操作分配 1 次对照 **100/100 检出**。
- **生产分轮时延（`perf_nexus_latency` 5 轮全量模式，取各轮最差 p99）**：
  - `SlotCore::admit_auth_into` 256 B 单线程成功：**0.12 μs**（候选门槛 ≤ 5.00 μs）
  - `SlotCore::admit_auth_into` 4096 B 单线程成功：**0.21 μs**
  - `SlotCore::admit_auth_into` 空槽拒绝：**0.08 μs**
  - `SlotCore::admit_auth_into` 8 线程同槽竞争 256 B：**29.92 μs**（候选门槛 ≤ 30.00 μs）
  - `SlotCore` 8 Grant 同时到期惰性结算：**1.29 μs**
  - 宿主选择复核+准入（无控制 / 空闲控制 / G18 控制过载）：**0.17 μs / 0.17 μs / 0.38 μs**。其中 G18 数值未记录逐线程窗内见证，仅保留为历史观测，不用于过载时延或发行验收。
  - G18 过载下本地急停 `BlockAndDisarm`：**0.12 μs**（最大 0.25 μs）。同样缺少逐线程窗内见证，不用于过载时延或发行验收。
  - Route 准入（64 路由 × 1 成员 / 64 路由 × 64 成员）：**0.17 μs / 0.12 μs**。当时报告的额外 p99 **0.00 μs** 是与独立宿主两边各自最差轮相减后取非负值，不是[同叶配对结果](#路由与同叶直连的分轮对照)，不用于判定 5 μs 候选门槛。

## 本地急停审计入环分配复核

分别计量 `LocalSlotAdmin::block_and_disarm` 在审计环有空位与满环覆盖时的调用。计量窗口只包围急停入口，宿主构建、槽初始化与事件排出均在窗口外。quick 模式每种场景计 2,000 次，全量模式每种场景计 50,000 次合成急停，并检查 `alloc`、`alloc_zeroed` 与 `realloc`。

两组均是同一已预热、已急停槽的连续调用，只有该线程写入本次宿主审计环。空环组每次在窗口外用预留缓冲取出恰好一条本槽成功急停事件，核对版本连续且整组无丢弃。满环组先核对预填后的版本和零额外丢弃，再核对实测后的版本增量、丢弃增量都等于计量次数，且留存的整环事件按顺序对应最后一段版本。任一断言失败则整次结果无效。这里不覆盖带活动授权的首次急停、并发归档或环锁竞争，不据此断言整个进程零分配。

两条输出的名称前缀由旧报告的 `LocalNexusRuntime::block_and_disarm` 更正为实际调用的 `LocalSlotAdmin::block_and_disarm`，表头、顺序及计量次数不变。按名称汇总时应识别两种前缀，并区分历史计数与已核对事件的结果。

本地复核使用 Rust 1.100.1（`stable`）与 Rust 1.85.0，运行于 macOS/aarch64，基准代码提交为 `0db2e28`。两个工具链的全量模式分别计 **740,384 次**生产操作，逐场景 `alloc`、`alloc_zeroed` 与 `realloc` 均为 0；另有 **100/100** 次故意分配被检出，不计入生产操作数。除两种本地急停路径外，全量模式还覆盖帧累积、槽准入、请求准入、`GetKey` 审计、路由组准入与急停拒绝、宿主选择成功和租约到期拒绝。此处只复核分配，未重新测量上节时延。

| 急停场景 | quick 操作次数 | 全量操作次数 | alloc | alloc_zeroed | realloc |
|---|---:|---:|---:|---:|---:|
| 审计环有空位，写入事件 | 2,000 | 50,000 | 0 | 0 | 0 |
| 审计环已满，覆盖最旧事件 | 2,000 | 50,000 | 0 | 0 | 0 |

复核最低支持工具链时，将 `+stable` 替换为 `+1.88.0`。快速模式追加 `-- --quick`，全量模式省略该参数。

```sh
cargo +stable run --locked --release --manifest-path KeyFabric/KeyNexus/Cargo.toml -p keynexus-host --all-features --example perf_nexus_alloc
```

## 边界说明

- 本页核对 A 线持有的宿主权威状态、权限边界、过载保护与生产准入性能；不宣称已完成 Windows/Linux 实机挂起时钟、真实双进程 IPC/mTLS、KeyScout 实现、第三方真实上游试点或正式发行签名/SBOM/镜像推送（归 B 线 KF-11/KF-12/KF-14/KF-17/KF-18/KF-20 与发行维护者）。
