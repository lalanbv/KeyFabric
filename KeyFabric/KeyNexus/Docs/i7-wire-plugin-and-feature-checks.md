# I7 · 宿主插件独立契约、可选 `control` 特性、`keyfabric/0` 宿主线协议桥接与逐池水位核对

本页记录 A 线在 `KeyFabric/KeyNexus/` 独立工作区内完成的 **独立版本化宿主插件契约 crate（`keynexus-plugin-api`）、`keynexus-host` 默认本地 / 可选 `control` 特性隔离、零依赖秘密安全 `keyfabric/0` 宿主线协议与五类配对材料编解码/派发器、连接时限与单调请求序号约束，以及逐池峰值水位观测**，对应 [Rust SDK 蓝图](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/12-rust-sdk.md#1-发布形态)、[本机协议](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/04-protocol.md) 与 [逐池资源预算](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/Contracts/0/runtime-budgets.md)。

## 已实现范围

- **独立版本化宿主插件契约（`crates/keynexus-plugin-api`）**
  - 按 `12-rust-sdk.md` §1 从 `keynexus-host` 拆出独立工作区 crate `keynexus-plugin-api`（`#![forbid(unsafe_code)]`，仅依赖 `keynexus-types`，零 I/O、零 `keynexus-core`/`keynexus-host` 依赖）。
  - 导出 `PLUGIN_API_VERSION = 0`、`PluginDescriptor`、`CancellationProbe`、`PluginCancellationToken`、`PluginAdmissionRequest`、`PluginAdmissionOutcome`、`HostPluginAdapter` 与 `validate_plugin_boundary`；版本不匹配或无法证明真实发送边界的插件在准入前即被拒绝。
  - `keynexus-host::plugin` 完整重导出上述符号，保持既有调用方源码兼容。
- **`keynexus-host` 默认本地与可选 `control` 构建特性隔离（`12-rust-sdk.md` §1、`04-protocol.md` §5）**
  - `keynexus-host/Cargo.toml` 新增 `[features]`：`default = []`、`control = []`。默认构建仅编译纯本地宿主能力（多配置目录、显式选择、既有路径、路由投影、可控回合、目录探测、本地持久化、插件边界与 FFI 回调排空），不编译外部控制运行期与线协议模块；未启用 `control` 时 `LocalSlotAdmin::allow_external` 返回 `NexusError::Unavailable`。
  - 显式启用 `--features control`（或 `--all-features`）后启用 `ControlRuntime`、`ControlFairScheduler` 与 `keynexus-host::wire`。
  - 新增 `tests/local_only_build.rs` 覆盖默认无 `control` 构建全闭环。
- **零依赖秘密安全 `keyfabric/0` 宿主线协议与五类配对材料编解码/派发器（`keynexus-host::wire`）**
  - 新增 `decode_frame_length`、`encode_frame_bytes` 与 `FrameReadAccumulator`，处理任意拆包/合包并在读取正文前拒绝 `0`（`BAD_REQUEST`）与 `> 16384`（`LIMIT_EXCEEDED`）帧头，清零缓冲不残留明文。
  - 零外部依赖流式严格 JSON 解析器（拒绝 UTF-8 BOM、外层空白、非法 UTF-8、容器嵌套深度 > 6、解码后重复键、未知/缺失字段与非规范编码）；`Acquire`/`Rotate` 的 `apiKey` 直接解码进固定容量可清零 `SecretBuffer`，不经通用 JSON AST 或 `String`。
  - 实现 `ControlRuntime::dispatch_wire_frame` 与 `dispatch_wire_request_with_guard`（对接 `ControlFairScheduler`），完整覆盖 14 个 `keyfabric/0` 方法与精确错误码映射。
  - `GetKey` 第一栅栏返回 `WireDispatchAction::PreparedGetKey`（不入普通响应队列），发送前调用 `ControlRuntime::handoff_get_key_wire_frame` 执行第二发送准入栅栏并直接编码进专用可清零 `SecretWireFrameBuffer`（仅转义 `"` 与 `\`），任何失败均清零缓冲、断连且保持批准已消费。
  - 新增 `DirectedTarget` 与 `ControlRuntime::directed_target()`（全私有槽位亦可用）及 `RegistryCandidate::registry_filename()`，完整实现五类配对材料（`Registry`、`DirectedTarget`、`PairingOffer`、`PairingApproval`、`BindingConfirmation`）的严格 JSON 编解码。
  - 线下逐条核对冻结契约向量：`request-vectors.json` **197/197** 与 `pairing-vectors.json` 单文档模式向量 **108/108** 全部一致。
- **控制连接生命周期时限、单调请求 `id` 与逐池峰值水位观测**
  - `keynexus-types::limits` 补齐 `CONTROL_HANDSHAKE_TIMEOUT_MS`（2 s）、`CONTROL_PREBIND_TIMEOUT_MS`（2 s）、`CONTROL_FRAME_READ_TIMEOUT_MS`（2 s）、`CONTROL_PROCESSING_TIMEOUT_MS`（2 s）、`CONTROL_FRAME_WRITE_TIMEOUT_MS`（2 s）、`CONTROL_BOUND_MAX_LIFETIME_MS`（60 s）、`CONTROL_BOUND_IDLE_TIMEOUT_MS`（30 s）、`MAX_REGISTRY_BYTES`（2 KiB）、`MAX_PAIRING_MATERIAL_BYTES`（8 KiB）与 `MAX_JSON_DEPTH`（6）。
  - `ControlRuntime` 跟踪 2 s 预绑定超时、30 s 滑动空闲超时、60 s 绝对连接上限与单连接严格递增请求 `id`（重放/倒退直接关闭，`u64::MAX` 应答后关闭），提供 `reap_expired_connections()` 回收连接名额而不撤销 grant 或 lease。
  - 主动扫描在调用时钟前登记到宿主的控制组和当前控制期，直到扫描退出。任一登记满额即返回 `CapacityExhausted`（容量耗尽），调用方可稍后重试。取样时不持协调锁或提交许可。回调可以请求停止，同步等待自身排空则返回 `CallbackReentrancy`（回调重入）。取样异常展开时锁存本期失信并继续传播原异常。
  - 控制时钟守卫绑定所属宿主门控。直接受理、传输接入、剩余时间查询、握手复核、槽位授权查询和调度取时都在宿主回调作用域内执行。回调可以请求停止，但同一宿主的控制停止、代停控制或整体停止返回 `CallbackReentrancy`；不同宿主不受影响。取时异常仍按原路径锁存失信并传播原异常。
  - 在协调锁内复核可用性并依次取得宿主和控制期的短许可。停止先行时拒绝迟到的回收。已绑定请求在取时后再次复核就绪，最终发布前取得双许可；停止先行时不刷新空闲期限，也不返回守卫或调度载荷。具备双登记的提交在停止先行时不消费新编号；登记满额的已收线帧仍按既有规则消费编号并返回 BUSY。许可先取得时，停止等待该次有限提交及其登记排空。逻辑连接移除后，传输仍持有的物理名额和登记随连接对象释放。扫描不能代替连接清理或最终排空。
  - 最终双许可之后、就绪复核之前另有仅单元测试编译的一次性观测点，正式构建不保留字段或回调。两组确定性回归分别经控制期与整体宿主请求停止，并各覆盖直接绑定请求和线协议请求；观测时两级许可计数必须同时为 1，停止后不发布守卫或载荷、不刷新期限、不消费请求编号，连接与水位保留且最终排空归零。删除就绪复核会因迟到发布失败；把观测点移到取许可之前会因两级计数为 0 失败。该证据证明宿主调用点顺序，不依赖随机线程竞争，也不替代真实平台或对侧验收。
  - 直接接入的首次与提交取样、绑定首次取样、线协议轮次和已有守卫的派发提交都在取时后、回收前再次复核就绪。停止先行时不改连接表或超时水位，返回原停止错误；当前传输可按退场规则关闭自身，但不得连带回收旁观连接。回归分别覆盖接入两次取样、绑定、传输轮次和守卫提交，并保留槽内授权预检的拒绝对照。
  - 已有守卫通过提交取样后，停止若落在方法内第二次取时，不统一改写成 `Unavailable`：缺少 `inspect` 仍按授权返回 `Forbidden`；已取得双许可且授权有效的当前只读操作可以完成。两种结果都保留连接表和水位，后续新请求仍被停止拒绝。
  - `BoundedPool` 无锁跟踪 `peak_in_use` 与 `rejections`；`LocalNexusRuntime::resource_watermarks()` 与 `ControlRuntime::resource_watermarks()` 返回无秘密的 `HostResourceWatermarks` 与 `ControlResourceWatermarks`。

## KF-12 宿主传输交接

`keynexus-transport` 已加入独立工作区。默认构建没有宿主依赖。显式开启 `control`（控制功能）后，它重导出宿主的 `ControlRuntime`、`WireConnection`、`WirePhase`、收帧缓冲与应答动作，以及 `VerifiedPeerIdentity` 等对端类型和 `NexusError` 错误类型。A 维护宿主的分帧与时限判定。B 负责监听、平台身份核验、TLS 1.3、ALPN `keyfabric/0` 和实际读写。系统端点与 TLS 已有实现，双进程对照使用手动时钟，尚不构成平台验收。

正式构建仅在 Linux 或 Windows 为传输 crate 开启 `control` 时引入 `rustls`、`ring`、`rcgen` 和 `zeroize` 的直接依赖。配置只选择 `ring` 作为加密后端，不启用 TLS 1.2 或 PEM；`rcgen` 启用私钥清零。`libc` 和 `windows-sys` 的直接依赖分别限定在 Linux 和 Windows。其他平台开启 `control` 仍可使用重导出的宿主控制入口，合成 TLS 测试通过开发依赖运行，不代表支持相应平台端点。默认传输构建仍无运行依赖，独立使用 `keynexus-host` 不受影响。平台 API 特性随真实调用按需启用，不安全代码只限平台端点文件。监听、身份核验与 TLS 的实现和未验证范围见 [宿主端点与控制 TLS](i7-host-transport-checks.md)。

### 一条连接的调用顺序

1. 接入时调用 `accept_wire_connection()`。失败立即关闭物理句柄。成功后持有一个握手名额，适配器在完成平台与 TLS 核验后只调用一次 `finish_handshake(peer)`。握手和等待绑定各有 2 秒，两个阶段共用同一个预绑定名额。首个请求仍须为 `BindTarget`。
2. 每次等待或实际读写前调用 `remaining_ms()` 取得保守剩余毫秒数。已绑定连接空闲期为 30 秒，绝对期限为 60 秒。首个非空片段开启 2 秒整帧读期限。每次读取返回后立即调用 `receive(bytes)`。空切片不刷新期限。传输读到流尾时直接清理并关闭。
3. `receive` 返回本帧消费的字节数。合包余段由适配器在原有界输入缓冲中保留，写完当前应答后先交回完整余段。宿主只记录余段的到达时间及首个完整帧的长度。传输交回已收齐的帧时，截短或改变帧长会关闭连接。宿主使用一块 16,388 字节的收帧区，按与通用累积器相同的规则验证长度。传输须另外计量 TLS 缓冲、已解密余段及输出，使用后及时清零。
4. `Ready`（就绪）时尝试 `dispatch()`。同一控制期内，每份授权只允许一条绑定连接。已绑定连接在收齐帧时取得轮次，按登记顺序开始派发。轮次在解析前交还，握手、半帧和慢写均不占轮次。断开或连接到期时轮次随绑定释放。排队和解析共用完整收帧时开始的 2 秒。
5. 写普通应答前检查剩余时间。`PreparedGetKey`（待交接读取）沿用下文的发送复核和清零要求。写整帧共 2 秒，短写不续期。完成写入并清理输出后调用 `finish_write()`。终态应答完成后进入 `Closed`（已关闭）。后继半帧可能在前一应答写入期间到期，关闭连接不改变已完成的交接结果。
6. 阶段不符返回 `Busy`（忙），不覆盖已有工作。`CloseConnection`、到期、时钟失信、流错误、取消或关停时，适配器停止读写、清理输入输出并关闭句柄，然后释放 `WireConnection`。逻辑回收后物理名额与排空登记仍随对象持有，最后释放控制登记和宿主登记。适配器不得持有连接同步等待宿主排空。已发送写请求的结果仍由原恢复合同判定。

### 多连接就绪时如何派发

适配器须驱动同一控制期内的全部就绪连接。若 `dispatch()` 返回 `Err(NexusError::Busy)` 且连接仍在 `Ready`，保留该帧，先尝试其他就绪连接，再回到此连接。此时不写应答，不重新收帧，也不等待下一次可读通知。仅轮询一条连接会让其他就绪请求一直等待。连接取消时及时清理并释放对象。不要把同一帧再交给低层调度器。

若 `remaining_ms()` 在就绪时返回零，继续驱动派发。轮到该帧时宿主核对请求编号和目标。对能安全应答且处理超时的请求，宿主返回携带 `BUSY` 的应答帧。传输按普通写回处理。该请求编号已消费，未受理的写操作不占用写序号。平台事件循环的唤醒、实际读写和负载下的调度时延仍待联调。

### 合包余段的截止时间

同一次读取带回两帧时，宿主先处理第一帧。若第二帧还缺字节，读期限从余段首次到达时算起，处理预算在补齐该帧时开始。半帧和新读字节一次交回也按这两个时刻分别计时。若第二帧已完整，前一帧的处理和写回时间计入第二帧的处理预算。写回完成后，适配器即使看到 `remaining_ms()` 返回零，也要立即交回完整余段并驱动派发。宿主仍会核对编号和目标，符合条件的超时请求收到 `BUSY`。连接的空闲和绝对截止始终有效。

### 末次应答与连接退场

绑定成功时，宿主同时发布绑定并把已绑定名额交给传输持有。即使首帧用尽请求编号，末次成功应答仍占用已绑定名额，写完后才逻辑关闭。同一授权在写回期间仍只有这一条逻辑绑定。逻辑关闭或到期后，旧物理连接继续占用名额，直至缓冲和句柄清理完成。

已绑定连接的末次普通应答、`BUSY` 和取钥应答均受当前空闲截止、原绝对截止和写帧截止约束。正常受理刷新空闲截止，处理期满而拒绝的请求沿用原空闲截止。取钥仍须在实际发送前通过复核。

阶段操作发生 Rust 异常展开时，`WireConnection` 在继续传播原异常前封闭逻辑连接、擦除宿主接收缓冲并移除逻辑登记。适配器若捕获异常，不得继续派发或写回；应清理自己持有的缓冲和物理句柄，再释放连接对象。物理名额和宿主、控制两级排空登记保留到对象释放。已提交的决定不会回滚，已消费的取钥批准不会恢复。

### 三十九项连接回归

从 `KeyFabric/KeyNexus` 运行以下命令。默认依赖树应仅有传输模块自身。开启控制后，依赖只在当前 SDK 及其锁定依赖中解析；以 `--target` 对比正式依赖时，macOS 不应有传输的 TLS 直接依赖，Linux 和 Windows 应保留各自的端点依赖。

```bash
cargo tree --manifest-path Cargo.toml --locked -p keynexus-transport -e normal
cargo tree --manifest-path Cargo.toml --locked -p keynexus-transport --features control -e normal
cargo tree --manifest-path Cargo.toml --locked -p keynexus-transport --features control -e normal --depth 1 --target aarch64-apple-darwin
cargo tree --manifest-path Cargo.toml --locked -p keynexus-transport --features control -e normal --depth 1 --target x86_64-unknown-linux-gnu
cargo tree --manifest-path Cargo.toml --locked -p keynexus-transport --features control -e normal --depth 1 --target x86_64-pc-windows-msvc
cargo test --manifest-path Cargo.toml --locked -p keynexus-transport --features control --doc
cargo test --manifest-path Cargo.toml --locked --all-features --test wire_protocol_dispatch connection:: -- --test-threads=1
cargo test --manifest-path Cargo.toml --locked --all-features --test wire_protocol_dispatch connection::rotation -- --test-threads=1
cargo test --manifest-path Cargo.toml --locked --all-features --test wire_protocol_dispatch connection::coalesced_tail -- --test-threads=1
cargo test --manifest-path Cargo.toml --locked --all-features --test wire_protocol_dispatch connection::lifecycle_terminal -- --test-threads=1
```

| 组别 | [合成时钟和连接用例](../crates/keynexus-host/tests/wire_protocol_dispatch/connection.rs)的判定 |
|---|---|
| 1–5 握手与绑定 | 共享四个名额、握手与绑定独立期限、等于或跨越截止、错误控制代际、首帧方法和结构拒绝。 |
| 6–10 分帧 | 逐字节拆包、合包顺序、非法长度、最大正文、空轮询不续期。 |
| 11–15 期限 | 分片不续期、就绪等待计入处理时间、写回恰好到期、合包余段到期、空闲与绝对期限优先。 |
| 16–20 退场 | 时钟失信锁存、逻辑回收与物理释放分离、重复绑定隔离、编号耗尽后最后一次写回、四阶段停止与重试排空。 |
| 21–26 轮转 | 连续轮询不插队、重连排在队尾、半帧与已超时请求、写序号保留、空闲超时让位、四份授权连续二十轮交错派发。 |
| 27–30 合包 | 绑定或查询后以五种余段长度分别验证 1,999 和 2,000 毫秒，共二十种组合。另测连续三帧、交回截短和无效余帧前缀。 |
| 31–34 末次应答 | 首帧绑定转池与物理退场、正常受理刷新空闲并受绝对期限限制、超时拒绝不刷新空闲、取钥发送复核与清理。 |
| 35 半帧补齐 | 首段保留原读取截止，合并交回后以补齐时刻开始处理；同批完整后继帧以相同到达时刻计时。 |
| 36 异常退场 | 捕获合成取钥审计回调展开后，逻辑连接封闭、在途读取归还、两级登记和物理名额仍在；新连接不能复用已消费批准。 |
| 37–39 编号与登记满额 | 跳号后禁止回填或重放，重连从一开始。登记满额仍先核对编号和对端，忙碌不刷新空闲期，容量恢复只能用新编号继续，末次应答后关闭。 |

## 收帧与派发的生命周期

使用原有多帧接口时，每条连接创建一个 `FrameReadAccumulator` 和一个独立的 `SecretWireFrameBuffer` 接收缓冲。前者预留 32,776 字节，后者容纳一帧。使用 `WireConnection` 的单帧入口时无需重复创建这两块接收缓冲。

1. 用 `push_bytes` 追加片段。累计超过两帧的容量上限时清空并拒绝。合包中后续帧的长度在其成为队首时检查。
2. 用 `try_pop_frame_into` 取帧。收到完整帧时返回包含前缀的长度，数据不足返回 `Ok(None)` 并保留片段。每次调用先清空输出。环形缓冲只复制并清零当前帧，剩余帧保持原位。旧接口 `try_pop_frame` 仍返回单独分配的字节数组，由调用方负责清理。
3. 处理完成即清零接收缓冲。发送缓冲独立使用，先交接当前应答再处理下一请求。分帧出错或读取到期时关闭连接并清理缓冲。

绑定和首个请求编号在同一临界区发布。发送方按协议从 1 开始逐一递增。宿主接收端沿用严格递增检查，允许跳号，重放或倒退时关闭连接。直接派发与调度队列共享连接编号记录。队列出队后在派发点复核守卫归属、目标、连接和处理时限。一个守卫只允许派发一次。到达处理截止时返回 `BUSY`，已检查的请求编号不再复用，写入序号保持不变。编号耗尽时普通应答通知发送后关闭，待交接的 `GetKey` 应答仍须通过发送准入。

### 取钥与发送

每次绑定创建一个取钥名额。类型化取钥与线协议取钥共用这个名额。调度守卫和已准备的读取同时存在时，资源统计只计一个在途请求。两者都释放后连接才能接收下一次派发。

1. 消费批准前，在槽锁内核对连接的空闲截止和绝对截止。连接已到期时回收连接，尚有效的批准在重新绑定后仍可使用。名额不足时先校验批准，再返回 `BUSY`。
2. 发送前调用 `handoff_get_key_wire_frame`，传回原请求编号和目标。后续忙碌应答不能替换原编号。编号为零、与原线请求不符或发送复核失败时，清空输出并关闭原控制期内的对应连接，已消费的批准不恢复。类型化入口没有线请求编号，使用该入口的适配器负责关联应答。
3. 第二次准入在槽锁内重新采样，截止取原批准与原连接时限中的最早值。成功后仅向原连接交接一次，随后清零输出，再释放读取对象。未发送时可调用 `cancel_and_clear` 或直接丢弃读取对象。取消后重复释放不会影响后续请求。

### 审计回调与分配计量

取钥批准和提交期间，持久性检查在配置锁外执行。回调返回后宿主复核后端实例，检查期间卸载或替换后端会使本次检查失败。取钥审计回调可以请求停止，在回调内同步等待本次排空会返回 `CallbackReentrancy`（回调重入）。回调退出后再由外层等待。

启用控制特性时，原有的 `drain_key_read_audit_events` 仍一次性取走所有事件。需要复用缓冲的宿主可以调用新增的 `ControlRuntime::drain_key_read_audit_events_into`，按顺序向预留容量的数组追加事件，返回本次移出的数量。数组已满时返回零，未移出的事件继续占用额度。处理完一批后清空数组再复用。该接口只影响宿主侧 Rust 调用，不改变线协议。

分配基准 `perf_nexus_alloc` 从缓冲初始化后计量收帧的分片追加、合包、取帧和清零。线协议取钥从准备完成后计量发送复核、帧编码、清零和名额归还。基准还单独计量满队列分批排出，以及无外接后端时类型化取钥从提交到取消、清零和排出审计事件的过程。配置标识创建后共享只读文本。标识构造、连接创建、批准、通用解析、派发、准备对象装箱、外部后端与传输层均在计数范围外。

## 复跑命令

```bash
# 在 KeyFabric/KeyNexus 目录执行（支持独立克隆）
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo clippy --locked --all-targets --all-features -- -D warnings
# 默认本地构建（不启用 control 特性）
cargo test --locked
cargo test --locked --test local_only_build
# 启用 control 特性完整构建（含 keyfabric/0 线协议与配对材料）
cargo test --locked --all-features
cargo test --locked --all-features --test wire_protocol_dispatch
cargo test --locked --all-features --test durable_audit_policy --test setting_ownership
cargo test --locked --release --test zero_alloc_admission
cargo test --locked --release --test zero_alloc_route_admission
cargo run --locked --release --all-features --example perf_nexus_alloc -- --quick
cargo run --locked --release --all-features --example perf_nexus_latency -- --quick
```

## 边界说明

- 本页交付 A 线在 `KeyFabric/KeyNexus/` 内的插件契约独立打包、默认本地特性隔离、I/O 无关的 `keyfabric/0` 宿主线协议桥接、连接时限规则与逐池水位观测；不包含 OS IPC（命名管道 / Unix socket）、真实 mTLS/ALPN 传输或 `KeyScout` 实现（归 B 线 KF-11 / KF-12 通过本页公开入口接入）。
