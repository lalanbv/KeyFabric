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
  - `BoundedPool` 无锁跟踪 `peak_in_use` 与 `rejections`；`LocalNexusRuntime::resource_watermarks()` 与 `ControlRuntime::resource_watermarks()` 返回无秘密的 `HostResourceWatermarks` 与 `ControlResourceWatermarks`。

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
cargo test --locked --release --test zero_alloc_admission
cargo test --locked --release --test zero_alloc_route_admission
cargo run --locked --release --all-features --example perf_nexus_alloc -- --quick
cargo run --locked --release --all-features --example perf_nexus_latency -- --quick
```

## 边界说明

- 本页交付 A 线在 `KeyFabric/KeyNexus/` 内的插件契约独立打包、默认本地特性隔离、I/O 无关的 `keyfabric/0` 宿主线协议桥接、连接时限规则与逐池水位观测；不包含 OS IPC（命名管道 / Unix socket）、真实 mTLS/ALPN 传输或 `KeyScout` 实现（归 B 线 KF-11 / KF-12 通过本页公开入口接入）。
