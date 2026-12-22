# I6 · 宿主插件最小权限入口、`RequestAdmitter` 与 FFI 回调排空边界复跑说明（G16）

本页记录 A 线 **宿主插件入口、`RequestAdmitter` 与 FFI/外部回调排空边界** 在 `KeyFabric/KeyNexus/` 独立仓库内的实现范围与复跑命令，对应 [Rust 应用 API](rust-sdk.md#宿主插件)、[G16 门禁](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/07-validation.md#新增失效与过载向量) 与 [两人开发计划](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/29-two-person-development-plan.md#2-写入责任与交界)。

## 已实现范围

- **最小权限请求准入句柄（`RequestAdmitter`）**
  - `LocalNexusRuntime::request_admitter(slot_id)` 返回单槽 `RequestAdmitter`，支持本地 `Baseline`（自设值）及启用 `control` 后的有效 `Leased`（租用值）。准入校验 `host_run_id`、`slot_id`、`binding_id` 和可选 `expected_credential_rev`，失败时清空调用者的 `AuthBuffer`。该句柄只提供认证准入，类型上隔离策略、取钥、授权与路由配置。需要跟踪外部传输交接时，使用 `admit_auth_guarded_into` 返回的 `AdmittedSlotGuard` 持有宿主登记，租用值还保留对应控制登记，直至交接或清理并清空缓冲。
  - 守卫不拥有调用方的缓冲。调用方在交接完成或取消时先清空缓冲，再释放守卫；仅清空缓冲不会释放登记。守卫按控制派发名额、控制登记、宿主登记的顺序归还资源。本地值只持有宿主登记，不妨碍单独停止控制期。需要宿主选择或路由的请求仍使用对应的准备与准入接口。
- **宿主插件边界（`keynexus-host::plugin`）**
  - 定义 `HostPluginAdapter`、`PluginAdmissionRequest`、`PluginCancellationToken`、`PluginAdmissionOutcome` 与 `validate_plugin_boundary`。
  - `LocalNexusRuntime::execute_plugin_dispatch` 与 `execute_plugin_route_dispatch` 在准入前校验插件是否证明请求边界（无法证明者最高只能为 `Bridge`，拒绝冒充 `NexusHost`/`RouteEgress` 并禁止取钥）。宿主持有固定容量 `AuthBuffer`，在 `enter_callback_scope` 内借出只读认证片段，阻断回调同步等待自己的 `stop()`。正常或错误返回时清零，Rust 展开时由缓冲析构清零。
  - 展开回归在发送回调收到合成认证后触发异常，检查已准入尝试无法再次触发发送、回调作用域已释放、原尝试仍保留宿主登记。外层停机在剩余登记归还前保持 `Draining`（排空中）。该用例核对 Rust 作用域及准入状态，缓冲清零另由核心缓冲测试验证。
- **FFI / 外部回调注销排空守卫（`ExternalCallbackHandle`）**
  - `LocalNexusRuntime::register_external_callback_handle()` 持有宿主 `Registration` 直至显式 `unregister()` 或 `Drop`；任一回调句柄未注销前，宿主停机保持 `Draining` 绝不报告 `Stopped` 或允许卸载；`invoke` 校验 `host_run_id` 并在回调作用域内拦截同步停机重入。

## 复跑命令

```bash
# 在 KeyFabric/KeyNexus 目录执行（支持独立克隆）
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo test --locked --test plugin_and_ffi_boundary
cargo test --manifest-path Cargo.toml --locked -p keynexus-host --features control --test control_admission guarded_
cargo test --locked --release --test zero_alloc_admission
cargo test --locked --release --test zero_alloc_route_admission
```

## 边界说明

- `guarded_` 用例在停止前、零等待超时、清空缓冲和释放守卫后分别检查两级登记及派发名额。租用值另测版本冲突清空旧输出、重复等待、控制重开不继承旧值。此处的占用快照只能证明析构前后的状态，不单独证明析构内部各步次序，也不代表真实网络已交付。
- 本切片交付 A 线持有的宿主插件最小权限接口、单槽 `RequestAdmitter` 与 FFI 回调注销/排空语义边界。
- 两侧 `*-ffi` C ABI 封装、Go/magpie 跨语言调用验证与发布制品打包归 B 线 KF-18 / KF-20，基于本页与前序 A 线已评审宿主入口接入。
