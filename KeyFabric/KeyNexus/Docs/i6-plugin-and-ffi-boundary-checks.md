# I6 · 宿主插件最小权限入口、`RequestAdmitter` 与 FFI 回调排空边界复跑说明（G16）

本页记录 A 线 **宿主插件入口、`RequestAdmitter` 与 FFI/外部回调排空边界** 在 `KeyFabric/KeyNexus/` 独立仓库内的实现范围与复跑命令，对应 [Rust 应用 API](rust-sdk.md#宿主插件)、[G16 门禁](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/07-validation.md#新增失效与过载向量) 与 [两人开发计划](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/29-two-person-development-plan.md#2-写入责任与交界)。

## 已实现范围

- **最小权限请求准入句柄（`RequestAdmitter`）**
  - `LocalNexusRuntime::request_admitter(slot_id)` 返回仅限单 slot 本地 `Baseline` 凭证准入的 `RequestAdmitter`（`admit_auth_into` / `admit_auth_with_rev_into`），静态隔离策略修改、`GetKey`、grant 审批与路由配置入口；校验 `host_run_id`、`slot_id`、`binding_id` 与可选 `expected_credential_rev`，所有失败路径均清空 `AuthBuffer`。
- **宿主插件边界（`keynexus-host::plugin`）**
  - 定义 `HostPluginAdapter`、`PluginAdmissionRequest`、`PluginCancellationToken`、`PluginAdmissionOutcome` 与 `validate_plugin_boundary`。
  - `LocalNexusRuntime::execute_plugin_dispatch` 与 `execute_plugin_route_dispatch` 在准入前校验插件是否真实证明请求边界（无法证明者最高只能为 `Bridge`，拒绝冒充 `NexusHost`/`RouteEgress` 并禁止取钥），在宿主内部分配固定容量 `AuthBuffer` 并在 `enter_callback_scope` 内调用插件（阻断回调重入 `stop()` 死锁），返回后无条件清零秘密缓冲。
- **FFI / 外部回调注销排空守卫（`ExternalCallbackHandle`）**
  - `LocalNexusRuntime::register_external_callback_handle()` 持有宿主 `Registration` 直至显式 `unregister()` 或 `Drop`；任一回调句柄未注销前，宿主停机保持 `Draining` 绝不报告 `Stopped` 或允许卸载；`invoke` 校验 `host_run_id` 并在回调作用域内拦截同步停机重入。

## 复跑命令

```bash
# 在 KeyFabric/KeyNexus 目录执行（支持独立克隆）
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo test --locked --test plugin_and_ffi_boundary
cargo test --locked --release --test zero_alloc_admission
cargo test --locked --release --test zero_alloc_route_admission
```

## 边界说明

- 本切片交付 A 线持有的宿主插件最小权限接口、单槽 `RequestAdmitter` 与 FFI 回调注销/排空语义边界。
- 两侧 `*-ffi` C ABI 封装、Go/magpie 跨语言调用验证与发布制品打包归 B 线 KF-18 / KF-20，基于本页与前序 A 线已评审宿主入口接入。
