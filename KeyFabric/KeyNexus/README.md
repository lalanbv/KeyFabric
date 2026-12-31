# KeyNexus

KeyNexus 是 KeyFabric 的原生 Rust「插座」SDK。应用无需 KeyScout 即可设置、查看和选择 API Key，按当前 Base URL 和协议测试连接、获取模型，并通过已有客户端或可选 Rust 适配器调用 AI。一个应用可并列原有、自设和同一 Scout 管理的多条外部配置，每条配置可关联零到多个模型，由宿主用户选择。[多配置设计](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/17-multi-config-catalog.md)

> Host-side Rust SDK for opt-in, scoped API key configuration and zero-allocation credential admission.

## 工作区结构

本目录可独立克隆、构建与测试（路径依赖仅限于本目录内）：

- `crates/keynexus-types`：无 I/O 的 ID、标签、绑定、出站策略、审计事件、错误码与非秘密快照类型。
- `crates/keynexus-core`：固定容量 `SecretBuffer` / `AuthBuffer` / `RevealBuffer`、Slot 状态机、单调时钟与 Release 零堆分配准入核。
- `crates/keynexus-plugin-api`：独立版本化的受信宿主插件契约（`PLUGIN_API_VERSION = 0`），仅依赖 `keynexus-types`。
- `crates/keynexus-host`：权威宿主目录、显式选择、既有路径共存、可控回合、路由投影兼容、本地持久化与可选 `control`（`--features control`）外部控制及 `keyfabric/0` 线协议派发。
- `crates/keynexus-ai`：可选供应商适配器，对宿主准入的单次请求做 HTTPS 连接、探测和模型目录读取。候选实现，仅用合成上游验证。
- `crates/keynexus-ffi`：宿主的 C ABI，覆盖本地设置、选择与逐次受管请求，开启 `control` 后另有对外管理。候选实现，ABI 未冻结。[说明](Docs/i6-host-c-abi-checks.md)

## 快速复跑

```bash
# 在 KeyFabric/KeyNexus 目录执行
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked
cargo test --locked --all-features
cargo test --locked --release --test zero_alloc_admission
cargo test --locked --release --test zero_alloc_route_admission
```

从宿主 API、原生 AI 接入和分阶段验收开始。 [KeyNexus 文档](Docs/README.md)

- 纯本地模式为默认构建，不编译外部控制运行期，不创建控制监听；AI 适配器不负责路由、代理或故障转移。[端点及模型](Docs/16-provider-catalog.md)
- 宿主路由兼容模块原生支持 CC Switch 的直连、路由、聚合，以及 magpie 的路由和路由组。真实发送方按所选绑定逐次准入；入口与网关成员分开，调度和转发仍由数据面执行。[路由兼容合同](Docs/11-routing.md)
- 已有宿主可保留原设置、存储和客户端，也可显式采用指定原有条目。原生应用按真实请求边界热更新。[既有应用接入](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/14-existing-app-integration.md)
- Slot 策略可原位切换并在变更前预览对未失效 grant 的能力影响：私有可按开关定向授权、查询和管理，不自动发现或外部取钥；公有 `GetKey` 需独立授权与当次批准。多个控制方各用 grant、序号与结果。外部活动 Key 不落盘、不随重启恢复。[访问策略](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/15-visibility-getkey-sharing-hotreload.md) · [Rust SDK](Docs/rust-sdk.md) · [恢复合同](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/18-implementation-review.md#持久化与恢复)
- 急停立即阻断该 slot 的新准入。保存的 Nexus Key 可在下次启动应用，无需重输。自动恢复须有宿主批准和完整退场证据。[恢复合同](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/18-implementation-review.md#可选的本地自动恢复)
- 本仓库发布主库中的对应 subtree。请在主库提交问题和变更。[KeyFabric 源目录](https://github.com/lalanbv/KeyFabric/tree/main/KeyFabric/KeyNexus)
