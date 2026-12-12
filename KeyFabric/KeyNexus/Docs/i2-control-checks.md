# I2 · KF-10 Nexus 控制受理复跑说明

本页说明 A 线 `KF-10`（`keynexus-types`、`keynexus-core`、`keynexus-host` 的控制受理状态机、多 grant、CAS、租约到期、有界回执池、撤权与专用 `GetKey` 双栅栏）在独立 `KeyNexus` 工作区内的复跑方式。本切片不含 OS IPC、平台时钟实现或真实控制 TLS 传输（由 B 线 `KF-12` 接入）。

## 覆盖范围

| 模块 | 覆盖内容 |
|---|---|
| `keynexus-types` | `InstanceId` / `EpochId` / `GrantId` / `LeaseId` / `OfferId` / `ReadId` / `ConfirmationTicketId`、`CertFingerprint`、`GrantCapabilities` 依赖校验、`PairingOffer` / `PairingApproval` / `BindingConfirmation`、`ExternalSlotSnapshot`（含 `SelfLease`/`OtherLease` 掩码）、`OperationOutcome` / `OperationQueryResult`、控制容量上限与错误码。 |
| `keynexus-core` | 区间单调时钟 `ClockSample` 与一次性控制时钟失信闩锁 `ControlClockGuard`（`27` §2）；无外部依赖的纯 Rust SHA-256 / HMAC-SHA-256 与常量时间比对（对齐 `credential-requests-4` 五条黄金 MAC 向量）；单槽多 grant（上限 8）、每可写 grant 8 槽回执池、惰性到期结算、单次 `RemoveGrant`、`BlockAndDisarm`、`GetKey` 双栅栏，以及 `Leased` 路径零堆分配准入验证。 |
| `keynexus-host` | `LocalNexusRuntime::start_control` / `stop_control`、`ControlRuntime` 配对确认窗口（60s / `BUSY` / 取消 / 2048 已用记录 / 丢失重取）、`ApproveConfigTargets` 逐行建档（最多 8 行，部分失败不留残余且不改宿主选择）、预绑定（4）与已绑定（12）连接分池、`GetSlot` / `Acquire` / `Rotate` / `Renew` / `Release` / `GetOperation` / `GetKey` 受理，以及 `Leased` 尝试与控制停机重开的排空隔离（RT-05）。 |

## 复跑命令

在完整 `KeyFabric` 仓库根目录或独立 `KeyNexus` 镜像根目录均可直接执行（下以仓库根目录为例）：

```bash
cargo fmt --manifest-path KeyFabric/KeyNexus/Cargo.toml --check
cargo clippy --manifest-path KeyFabric/KeyNexus/Cargo.toml --locked --all-targets --all-features -- -D warnings
cargo test --manifest-path KeyFabric/KeyNexus/Cargo.toml --locked --all-features
cargo test --manifest-path KeyFabric/KeyNexus/Cargo.toml --locked --release -p keynexus-core --test zero_alloc_admission
```

## 当前边界与待补项

- 本切片使用确定性 `ManualClock` 与合成身份验证宿主权威决定点，不声明已验证 Windows/Linux 实机挂起时钟、OS ACL、命名管道/Unix socket 或 mTLS/ALPN 传输（归 `KF-06` 与 `KF-12`）。
- 6 个设置控制方法（`ListSettings`、`PreviewConfig`、`ListSettingModels`、`CreateSetting`、`CopySetting`、`UpdateOwnSetting`）的设置所有权、对象 ACL 与跨 grant 共享将在后续 `KF-15` 落地。
- 相关契约见 [本机协议](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/04-protocol.md)、[多控制方接管](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/10-multi-control.md) 与 [运行时生命周期合同](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/27-runtime-lifecycle-contract.md)。
