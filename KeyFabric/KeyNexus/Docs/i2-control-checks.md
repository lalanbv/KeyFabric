# I2 · KF-10 Nexus 控制受理复跑说明

本页说明如何在独立 `KeyNexus` 工作区复跑 A 线 `KF-10` 的宿主控制受理。覆盖多 grant（授权）、版本比较提交、租约到期、有界回执池、撤权与 `GetKey` 的两次宿主复核。

## 覆盖范围

| 模块 | 覆盖内容 |
|---|---|
| `keynexus-types` | `InstanceId` / `EpochId` / `GrantId` / `LeaseId` / `OfferId` / `ReadId` / `ConfirmationTicketId`、`CertFingerprint`、`GrantCapabilities` 依赖校验、`PairingOffer` / `PairingApproval` / `BindingConfirmation`、`ExternalSlotSnapshot`（含 `SelfLease`/`OtherLease` 掩码）、`OperationOutcome` / `OperationQueryResult`、控制容量上限与错误码。 |
| `keynexus-core` | 区间单调时钟 `ClockSample` 与一次性控制时钟失信闩锁 `ControlClockGuard`（`27` §2）；无外部依赖的纯 Rust SHA-256 / HMAC-SHA-256 与常量时间比对（对齐 `credential-requests-4` 五条黄金 MAC 向量）；单槽多 grant（上限 8）、每可写 grant 8 槽回执池、惰性到期结算、单次 `RemoveGrant`、`BlockAndDisarm`、`GetKey` 双栅栏，以及 `Leased` 路径零堆分配准入验证。 |
| `keynexus-host` | `LocalNexusRuntime::start_control` / `stop_control`、`ControlRuntime` 配对确认窗口（60s / `BUSY` / 取消 / 2048 已用记录 / 丢失重取）、`ApproveConfigTargets` 逐行建档（最多 8 行，部分失败不留残余且不改宿主选择）、预绑定（4）与已绑定（12）连接分池、`GetSlot` / `Acquire` / `Rotate` / `Renew` / `Release` / `GetOperation` / `GetKey` 受理，以及 `Leased` 尝试与控制停机重开的排空隔离（RT-05）。 |

## 复跑命令

从完整主库根目录先执行 `cd KeyFabric/KeyNexus`。独立镜像从镜像根目录直接执行下列命令。用 Rust 1.85.0 和项目当前稳定版分别复跑测试，并记录源提交、平台与实际用例数。格式与静态检查使用稳定版。

```bash
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked -p keynexus-host --features control --test control_admission
cargo test --locked --workspace --all-features
cargo test --locked --release -p keynexus-core --test zero_alloc_admission
```

## 宿主复跑与联调证据

- 宿主受理用确定性 `ManualClock` 与合成身份验证。优化模式的分配计数针对已初始化的核心准入和资源登记。 [本机协议](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/04-protocol.md) · [多控制方接管](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/10-multi-control.md)
- 取钥在宿主消费批准并复制，交给传输前再次复核。Scout 安全交付给调用者是第三个决定点，单独记录证据。 [运行时生命周期合同](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/27-runtime-lifecycle-contract.md)
- `ListSettings`、`PreviewConfig`、`ListSettingModels`、`CreateSetting`、`CopySetting` 与 `UpdateOwnSetting` 的对象所有权、访问控制、共享与分页按 KF-15 的宿主用例复跑。 [设置所有权复跑](i3-setting-ownership-checks.md)
- KF-12 的宿主传输入口提供分帧、连接时限、轮次与排空判定。Windows 和 Linux 的实际挂起时钟、平台身份与访问控制、系统端点及双进程 TLS 1.3 / ALPN 由 KF-06 和 KF-12 分别取得同源平台证据。 [宿主传输交接](i7-wire-plugin-and-feature-checks.md#kf-12-宿主传输交接)
