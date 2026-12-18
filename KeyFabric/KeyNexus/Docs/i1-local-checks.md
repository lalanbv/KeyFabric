# I1 · KeyNexus 本地切片复跑（KF-08 / KF-09）

本文档记录 A 线 I1 本地闭环实现切片（KF-08 `keynexus-types` + `keynexus-core` 与 KF-09 `keynexus-host`）的复跑命令和覆盖边界。下列命令在主仓库的 `KeyFabric/KeyNexus/` 目录和独立 KeyNexus 镜像根目录均可直接执行，要求 Rust 1.85+。

> 本切片仅覆盖无 KeyScout、无控制监听、纯本地内存模式的宿主闭环，**不表示 M0/I0 已正式冻结、I2 双进程控制已完成，或生产 SDK 已达发布门禁**。

## 复跑命令

从 `KeyFabric/KeyNexus/`（或独立镜像根目录）执行：

```text
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo test --locked -p keynexus-host --test local_https_e2e
cargo test --locked --release --test zero_alloc_admission
```

从 KeyFabric 仓库根目录执行：

```text
cargo fmt --manifest-path KeyFabric/KeyNexus/Cargo.toml --check
cargo clippy --manifest-path KeyFabric/KeyNexus/Cargo.toml --locked --all-targets -- -D warnings
cargo test --manifest-path KeyFabric/KeyNexus/Cargo.toml --locked
cargo test --manifest-path KeyFabric/KeyNexus/Cargo.toml --locked -p keynexus-host --test local_https_e2e
cargo test --manifest-path KeyFabric/KeyNexus/Cargo.toml --locked --release --test zero_alloc_admission
```

## 覆盖范围

| 切片与 Crate | 验收内容 | 对应门禁 |
|---|---|---|
| KF-08 · `keynexus-types` | 无 I/O 值类型、固定容量常量、受限 ASCII/UTF-8 标签（禁用 `Cc` 与双向控制字符，保留 `U+200D`/`U+2028`）、16 字节规范 base64url ID、`CanonicalDestination`、`ProviderBinding`、`SlotAccessPolicy` 约束与非秘密快照。 | G1、G4 |
| KF-08 · `keynexus-core` | `SecretInput`/`SecretBuffer`/`AuthBuffer`/`RevealBuffer`（`zeroize` 清零、禁止明文 `Debug`/`Clone`）、原子 `RuntimeGate`（登记/短许可、双等待者封闭与排空、超时保持 `Draining`、回调重入拒绝、`Host -> Control` 双许可退让）、固定容量池 `BoundedPool`、`SlotCore` 本地动作与 G17 空槽急停/版本上限关闭；release 计数分配器验证 256B/4096B 成功、全部拒绝路径与 8 线程同槽争用逐次零堆分配。 | G1、G16、G17 |
| KF-09 · `keynexus-host` | `NexusBuilder::start_local`（无 IPC/监听/登记）、多配置与零/多模型目录、显式选择与改名不破派发、模型禁用/宿主级模型阻断不静默改选且删除重建不绕过阻断、非秘密水位订阅、排空超时重试与无状态重开（新 `HostRunId`、拒绝旧句柄）；双回环 TLS 1.3 假 HTTPS 上游核对路径、合成 Key 和模型分别送达，覆盖零模型、错 CA/SNI、选择切换及准入前急停。 | G5、G8、G16、G17 |

`local_https_e2e` 在同一个本地 profile 中给两条配置各绑定一个 `localhost` 端口及一套独立证书。B 完成 TLS 握手后、尚未准入时明确切换到 A，旧请求被拒绝，只有新请求到达 A。切回 B 不重设 Key；随后 B 急停不影响 A。两端分别断言收到的完整请求数、路径、认证和请求正文；这是合成接收证据，不验证生产网络、上游或控制器。合入源取证见 [KF-09 工单](https://github.com/lalanbv/KeyFabric/issues/125)。

## 未覆盖项

- 外部控制运行期、本机 IPC/mTLS、同槽多 grant 受理与 `GetKey` 外部读取（留待 KF-10 至 KF-12 / I2）。
- 供应商方言探测、大目录分页、共享/复制与回合/路由适配（留待 I3–I6）。
- 生产环境 RSS、长跑、C ABI 与平台休眠实测（留待对应阶段门禁与 [交付门禁](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/07-validation.md)）。
