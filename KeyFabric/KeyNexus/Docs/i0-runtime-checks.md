# I0 · 运行时切片验收

KF-03 / KF-05 的本地验收切片覆盖合成时间判定、回环 HTTPS 交接、代际隔离、资源池满额与停机排空。下列命令适用于主仓库的 `KeyFabric/KeyNexus/` 目录和独立镜像的根目录，使用 Rust 1.85+ 和 .NET 10 SDK。

```text
cargo test --manifest-path Tests/runtime/Cargo.toml --locked
dotnet run --file Tests/runtime/VerifyHttpsHandoff.cs
```

## 控制登记、配对和绑定

```text
cargo test --manifest-path Tests/runtime/Cargo.toml --locked --test control_pairing
```

确定性夹具用合成身份、文件发布事件和可控时间检查监听就绪、残留登记、单次确认、容量拒绝、原批准重取、已用材料、代际与连接占位。已绑定操作分别核对当前方法权限。系统目录、实际握手和对端身份由 KF-06、KF-12 验收。

## RT-01 · 可控时间

```text
cargo test --manifest-path Tests/runtime/Cargo.toml --locked --test runtime_clock
```

使用显式时间区间和确定的事件顺序覆盖截止前、恰到、超过、量化误差、运算溢出、grant 截止、最小有效租期和取样后失信。依赖控制的决定在时钟失信后拒绝。独立的本地准入与急停仍可用。

## RT-02 · HTTPS 准入与交接

客户端在回环地址上建立连接，按测试信任链和 TLS 主机名验证接收方，再在同一连接交接单次合成请求。人工屏障固定撤权与交接的先后顺序。接收方记录实际收到的请求，输出仅包含用例结果。

| 撤权时点 | 验收结果 |
|---|---|
| 准入前 | 当前尝试被拒绝。 |
| 准入后、交接前的可取消点 | 当前尝试取消并清理认证缓冲，假上游接收计数为零。 |
| 客户端完成 TLS 写入后，接收方读取前 | 放行假上游读取后，记录一次带合成认证的请求。 |

三种顺序中的撤权都须阻断后续尝试取得旧值。主机名不匹配和证书链不受信任时，握手须失败，接收方得到零条 HTTP 请求。

## KF-03 · 发送准入与重开

```text
cargo test --manifest-path Tests/runtime/Cargo.toml --locked --test send_admission --test runtime_reopen
```

`send_admission` 用合成拨号记录检查实际对端、认证绑定、凭证版本和控制代际是否属于同一尝试。它交错撤权、最终取时、连接变化和认证缓冲交接。`runtime_reopen` 检查只重开控制期时保留本地 slot、基线、选择和 `rev`，并验证旧外部状态失效。宿主重开创建新的运行代际，旧任务只能清理原登记。真实 RSS、平台挂起误差和生产传输性能留待后续实测。

```text
cargo test --manifest-path Tests/runtime/Cargo.toml --locked --test control_pairing
```

`control_pairing` 是配对工作项的宿主夹具，此处一并作为控制门控、旧 grant 退场和新控制代际显式授权的前置回归。

## RT-03 至 RT-05 · 代际、容量与排空

```text
cargo test --manifest-path Tests/runtime/Cargo.toml --locked --test runtime_identity --test runtime_capacity --test lifecycle
```

| 向量 | 夹具观察 |
|---|---|
| RT-03 | 同名、同版本重建且复用池下标时，旧任务无法提交。迟到回调只归还原登记，旧引用要等最后一个持有者归还才可回收。更换宿主运行期后，旧任务不能使用编号相同的新登记。 |
| RT-04 | 已发 ID 记录耗尽时拒绝新批准，仍能查询有效 grant 的原回执。退休投影池满时暂缓发布，本地急停可独立提交。读者和清理任务以任一顺序归还后，最后一次归还才释放额度。 |
| RT-05 | 子任务须先取得宿主和控制两边的登记才能接手清理。停止请求、短许可归零和清理结束分别观察。回调可以请求停止，等待会拒绝包含自身的排空。控制域排空后，宿主可继续跟踪已完成认证交接的业务。 |

这些 Rust 夹具使用缩小的合成池和确定性事件，以有限状态探索检查登记、许可和停止的交错。完整 I0 仍需实机挂起和唤醒、实际实现的容量及性能证据、剩余 wire 契约和独立评审。 [运行时向量](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/27-runtime-lifecycle-contract.md#5-首批可复现反例) · [M0 冻结产物](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/24-implementation-contract-audit.md#m0-冻结产物)
