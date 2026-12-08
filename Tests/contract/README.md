# I0 · 凭证请求、应答与恢复检查

KF-02 / KF-04 的离线检查覆盖七个凭证方法的帧边界、字段类型、写入规范字节、固定 MAC 与应答关联。另用确定性夹具检查未知写入恢复。 [契约候选](../../Contracts/keyfabric/0/README.md)

## 请求向量

从 KeyFabric 根目录执行。主验证器使用 Rust 1.85+，独立对照需要 Python 3.11+ 和 .NET 10 SDK。向量只含合成资料。

```text
cargo run --manifest-path Tests/contract/Cargo.toml --locked
python Tests/contract/verify_requests.py
dotnet run --file Tests/contract/VerifyRequests.cs
```

Rust 用类型化字段检查结构和字节布局。Python 用 `json` 的成员对钩子和候选 schema。C# 用 `System.Text.Json` 按文字合同独立检查。三个实现分别对照同一份固定预期，差异以向量名和非零退出码报告。维护向量时保持预期独立于被测解码器。

- 正向检查：七个请求方法、满帧长、最大 `u64`、四种凭证写的规范字节和 MAC。重排/转义/换连接编号仍等价；换 `Acquire.mode` 不等价。
- 负向检查：截断、超长、尾随数据、嵌套、无效编码、重复成员、未知字段、错类型及非规范 ID 等。

## 应答向量

从仓库根目录复跑同一份固定预期。

```text
cargo run --manifest-path Tests/contract/Cargo.toml --locked --bin verify_responses
python -B Tests/contract/verify_responses.py
```

Rust 按类型化结果独立校验，Python 读取候选 schema 校验闭对象。每条向量提供当前请求的本地上下文、长度前缀、精确正文和固定预期。两个工具均以向量名报告差异，并以非零状态退出。

- 正向覆盖绑定、四种写成功回执、已受理冲突、查询原回执、未见及已过期，以及各方法可见的顶层拒绝。
- 负向覆盖帧边界、重复或额外成员、空值、错误分层、错误请求 `id` 和 `seq` 以及不匹配原方法的回执。向量同时区分无法解码或关联的应答与合法的顶层错误。 [应答契约](../../Contracts/keyfabric/0/credential-responses.md)
- `GetSlot` 另检查目标四元组、必填的可空字段、版本关系、能力依赖、标签字节边界和租约可见字段。 [槽位快照契约](../../Contracts/keyfabric/0/slot-snapshot.md)

## Rust 恢复验收

```text
cargo test --manifest-path Tests/contract/Cargo.toml --locked --test recovery
cargo test --manifest-path Tests/contract/Cargo.toml --locked
```

恢复验收使用确定性夹具执行 [恢复契约候选](../../Contracts/keyfabric/0/write-recovery.md)。验收点包含以下检查。

- 原写和重发按两种顺序到达，服务端 `highWater` 和业务版本各只推进一次。
- `notSeen`、顶层错误、迟到回复、断线和超期均须保留适用的写阻断。查询与重发次数有界。
- 结果到期后须刷新并确认，撤权后恢复须匹配旧作用域的宿主证明，并完成新配对、刷新和确认。
- 暂停外写时仍可按当前权限查询保留结果。结果池满保留序号，已受理冲突消耗序号，`u64` 序号耗尽后停止发号。

第一轮检查点以同一候选的请求、应答对照结果和合成恢复测试作为证据。完整 wire、平台证据和独立评审仍属于 I0 冻结门禁。 [M0 冻结产物](../../Docs/24-implementation-contract-audit.md#m0-冻结产物)

## 运行时切片

Rust 全套测试包括 RT-01 的确定性时间检查和 RT-03 至 RT-05 的代际、容量与排空模型。RT-02 使用独立的 .NET 入口复跑本机 HTTPS 交接。 [运行时切片复跑说明](../support/README.md)
