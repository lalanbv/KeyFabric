# I0 · 凭证请求与恢复检查

KF-02 / KF-04 的首个可复跑切片。它验证 [请求契约候选](../../Contracts/keyfabric/0/README.md) 的帧边界、字段类型、规范字节和固定 MAC，不涉及真实 IPC、TLS、凭证、授权或状态提交。

## 请求向量

从 KeyFabric 根目录执行。主验证器使用 Rust 1.85+，独立对照需要 Python 3.11+ 和 .NET 10 SDK。向量只含合成资料。

```text
cargo run --manifest-path Tests/contract/Cargo.toml --locked
python Tests/contract/verify_requests.py
dotnet run --file Tests/contract/VerifyRequests.cs
```

Rust 用类型化字段检查结构和字节布局。Python 用 `json` 的成员对钩子和候选 schema。C# 用 `System.Text.Json` 按文字合同独立检查。三个实现分别对照同一份固定预期，差异以向量名和非零退出码报告。维护向量时保持预期独立于被测解码器。

- 正向检查：六个请求方法、满帧长、最大 `u64`、四种凭证写的规范字节和 MAC。重排/转义/换连接编号仍等价；换 `Acquire.mode` 不等价。
- 负向检查：截断、超长、尾随数据、嵌套、无效编码、重复成员、未知字段、错类型及非规范 ID 等。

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

该验收点覆盖离线请求向量及合成恢复顺序。完整 wire、跨端集成与独立评审仍属于 I0 冻结门禁。
