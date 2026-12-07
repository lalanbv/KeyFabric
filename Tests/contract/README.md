# I0 · 凭证请求对照检查

KF-02 / KF-04 的首个可复跑切片。它验证 [请求契约候选](../../Contracts/keyfabric/0/README.md) 的帧边界、字段类型、规范字节和固定 MAC，不涉及真实 IPC、TLS、凭证、授权或状态提交。

## 复跑

从 KeyFabric 根目录执行，需要 Python 3.11+ 和 .NET 10 SDK；不使用第三方库或服务账号。

```text
python Tests/contract/verify_requests.py
dotnet run --file Tests/contract/VerifyRequests.cs
```

Python 用 `json` 的成员对钩子和候选 schema；C# 用 `System.Text.Json` 并按文字合同独立检查结构和字节布局，不读取 schema 或调用 Python。两者分别与同一份固定预期比较，任何不符都以非零状态退出，仅报告向量名，不输出帧、规范明文或 MAC。不要使用真实 Key，也不要用一侧解码器覆盖向量预期。

- 正向检查：六个请求方法、满帧长、最大 `u64`、四种凭证写的规范字节和 MAC。重排/转义/换连接编号仍等价；换 `Acquire.mode` 不等价。
- 负向检查：截断、超长、尾随数据、嵌套、无效编码、重复成员、未知字段、错类型及非规范 ID 等。

两个验证器通过只说明该候选切片的对照结果。完整 wire、权限和未知结果合同仍需补齐并独立评审，之后才能冻结候选并分发到两个子树。这里不关闭 I0，也不放行 SDK 开发阶段的生产路径。
