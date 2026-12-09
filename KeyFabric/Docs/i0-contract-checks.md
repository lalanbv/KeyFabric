# I0 · 凭证与设置的请求、应答及恢复检查

KF-02 / KF-04 的离线检查覆盖八个凭证方法及六个设置方法的帧边界、字段类型、写入规范字节、固定 MAC 与应答关联。确定性夹具覆盖未知写入恢复、分页代际和 `GetKey` 的批准、发送及交付边界。 [契约候选](Contracts/0/README.md)

## 请求向量

从主仓库根目录执行。主验证器使用 Rust 1.85+，独立对照需要 Python 3.11+ 和 .NET 10 SDK。向量只含合成资料。

```text
cargo run --manifest-path KeyFabric/Tests/contract/Cargo.toml --locked
python -B KeyFabric/Tests/contract/verify_requests.py
dotnet run --file KeyFabric/Tests/contract/VerifyRequests.cs
```

Rust 用类型化字段检查结构和字节布局。Python 用 `json` 的成员对钩子和候选 schema。C# 用 `System.Text.Json` 按文字合同独立检查。三个实现分别对照同一份固定预期，差异以向量名和非零退出码报告。维护向量时保持预期独立于被测解码器。

- 正向检查覆盖满帧长、最大 `u64`、七种写操作的规范字节和 MAC。重排、转义和更换连接编号保持规范写入字节等价。设置向量逐个验证五类编辑，校验操作集合重排后的规范字节一致，并校验变更方法和参数会改变写入字节。
- 负向检查：截断、超长、尾随数据、嵌套、无效编码、重复成员、未知字段、错类型及非规范 ID 等。

## 应答向量

从仓库根目录复跑同一份固定预期。

```text
cargo run --manifest-path KeyFabric/Tests/contract/Cargo.toml --locked --bin verify_responses
python -B KeyFabric/Tests/contract/verify_responses.py
```

Rust 按类型化结果独立校验，Python 读取候选 schema 校验闭对象。每条向量提供当前请求的本地上下文、长度前缀、精确正文和固定预期。两个工具均以向量名报告差异，并以非零状态退出。

- 正向覆盖绑定、四种写成功回执、已受理冲突、查询原回执、未见及已过期，以及各方法可见的顶层拒绝。
- 负向覆盖帧边界、重复或额外成员、空值、错误分层、错误请求 `id` 和 `seq` 以及不匹配原方法的回执。向量同时区分无法解码或关联的应答与合法的顶层错误。 [应答契约](Contracts/0/credential-responses.md)
- `GetSlot` 另检查目标四元组、必填的可空字段、版本关系、能力依赖、标签字节边界和租约可见字段。 [槽位快照契约](Contracts/0/slot-snapshot.md)
- `GetKey` 走专用结果校验，检查请求 `id`、当前批准版本、解码后的 Key 字节约束及额外或重复成员。成功输出仅含分类。 [受控读取候选](Contracts/0/get-key.md)
- 设置向量覆盖零模型、闭合投影、页序及字节上限、`CURSOR_STALE` 的方法范围、原设置目标和按原写解释的 `GetOperation` 回执。 [设置候选](Contracts/0/settings.md)

## 登记与配对材料

```text
cargo run --manifest-path KeyFabric/Tests/contract/Cargo.toml --locked --bin verify_pairing
python -B KeyFabric/Tests/contract/verify_pairing.py
cargo test --manifest-path KeyFabric/Tests/contract/Cargo.toml --locked --test control_framing
```

两套校验器对照五类材料的闭对象、长度、公开字段与跨材料关联。流式夹具覆盖拆包、合包、截断及读正文前拒绝超限。证书字段使用合成字节，实际证书链、平台身份和 TLS/ALPN 由双端联调验收。 [配对候选](Contracts/0/pairing.md) · [宿主配对决定点](../KeyNexus/Docs/i0-runtime-checks.md#控制登记配对和绑定)

## 设置分页验收

```text
cargo test --manifest-path KeyFabric/Tests/contract/Cargo.toml --locked --test settings_paging
```

夹具使用合成投影与离散时间。错目标、错方法、错模型设置或无当前查看权时统一拒绝，正确作用域的旧游标按合同报告失效。不可见条目的变更保持可见页，续页保持原截止。

## GetKey 批准与交付验收

```text
cargo test --manifest-path KeyFabric/Tests/contract/Cargo.toml --locked --test get_key
```

确定性夹具检查短缓冲、私有目标、批准错配和到期、容量不足、批准单次消费、发送前失效，以及客户端取消、错关联或截断时保持输出为空。真实 TLS 交接和查看缓冲清理由后续双端联调验证。

## Rust 恢复验收

```text
cargo test --manifest-path KeyFabric/Tests/contract/Cargo.toml --locked --test recovery
cargo test --manifest-path KeyFabric/Tests/contract/Cargo.toml --locked
```

恢复验收使用确定性夹具执行 [恢复契约候选](Contracts/0/write-recovery.md)。验收点包含以下检查。

- 原写和重发按两种顺序到达，服务端 `highWater` 和业务版本各只推进一次。
- `notSeen`、顶层错误、迟到回复、断线和超期均须保留适用的写阻断。查询与重发次数有界。
- 结果到期后须刷新并确认，撤权后恢复须匹配旧作用域的宿主证明，并完成新配对、刷新和确认。
- 暂停外写时仍可按当前权限查询保留结果。结果池满保留序号，已受理冲突消耗序号，`u64` 序号耗尽后停止发号。
- 设置写与凭证写共用序号和结果池。查询或重发先核对原设置操作所需的权限，再处理跨方法复用。同一 grant 的未知设置写会阻断后续凭证写及设置写。

第一轮检查点以同一候选的请求、应答对照结果和合成恢复测试作为证据。完整 wire、平台证据和独立评审仍属于 I0 冻结门禁。 [M0 冻结产物](24-implementation-contract-audit.md#m0-冻结产物)

RT-01 至 RT-05 在 KeyNexus 的宿主运行时验收中复跑。 [运行时切片复跑说明](../KeyNexus/Docs/i0-runtime-checks.md)

## KF-03 发送、预算和重开验收

```text
cargo test --manifest-path KeyFabric/KeyNexus/Tests/runtime/Cargo.toml --locked --test send_admission --test runtime_reopen
cargo test --manifest-path KeyFabric/KeyNexus/Tests/runtime/Cargo.toml --locked --test control_pairing
```

发送夹具覆盖实际对端与可信绑定的关联、锁内最终时间与权限复核、认证缓冲单次交接以及重拨重新准入。重开夹具覆盖控制期和宿主期的代际、排空、基线保留及迟到清理。逐池归属、计量和满额处置见 [运行预算候选](Contracts/0/runtime-budgets.md)。真实平台时钟、OS 身份、TLS/ALPN 和生产线程仍按 KF-05、KF-06、KF-12 取证。
