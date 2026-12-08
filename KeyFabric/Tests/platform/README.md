# KF-06 · 平台证据探针

KF-06 的跨组件平台用例。首批覆盖 Windows x64 的时间源、命名管道和运行目录，用合成数据核对 [到期时间与平台合同](../../Docs/27-runtime-lifecycle-contract.md#2-到期时间与平台合同)、[端点命名](../../Docs/04-protocol.md#1-登记发现配对) 和 [平台约束](../../Docs/05-security.md#配对与平台约束)。探针不是生产 transport，不处理真实凭证，不建立 TLS。Linux x64（Unix socket、`SO_PEERCRED`、目录权限、`CLOCK_BOOTTIME`）待补。

## 复跑

从仓库根目录执行，需要 Rust 1.85+ 和 Windows 10/11 x64。

```text
cargo run --manifest-path KeyFabric/Tests/platform/Cargo.toml --locked -- all
```

输出每行一个判定：`PASS`、`FAIL`、`INFO`（记录观察值）、`MANUAL`（需要人工环境）。有 `FAIL` 时退出码为 1。也可以分项运行 `env`、`time resolution`、`pipe`、`rundir`。

### 睡眠与休眠（需人工操作）

```text
cargo run --manifest-path KeyFabric/Tests/platform/Cargo.toml --locked -- time mark <标记文件>
# 让电脑睡眠或休眠至少 60 秒，再唤醒
cargo run --manifest-path KeyFabric/Tests/platform/Cargo.toml --locked -- time compare <标记文件>
```

`compare` 用 `QueryInterruptTimePrecise − QueryUnbiasedInterruptTimePrecise` 估算挂起时长，再把各时钟的差值与墙钟对照。挂起不足 5 秒时只记作无睡眠对照。墙钟可能被 NTP 调整，容差取 2 秒或 0.5% 中的较大者。睡眠（S3）与休眠（S4）分别记录一次。

## 判定与合同

| 项目 | 判定 | 对应合同 |
|---|---|---|
| `clock.*.monotonic` | 连续读取不倒退，记录最小与最大步进、读取开销。 | 27 §2：控制时钟须单调，记录可信误差。 |
| `since_boot.sleep_bias` | 开机以来 interrupt time 比 unbiased time 多出的累计挂起时长。 | 27 §2：区分含睡眠与不含睡眠的时钟。 |
| `time.interrupt_precise.includes_sleep` | 挂起前后 `QueryInterruptTimePrecise` 差值与墙钟一致。 | 27 §2：Windows 候选须含睡眠。 |
| `time.unbiased.excludes_sleep` | `QueryUnbiasedInterruptTimePrecise` 差值比墙钟少挂起时长。 | 27 §2：不能替代。 |
| `time.tick64`、`time.qpc` | 记录是否含睡眠；QPC 即 `std::time::Instant` 的来源。 | 27 §2：`GetTickCount64` 粒度、`Instant` 不作 lease 时钟。 |
| `endpoint.name` | `\\.\pipe\keyfabric-<32 位小写十六进制>`。 | 04 §1 |
| `pipe.create`、`dacl.readback` | 首实例、拒绝远程、受保护 DACL 仅授予登录 SID。 | 05：显式 DACL、登录 SID、`PIPE_REJECT_REMOTE_CLIENTS`。 |
| `squat.*` | 同名二次创建、名称被他人抢先占用时，宿主创建均失败。 | 05：端点占用只对本实例。 |
| `dacl.default` | 记录不指定安全描述符时的默认 DACL。 | 说明显式 DACL 的必要性。 |
| `peer.*` | 跨进程客户端以 `GENERIC_READ \| FILE_WRITE_DATA` 打开；服务端核对 PID、会话、用户 SID 和登录 SID；读到首帧前不能模拟客户端。 | 05：核验对端令牌，客户端不请求通用写权限。 |
| `dacl.other_logon_denied` | 去掉登录 SID 的同用户令牌打开被拒绝，近似另一登录会话。 | 05：登录 SID 边界。 |
| `rundir.*` | 在 `%TEMP%` 下建立同构的 `KeyFabric\run\<logon-sid>`，受保护 DACL 仅授予当前用户，回读后删除。 | 05：Local AppData 运行目录。 |

`MANUAL` 项需要第二台机器、第二个账户或另一交互会话，探针只列出待验证内容。真实 TLS/ALPN、实际连接上限和重解析点处理在 KF-12 验收。
