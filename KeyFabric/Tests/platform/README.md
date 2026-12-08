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

## Windows x64 实测记录

2026-12-09（北京时间），一台物理机：Windows 11 x64 build 26200，CPUID hypervisor 位为 0，Rust 1.100.1。`powercfg /a` 报告支持 S3、休眠和混合睡眠，不支持 S0 低电量待机。记录只含汇总值，不含本机 SID 或路径。

### 连续读取

| 时钟 | 步进 | 单次读取 | 倒退 |
|---|---|---|---|
| `QueryInterruptTimePrecise` | 最小 100 ns | 约 30 ns | 0 |
| `QueryUnbiasedInterruptTimePrecise` | 最小 100 ns | 约 28 ns | 0 |
| `QueryInterruptTime`、`QueryUnbiasedInterruptTime` | 约 0.5 ms | 约 30 ns | 0 |
| `GetTickCount64` | 15–16 ms | 约 50 ns | 0 |
| QPC（`std::time::Instant`） | 最小 100 ns | 约 36 ns | 0 |

### 挂起前后

系统日志确认每次挂起的类型（Kernel-Power 42 的 `TargetState`）。偏差为该时钟差值减去墙钟差值。

| 挂起 | 日志时长 | 探针估计的挂起 | `QueryInterruptTimePrecise` | `QueryUnbiasedInterruptTimePrecise` | `GetTickCount64` | QPC |
|---|---|---|---|---|---|---|
| S3 睡眠（`TargetState=4`） | 116.4 s | 105.6 s | 偏差 0.0 ms | 少计 105.6 s | 偏差 −3.8 ms | **偏差 +18.7 ms** |
| S4 休眠（`TargetState=5`，恢复引导） | 116.5 s | 110.6 s | 偏差 0.0 ms | 少计 110.6 s | 偏差 +0.4 ms | **偏差 +2810.8 ms** |

日志时长从开始准备挂起计起，探针估计值只含 CPU 实际挂起的时间，因此略短。另以开机以来的累计值交叉核对：`interrupt − unbiased` 为 173365.3 s，同期系统日志中两次 S3 睡眠时长之和为 173377.4 s。

结论：本机 `QueryInterruptTimePrecise` 在 S3 和 S4 后均与墙钟一致，`QueryUnbiasedInterruptTimePrecise` 不计挂起，与 27 §2 的候选和排除一致。QPC 在 S4 恢复后多计约 2.8 s，不宜作为 lease 时钟。单台设备、每种状态各一次的样本不构成可信误差界。

### 「睡眠」不一定挂起

本机注册表 `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power\AwayModeEnabled` 为 `1` 时，开始菜单的「睡眠」三次都进入离开模式（Kernel-Power 59），系统保持 S0 运行。这期间 `interrupt − unbiased` 恒为 0，各时钟与墙钟一致，没有误判为挂起。`powercfg /requests` 另显示远程桌面类程序和 USB 音频流的 SYSTEM 请求。S3 数据是在管理员临时将该值改为 `0` 后取得的，测试后已恢复。宿主不能把用户点击「睡眠」当作发生了挂起，时间判定只依据时钟本身。

### 待补与阻断

| 项目 | 状态 |
|---|---|
| Linux x64：Unix socket、`SO_PEERCRED`、`0700`/`0600` 目录、`CLOCK_BOOTTIME`、suspend | 未实现，无可用环境 |
| 其他 Windows 账户、其他交互会话、远程客户端 | `MANUAL`，需人工环境 |
| 可信误差界 | 需要更多设备与重复样本。由 A 在 M0 冻结时决定取值和采样要求 |
| 锁屏、混合睡眠、Modern Standby 设备、虚拟机暂停与快照恢复 | 未测 |
| Rust 1.85 实际编译 | 未运行 |
