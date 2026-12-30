# KF-06 · 平台证据探针

KF-06 的跨组件平台用例。覆盖 Windows x64 的时间源、命名管道和运行目录，以及 Linux x64 的时间源、Unix socket 和运行目录，用合成数据核对 [到期时间与平台合同](../../Docs/27-runtime-lifecycle-contract.md#2-到期时间与平台合同)、[端点命名](../../Docs/04-protocol.md#1-登记发现配对) 和 [平台约束](../../Docs/05-security.md#配对与平台约束)。探针不是生产 transport，不处理真实凭证，不建立 TLS。FFI 只在 `src/win.rs` 与 `src/linux.rs` 中。

## 复跑

从仓库根目录执行，需要 Rust 1.85+，以及 Windows 10/11 x64 或 Linux x64。

```text
cargo test --manifest-path KeyFabric/Tests/platform/Cargo.toml --locked
cargo run --manifest-path KeyFabric/Tests/platform/Cargo.toml --locked -- all
```

输出每行一个判定：`PASS`、`FAIL`、`INFO`（记录观察值）、`MANUAL`（需要人工环境）。有 `FAIL` 时退出码为 1。也可以分项运行 `env`、`time resolution`、`rundir`，以及 Windows 的 `pipe` 或 Linux 的 `sock`。

探针先独占创建临时根目录；名称已占用时拒绝使用，不清理已有目录。正常结束时会报告清理失败。回归测试核对同名目录及其内容不受影响，以及提前退出时清理已创建的临时树。这不替代生产运行目录的句柄与链接检查。

### 睡眠与休眠（需人工操作）

```text
cargo run --manifest-path KeyFabric/Tests/platform/Cargo.toml --locked -- time mark <标记文件>
# 让电脑睡眠或休眠至少 60 秒，再唤醒
cargo run --manifest-path KeyFabric/Tests/platform/Cargo.toml --locked -- time compare <标记文件>
```

Windows 上 `compare` 用 `QueryInterruptTimePrecise − QueryUnbiasedInterruptTimePrecise` 估算挂起时长；Linux 上用 `CLOCK_BOOTTIME − CLOCK_MONOTONIC`，以 `systemctl suspend` 挂起，并核对 `boot_id` 以排除中途重启。两端都把各时钟的差值与墙钟对照。挂起不足 5 秒时只记作无睡眠对照。墙钟可能被 NTP 调整，容差取 2 秒或 0.5% 中的较大者。Windows 的睡眠（S3）与休眠（S4）分别记录一次。

### 重复取样（Windows，带网络时间参照）

[`suspend_round.py`](suspend_round.py) 完成一轮 S3 或 S4 取样，并按 [复验交接](https://github.com/lalanbv/KeyFabric/issues/5) 的口径给出区间。需要 Python 3.11+ 和网络，不需要先编译探针。脚本会向三个公共 NTP 服务器各发少量请求，请求中不含本机时间。

```text
python -B KeyFabric/Tests/platform/suspend_round.py check
python -B KeyFabric/Tests/platform/suspend_round.py run --mode control
python -B KeyFabric/Tests/platform/suspend_round.py run --mode s4
python -B KeyFabric/Tests/platform/suspend_round.py run --mode s3
python -B KeyFabric/Tests/platform/suspend_round.py report <原始记录>...
```

`s3`、`s4` 会让整台电脑挂起，运行前先保存工作。脚本确认后才挂起；屏幕熄灭后至少等 90 秒再唤醒，回到原窗口等待结果。`check` 和 `control` 不挂起。

- **轮次与等待。** `--planned` 指事先计划的正整数轮数，默认 3。无效轮次也会占号，补测序号可以超过计划数。`--control-seconds` 默认 5 秒，必须是系统支持的有限非负等待时长。参数检查在请求权限和创建记录之前完成。
- **离开模式。** `AwayModeEnabled` 为 `1` 时 `s3` 拒绝运行。在管理员终端加 `--disable-away-mode`，脚本会在本轮临时改为 `0`，结束或出错时恢复并回读。原值先写入记录目录；如果中途断电或窗口被关闭，以管理员运行 `restore-away-mode` 恢复，恢复前不能开始新的一轮。
- **恢复失败。** 备份未能完整写入时不会改动设置。若恢复写入或回读失败，脚本保留原备份。若备份已损坏，请根据原始记录核对设置，脚本不会猜测原值或覆盖备份。
- **连续取样。** 请求挂起前先在主线程取样，随后保留首次墙钟跳变前的一份样本和跳变后最多 50 份样本。连续读钟失败会记入 `watch_error`，该轮无效。网络查询失败逐次记录，参照采集线程异常时中止本轮。墙钟跳变只用于选取样本，实际挂起状态另由系统事件和时钟差值核对。
- **区间的来源。** 在两次网络时间应答之间读取候选时钟，前一次应答的服务器发送时间和后一次请求的服务器接收时间就是当时参照时间的下界和上界。这只依赖先后次序，不假设往返时延对称。上下界再计入服务器自报的误差（根时延的一半、根离散度与精度）。前后两个窗口使用同一服务器地址。
- **计算。** 前后参照区间为 `[L0,U0]`、`[L1,U1]`，候选经过量为 `C`，则参照经过量为 `[L1-U0,U1-L0]`，候选误差为 `[C-(U1-L0),C-(L1-U0)]`，负值表示少计。每个参照取最窄的一对，各参照分开报告。
- **有效性。** 挂起请求必须成功，系统日志必须恰有一次目标状态的 Kernel-Power 42，若提供实际状态（`EffectiveState`）也须一致，没有离开模式、关机或启动记录，`interrupt − unbiased` 至少增加 5 秒，并且各参照的误差区间相交。不满足的轮次标为无效，原始记录保留并占用轮次序号。
- **原始记录。** 每轮按模式和序号独占一份 JSON，存放在 `suspend-rounds/`（不入库），包括逐次查询的时间戳与往返时延、本机各时钟读数、恢复前后的连续样本和系统日志事件。首次写入完成后才发布 JSON。中断遗留的 `.pending` 文件只占用序号，后续取样会跳过该序号，生成报告时只选 JSON。
- **只读复算。** `report` 在其他系统上也可离线执行。脚本核对已发布的参照名单和前后地址，再按相邻应答重算每个已保存的区间。超时会打断配对，夹取失败的应答仍可作为下一对的起点。仅有挂起前记录、恢复后尚缺参照或日志的轮次仍可生成无效报告。偏置取样时钟、本地收发读数或选中的跨窗口时钟倒退也会判为无效，仍显示可复算的区间。普通少计保留负值。
- **退出码。** `report` 返回 0 表示已生成报告，须逐轮查看判定。`run` 在取样完成且判定无效时返回 1。记录损坏、同名字段重复、区间与原始应答不一致等会使复算返回 2，并指出文件和原因。原件不会被改写。复算只能检查记录的内部一致性，无法核实参照身份或排除整份记录被替换。

限制：服务器自报的误差没有独立核实，结果只是单轮观测区间，**不是平台误差界**。脚本记录恢复后第一份连续样本是否已显示偏置增加，但它不是宿主：恢复后首个依赖时钟的决定、旧控制期排空与急停仍须在宿主上另行取证。[单元测试](../test_suspend_round.py)只用合成数据，不触发挂起。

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
| `peer.*` | 跨进程客户端以 `GENERIC_READ \| FILE_WRITE_DATA` 打开；服务端读取后核对 PID、会话、用户 SID 和登录 SID，核对失败不返回探测数据。连接、读取和等待子进程共用 5 秒截止时间，截止前看到子进程正常退出才算往返成功；失败则终止子进程并限时确认退出。 | 05：核验对端令牌，客户端不请求通用写权限。 |
| `dacl.other_logon_denied` | 去掉登录 SID 的同用户令牌打开被拒绝，近似另一登录会话。 | 05：登录 SID 边界。 |
| `rundir.*` | 在 `%TEMP%` 下建立同构的 `KeyFabric\run\<logon-sid>`，受保护 DACL 仅授予当前用户，回读后删除。 | 05：Local AppData 运行目录。 |

### Linux 判定

| 项目 | 判定 | 对应合同 |
|---|---|---|
| `clock.*.monotonic`、`clock.read_failure` | 连续读取不倒退、不出错，记录 `clock_getres`、步进与读取开销；无效时钟 ID 必须返回错误。 | 27 §2；05：测试时钟读失败。 |
| `since_boot.sleep_bias`、`namespace.time_offsets` | 开机以来 `BOOTTIME − MONOTONIC` 的累计 suspend；time namespace 偏移。 | 27 §2：区分含 suspend 的时钟，测容器边界。 |
| `time.boottime.includes_sleep`、`time.monotonic.excludes_sleep` | 挂起前后 `CLOCK_BOOTTIME` 差值与墙钟一致，`CLOCK_MONOTONIC`（即 `std::time::Instant`）少计挂起时长。 | 27 §2：Linux 候选须含 suspend。 |
| `xdg_runtime_dir` | `$XDG_RUNTIME_DIR` 存在、是目录而非链接、属当前 UID、组和其他用户无权限；不满足时宿主须拒绝启用，不降级到临时目录。 | 05：经验证的 `$XDG_RUNTIME_DIR/keyfabric`。 |
| `rundir.mode_0700`、`rundir.open_handle` | `keyfabric/` 与 `sock/` 以 0700 创建并回读；以 `O_DIRECTORY\|O_NOFOLLOW` 打开后按句柄核对属主和权限。 | 05：目录 0700，按受信目录句柄打开。 |
| `rundir.symlink_rejected`、`rundir.symlink_intermediate` | 最后一级为符号链接时打开失败；记录中间分量仍会被跟随，实现须逐级 `openat`。 | 05：不跟随符号链接。 |
| `endpoint.name` | `sock/<32 位小写十六进制>.sock`，路径长度小于 `sun_path` 容量。 | 04 §1 |
| `sock.mode_0600` | bind 后 chmod 0600 并回读；另记录 bind 时由 umask 决定的权限。 | 05：候选 0600。 |
| `squat.*` | 同一路径二次 bind、名称被普通文件占用、监听关闭后的残留 socket，宿主均不能直接 bind，也不删除未知文件。 | 05：端点占用和残留清理只对本实例。 |
| `peer.cred_before_read`、`peer.roundtrip` | 同 UID 子进程连接后，读首帧前 `SO_PEERCRED` 的 PID、UID、GID 与子进程一致，不一致则不再收发。连接、收发和等待子进程退出共用 10 秒截止时间，截止前看到子进程正常退出才算往返成功；失败则终止子进程并限时确认退出。 | 05：`SO_PEERCRED`；PID 可复用，不作认证。 |
| `peer.other_uid_denied` | 有免密 sudo 时以 `nobody` 连接，须在 connect 时因 0700 目录被拒绝（EACCES）；否则为 `MANUAL`。 | 05：以用户为发现边界。 |
| `sock.abstract` | 记录 abstract socket 不对应文件、不受目录权限约束。 | 05：禁止 abstract socket。 |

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

结论：本机 `QueryInterruptTimePrecise` 在 S3 和 S4 后均与墙钟一致（墙钟不是独立参照，见[下节](#以网络时间为参照的挂起记录)），`QueryUnbiasedInterruptTimePrecise` 不计挂起，与 27 §2 的候选和排除一致。QPC 在 S4 恢复后多计约 2.8 s，不宜作为 lease 时钟。单台设备、每种状态各一次的样本不构成可信误差界。

### 以网络时间为参照的挂起记录

2026-12-19 至 20（北京时间），Windows 11 x64 build 26300.10248，CPUID hypervisor 位为 1，S3 与 S4 各一次。与上文 build 26200 的记录不是同一环境。挂起前后各用 `w32tm /stripchart` 向 `ntp.aliyun.com` 和 `time.windows.com` 取最多 5 个偏差样本，比较中位数。见 [S3 原始表与 S4 中位数复核](https://github.com/lalanbv/KeyFabric/issues/5#issuecomment-7870199685)。

| 挂起 | 墙钟与 `QueryInterruptTimePrecise` 各自的前后经过量 | 两者之差 | 网络时间相对本机的偏差变化 | 候选时钟 | QPC |
|---|---|---|---|---|---|
| S4（`TargetState=5`） | 90616.9 ms | 0.0 ms | +5.214 s、+5.207 s | 少计约 5.2 s | 少计约 2.1 s |
| S3（`TargetState=4`） | 89865.2 ms | 0.0 ms | +0.499 s、+0.500 s | 少计约 0.5 s | 少计约 0.4 s |

- **`compare` 的偏差为 0 不能证明候选时钟准确。** 在这两次观测中，墙钟与 interrupt time 的前后经过量一致，但相对网络时间的偏差都发生变化。不能以墙钟与候选时钟相符作为独立证据。
- 系统日志（Kernel-General 1）显示，恢复时系统时间取自主板时钟，两次恢复时间戳都落在整秒加 0.5 s；S4 进入挂起时主板时钟比系统时间慢 5.016 s。主板时钟偏差及可能的取整是这批记录支持的解释之一；这些样本不足以确认取整规则、量化取整误差或建立上界。
- 两次挂起都能从 `interrupt − unbiased` 的增加看出（78.9 s、73.1 s）。这只是观察结果，没有收到通知或差值没有增加，都不能证明没有挂起。
- 单台设备、每种状态各一次，测试时没有记录网络往返时延，不构成误差界。

### 「睡眠」不一定挂起

本机注册表 `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power\AwayModeEnabled` 为 `1` 时，开始菜单的「睡眠」三次都进入离开模式（Kernel-Power 59），系统保持 S0 运行。这期间 `interrupt − unbiased` 恒为 0，各时钟与墙钟一致，没有误判为挂起。`powercfg /requests` 另显示远程桌面类程序和 USB 音频流的 SYSTEM 请求。S3 数据是在管理员临时将该值改为 `0` 后取得的，测试后已恢复。宿主不能把用户点击「睡眠」当作发生了挂起，时间判定只依据时钟本身。

## Linux x64 实测记录（CI 托管 runner）

2026-12-09（北京时间），PR #13 的 [ubuntu-latest 运行](https://github.com/lalanbv/KeyFabric/actions/runs/48247111047)：Ubuntu 26.04.1 LTS，内核 `7.0.0-1020-azure`，x86_64。CPUID hypervisor 位为 1，`systemd-detect-virt` 报告 `microsoft`（Azure 虚拟机），初始 user namespace，无容器标记。`/sys/power/state` 为 `freeze mem disk`，`mem_sleep` 仅 `[s2idle]`。runner 不会挂起，以下不是 suspend 证据。

### 连续读取

| 时钟 | `clock_getres` | 步进 | 单次读取 | 倒退 / 读错 |
|---|---|---|---|---|
| `CLOCK_BOOTTIME` | 1 ns | 最小 20 ns | 约 31 ns | 0 / 0 |
| `CLOCK_MONOTONIC`（`std::time::Instant`） | 1 ns | 最小 20 ns | 约 31 ns | 0 / 0 |
| `CLOCK_MONOTONIC_RAW` | 1 ns | 最小 20 ns | 约 31 ns | 0 / 0 |
| `CLOCK_MONOTONIC_COARSE` | 1 ms | 约 1 ms | 约 35 ns | 0 / 0 |

无效时钟 ID 返回 `EINVAL`。开机以来 `BOOTTIME − MONOTONIC` 为 0，time namespace 偏移为 0。间隔 2 秒的 mark/compare 中四个时钟与墙钟的偏差均为 0.0 ms，只作无挂起对照。

### 运行目录与 socket

| 项目 | 观察 |
|---|---|
| `$XDG_RUNTIME_DIR` | `/run/user/<uid>`，目录、非链接、属当前 UID、权限 `700`，满足合同前提。 |
| `keyfabric/`、`sock/` | 以 `0700` 创建，回读 `700`；按句柄 `fstat` 核对通过。umask 为 `022`。 |
| 符号链接 | 最后一级为链接时 `O_DIRECTORY\|O_NOFOLLOW` 打开失败（`ENOTDIR`）；中间分量仍被跟随。 |
| 端点 | 本次路径 95 字节，`sun_path` 容量 108，余量 12。较长的 `$XDG_RUNTIME_DIR` 可能超限，实现须在 bind 前检查。 |
| socket 权限 | bind 后为 `755`（由 umask 决定），chmod 后回读 `600`。 |
| 抢占与残留 | 二次 bind、普通文件占用均报 `EADDRINUSE`；残留 socket 连接被拒绝（`ECONNREFUSED`），直接 bind 仍失败。 |
| 对端身份 | 读首帧前 `SO_PEERCRED` 的 PID、UID、GID 与同 UID 子进程一致；ping/pong 完成。 |
| 其他 UID | 以 `nobody` 连接在 connect 时被拒绝（`EACCES`）。 |
| abstract socket | 可直接创建，不对应文件、不受目录权限约束。 |

结论：在这台虚拟机上，`0700` 目录在 connect 前挡住了其他 UID，`SO_PEERCRED` 在读首帧前即可核对，与 Windows 须先读首帧再模拟客户端不同。`CLOCK_BOOTTIME` 是否计入 suspend 仍须在实机上验证；`s2idle` 与 `deep` 应分别记录。

## 待补与阻断

| 项目 | 状态 |
|---|---|
| Linux x64：实机 suspend（`s2idle`、`deep`）、同 UID 的另一登录会话、容器与 user/time namespace、较长 `$XDG_RUNTIME_DIR` 下的路径超限 | 探针已实现，托管 runner 记录见上；挂起和多会话需要 Linux 实机 |
| 其他 Windows 账户、其他交互会话、远程客户端 | `MANUAL`，需人工环境 |
| 可信误差界 | 取样脚本见[重复取样](#重复取样windows带网络时间参照)，仍需更多设备与重复样本。由 A 在 M0 冻结时决定取值和采样要求 |
| 锁屏、混合睡眠、Modern Standby 设备、虚拟机暂停与快照恢复 | 未测 |
| Rust 1.85 实际编译 | Windows 目标由 CI 的 msrv 任务构建；Linux 目标在本地 `cargo +1.85.0 check` 通过 |
