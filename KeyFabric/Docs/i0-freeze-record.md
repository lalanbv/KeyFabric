# KF-07 · I0 冻结候选与放行记录

**I0 / M0 待冻结。** 当前复跑输入以 [KF-07 工单](https://github.com/lalanbv/KeyFabric/issues/73) 最新明确登记的完整 SHA 为准，不跟随浮动的 `main`。本页最近的已复跑输入见 [2026-12-27 同源复验](#2026-12-27-同源复验)。以下历史候选和结果各自保留原源。完成判据见 [两人计划](29-two-person-development-plan.md#i0--启动与冻结) 和 [M0 六类产物](24-implementation-contract-audit.md#m0-冻结产物)。

## 源版本与公共制品

- A 线配对语义修订 `763ded65d088750642802c15b252d948606be581` 与主线 `f9dd6d38ffded8bc4f8130841cc40d8bb4c4330f` 整合为基线 `ca599def782aea224ecafaf9a6794cab57deb0dc`，包含 B 侧独立配对边界、RT-02 接收端观测和 Linux x64 平台探针。A 侧固定复跑候选为 `d38b82069ea1b16c7b7a7d50ca142d97c352f531`，相对整合基线补充双等待者关停夹具和文档。冻结决定仍须以最终合入源 SHA 重跑适用门禁。
- ALPN 为 `keyfabric/0`。未知写入恢复候选为 `write-recovery-2`，由 [状态机](Contracts/0/write-recovery.md) 和同 SHA 的 [Rust 恢复夹具](../Tests/contract/tests/recovery.rs) 固定。下表是固定复跑候选 `d38b820` 的 [机器可读制品](../Contracts/keyfabric/0) LF 原始字节 SHA-256。它不是集成候选的向量清单。若 SDK 构建要消费共享输入，须按协作规则从冻结源码生成版本化制品，再由两侧锁定并核对摘要。

| 候选版本 | 文件 | SHA-256 |
|---|---|---|
| `credential-requests-4` | `request-schema.json` | `0fb488ab561082b816b0dc2c5efdd09db41dcb22478adc7ddc4a8be2c216b4bc` |
| `credential-requests-4` | `request-vectors.json` | `a91b6c91aef41071ce9a16ec4c5bd481304a80232477eecc6e1fef0efe8da78f` |
| `credential-responses-4` | `response-schema.json` | `27dd93c3321209baa8aa66e9a78102eed12bb1f7693786f2334f75b0b520d75a` |
| `credential-responses-4` | `response-vectors.json` | `cddd813eb42a9980fafc93f59efe133d8500b2c887b1d22afc27ed6cd637d0f0` |
| `pairing-materials-1` | `pairing-schema.json` | `44961fe6e55f8092c64c11f2d129897e5d83a4b03d39709a17b785af1bc45e02` |
| `pairing-materials-1` | `pairing-vectors.json` | `02259cb7c78f1bdcb96b30f3ca9b4a12eb2f8fb31c2059b6810394c4b64cb8a2` |

## M0 六类产物

| 产物 | 当前候选与已取证范围 | 冻结前待补 |
|---|---|---|
| Wire schema 与方法表 | 八个凭证方法、六个设置方法、五类登记与配对材料。已明确帧界、字段与投影、精确目标、权限、受理点、拒绝优先级与扩展策略。合成分帧验证拆包、合包、截断以及读取正文之前的超限拒绝。 [协议](04-protocol.md) · [配对候选](Contracts/0/pairing.md) | 当前候选双方确认。平台身份按 KF-06 取证，实际双进程帧、TLS 和 ALPN 按 KF-12 验收。 |
| 字节与未知结果 | 七种写操作固定规范编码和 HMAC。混合写夹具验证共享序号和结果池、原请求关联、两种到达顺序、写阻断和重配后解除条件。 `GetKey` 夹具验证单次批准与交付边界。 [请求](Contracts/0/README.md) · [应答](Contracts/0/credential-responses.md) · [恢复](Contracts/0/write-recovery.md) · [取钥](Contracts/0/get-key.md) | B 对当前候选作独立对照，真实断线和迟到回复在 I2 核对。 |
| 生命周期与资源 | RT-01 至 RT-05 及新增发送、重开夹具覆盖最终取时、短许可、迟到清理、两类代际、池满时本地急停、停止请求/封闭/排空。KF-08 合成 Loom 夹具扩至单门控、双运行期门控和双等待者关停共 5 项。 [运行时矩阵](27-runtime-lifecycle-contract.md#1-提交域与工作所有权) · [逐池预算](Contracts/0/runtime-budgets.md) | B 复跑交错并核对候选预留、满额行为和相应资源证据。生产线程、池水位与峰值按实际实现实测。 |
| 平台时间 | Windows 候选 `QueryInterruptTimePrecise`，以 100 ns 为单位。Linux 候选 `CLOCK_BOOTTIME`，将 `timespec` 以检查溢出的整数运算换算为统一经过时间。宿主在业务锁和短许可内使用同一份最后样本。区间样本以 `earliest + TTL` 建立期限，仅当 `latest < deadline` 才放行。 [时间合同](27-runtime-lifecycle-contract.md#2-到期时间与平台合同) | Windows 的 S3、S4 各一次实机测量均观察到候选时钟少计，均无可信误差界；Linux 只有不挂起的 Azure VM 记录。支持的 OS、电源状态和虚拟化类别仍须分别取证。 |
| 请求绑定与适配器 | 规范目的地、固定操作模板、同一次拨号和 TLS 对端、验证依据失效与重用、带 Key 交接和重新准入已有合同。路由合成场景覆盖精确别名、显式默认、组成员、意图代际与发布逆序。公开目录只作目录证据，计费探测需明确确认。 [认证与探测模板](../KeyNexus/Docs/16-provider-catalog.md#认证绑定) · [路由合同](../KeyNexus/Docs/11-routing.md#2-rust-宿主模型与适配器) · [路由验收场景](07-validation.md#路由适配器验收向量) | 实际绑定验证、真实发送、方言、路由安装栅栏及第三方接线按相应阶段实测。 |
| 证据与性能 | 回环测试以受信本地假 HTTPS 的实际收件和屏障为证，区分准入、认证交接及上游接收。运行时与协议说明分别定义保存、提交、已应用、准入、交接和上游结果。KF-05 已交付 release 逐操作分配计数、分轮时延统计和合成样本。 [运行时复跑](../KeyNexus/Docs/i0-runtime-checks.md) · [性能验收](07-validation.md#性能预算待实测) | 生产准入实现后量测成功、拒绝和争用，计入锁、短许可与清理，记录环境、样本数、p50/p95/p99、最大值、各池水位和额外 RSS。网络、TLS、FFI、系统存储分别测量。 |

## KF-01 至 KF-06 证据核对

| 前置项 | 已有证据与剩余工作 |
|---|---|
| KF-01 基线 | B 已在 Windows 11 x64 从干净的 `d0d749398ad622c45107d9fee4811b384bd0360e` 复跑并记录取得写权限。A 确认以本页的集成候选作为本轮复跑目标，待决事项见本页的前置项和门禁记录。团队仍需确认 A 的代班与工时、两平台环境、独立审查者、仓库规则和镜像维护者。 [基线 Issue](https://github.com/lalanbv/KeyFabric/issues/3) · [权限结果](https://github.com/lalanbv/KeyFabric/issues/3#issuecomment-7524370274) |
| KF-02 Wire | A 已提交取钥、设置与恢复、登记与配对三组候选。B 已在 `7ffe9f790ac952158d7f459d66a5f3318e2d43aa` 核对，候选经 PR #2 合入。本候选已在主线合入后复跑受影响的配对向量和运行时夹具。 [PR #2 审核](https://github.com/lalanbv/KeyFabric/pull/2#pullrequestreview-6245886376) |
| KF-03 宿主 | A 已纳入发送、重开和逐池预算。本候选 Windows x64 上稳定版和 MSRV 运行时各通过 75 项，包含 RT-01 至 RT-05、发送、重开及配对边界。B 仍需在干净 checkout 对同源 RT-01 至 RT-05、发送和重开进行独立复核，并评审资源上限。 |
| KF-04 独立互操作 | B 在 `7ffe9f790ac952158d7f459d66a5f3318e2d43aa` 复跑三语言请求、双语言应答及配对，并提交独立推导、边界案例及故意改错的对照。最初纳入 182 个补充案例。其余 7 个现已按本页的候选解释补入，详见[补充向量](#kf-04-补充向量)。PR #15 原有 20 项独立登记、配对和绑定边界用例。最终证据记录独立预期来源、候选 SHA、差异处置及离线覆盖范围。 [独立对照](https://github.com/lalanbv/KeyFabric/issues/4) · [第三轮记录](https://github.com/lalanbv/KeyFabric/issues/4#issuecomment-7525214642) · [PR #15](https://github.com/lalanbv/KeyFabric/pull/15) |
| KF-05 证据支架 | PR #8 自动检查及故意失败对照有效。KF-05 PR #12 合入分配计数与时延方法。本候选 Windows x64 上 Rust stable/MSRV 运行时各 75 项通过，其中 A 侧 `control_pairing` 10 项、B 侧独立 `pairing_boundaries` 20 项；合成 `StandInSlot` release 样本按 660,000 次计数逐操作零分配，并检出 100/100 个分配对照。PR #14 已由主线 `e8b3b23` 合入，在 Windows 与 Linux 各 5/5 通过 RT-02，并报告假 HTTPS 接收端的请求数、字节数、TLS 版本和认证头观察；断言未变，失败原因不依赖平台异常类型。该证据不构成生产基线。 [KF-05 Issue](https://github.com/lalanbv/KeyFabric/issues/7) · [性能方法](../KeyNexus/Docs/i0-runtime-checks.md#性能基线方法) · [RT-02 PR #14](https://github.com/lalanbv/KeyFabric/pull/14) · [Windows/Linux CI](https://github.com/lalanbv/KeyFabric/actions/runs/48252605360) |
| KF-06 平台 | Windows 物理机 S3/S4 与 Linux PR #13 托管 Azure runner 的有限证据已整理。PR #13 已合入主线并记录 0 项 FAIL，覆盖 Unix socket、目录权限、`SO_PEERCRED` 和时钟连续读取；本候选 Windows 探针重跑 0 项 FAIL，runner 没有实际挂起。可信误差界、Linux 实机 `s2idle`/`deep`、Modern Standby、虚拟机暂停恢复、另一交互会话及生产传输仍待取证。 [Windows 探针报告](../Tests/platform/README.md#windows-x64-实测记录) · [KF-06 Issue](https://github.com/lalanbv/KeyFabric/issues/5) · [Linux 探针 PR #13](https://github.com/lalanbv/KeyFabric/pull/13) · [Linux runner 记录](https://github.com/lalanbv/KeyFabric/actions/runs/48247111047) |

### PR #15 独立配对边界处置

B 线独立推导了 20 项登记、配对和绑定模型用例，源提交为 `d6d663ff9a8ab1ffac81054036cefdea8a8c8cb7`。A 将以下五项决定写入合同和 `control_pairing` 夹具。 [B 线独立对照](https://github.com/lalanbv/KeyFabric/pull/15) · [配对合同](Contracts/0/pairing.md#关联与操作顺序)

| 独立对照分歧 | A 线候选决定 | A 侧覆盖 |
|---|---|---|
| 同一 slot 已有待确认提议时再次导入 | 保留原待确认提议，新的导入返回 `BUSY`，不替换用户已看到的目标和 `rev`。 | `importing_an_offer_needs_the_current_runtime_and_preserves_live_confirmation` |
| 确认窗口到期或确认失效后的处理 | 导入和批准时清退过期或因目标、代际、`rev` 变化失效的待确认。过期或失效的批准请求返回本地 `FORBIDDEN`，grant、材料和已用记录只随成功批准发布。 | `approval_rechecks_exact_confirmation_policy_revision_and_deadline` |
| 批准、撤权与 slot `rev` | 成功批准和实际撤权各推进一次 slot `rev`，并清退原待确认。找不到匹配 grant 时保留当前 `rev` 和有效确认。 | `approval_rechecks_exact_confirmation_policy_revision_and_deadline`、`lost_reply_keeps_the_original_grant_and_used_material_survives_revocation` |
| 预绑定池已满 | 允许在握手前直接关闭新连接。已认证的绑定遇已绑定池满且可安全应答时返回 `BUSY` 后关闭。 | `prebind_and_bound_pools_are_separate_and_duplicate_connections_keep_the_original` |
| 首个完整请求的方法 | 首个请求须为 `BindTarget`。收到其他方法时关闭连接并归还预绑定占位，由新连接重新绑定。 | `a_non_binding_first_request_closes_and_releases_the_prebind_slot` |

KF-04 的候选解释沿用现有语义。错误码按 JSON 解码后的字符串匹配，合法转义等价。快照显示字段、登记 `label`、设置及模型 `label` 和 `providerModelId` 使用各自合同的 UTF-8 长度与空值规则，字符禁用表均为 Unicode `Cc` 和列明的双向格式控制。U+200D 和 U+2028 在禁用表之外，原字符序列保留。非尾页的 `nextCursor` 必须是新游标，和本次请求游标相同的应答应拒绝。 [应答规则](Contracts/0/credential-responses.md) · [快照](Contracts/0/slot-snapshot.md#快照字段) · [登记标签](Contracts/0/pairing.md#材料编码) · [设置与分页](Contracts/0/settings.md#可见投影与分页)

### 平台判定

- Windows 11 x64 build 26200 的物理机对 S3、S4 各取一组数据。`QueryInterruptTimePrecise` 两次与墙钟观测的偏差均为 0.0 ms，QPC 在 S4 后相对墙钟多计约 2.8 s。该历史记录只说明与墙钟的相对差异，不能证明候选时钟准确。托管 Windows 探针允许失败，其成功工作流也只作为对应源码的自动回归记录。
- 2026-12-19 至 20 日（北京时间），Windows 11 x64 build 26300.10248 的同一设备各完成一次 [S4 休眠](https://github.com/lalanbv/KeyFabric/issues/5#issuecomment-7869234156)和 [S3 睡眠](https://github.com/lalanbv/KeyFabric/issues/5#issuecomment-7870199685)。两种时钟的经过量在各自试验中相同：S4 为 90,616.9 ms，S3 为 89,865.2 ms。同一份复核按两个网络参照的偏移变化中位数比较，S4 分别为 +5.214 s、+5.207 s，S3 分别为 +0.499 s、+0.500 s，提示候选时钟分别少计约 5.2 s、0.5 s。进入离开模式的另一次请求不计作 S3。
- 双参照不是双试次，两次测试都缺少同期往返时延，不能据观测差值给出误差上界。系统日志只支持主板时钟可能参与的解释，不能确认取整机制或误差幅度。两次中断时间与无偏中断时间的差值都在对应窗口内增加，只验证了该设备的两次观测，不证明信号可靠。
- **Windows S3、S4 均未放行。** 无法排除尚未验收的挂起状态时，相关外控保持关闭；不以固定补偿、墙钟、QPC 或网络时间代替授权时钟。中断时间与无偏中断时间的差值、唤醒通知只作待验证的挂起信号，不能由无变化或无通知推定未挂起。若拟以退场而不是连续计时支持恢复，须先按部署分层证明：恢复后的第一次依赖时钟的决定拒绝旧控制期，即使通知延迟或缺失，并按 [RT-01 失信退场](https://github.com/lalanbv/KeyFabric/issues/195)完成旧期清理。独立本地准入与急停不受此限制。证据边界及下一轮取样要求见 [KF-06 的 S3/S4 裁定](https://github.com/lalanbv/KeyFabric/issues/5#issuecomment-7871033301)。
- 在本次 Windows 10 x64 build 19045 复跑中，连续单调性、命名管道和运行目录自动检查均通过。运行目录 DACL 回读按系统规范化后的安全描述符比较，当前用户 SID 显示为 `LA` 别名。另用 Windows 安全描述符解析核对为同一 SID、同一掩码与继承标志、单一允许 ACE 和受保护 DACL。KF-06 仍须取得其他身份边界的证据，生产运行目录由 KF-12 验证。
- Linux x64 的 KF-06 候选已在 PR #13 的 ubuntu 托管 runner 记录 0 项 FAIL。运行环境为 Azure VM、仅列出 `s2idle` 且未实际挂起。`SO_PEERCRED` 在读首帧前取得并匹配同 UID 子进程，`nobody` 在连接时因 `0700` 目录权限被拒绝；这是该 runner 上的合成同机 IPC 证据，不代表 Linux 实机挂起或生产传输。路径验收按原始 Unix 路径字节计算，并要求 `路径字节数 + 终止 NUL <= sizeof(sun_path)`。超限须在 `bind` 前拒绝，禁止截断、换名或退回通用临时目录。PR #13 探针在长度检查后仍继续调用 `bind`，因此当前标准长度样本不能证明超长分支会在 bind 前短路；需在探针或 KF-12 加超长路径负向用例，断言 bind 未被调用。runner 报告的 95 字节路径含探针自己的额外临时目录段，不能直接当作生产布局长度；KF-12 必须以最终 `XDG_RUNTIME_DIR/keyfabric/sock/<32 hex>.sock` 的实际字节重算。
- Linux socket 的 `0600` 作为发布前置条件接受 bind 后设置，但 listener 在 `chmod` 成功且权限回读确认前不得 `accept`、对外发布或启用控制。绑定在已验证、由可信目录句柄锚定的 `0700` 运行目录中；设置或回读失败即关闭 listener、保持控制关闭，并仅清理可证明由本次创建的端点。不得为此在已有多线程进程中临时更改进程级 `umask`。PR #13 探针先 bind、回读 umask 产生的模式、chmod 到 `0600` 并回读，然后才执行客户端连接检查；KF-12 仍需对生产实现验证上述发布栅栏、目录句柄和失败清理。
- 可信误差界应由所支持平台的时钟语义及可论证的量化、换算与取样误差得出。B 按 OS 版本、设备和电源模式用独立经过时间参照反复测试挂起、恢复和边界故障，记录分辨率、参照误差、最大观测差及失信行为，交 A 复核候选上界和适用范围。样本最大值、墙钟偏差或 p99 单独不足以确定这一上界。Linux 平台仍需对应实机证据。
- 实机取证按将要声明支持的 OS、硬件/固件、电源状态和虚拟化类别分层。每个要支持的层都须有该层代表性设备上的挂起/恢复与故障复现；设备数和重复次数由预先声明的覆盖范围、目标置信度和独立参考源的不确定度推导，不使用一个对所有平台固定的样本数。记录 OS 构建、设备/固件类别、供电状态、睡眠日志、独立参考源校准与不确定度、来源读数区间、换算误差、最大残差和失信行为。Modern Standby、Linux `s2idle`/`deep` 和虚拟机暂停/恢复分别作为独立层，未完成验证的层明确列为不支持并关闭相关控制。经验最大值或置信区间不能替代平台语义与实现误差项所给出的可论证上界；无法给出该上界时相关控制保持关闭。
- 启动时没有可信误差界则保持相关控制关闭。运行中检测时钟不可用、已知回滚或异常换代时，按一次性失信位与最终决定排序，封闭并清理该控制期。与其无关的本地准入与急停仍可用。 [取时和失信规则](27-runtime-lifecycle-contract.md#2-到期时间与平台合同)
- 实机执行者按 [KF-06 复验交接](https://github.com/lalanbv/KeyFabric/issues/5#issuecomment-7898040079) 回填同窗独立参照区间、候选经过量、误差区间及恢复后首个依赖时钟的决定。`time compare` 只作本机对照，不给出可信误差界；交接中的计算示例不计入平台验收。

## G1、G2、G4 首轮核对

| 门禁 | 当前源版本的证据 | 后续要验证的范围 |
|---|---|---|
| G1 顺序模型 | [TLA+ 顺序模型](../Tests/model/README.md) 已按两 slot、三 grant 的有限范围完成 TLC 搜索。覆盖 345,864 个不同状态，最大深度 29，五个临时改动均触发预期反例。公共恢复夹具限制 grant、序号、结果池和离散事件顺序。宿主夹具用可控时间和缩小的池检查旧代际、短许可、许可归零、最后所有者与两种重开，覆盖过期及取样后失信。交接用例用屏障固定撤权先后。 | B 按候选复跑模型并核对假设。用 Loom、属性测试和故障屏障把相关性质映射到实际 Rust 决定点，补齐全宿主停机及生产线程交错。 |
| G2 互操作 | 三语言独立请求实现，双语言应答和配对实现，使用同一批固定输入。核对帧界、重复字段、`BindTarget`、`GetKey`、错误作用域、关联和规范 MAC。 | 当前候选的 B 独立预期核对及双平台同源自动回归。真实 TLS/ALPN、对端身份、隐身配对、换 grant 和重连由 KF-12 双进程验收。 |
| G4 安全与资源 | 合成输入验证错目标、字段拒绝、取钥取消与短缓冲、错 TLS 对端、撤权与实际回环收件的先后、满额和急停。Windows IPC 和 DACL 证据按 KF-06 的平台范围使用。 | 完成适用的 ACL、身份和目录验证。按实际实现检查合成 Key 哨兵、池上限、零分配热路径、RSS 和长跑，确认过载时本地撤销仍可提交。 |

## 复跑命令与本机结果

环境为 Windows 10 x64 build 19045，Rust/Cargo 1.100.1、Python 3.14.7、.NET SDK 10.0.405。以下从仓库根目录执行。B 可先取同一 SHA 的干净 checkout，再按 [公共契约验收](i0-contract-checks.md) 与 [宿主验收](../KeyNexus/Docs/i0-runtime-checks.md) 复跑。

```powershell
$contract = "KeyFabric/Tests/contract/Cargo.toml"
$runtime = "KeyFabric/KeyNexus/Tests/runtime/Cargo.toml"
$platform = "KeyFabric/Tests/platform/Cargo.toml"

foreach ($manifest in $contract, $runtime, $platform) {
    cargo fmt --manifest-path $manifest --check
    cargo clippy --manifest-path $manifest --locked --all-targets -- -D warnings
}
cargo test --manifest-path $contract --locked
cargo test --manifest-path $runtime --locked
cargo run --manifest-path $contract --locked
cargo run --manifest-path $contract --locked --bin verify_responses
cargo run --manifest-path $contract --locked --bin verify_pairing
python -B KeyFabric/Tests/contract/verify_requests.py
python -B KeyFabric/Tests/contract/verify_responses.py
python -B KeyFabric/Tests/contract/verify_pairing.py
dotnet run --file KeyFabric/Tests/contract/VerifyRequests.cs
dotnet run --file KeyFabric/KeyNexus/Tests/runtime/VerifyHttpsHandoff.cs
cargo run --manifest-path $platform --locked -- all

cargo +1.85.0 test --manifest-path $contract --locked
cargo +1.85.0 test --manifest-path $runtime --locked
cargo +1.85.0 build --manifest-path $platform --locked
Get-FileHash -Algorithm SHA256 -Path KeyFabric/Contracts/keyfabric/0/*.json
python -B KeyFabric/Tools/check_doc_links.py .
```

- 在整合基线 `ca599de` 上，三个 Rust 清单格式和 Clippy 均通过。契约 stable/MSRV 各通过 36 项，宿主各通过 75 项，其中 B 侧独立配对边界夹具各通过 20 项。回环 HTTPS 通过 5 项，平台 stable/MSRV 构建通过且 Windows 探针 0 项 FAIL。Rust/Python/C# 各通过 129 条请求，Rust/Python 各通过 277 条应答和 101 条配对。六份候选摘要核对一致。Windows 10 本机的 .NET 回环夹具协商到 TLS 1.2，PR #14 的 Windows/Linux CI 提供 TLS 1.3 观测。契约与宿主在 A 侧工作树和干净检出中复跑。Linux 实机挂起仍待执行。
- 当前候选文档链接 684/684 通过。Linux PR #13 只有 Azure 托管 runner 的未挂起记录；Windows 仍只有单台物理设备每种 S3/S4 各一次。不同交互会话、生产 SDK、双进程控制连接、生产线程及生产准入性能尚无实测结果。

固定复跑候选 `d38b820` 的 [KF-08 验收夹具](../Tests/model/README.md#kf-08-验收夹具) 已在 Windows x64 用 Rust stable 与 MSRV 各通过 9 项本地状态检查和 5 项 Loom 检查。双运行期用例验证控制停止与第二份许可竞争、控制许可拒绝时归还已取宿主许可且不作部分决定，以及控制停止期间独立的本地决定仍可用。新增用例在最多两次抢占的范围内验证两个关停等待者分别观察到封闭与排空。只唤醒一个等待者和在等待锁外通知的变体均由 Loom 报告死锁。生产线程、分配及实机行为按相应门禁取证。

KF-05 性能方法已合入本地候选，包含逐操作分配计数和独立分轮时延统计。Release 复跑对 660,000 次合成操作逐次零分配，并检出 100 次故意分配。五轮 100,000 样本的 `StandInSlot` 单线程成功/拒绝场景最高 p99 为 200 ns，同槽八线程整次 p99 最高 20.8 μs，最小非零计时观察为 100 ns；该最小观察值只是报告下限，不是已证明的计时粒度或可信误差界。样本预热后独立重建，环境为 Windows 10 Pro 19045 x64、Core i5-13400F、16 逻辑处理器、平衡电源，系统背景负载未量化。为避免 LTO 消除合成成功拷贝，夹具在清零缓冲前对输出字节执行 `black_box`；默认 Release 与 Fat-LTO 汇编均保留 `memcpy`。以上只验证支架和该机器上的合成标定对象，不是生产准入或发布性能基线。

## 集成候选复跑

2026-12-10（北京时间），以主线 `f9dd6d3` 为基线，整合运行时 `0bb4378` 和 KF-07 `1441100`。保留材料重取的当前权限复核、确认与撤权的 `rev`、首个 `BindTarget`、探针的临时目录所有权与 Windows DACL 回读。Linux 探针在路径超限时不调用 `bind`，设置或回读 `0600` 失败时不进入连接检查；生产端点归属和发布栅栏仍由 KF-12 验收。

三个 schema 摘要与上表相同。下表记录集成候选 LF 向量的 SHA-256：

| 文件 | 向量数 | SHA-256 |
|---|---:|---|
| `request-vectors.json` | 197 | `e09a2625ce20bd1ddc253383e50c9f747d2384e8854f5f39bb8817e71f4e06d7` |
| `response-vectors.json` | 363 | `cd8080bf86e73588fae9cd2e73151390a17170eae8d8cefb75bce540f37adfb9` |
| `pairing-vectors.json` | 129 | `bc9e4ea23ad57cf4a8dd4b7277acf7042f13a4be9d8586f91e71d1d75232d2f7` |

- Windows 10 x64 build 19045，Rust stable 1.100.1 与 1.85.0 各通过 134 项 `cargo test --locked --all-targets`：36 项公共契约、81 项宿主、3 项平台、9 项本地状态与 5 项 Loom。五个清单的稳定版格式、Clippy 均通过；本地状态及 Loom 纳入双平台 CI，Linux 探针含超长路径拒绝回归。
- Python 3.14.7、.NET SDK 10.0.405：Rust/Python/C# 请求 197/197，Rust/Python 应答 363/363、配对 129/129。回环 HTTPS 5/5，Windows 探针 0 项 `FAIL`；实际挂起场景未执行。
- Temurin 21.0.13.1+2、TLC 2.19，双工作线程搜索 345,864 个不同状态，最大深度 29，队列归零且无反例。模型范围见 [G1 顺序模型](../Tests/model/README.md)。
- Windows release 性能支架 22/22。默认量测中 660,000 次合成操作逐次无堆分配，故意分配对照 100/100 检出。256 字节单线程及八线程同槽整次 p99（取各轮最大）分别为 0.10 μs 和 19.7 μs，前者与空计时 p99 相同。未测量生产准入、系统 I/O、全进程分配或硬实时界。

## KF-04 补充向量

在前述集成候选上补入 [KF-04](https://github.com/lalanbv/KeyFabric/issues/4) 的三条请求和四条应答。原始向量及顺序保持不变，三个 schema 和配对向量沿用原摘要。此前的平台结果适用于当时的候选。新集合仍需独立复跑和评审。

| 文件 | 向量数 | LF 原始字节 SHA-256 |
|---|---:|---|
| `request-vectors.json` | 200 | `b23b1b9b21866066ab240b765489dd0aeedfda3c267f960f19a210f62c973e41` |
| `response-vectors.json` | 367 | `ae61b31b19eeafebc8fdfd1e48d030758cc2203590c6203d5d070adfc163ff25` |

- `CreateSetting` 保留原字符序列。预组与分解形式的标签分别产生不同的规范字节和 MAC。标签中的 U+200D 保留。
- 错误码在 JSON 解码后匹配。快照的 `displayName` 可含 U+200D，`slotLabel` 可含 U+2028。非尾页重复请求游标时拒绝整条应答。
- 按[公共契约复跑命令](i0-contract-checks.md)核对三套请求和两套应答检查器。再按[跨 SDK 向量对照](../Tests/interop/README.md)核对两侧。预期接受 51 条请求，其中 36 条写入还要核对规范字节与 MAC。

## 2026-12-17 同源复跑

A 线从已合入提交 `f5a3856dfa667743acef6c808161e4f577424570` 分别导出整仓和两个 SDK。该源包含 #63、#65、#66、#68。取证环境为 macOS 27.2.1 arm64、Rust 1.100.1／1.85.0、Python 3.11.18、.NET SDK 11.0.101。Rust 测试使用锁定依赖离线运行。下一次独立复跑从同一 SHA 取源码；若更换基线，重新核对受影响的证据。 [A 线工作单](https://github.com/lalanbv/KeyFabric/issues/73)

### 公共制品与摘要

传输协议候选为 `keyfabric/0`，恢复候选为 `write-recovery-2`。下表为上述源的 [六份机器可读制品](../Contracts/keyfabric/0)原始字节 SHA-256。用 `git show <源提交>:KeyFabric/Contracts/keyfabric/0/<文件名>` 取得待核对的字节，避免检出换行设置影响摘要。

| 候选版本 | 文件 | 向量数 | SHA-256 |
|---|---|---:|---|
| `credential-requests-4` | `request-schema.json` | — | `0fb488ab561082b816b0dc2c5efdd09db41dcb22478adc7ddc4a8be2c216b4bc` |
| `credential-requests-4` | `request-vectors.json` | 200 | `b23b1b9b21866066ab240b765489dd0aeedfda3c267f960f19a210f62c973e41` |
| `credential-responses-4` | `response-schema.json` | — | `27dd93c3321209baa8aa66e9a78102eed12bb1f7693786f2334f75b0b520d75a` |
| `credential-responses-4` | `response-vectors.json` | 367 | `ae61b31b19eeafebc8fdfd1e48d030758cc2203590c6203d5d070adfc163ff25` |
| `pairing-materials-1` | `pairing-schema.json` | — | `44961fe6e55f8092c64c11f2d129897e5d83a4b03d39709a17b785af1bc45e02` |
| `pairing-materials-1` | `pairing-vectors.json` | 129 | `bc9e4ea23ad57cf4a8dd4b7277acf7042f13a4be9d8586f91e71d1d75232d2f7` |

### 同源检查与范围

| 关联门禁 | 观察结果与复跑入口 |
|---|---|
| G1 · 顺序与关停 | 两版 Rust 各通过公共契约 36 项、本地状态模型 9 项、Loom 关停模型 5 项。同源 TLC 搜索无反例，五项临时改动各触发预期违例。 [模型复跑](#g1-顺序模型复跑) · [契约测试](i0-contract-checks.md#rust-恢复验收) |
| G2 · 公共字节与互操作 | Rust 两版、Python、C# 分别通过请求 200 条。Rust 两版与 Python 分别通过应答 367 条、配对材料 129 条。两版 Rust 的跨 SDK 对照各通过 17 项，覆盖固定向量、规范字节及合成流式收发。 [解码器命令](i0-contract-checks.md) · [跨 SDK 命令](../Tests/interop/README.md) |
| G4 · 准入与资源 | 两版 Rust 各通过运行时 85 项和宿主独立夹具 26 项。稳定版优化构建的 `zero_alloc_admission` 和 `zero_alloc_route_admission` 共 6 项通过，计量范围限于各用例的初始化后路径。RT-02 五项均通过。本机成功交接协商 TLS 1.2，接收端只在交接后的用例收到一条带认证头的请求。 [运行时命令](../KeyNexus/Docs/i0-runtime-checks.md) · [资源量测命令](../KeyNexus/Docs/i7-release-and-perf-checks.md#复跑命令) |
| SDK 独立构建 | 分别在各自导出的子树运行 `cargo test --workspace --locked --offline` 及适用的 `--all-features`。Rust 1.100.1、1.85.0 各通过 Nexus 默认 273 项和全功能 397 项，Scout 全功能各 124 项。 |
| 托管平台 | 同一源的 Ubuntu、Windows、Rust 1.85 检查全部通过，Linux 和 Windows 探针日志分别记录 0 项 `FAIL`。Linux 是无挂起对照。Windows 管道的另一账户、跨交互会话和远程连接仍列为人工检查。本机未执行两个目标平台的探针。 [同源 CI 和探针日志](https://github.com/lalanbv/KeyFabric/actions/runs/49952110283) |

### G1 顺序模型复跑

从上述源直接导出 `KeyFabricI0.tla` 和 `KeyFabricI0.cfg`，使用已校验摘要的 TLC 2.19（`5a47802`）及 Temurin 21.0.8+9。首次运行和固定状态指纹参数的复跑均生成 1,529,882 个状态，其中 345,864 个不同状态，最大深度 29，队列归零，退出码为 0。复跑命令从模型目录执行，路径参数替换为本地绝对路径。

```text
java -XX:+UseParallelGC -Xmx2g -cp <JAR> tlc2.TLC -workers 2 -fp 0 -seed 20261217 -metadir <状态目录> -config KeyFabricI0.cfg KeyFabricI0.tla
```

单独更改一条规则的五个临时副本在两次运行中均触发对应违例。`StepSafety` 退出码为 13，`StopSafety`、`SingleRead`、`SingleCommit`、`LocalReadyAfterStop` 均为 12。此前 Java 25 运行在队列归零后因 `ArithmeticException: Division by zero` 异常退出，未计入通过结果。两次通过均为 A 线的有限模型检查，B 线仍需同源独立复核。 [模型范围与改动](../Tests/model/README.md) · [首次复跑记录](https://github.com/lalanbv/KeyFabric/issues/73#issuecomment-7798527919)

### 冻结前交接

| 边界 | 下一项证据 |
|---|---|
| KF-01、KF-02、KF-04 | B 从同源干净检出复跑请求、应答、配对和恢复，复核七条补充向量。Nexus 与 Scout 各确认当前候选接口。补齐代班、权限和独立审查者登记。 [基线 #3](https://github.com/lalanbv/KeyFabric/issues/3) · [向量 #4](https://github.com/lalanbv/KeyFabric/issues/4) |
| KF-03、KF-05 | B 同源核对 RT-01 至 RT-05、配对确认清退、保留及原截止，复核各池占额和释放点。生产运行的 RSS、峰值、调度时延及长跑继续按适用门禁取证。 [运行时 #7](https://github.com/lalanbv/KeyFabric/issues/7) · [配对 #67](https://github.com/lalanbv/KeyFabric/issues/67) |
| KF-06、KF-12 | B 补支持范围内的实机挂起、登录会话和可信时间误差界。实际身份核验、TLS 1.3／ALPN 与双进程联调在 KF-12 按同源验证。保持尚无证据的环境关闭相关外部控制。 [平台 #5](https://github.com/lalanbv/KeyFabric/issues/5) · [接线 #58](https://github.com/lalanbv/KeyFabric/issues/58) |
| KF-07 | B 同源复跑 G1 模型并核对模型前提和实现映射。A 整合双方确认、适用的独立评审和前置证据。当前交接源没有冻结结论；收齐材料后在最终合入源复验并登记版本、摘要和支持范围。 [冻结工作单 #73](https://github.com/lalanbv/KeyFabric/issues/73) |

## 2026-12-18 同源复跑

本次交接源为 [b70cd122dcb9916e3dc0bfc9b089a3ada46c1222](https://github.com/lalanbv/KeyFabric/commit/b70cd122dcb9916e3dc0bfc9b089a3ada46c1222)。[候选检查](https://github.com/lalanbv/KeyFabric/actions/runs/50114760583)与[合入检查](https://github.com/lalanbv/KeyFabric/actions/runs/50116373292)分别覆盖 Ubuntu、Windows 和 Rust 1.85。候选 `c75f39d` 与合入源的文件树均为 `50dba70b6a267ae0b070c51f8c57bbcd7a009467`。本节只登记 A 线复跑，尚未冻结。

A 从候选用 `git archive` 导出干净源码，在 macOS 27.2.1 arm64 上按[上次记录](#同源检查与范围)的入口复跑本节所列检查，Rust 使用锁定依赖离线运行。两套 Rust 工具链为 1.100.1 和 1.85.0，另用 Python 3.11.18、.NET SDK 11.0.101。复核合入树时，六份制品与 `f5a3856` 的[原始字节摘要](#公共制品与摘要)一致，`keyfabric/0` 与 `write-recovery-2` 版本不变。

| 范围 | 复跑结果 | 解释与限制 |
|---|---|---|
| 契约与互操作 | 请求三实现各 200，应答双实现各 367，配对双实现各 129。契约 36、互操作 17。 | 固定字节与离线检查通过。真实 Windows、Linux 双进程仍须接入按实例签发的身份和宿主按授权提供的信任根。[接线 #58](https://github.com/lalanbv/KeyFabric/issues/58) |
| 模型与运行时 | G1 生成 1,529,882 个状态，345,864 个不同状态，队列清空，深度 29，无错误。按[模型说明](../Tests/model/README.md)分别改动五份临时副本，均检出预期违例（StepSafety 退出码 13，另四项均为 12）。本地槽模型 9、并发关停 5、运行时 93、宿主独立核对 26、RT-02 回环 5。 | RT-02 仅已交接场景收件一次。模型的假设和实现映射仍待 B 复核。运行时套件有一处独立预期冲突，见下文。 |
| 两套 SDK | 两套工具链各通过 KeyNexus 默认 285、全功能 443 和 KeyScout 全功能 141。 | macOS 存在平台传输依赖未使用的警告。登记满额后禁止重放已答复编号，未加载配置的损坏来源版本阻止完整退场。后者限内存参考后端。[持久化 #32](https://github.com/lalanbv/KeyFabric/issues/32) |
| 宿主性能 | 候选工作区分别运行 [全量准入样本](../KeyNexus/Docs/i7-release-and-perf-checks.md)。每套工具链预热后 740,384 次操作未检测到分配，故意分配的对照均检出 100/100。256 字节单线程成功路径五轮最差 p99 均为 0.08 微秒。 | 只覆盖该机器和被计数的路径。进程内存峰值、持续负载、端到端时延仍待实测。 |

**配对待核对。** 同槽八份授权占满时，短授权到期前一毫秒只拒绝容量，保留旧确认。到期时版本由 8 推进至 9，旧确认失效，重新导入并批准后版本为 10。B 的独立模型仍期望到期不变更版本，允许旧确认获批。两套测试分别通过，不能据此判定双方一致。详见[对应回归和处置 #7](https://github.com/lalanbv/KeyFabric/issues/7#issuecomment-7814491428)。本节源用于复跑本节的历史结果，新的独立复跑取 [KF-07 同源交接](#kf-07-同源交接)所指的工单输入。

## KF-07 同源交接

2026-12-18，A 线从 `2c917f7a7c9d837c8a59b5ce1a631725f465d080` 导出主库和各 SDK 子树。[该源的托管 Ubuntu、Windows、Rust 1.85 检查](https://github.com/lalanbv/KeyFabric/actions/runs/50287486840)均通过。分别核对六份 Git 对象的原始字节 SHA-256，均与[候选摘要表](#公共制品与摘要)一致，契约与向量版本不变，仍未冻结。

| 证据 | 本次输入与结果 |
|---|---|
| 本机契约与跨 SDK | macOS 27.2.1 arm64，Rust 1.100.1／1.85.0、Python 3.11、.NET SDK 11.0.101。三种实现各通过请求 200 条，Rust、Python 各通过应答 367 条、配对 129 条；两套 Rust 各通过契约 36 项、互操作 17 项。 |
| 独立 SDK 和宿主夹具 | 两套 Rust 从独立导出用 `cargo test --workspace --locked --offline` 及相应的 `--all-features`，各通过 Nexus 默认 288、全功能 470（手动 G18 量测不随普通测试运行），Scout 全功能 141；运行时 93、宿主独立核对 26、本地槽 9、Loom 5。RT-02 五个回环场景通过，本机正常握手协商 TLS 1.2。 |
| 保留原源的观测 | [G1：b51d57a 的 TLC 有限状态复跑](https://github.com/lalanbv/KeyFabric/issues/73#issuecomment-7838379228)未在本轮重跑；相对该源，模型、契约与 B 独立夹具无变动。[G18 本机轮转](https://github.com/lalanbv/KeyFabric/issues/123)仍按 `d07ba56` 记录。[I1 双回环](https://github.com/lalanbv/KeyFabric/issues/125)的复验源为 `2c917f7`。不得把历史结果改记为在新 SHA 执行。 |

接手方从工单登记的精确 SHA 干净复跑，分开报告源、平台、工具链、运行命令、实际观察和未覆盖项。工单换源时，先比对公共制品、被验证实现及夹具；注明未变的证据仍来自原运行源，对受影响检查重新取证。A 的复跑不替代 B 的独立结论。上述交接源曾有[同槽到期判定分歧](https://github.com/lalanbv/KeyFabric/issues/67#issuecomment-7838271022)，后续结果见下节。团队登记、平台时钟和双进程证据仍在 [#3](https://github.com/lalanbv/KeyFabric/issues/3)、[#5](https://github.com/lalanbv/KeyFabric/issues/5)、[#58](https://github.com/lalanbv/KeyFabric/issues/58) 按各自门禁收集。

### `e5443ad` 同源证据补记

A 从 `e5443ad17ebeccab2951b777f76194fc581ab14f` 分别导出整仓和两个 SDK。在 macOS arm64 用 Rust 1.100.1 和 1.85.0 锁定依赖离线复跑。对该提交的六份公共制品分别读取 Git 对象原始字节，计算的 SHA-256 与 [`f5a3856` 的摘要表](#公共制品与摘要)全部一致。这只确认制品字节未变，不推定 SDK 实现或运行时行为未变。

| 范围 | 同源观察 | 仍需区分的证据 |
|---|---|---|
| G1 · 顺序与关停 | 两版 Rust 各通过公共契约 36 项、本地槽模型 9 项、独立关停模型 5 项。TLC 2.19 检查 345,864 个不同状态，最大深度 29，队列归零，无反例。 | 本次未重跑历史五项模型改动；不等于正式宿主门控的同源并发检查 [#149](https://github.com/lalanbv/KeyFabric/pull/149)。 [模型复跑记录](https://github.com/lalanbv/KeyFabric/issues/73#issuecomment-7869068963) |
| G2 · 公共字节与互操作 | Rust、Python、C# 各通过请求 200 条；Rust 和 Python 各通过应答 367 条、配对 129 条。两版 Rust 跨 SDK 对照各通过 17 项。同一源的托管 Ubuntu 与 Windows 均通过公共向量与跨 SDK 对照步骤。 | 固定向量与合成流式对照不等于 Linux／Windows 正式端点的双进程验收 [#58](https://github.com/lalanbv/KeyFabric/issues/58)。 |
| G4 · 宿主运行与资源 | 两版 Rust 的宿主运行时各通过 99 项。RT-02 六个回环场景在 macOS、托管 Ubuntu 和 Windows 的收件判定一致：仅交接后场景收到一条 120 字节合成请求并回 `204`。 | macOS 成功场景协商 TLS 1.2，托管环境为 TLS 1.3；不能把握手当作送件，也不替代实机挂起、正式宿主或资源长跑。 |
| SDK 独立构建 | 两版 Rust 的 KeyNexus 全功能各通过 492 项、略过 5 项；KeyScout 全功能各通过 141 项。 [A 线复跑记录](https://github.com/lalanbv/KeyFabric/issues/73#issuecomment-7865471285) | 这不是两侧发行制品或发布批准。 |

[同一主线提交的三项托管检查](https://github.com/lalanbv/KeyFabric/actions/runs/50470610309)均成功。此前的同槽到期分歧已在 `8ca39e1` 合入源上[完成跨侧验收](https://github.com/lalanbv/KeyFabric/issues/67#issuecomment-7848627476)，不追认历史批准，也不替代 B 对最终冻结源、双方接口及平台缺口的确认。本节仅补记复跑证据，不改变冻结决定。

### `09a2830` 主线平台检查补记

与 `e5443ad` 相比，主线 `09a28307676238d94407dbca8b534cca7fe883f6` 只改动平台探针的说明与子进程代码。两侧 SDK、公共契约、互操作夹具、模型及检查工作流的 Git 树未变；六份公共制品的原始字节摘要仍与 [`f5a3856` 的摘要表](#公共制品与摘要)一致。上节的 macOS 离线复跑仍归属 `e5443ad`，不是此次主线的本机实测。

[主线推送检查 50671391681](https://github.com/lalanbv/KeyFabric/actions/runs/50671391681) 的 Ubuntu、Windows 和 Rust 1.85 三个作业均通过，检出日志均确认上述完整提交。两个稳定版作业的公共向量、跨 SDK 对照和各自平台探针步骤均通过。`peer.roundtrip` 在 Ubuntu 完成同 UID 子进程合成往返并退出，在 Windows 完成 8 字节往返且客户端退出码为 0。

这些结果只补充合入源的托管检查与合成探针证据。不改变 [#5 实机时钟裁定](https://github.com/lalanbv/KeyFabric/issues/5#issuecomment-7871033301)，不代替 [#58 双平台正式双进程验收](https://github.com/lalanbv/KeyFabric/issues/58) 或 B 对最终冻结源的独立确认。

### 2026-12-25 同源复验

A 从 [`113886d2ba9b6a9bd3e7adbf7724a7ff0aa71799`](https://github.com/lalanbv/KeyFabric/commit/113886d2ba9b6a9bd3e7adbf7724a7ff0aa71799) 分别导出主库、KeyNexus 和 KeyScout。六份公共制品逐文件核对原始字节，与[摘要表](#公共制品与摘要)一致。以下是该源在 macOS 27.3.1 ARM64 的[复验记录](https://github.com/lalanbv/KeyFabric/issues/73#issuecomment-8042817406)。两侧独立执行 `cargo test --offline --locked --all-features`，交叉验证从主库执行。完整 SDK、传输和跨端对照的最低版本为 Rust 1.88。下表另列本次仍以 1.85 复验的项目。

| 复验范围 | 工具链与观察 |
|---|---|
| 宿主、控制器与跨端 | Rust 1.100.1 和 1.88.0 各通过 KeyNexus 568 项、KeyScout 149 项、跨端对照 17 项。宿主各有 6 项手动量测，已在同一提交的优化构建中另跑。驻留采样仅约 5 秒。 |
| 契约、运行时与模型 | Rust 1.100.1 和 1.85.0 各通过契约 36 项、运行时 99 项、宿主独立检查 26 项、本地槽 9 项、Loom 关停 9 项。两版 Rust 和 Python 3.11 各通过请求 200 条、应答 367 条、配对 129 条，C# 通过请求 200 条。 |
| G1 顺序模型 | 按[顺序模型命令](#g1-顺序模型复跑)以 TLC 2.19 和 Temurin 21.0.8+9 生成 1,529,882 个状态，345,864 个不同状态，深度 29，队列清空，未发现反例。[五个单项改动](../Tests/model/README.md#首次结果)分别触发预期违例。 |
| RT-02 回环交接 | .NET 11.0.101 六项通过。交接后收到一条 120 字节合成请求。握手后重置用例收到零请求。握手成功不能单独证明交付。 |

[主线三个作业](https://github.com/lalanbv/KeyFabric/actions/runs/51644134484/attempts/1)均检出上述完整提交。Ubuntu 和 Windows 稳定版均执行了向量命令及六项回环交接，最低版作业未执行这两组命令。平台探针在 Ubuntu 通过 6 项、略过 2 项，两个 Windows 作业各通过 5 项、略过 1 项。macOS 的平台测试为零项，不计通过。

当前仅交接复跑输入。仍需 B 独立核对同一源和双方接口，补齐[实机时钟 #5](https://github.com/lalanbv/KeyFabric/issues/5)、[失信退场 #195](https://github.com/lalanbv/KeyFabric/issues/195)及[双进程 #58](https://github.com/lalanbv/KeyFabric/issues/58)对应阶段的证据。[同槽时延 #143](https://github.com/lalanbv/KeyFabric/issues/143#issuecomment-8042820160)仍有超限场次。[持久化交接 #247](https://github.com/lalanbv/KeyFabric/pull/247#issuecomment-8042797947)只验证临时整数记录。未放行生产性能、持久化或平台支持。

### 2026-12-27 同源复验

A 从 [`d9136fd3bc1e0740486271647f32f0aef9f977a2`](https://github.com/lalanbv/KeyFabric/commit/d9136fd3bc1e0740486271647f32f0aef9f977a2) 分别导出主库、KeyNexus 和 KeyScout，并逐文件比对主库与两棵独立子树。主库树为 `1c3ed10c980feca2c809040bf19cd5860d96a9fb`，KeyNexus 树为 `621a0ed5b171fd771ec011ae7bc871a67e6e9e1a`，KeyScout 树为 `7bbaef9d597b0abadbdade863f1a8c5872330794`，公共契约树为 `fa703e5be2e104d854de066dd07500f59158828b`。六份公共制品的 Git 原始字节 SHA-256 均与[摘要表](#公共制品与摘要)一致，`keyfabric/0`、`write-recovery-2` 和向量数 200、367、129 不变。

环境为 macOS 27.3.1 ARM64、Apple M5 Pro、18 逻辑核心、64 GiB 内存，Rust 1.100.1、1.88.0、1.85.0，Python 3.11.18 和 .NET SDK 11.0.101。Rust 使用锁定依赖离线运行。首次以 `+1.100.1` 启动时，已安装别名因缺少工具链 manifest 而在执行测试前退出。随后核对 `+stable` 的实际版本为 1.100.1，本轮以该别名完成稳定版检查。未重装工具链，也未把启动失败计作测试结果。

| 复验范围 | 工具链与观察 |
|---|---|
| 契约与跨端 | Rust 1.100.1 和 1.85.0 各通过请求 200 条、应答 367 条、配对 129 条及契约测试 36 项。Python 3.11 通过同三组向量，C# 通过请求 200 条。Rust 1.100.1 和 1.88.0 各通过跨 SDK 对照 17 项。 |
| 运行时与模型 | Rust 1.100.1 和 1.85.0 各通过运行时 99 项、宿主独立核对 26 项、本地槽 9 项、Loom 12 项。Loom 包含独立关停 5 项、同源宿主门控 5 项和时钟通知 2 项。TLC 的两个模型文件相对 `113886d` 无差异，本轮未重跑 TLC，[原模型结果](#2026-12-25-同源复验)仍归属 `113886d`，不改记为本次实测。 |
| 两套独立 SDK | Rust 1.100.1 和 1.88.0 各通过 KeyNexus 全功能 628 项、KeyScout 全功能 149 项，均无失败。KeyNexus 各有 6 项手动量测，已在同源优化构建中按完整名称分别另行通过，不计入 628 项。 |
| RT-02 回环交接 | .NET 11 六项通过。交接后场景收到一条 120 字节合成请求并回 `204`，其余场景没有 HTTP 请求。本机成功场景协商 TLS 1.2。 |
| 分配与时延 | 两版 Rust 各通过核心分配 16 项、宿主分配 10 项。两版全量 `perf_nexus_alloc` 的生产准入路径均为零分配，故意分配对照均被检出。两版全量 `perf_nexus_latency` 完成，八线程同槽最差 p99 分别为 2.250、2.292 微秒。该数值仅为本机合成观察，不替代目标平台、持续竞争或发行判定。 |

执行手动量测时，首次门控量测的筛选器遗漏模块路径，命令虽退出 0 但实际执行 0 项，因此未计为通过。改用 `shutdown_phases::measure_gate_shutdown` 的完整名称后，两版各实际执行 1 项并通过。其余五项手动量测、两版分配示例和 .NET 11 的 HTTPS 交接均已核对实际用例或输出。

[同源主线检查 52065766054](https://github.com/lalanbv/KeyFabric/actions/runs/52065766054)的 Ubuntu、Windows、Rust 1.88 三个作业均成功，检出上述完整提交。Ubuntu 和 Windows 的公共向量、六项 RT-02 回环交接及模型检查均通过，两个平台探针均为 0 项 `FAIL`。[CodeQL 52065765598](https://github.com/lalanbv/KeyFabric/actions/runs/52065765598)四项分析和 [RustSec 52065766053](https://github.com/lalanbv/KeyFabric/actions/runs/52065766053)均成功。托管平台的 TLS 1.3 观察与本机 TLS 1.2 分列，握手指标不代替实际交付。

B 随后从同一 `d9136fd3bc1e0740486271647f32f0aef9f977a2` 的干净主库克隆分别导出两套 SDK，在 [Windows 独立复跑](https://github.com/lalanbv/KeyFabric/issues/73#issuecomment-8115750775)中重算四棵源码树、六份公共制品摘要及 200、367、129 条向量，均与 A 的登记一致。环境为 Windows 11 x64、Rust 1.100.1、1.88.0、1.85.0、Python 3.12.10 和 .NET SDK 10.0.404。

| B 侧独立复跑范围 | 实际观察 |
|---|---|
| 公共与模型 | 契约 36、运行时 99、宿主独立核对 26、本地槽 9、Loom 12 项在 Rust 1.100.1 和 1.85.0 均通过。 |
| 两套独立 SDK | Rust 1.100.1 和 1.88.0 各通过 KeyNexus 全功能 646 项、KeyScout 全功能 209 项，另有互操作 20 项通过、2 项忽略。Windows 会编译平台传输测试，因此计数高于 macOS，不能把差值当作新增用例。 |
| 交接与分配 | 六项 RT-02 回环 HTTPS 全部通过，交接后场景只收到一条 120 字节合成请求并回 `204`，成功场景均协商 TLS 1.3。核心分配 16 项、宿主分配 10 项通过，全量 `perf_nexus_alloc` 的生产准入路径均为零分配，故意分配对照均被检出。 |
| 平台与手动项 | Windows 平台探针测试 5 项通过、1 项忽略，探针 0 项 `FAIL`。六项手动量测中五项通过，`g18_measure_resource_residency` 只支持 macOS 与 Linux，在 Windows 按设计拒绝并记为不适用。 |

双方公共向量、两套编解码、配对、恢复、取钥和真实端点对照未发现 Nexus 与 Scout 解释不同。这是同源测试结论，接口的正式确认仍留在冻结决定。B 未重跑 TLC，两个模型文件相对 `cae3e5a` 未变，原结果保留原源，也未单独执行 KeyNexus 默认功能构建。

本次只交接并交叉复跑 A、B 的同源输入，不办理冻结或发行。实机时钟与恢复后首个决定继续按 [#5](https://github.com/lalanbv/KeyFabric/issues/5)、[#195](https://github.com/lalanbv/KeyFabric/issues/195)和 [#280](https://github.com/lalanbv/KeyFabric/issues/280)取证，双平台常驻与真实传输按 [#58](https://github.com/lalanbv/KeyFabric/issues/58)验收。目标原生、持续竞争和长时稳定继续由 [#134](https://github.com/lalanbv/KeyFabric/issues/134)、[#143](https://github.com/lalanbv/KeyFabric/issues/143)、[#177](https://github.com/lalanbv/KeyFabric/issues/177)跟踪。生产持久化后端和实际产品宿主仍未放行，对应 [#32](https://github.com/lalanbv/KeyFabric/issues/32)与 [#202](https://github.com/lalanbv/KeyFabric/issues/202)。

## 冻结决定与下一阶段

**待冻结。** B 需在干净环境复跑最终集成候选的准确 SHA，完成 KF-01 至 KF-06 的适用记录。团队需确认 Nexus 与 Scout 双侧接口，取得适用的独立审批，并按平台范围补齐 Linux 实机挂起与可信时钟误差界。冻结决定须在最终合入源 SHA 上复跑适用门禁，确认合同版本与制品摘要后记录。生产性能基线在实现阶段取证。 [合并与验收规则](25-team-collaboration.md#从开工到合并)

- **I1。** KF-07 冻结后，A 从 KF-08 的独立 Nexus 本地状态核开工，再由 KF-09 以两个本地设置、合成 Key、零模型及多模型、非流式假 HTTPS 的实际收件与关停/重开验证本地闭环。
- **KF-06 A 线评审决定。** Linux socket 必须按含终止 NUL 的原始字节长度在 `bind` 前验证 `sun_path` 容量，超限关闭控制且不截断、不换名、不回退。接受 bind 后设置 `0600`，但必须在 `accept`、发布登记和开放控制前成功回读；失败关闭 listener 并安全清理本次创建的端点。该规则已写入 [协议](04-protocol.md#1-登记发现配对) 与 [平台安全合同](05-security.md#配对与平台约束)，生产实现按 KF-12 实测。
- **I2。** KF-07 冻结后，B 可通过固定假对端并行开展 KF-11。KF-12 实际平台接线还依赖 KF-06 与固定的传输交界。KF-09 至 KF-11 齐备后，用同源 Windows/Linux x64 双进程证据验收定向配对、私有边界、多 grant、多个设置、受控取钥双栅栏、断线两种到达顺序以及停止期间的本地阻断。 [I1–I2 计划](29-two-person-development-plan.md#i1i2--本地与控制闭环)
