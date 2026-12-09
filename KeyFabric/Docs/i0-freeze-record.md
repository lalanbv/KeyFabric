# KF-07 · I0 冻结候选与放行记录

2026-12-09（北京时间）。**A 线候选已整理并完成 Windows x64 本地复跑，I0 / M0 待冻结。** 完成判据见 [两人计划](29-two-person-development-plan.md#i0--启动与冻结) 和 [M0 六类产物](24-implementation-contract-audit.md#m0-冻结产物)。

## 源版本与公共制品

- 本次复跑的源码为 `3eb4db9cd2fc7689ae0a4c5f92fd9f31f5860de2`。它以 `origin/main` 的 `61fe531bcd223ea5080323386edcf07657fe4d52` 为基础，纳入 A 线 KF-03 的 `ecee44d02dfb8d94b23e7339d7428b6edc94d0da`。合入主分支后的验收需记录实际合入 SHA 和复跑结果。
- ALPN 为 `keyfabric/0`。未知写入恢复候选为 `write-recovery-2`，由 [状态机](Contracts/0/write-recovery.md) 和同 SHA 的 [Rust 恢复夹具](../Tests/contract/tests/recovery.rs) 固定。下表是 [机器可读候选目录](../Contracts/keyfabric/0) 中原始 LF 文件的 SHA-256。若 SDK 构建要消费共享输入，须按协作规则从冻结源码生成版本化制品，再由两侧锁定并核对摘要。该源码的三个 Rust 清单用于公共契约、宿主和平台验证。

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
| 生命周期与资源 | RT-01 至 RT-05 及新增发送、重开夹具覆盖最终取时、短许可、迟到清理、两类代际、池满时本地急停、停止请求/封闭/排空。各池的所有者、计量、上限类别与归还条件已有候选。 [运行时矩阵](27-runtime-lifecycle-contract.md#1-提交域与工作所有权) · [逐池预算](Contracts/0/runtime-budgets.md) | B 复跑交错并核对候选预留、满额行为和相应资源证据。生产线程、池水位与峰值按实际实现实测。 |
| 平台时间 | Windows 候选 `QueryInterruptTimePrecise`，以 100 ns 为单位。Linux 候选 `CLOCK_BOOTTIME`，将 `timespec` 以检查溢出的整数运算换算为统一经过时间。宿主在业务锁和短许可内使用同一份最后样本。区间样本以 `earliest + TTL` 建立期限，仅当 `latest < deadline` 才放行。 [时间合同](27-runtime-lifecycle-contract.md#2-到期时间与平台合同) | 两平台可信误差界、支持的 OS/电源状态、失信判据及适用环境尚待确认。按下文平台判定处理。 |
| 请求绑定与适配器 | 规范目的地、固定操作模板、同一次拨号和 TLS 对端、验证依据失效与重用、带 Key 交接和重新准入已有合同。路由合成场景覆盖精确别名、显式默认、组成员、意图代际与发布逆序。公开目录只作目录证据，计费探测需明确确认。 [认证与探测模板](../KeyNexus/Docs/16-provider-catalog.md#认证绑定) · [路由合同](../KeyNexus/Docs/11-routing.md#2-rust-宿主模型与适配器) · [路由验收场景](07-validation.md#路由适配器验收向量) | 实际绑定验证、真实发送、方言、路由安装栅栏及第三方接线按相应阶段实测。 |
| 证据与性能 | 回环测试以受信本地假 HTTPS 的实际收件和屏障为证，区分准入、认证交接及上游接收。运行时与协议说明分别定义保存、提交、已应用、准入、交接和上游结果。性能方法采用 release 构建，预热后对成功、拒绝、争用分别计数分配并单独采样时延，含锁、短许可与清理。 [运行时复跑](../KeyNexus/Docs/i0-runtime-checks.md) · [性能验收](07-validation.md#性能预算待实测) | KF-05 的计数和统计支架、基线数据待补。记录环境、样本数、p50/p95/p99、最大值、各池水位和额外 RSS。网络、TLS、FFI、系统存储分别测量。 |

## KF-01 至 KF-06 证据核对

| 前置项 | 已有证据与剩余工作 |
|---|---|
| KF-01 基线 | B 已在 Windows 11 x64 从干净的 `d0d749398ad622c45107d9fee4811b384bd0360e` 复跑并记录取得写权限。A 确认以本页的集成候选作为本轮复跑目标，待决事项见本页的前置项和门禁记录。团队仍需确认 A 的代班与工时、两平台环境、独立审查者、仓库规则和镜像维护者。 [基线 Issue](https://github.com/lalanbv/KeyFabric/issues/3) · [权限结果](https://github.com/lalanbv/KeyFabric/issues/3#issuecomment-7524370274) |
| KF-02 Wire | A 已提交取钥、设置与恢复、登记与配对三组候选。B 已在 `7ffe9f790ac952158d7f459d66a5f3318e2d43aa` 核对，候选经 PR #2 合入。当前集成源码仍需同源复跑和审核。 [PR #2 审核](https://github.com/lalanbv/KeyFabric/pull/2#pullrequestreview-6245886376) |
| KF-03 宿主 | A 已纳入发送、重开和逐池预算。Windows 本次通过 35 项运行时检查。B 仍需对同源 RT-01 至 RT-05、发送和重开进行独立复核，并评审资源上限。 |
| KF-04 独立互操作 | B 在 `7ffe9f790ac952158d7f459d66a5f3318e2d43aa` 复跑三语言请求、双语言应答及配对，并提交独立推导、边界案例及故意改错的对照。A 将三组共 189 个补充案例保留为独立对照，当前固定向量及摘要继续使用表中版本。最终证据记录独立预期来源、候选 SHA、差异处置及离线覆盖范围。 [独立对照](https://github.com/lalanbv/KeyFabric/issues/4) · [第三轮记录](https://github.com/lalanbv/KeyFabric/issues/4#issuecomment-7525214642) |
| KF-05 证据支架 | PR #8 已提供自动检查，故意失败及恢复对照有效。主线 `61fe531bcd223ea5080323386edcf07657fe4d52` 的 Windows/Linux 托管回归和 Windows MSRV 成功。B 另记载 PR #8 在 `984202f` 的 Linux 托管回环 HTTPS 通过 5 项。集成候选的同源 CI、B 的失效/过载/排空复跑、性能支架及制品同源核对待补。 [KF-05 Issue](https://github.com/lalanbv/KeyFabric/issues/7) · [CI 失败对照](https://github.com/lalanbv/KeyFabric/actions/runs/48133698525) · [B 复跑记录](https://github.com/lalanbv/KeyFabric/issues/7#issuecomment-7527406651) · [主线 CI](https://github.com/lalanbv/KeyFabric/actions/runs/48224942417) |
| KF-06 平台 | B 的 Windows 实机挂起证据来自 `b418b3a392065be232685b972b02807099371a83` 的探针，已随 PR #6 合入。可信误差、另一交互会话、账户和远程客户端，以及 Linux 的实际 Unix socket、UID、目录权限和挂起待取证。 [平台报告](../Tests/platform/README.md#windows-x64-实测记录) · [KF-06 Issue](https://github.com/lalanbv/KeyFabric/issues/5) |

KF-04 的候选解释沿用现有语义。错误码按 JSON 解码后的字符串匹配，合法转义等价。快照显示字段、登记 `label`、设置及模型 `label` 和 `providerModelId` 使用各自合同的 UTF-8 长度与空值规则，字符禁用表均为 Unicode `Cc` 和列明的双向格式控制。U+200D 和 U+2028 在禁用表之外，原字符序列保留。非尾页的 `nextCursor` 必须是新游标，和本次请求游标相同的应答应拒绝。 [应答规则](Contracts/0/credential-responses.md) · [快照](Contracts/0/slot-snapshot.md#快照字段) · [登记标签](Contracts/0/pairing.md#材料编码) · [设置与分页](Contracts/0/settings.md#可见投影与分页)

### 平台判定

- Windows 11 x64 build 26200 的物理机对 S3、S4 各取一组数据。`QueryInterruptTimePrecise` 两次与墙钟观测的偏差均为 0.0 ms。QPC 在 S4 后多计约 2.8 s。该样本支持保留 Windows 候选时钟，可信误差界仍未确定。托管 Windows 探针允许失败，其成功工作流也只作为对应源码的自动回归记录。
- 在本次 Windows 10 x64 build 19045 复跑中，连续单调性及命名管道的自动检查通过。目录 DACL 回读使探针退出 1。它按完整 SID 文本匹配，系统将同一账户 SID 显示为 `LA`。另用 Windows 安全描述符解析核对为同一 SID、同一掩码与继承标志、单一允许 ACE 和受保护 DACL。KF-06 仍须复验探针的目录判定并取得其他身份边界的证据，生产运行目录由 KF-12 验证。
- 可信误差界应由所支持平台的时钟语义及可论证的量化、换算与取样误差得出。B 按 OS 版本、设备和电源模式用独立经过时间参照反复测试挂起、恢复和边界故障，记录分辨率、参照误差、最大观测差及失信行为，交 A 复核候选上界和适用范围。样本最大值、墙钟偏差或 p99 单独不足以确定这一上界。Linux 平台仍需对应实机证据。
- 启动时没有可信误差界则保持相关控制关闭。运行中检测时钟不可用、已知回滚或异常换代时，按一次性失信位与最终决定排序，封闭并清理该控制期。与其无关的本地准入与急停仍可用。 [取时和失信规则](27-runtime-lifecycle-contract.md#2-到期时间与平台合同)

## G1、G2、G4 首轮核对

| 门禁 | 当前源版本的证据 | 后续要验证的范围 |
|---|---|---|
| G1 顺序模型 | [TLA+ 顺序模型](../Tests/model/README.md) 已按两 slot、三 grant 的有限范围完成 TLC 搜索。覆盖 345,864 个不同状态，最大深度 29，五个临时改动均触发预期反例。公共恢复夹具限制 grant、序号、结果池和离散事件顺序。宿主夹具用可控时间和缩小的池检查旧代际、短许可、许可归零、最后所有者与两种重开，覆盖过期及取样后失信。交接用例用屏障固定撤权先后。 | B 按候选复跑模型并核对假设。用 Loom、属性测试和故障屏障把相关性质映射到实际 Rust 决定点，补齐全宿主停机及生产线程交错。 |
| G2 互操作 | 三语言独立请求实现，双语言应答和配对实现，使用同一批固定输入。核对帧界、重复字段、`BindTarget`、`GetKey`、错误作用域、关联和规范 MAC。 | 当前候选的 B 独立预期核对及双平台同源自动回归。真实 TLS/ALPN、对端身份、隐身配对、换 grant 和重连由 KF-12 双进程验收。 |
| G4 安全与资源 | 合成输入验证错目标、字段拒绝、取钥取消与短缓冲、错 TLS 对端、撤权与实际回环收件的先后、满额和急停。Windows IPC 和 DACL 证据按 KF-06 的平台范围使用。 | 完成适用的 ACL、身份和目录验证。按实际实现检查合成 Key 哨兵、池上限、零分配热路径、RSS 和长跑，确认过载时本地撤销仍可提交。 |

## 复跑命令与本机结果

环境为 Windows 10 x64 build 19045，Rust/Cargo 1.100.1、Python 3.14.7、.NET SDK 10.0.403。以下从仓库根目录执行。B 可先取同一 SHA 的干净 checkout，再按 [公共契约验收](i0-contract-checks.md) 与 [宿主验收](../KeyNexus/Docs/i0-runtime-checks.md) 复跑。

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

- 三个 Rust 清单的格式和 Clippy 均通过。契约 36 项、宿主 35 项、C# 回环 HTTPS 5 项通过。Rust/Python/C# 各通过 129 条请求，Rust/Python 各通过 277 条应答和 101 条配对。Rust 1.85.0 的契约和宿主测试同样通过，平台探针构建通过。六份候选摘要一致。 另用 `git archive` 从该 SHA 单独导出 `KeyFabric/KeyNexus` 子树，按宿主文档从导出根目录运行 Rust 测试和 C# 回环 HTTPS，同样通过 35 项与 5 项。
- 候选源码的文档链接 627/627 通过。Windows 探针的目录判定如上。候选未有 Linux 运行记录、本次实机挂起、不同交互会话或远程客户端结果。生产 SDK、双进程控制连接、生产线程及热路径性能尚无实测结果。

在 `f396f3a` 基线上追加的 [KF-08 验收夹具](../Tests/model/README.md#kf-08-验收夹具) 已在 Windows x64 通过 9 项本地状态检查和 2 项 Loom 关停检查。该证据覆盖合成槽位行为和单运行期交错，生产线程、分配、实机平台及独立复跑仍需按原门禁取证。

## 冻结决定与下一阶段

**待冻结。** B 需按当前候选从干净 checkout 复跑并完成 KF-01 至 KF-06 适用记录，现有分歧与缺失证据见上表。合同和验收须记录 Nexus、Scout 双侧确认及适用的独立审查。涉及协议、权限、取钥、准入与关停的变更须由至少两名不同的非作者批准，其中一名具相应安全或发行审查资格。当前候选缺上述审核以及双平台和性能基线证据。合入后按最终源 SHA 复跑适用门禁，确认版本与摘要，再记录冻结决定。 [合并与验收规则](25-team-collaboration.md#从开工到合并)

- **I1。** KF-07 冻结后，A 从 KF-08 的独立 Nexus 本地状态核开工，再由 KF-09 以两个本地设置、合成 Key、零模型及多模型、非流式假 HTTPS 的实际收件与关停/重开验证本地闭环。
- **I2。** KF-07 冻结后，B 可通过固定假对端并行开展 KF-11。KF-12 实际平台接线还依赖 KF-06 与固定的传输交界。KF-09 至 KF-11 齐备后，用同源 Windows/Linux x64 双进程证据验收定向配对、私有边界、多 grant、多个设置、受控取钥双栅栏、断线两种到达顺序以及停止期间的本地阻断。 [I1–I2 计划](29-two-person-development-plan.md#i1i2--本地与控制闭环)
