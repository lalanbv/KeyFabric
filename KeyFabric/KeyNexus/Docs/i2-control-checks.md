# I2 · KF-10 Nexus 控制受理复跑说明

本页说明如何在独立 `KeyNexus` 工作区复跑 A 线 `KF-10` 的宿主控制受理。覆盖多 grant（授权）、版本比较提交、租约到期、有界回执池、撤权与 `GetKey` 的两次宿主复核。

## 覆盖范围

| 模块 | 覆盖内容 |
|---|---|
| `keynexus-types` | `InstanceId` / `EpochId` / `GrantId` / `LeaseId` / `OfferId` / `ReadId` / `ConfirmationTicketId`、`CertFingerprint`、`GrantCapabilities` 依赖校验、`PairingOffer` / `PairingApproval` / `BindingConfirmation`、`ExternalSlotSnapshot`（含 `SelfLease`/`OtherLease` 掩码）、`OperationOutcome` / `OperationQueryResult`、控制容量上限与错误码。 |
| `keynexus-core` | 区间单调时钟 `ClockSample` 与一次性控制时钟失信闩锁 `ControlClockGuard`（`27` §2）；无外部依赖的纯 Rust SHA-256 / HMAC-SHA-256 与常量时间比对（对齐 `credential-requests-4` 五条黄金 MAC 向量）；单槽多 grant（上限 8）、每可写 grant 8 槽回执池、惰性到期结算、单次 `RemoveGrant`、`BlockAndDisarm`、`GetKey` 双栅栏，以及 `Leased` 路径零堆分配准入验证。 |
| `keynexus-host` | `LocalNexusRuntime::start_control` / `stop_control`、`ControlRuntime` 配对确认窗口（60s / `BUSY` / 取消 / 2048 已用记录 / 丢失重取）、`ApproveConfigTargets` 逐行建档（最多 8 行，部分失败不留残余且不改宿主选择）、预绑定（4）与已绑定（12）连接分池、`GetSlot` / `Acquire` / `Rotate` / `Renew` / `Release` / `GetOperation` / `GetKey` 受理，以及 `Leased` 尝试与控制停机重开的排空隔离（RT-05）。 |

## 复跑命令

从完整主库根目录先执行 `cd KeyFabric/KeyNexus`。独立镜像从镜像根目录直接执行下列命令。用 Rust 1.88.0 和项目当前稳定版分别复跑测试，并记录源提交、平台与实际用例数。格式与静态检查使用稳定版。

```bash
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked -p keynexus-host --features control --test control_admission
cargo test --locked --workspace --all-features
cargo test --locked --release -p keynexus-core --test zero_alloc_admission
```

## G4：规范写入与明文副本

七种写入按原字段顺序把规范字节分段交给同一 HMAC-SHA-256 实现，不再把整份规范输入拼入堆暂存。分段不改变字段、字节序、长度前缀和累计 8192 字节上限。`Acquire` 和 `Rotate` 只在计算时借用已校验的 Key；摘要状态、密钥填充块和中间摘要仍需清零。MAC 用于写入幂等核对，不是传输或存储加密，不写入日志。

从本 SDK 根目录复跑：

```bash
cargo test --manifest-path Cargo.toml --locked -p keynexus-core --lib crypto::tests
cargo test --manifest-path Cargo.toml --locked --release -p keynexus-core --test zero_alloc_admission credential_write_mac_needs_no_heap_staging
cargo test --manifest-path Tests/sdk-check/Cargo.toml --locked --test crypto_reference
```

第一组对照固定预期、连续与分段输入、总限额和字段长度；第二组在输入准备完成后，逐次统计同线程 1、256、4096 字节合成值的两种写入校验，要求 `alloc`、`alloc_zeroed` 和 `realloc` 均为零。第三组使用独立参照复验公开计算接口。计数不覆盖参数构造、设置操作集合排序、解码、整次提交或 TLS，也不证明机器上没有其他副本。

## 宿主复跑与联调证据

- 宿主受理用确定性 `ManualClock` 与合成身份验证。优化模式的分配计数针对已初始化的核心准入和资源登记。 [本机协议](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/04-protocol.md) · [多控制方接管](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/10-multi-control.md)
- 取钥在宿主消费批准并复制，交给传输前再次复核。Scout 安全交付给调用者是第三个决定点，单独记录证据。 [运行时生命周期合同](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/27-runtime-lifecycle-contract.md)
- `ListSettings`、`PreviewConfig`、`ListSettingModels`、`CreateSetting`、`CopySetting` 与 `UpdateOwnSetting` 的对象所有权、访问控制、共享与分页按 KF-15 的宿主用例复跑。 [设置所有权复跑](i3-setting-ownership-checks.md)
- KF-12 的宿主传输入口提供分帧、连接时限、轮次与排空判定。Windows 和 Linux 的实际挂起时钟、平台身份与访问控制、系统端点及双进程 TLS 1.3 / ALPN 由 KF-06 和 KF-12 分别取得同源平台证据。 [宿主传输交接](i7-wire-plugin-and-feature-checks.md#kf-12-宿主传输交接)

## KF-12 宿主身份与握手信任根

启用 `control` 后，保留原有 `start_control(config)`。需要按实例签发证书的适配器使用 `start_control_with_identity`。以下片段适用于 Windows 和 Linux，假定已有本地宿主、经验证的控制时钟及已核验的运行目录。示例中的传输类型来自 `keynexus-transport`。

```rust
let (control, identity) = host.start_control_with_identity(|id| {
    let identity = ServerIdentity::generate(&id.instance_id)
        .map_err(|_| NexusError::Unavailable)?;
    let config = ControlStartConfig {
        clock,
        server_ca_der: identity.ca_der().to_vec(),
        server_leaf_sha256: identity.leaf_sha256(),
        registry_label: None,
    };
    Ok((config, identity))
})?;
let id = control.control_runtime_id();
let source = control.clone();
let roots: Arc<dyn ClientRoots> =
    Arc::new(move |leaf: &CertFingerprint| source.client_ca_der(leaf));
let acceptor = TlsAcceptor::new(id, &identity, roots)?;
let listener = Listener::bind(&run, &id.instance_id)?;
control.mark_listener_ready(id)?;
```

- 回调拿到预留的实例和代际，只准备材料。签发失败、回调展开或宿主在发布前封闭提交时，未发布的两个标识均归还。成功时适配器持有私有身份。后续创建接收器、监听或标记就绪失败，调用方须关闭本次端点并停止该控制期。仅在就绪后发布发现登记。
- 可信导入方负责验证专用根的 X.509 格式及用途。宿主在待确认记录中固定根证书和六项绑定说明的联合摘要，预检和最终提交分别核对。普通批准和逐行建档都随授权保留公开根，每份至多 4096 字节，128 份共至多 512 KiB 证书正文，另计索引、引用、准备对象和握手副本。已用指纹索引仅保存原槽和授权编号，撤权后仍防止本代际重复配对。
- `client_ca_der` 每次返回独立副本。未知指纹、组织禁止、撤权、截止、时钟失信、停机或无法复核均返回 `None`。查询按同一采样结算槽内到期项，时钟区间收窄也不会恢复旧授权和租约。关闭新配对不影响既有有效授权。传输层逐次验证证书链、用途、期限与私钥持有，握手后仍须由宿主判定 `BindTarget` 和逐请求权限。不得把查询结果作为下次握手的缓存。
- 从本 SDK 根目录执行 `cargo test --manifest-path Cargo.toml --locked -p keynexus-host --features control --test control_admission`。其中 `transport_identity` 以合成材料核对签发失败与重试、停机、替换、同槽撤权、到期和重开，逐行建档用例同时核对失败行没有可查根证书。实际端点与跨进程对照由 [KF-12 传输验收](i7-host-transport-checks.md) 另验，复跑时须确认使用了上述入口，未在测试中替换批准字段或另建证书表。

## KF-12 私有定向配对与查询

在 KeyNexus 根目录执行 `cargo test --manifest-path Cargo.toml --locked -p keynexus-host --features control --test control_admission private_directed_ -- --test-threads=1`。两项使用合成身份，直接检查宿主的决定点。

- 没有可发现槽时，已就绪的控制期仍能给出定向材料。私有槽只开配对时，空能力授权可绑定，不能查询。打开查询后仍须另批查询能力。关闭新配对不影响原授权重连。关闭查询后，已绑定连接的下一次读取被拒，重开后仅原有查询能力恢复。策略版本取策略变更当次的共享版本。
- 另一槽公开或隐藏时，缓存的实例标识均不能代替宿主批准。关闭配对允许导入提议，但批准时拒绝并清退该确认，不占用授权或已用记录。明确允许后可在同代重新导入并批准。控制期重开后，旧提议失效。

这里检查宿主是否提供候选，不创建系统登记。实际登记发布与撤下、传输及双进程的证据由 KF-12 联调另行记录。

## KF-10 已绑定查询的快照分配

`GetSlot` 每次重新核对连接、目标、授权、策略和时限，并按当前状态生成快照。应用、供应商、端点、版本、显示名和槽名沿用配置标识的不可变共享文本。克隆只增加引用计数，最后一个持有者释放文字。调用者保存旧快照不占用宿主登记，也不会获得新授权。构造这些标签仍校验原输入，从已有字符串转为共享文本时会增加一次分配。使用这些类型的其他入口也有这项构造成本。

在 KeyNexus 根目录执行以下命令，第二条须显式开启控制功能。

```sh
cargo test --manifest-path Cargo.toml --locked -p keynexus-types label::tests
cargo test --manifest-path Cargo.toml --locked --release -p keynexus-host --features control --test zero_alloc_route_admission -- --test-threads=1
```

第一组核对字节上限、比较、散列和格式。第二组用直接绑定的私有槽填齐所有可选文字字段，首次读取、禁查拒绝和恢复查询后连续 64 次读取分别要求调用线程没有堆分配。宿主停止并释放句柄后，另一线程核对首份快照。该计数不含标签构造、配对、连接、策略修改、传输编解码或线程创建。没有测量到期结算等其他状态路径。

## KF-12 接入与停机交错

直接调用 `accept_connection` 时，宿主从首次取时前到返回为止持有宿主关联登记和控制期登记。两级登记和连接名额分别计量。已接入的直接连接由显式断开、超时清退或控制期清理回收。首个采样上界若已达到预绑定截止，直接关闭，不发号或占位。

传输调用 `accept_wire_connection` 时，接入和握手复用同一对登记。预绑定、握手转等待绑定、绑定转池分别在提交时核对两级许可。暂存的表项只在协调锁内可见，停止先封闭许可时撤回。向传输交付剩余时间前还须确认控制期仍可用。未交付的连接随失败清理，已经交付的连接在逻辑关闭后仍持有物理名额和登记，传输清理完缓冲与句柄后才释放。

接入等锁及准备表项的耗时计入原截止。直接绑定在等待协调锁和首次取时之前登记，登记失败只清退该预绑定。先检查授权再准备绑定名额，转池前通过 `SlotCore::begin_bind_target_commit` 在原槽锁内重新核对身份、授权和时限。宿主持有守卫时使用同一次采样核对原预绑定截止和起算绑定期限，不得分配、等待或回调。原 `authorize_bind_target` 仍可用于即时核对。接入、握手和转池取时发生异常展开时锁存失信，在解锁和撤回暂存之后继续传播原异常。

首帧派发在检查预绑定时限前取得绑定任务登记，覆盖解析、转池和应答构造。首帧检查沿用原预绑定截止，不能借此重开窗口。登记不足或时间不可信时关闭连接，预检不会把未解析的输入当作可回复的请求。

在 KeyNexus 根目录运行 `cargo test --manifest-path Cargo.toml --locked -p keynexus-host --features control --test control_admission connection_lifecycle:: -- --test-threads=1`。用[接入与停机回归](../crates/keynexus-host/tests/control_admission/connection_lifecycle.rs)在指定取时点暂停接入，由另一线程请求停止，核对登记、排空超时、连接退场、重新开启及截止等号。该组测试不接入真实平台端点。

## KF-10 逐行建档的并发与截止

可信宿主在调用前核对每行的提议、审批人、绑定、目标及确认是否仍然有效。两个建档入口均为提交接口，不能把调用前已过期的界面确认作为新审批传入。

- `approve_config_targets` 和 `approve_config_targets_with_owner` 在同一控制期合计最多审核八行。空批次返回 `InvalidArgument`，单批超过八行返回 `LimitExceeded`。合法批次若放不进剩余额度，整批返回 `Busy`，不执行其中任何一行。两级登记不足同样在开始逐行处理前返回。受理后保留整批额度及两级登记，覆盖未处理行、结果和锁外通知，直至交付或异常退出。
- 受理时以首个可信采样下界加 60 秒确定本次调用的最晚提交时间。等待其他行、等待锁及前一行的回调均不续期。每行独立提交，新槽在同一次采样中核对窗口并起算该行授权。采样上界达到截止即拒绝，未提交的有效行返回 `Forbidden`，即使后续区间收窄也不再批准。时钟失信返回 `ClockFault` 并封闭本控制期的新审批。
- 未提交行撤下暂存的设置、槽与绑定，归还编号和授权名额。已提交行不会因其他行失败、停机或回调异常而回滚。自定义时钟在批次入口或提交取时发生异常展开时，先锁存失信，撤下本行暂存并释放共享锁，再传播原异常。无关本地槽仍可急停。停止控制期仍按原规则清理授权。核心单行接口保持兼容，批量入口通过 `OnboardingWindow` 复用同一截止。公共协议、固定向量及 C 接口没有变化。

在 KeyNexus 根目录运行 `cargo test --manifest-path Cargo.toml --locked -p keynexus-host --features control --test control_admission onboarding:: -- --test-threads=1`。用[建档回归](../crates/keynexus-host/tests/control_admission/onboarding.rs)在第一行提交后重入另一入口、从另一线程争用名额或改变合成时钟，核对总数恰好八行与越界、截止前一毫秒与跨界、失信、行间停止及回调展开。
