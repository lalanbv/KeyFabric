# I7 · 混合来源耐久切换恢复、路由回执状态、`NoAuth` 回环与槽位影响摘要核对

本页记录 A 线在 `KeyFabric/KeyNexus/` 独立工作区内完成的四项宿主可靠性与运维边界能力：**混合来源（`Existing`/`Nexus`/`NoAuth`）两阶段耐久切换与重启/备份恢复（`14-existing-app-integration.md` §4、`18-implementation-review.md` §持久化与恢复 #4）、权威路由安装回执查询与 `RestartRequired`/`Unknown` 阻断状态（`11-routing.md` §3-4）、`NoAuthTarget` 本地回环 HTTP 支持（`16-provider-catalog.md` §认证绑定），以及破坏性操作前的规范槽位影响摘要 `SlotDependencySummary` 与完整 14 类宿主审计事件闭环（`20-release-readiness.md`、`05-security.md` §4）**。

## 已实现范围

- **混合来源两阶段耐久切换与 G13 启动恢复（`keynexus-types::persistence`、`keynexus-host::persistence`）**
  - 在 `MetadataStoreBackend` 新增默认兼容的 `get_source_intent` / `put_source_intent` 接口，并在 `InMemoryPersistenceBackend` 实现确定性故障注入（`next_source_intent_put_err`、`next_source_intent_get_err`、`schema_version_override` 与 `simulate_backup_restore`）。
  - 在 `LocalPersistenceManager` 新增：
    - `record_initial_source_intent`：首次纳入混合来源管理时从宿主权威状态耐久记录初始 `SourceIntentRecord`。
    - `switch_source_durably` 先暂停当前配置的新派发，在目录锁外写入切换待办。排空旧派发并核对目标后，保持暂停并在锁外写入终态。收到终态确认后再次核对目标，才发布运行选择、开放派发。
    - `restore_mixed_source_intent_on_startup` 核对存储结构、退场标记、配置身份和选择版本。记录缺失或损坏时进入 `CorruptedOrIncompleteIntent`。原有或无钥来源只有通过核验且上次完整退场可信时才直接恢复派发。未选择的配置不会开放派发。
- **路由安装回执查询、`RestartRequired` / `Unknown` 状态与叶子投影联动（`11-routing.md` §3-4）**
  - 在 `keynexus-types::limits` 新增 `MAX_ROUTE_RECEIPTS_PER_ROUTE = 8`，`RouteRecord` 按固定上限保存权威 `RouteInstallReceipt`。
  - 在 `LocalNexusRuntime` 新增 `route_install_receipt(profile_id, route_id, route_intent_gen)`（丢失发布回包时按原意图代际向权威发送端核对）、`mark_route_restart_required` 与 `mark_route_unknown`（立即关闭活动投影并推进代际以阻断旧票据与受管派发）。
  - 在 `publish_route_projection`、`admit_route_attempt_record_into`、`admit_catalog_page_auth_into` 与 `admit_probe_auth_into` 统一强制校验叶子设置处于 `ProjectionApplyState::Applied`（纯枚举比对，Release 热路径保持 `0` 堆分配）。
- **`NoAuthTarget` 回环 HTTP 支持与槽位影响摘要 `SlotDependencySummary`（`16-provider-catalog.md`、`20-release-readiness.md`）**
  - `NoAuthTarget` 升级承载类型隔离的 `NoAuthDestination`，新增 `NoAuthTarget::https` 与 `NoAuthTarget::loopback_http`（仅允许 `http://127.0.0.1`、`http://[::1]`、`http://localhost`，拒绝远程明文 HTTP，与受管 API Key 的 `CanonicalDestination` 强隔离）。
  - 在 `keynexus-types::snapshot` 新增无秘密的 `SlotDependencySummary`，并通过 `LocalNexusRuntime::slot_dependency_summary(slot_id)` 报告引用该槽位的设置、是否为 Profile 当前活动选择、受影响的活动路由 ID 以及当前活跃外部 grant 数量，供可信宿主界面在 `BlockAndDisarm` 或 `close_canonical_slot` 前清晰展示影响范围。
- **全量 14 类宿主审计事件闭环（`05-security.md` §4）**
  - 补齐 `HostAuditAction::SourceSwitch`、`HostAuditAction::RouteProjectionPublish` 与 `HostAuditAction::ApproveGrant` 的锁外无秘密事件记录，实现 `HostAuditAction` 全部 14 类生命周期动作全覆盖。

## 来源切换与恢复判定

首次登记、启动恢复与切换按配置互斥。登记和恢复期间，同一配置的选择修改、普通派发、路由准备和准入返回 `Busy`。存储调用不持有目录锁，其他配置可继续工作，停用和撤权仍可生效。无论读写成功与否，操作结束都会释放预留。

首次登记或耐久切换遇到其他任务正在核对共享运行标记时，返回可重试的 `Busy`，不会登记待办或更改选择。陈旧标记、无法读取或提交的后端错误仍返回 `Unavailable`；不得因此绕过启动核对。

首次向新存储写入来源前，先通过启动事务耐久登记本次运行标记。缺少既有标记时，首次登记或直接退场也必须经由同一启动事务阻断旧来源。复用已有存储时，应先在同一协调器调用 `recover_on_startup` 完成启动事务，再恢复、登记或切换来源。旧完整退场标记不能用于新一轮派发或写入；没有本次启动证据时，读取原有或无钥终态只会得到待确认结果。

本次运行已耐久确认某配置的选择后，对该配置再次调用启动恢复会返回 `Conflict`，不改动选择或派发。旧运行的进程内写入结论不能影响新运行；完成新启动事务后丢弃旧结论，耐久待办仍以存储为准并阻断完整退场。

受管目标在切换开始、旧派发排空及终态写入后均须核对设置、模型、操作、投影和使用权。派发版本 `dispatch_rev` 仅保留在本次运行中，停用后再启用也会使原切换失效。单纯改名不影响切换。无法分配下一选择版本时，在写入待办前拒绝切换。

终态写入确认后，在配置仍暂停时结算本轮退场阻断。发布时的通知或锁外审计回调可以启动下一轮，前一轮不得清除下一轮的阻断。若最终核验失败，配置释放切换预留前重新登记阻断；整个过程拒绝完整退场。

后端发生可展开的 Rust 异常时，协调器在释放本次预留前阻断当前配置和完整退场，再继续传播原异常。首次写入中断或启动恢复读取格式、运行标记、来源记录时中断，均按 `CorruptedOrIncompleteIntent` 处理。切换待办和终态写入中断均按 `SwitchOutcomeUnknown` 处理。待办阶段保留原版本并等待旧派发退出，终态阶段保留可能已写入的新版本。不会在展开时重读或补写存储。后端必须先终结或隔离未决写入，宿主再按当前版本明确确认并耐久提交。

初始登记核对格式或读取运行标记时中断，也按未确认操作阻断。运行标记互斥锁只串行化调用，展开后可再次取得名额，仍须复核本代启动证据；中断的启动事务不得按成功处理。未确认的耐久意图在配置中单独阻断派发。用户改选、清空或分步切换可以更新运行态选择，但不能替代耐久确认。只有重新登记明确终态或成功完成耐久切换，才解除这项阻断。普通重启确认和未开始持久化的纯运行态选择沿用原流程。

在 KeyNexus 目录运行 `cargo test --locked --all-features --test durable_source_switch`。用例覆盖首次登记及启动恢复的前置读取、来源读取与三处写入在提交前后的中断，核对原异常、实际存储记录、其他配置派发、重试和完整退场。用例使用同步模拟后端，不覆盖进程中止、掉电或生产后端的迟到写入。

| 中断位置 | 处理方法 |
|---|---|
| 分步调用排空超时 | `complete_source_switch` 保留 `PendingSwitch`，调用方持原句柄继续排空。过期句柄不能结算新的切换。 |
| 切换待办写入失败 | 只有确定未提交时才返回 `AbortedUncommitted` 并恢复切换前状态。回执未知时阻断当前配置和完整退场，等待用户确认。 |
| 待办已确认，排空超时或目标失效 | `switch_source_durably` 返回原错误并保留已写入的待办，同时拒绝完整退场。运行状态转为 `BlockedPendingConfirmation(SwitchOutcomeUnknown)`。旧派发排空前不能用确认或清空绕过等待。 |
| 终态写入失败或最终核验未通过 | 保持阻断并拒绝完整退场。终态确定未写入时沿用原选择版本；终态可能已提交或已确认写入时保留该版本，避免重试复用。重新读取 `source_intent_record`，按当前 `selection_rev` 和用户明确选择重试。 |
| 初始来源记录写入结果未知 | 若后端已提交则保留原记录，否则不得推测；配置转为 `CorruptedOrIncompleteIntent`，在明确确认和重新登记前拒绝派发与完整退场。确定未提交时释放预留并允许按原版本重试。 |
| 重启读到受管来源 | 直接恢复、从存储恢复和备份还原均按设置标识、模型条目标识和操作核对目录。目标匹配时进入 `RestartRequiresConfirmation`，只阻断派发；无法核实时保留原目标，进入 `CorruptedOrIncompleteIntent`，同时阻断完整退场。同名新设置不能替代原标识。 |
| 重启读到切换待办或已阻断记录 | 旧记录不能解除阻断。异常启动时，较低版本的待办不能覆盖已加载的新目标和版本，仍按 `SwitchOutcomeUnknown` 阻断，不降为普通重启待确认。 |
| 启动发现来源切换待办、记录缺失或无法核实 | 保持阻断。已写回的 `SwitchOutcomeUnknown` 或 `CorruptedOrIncompleteIntent` 也恢复为退场阻断；读取成功不代表解决，必须耐久提交明确的终态。普通 `RestartRequiresConfirmation` 不开放派发，但不是未决写入。 |
| 退场时本次未加载的配置仍有耐久未决记录 | 后端在写入 `CleanExit` 的同一事务中核对整个存储范围。发现待办或耐久阻断时返回冲突、保留原标记和记录；此时运行态可能已停止，须启动能够核对该配置的宿主，耐久解决后再记录完整退场。 |
| 未加载配置的选择版本耗尽 | `clean_exit_checks_unloaded_source_revision_before_publishing_marker` 对照未选择和普通重启待确认两种状态。版本为 `u64::MAX` 时保留本代运行标记和原记录，重新加载后按损坏意图阻断派发。相同状态下 `u64::MAX - 1` 仍允许完整退场。 |
| 异常退场或标记缺失 | 原有或无钥来源要求重新确认。参考后端在启动事务中同时阻断可恢复派发的旧终态，包括本次未加载的配置；不覆盖切换待办。随后正常退出再启动也不会替用户确认。 |
| 备份还原或退场标记损坏 | 参考后端在启动事务中将已保存来源置为待确认，并保留切换待办和已有阻断原因。宿主已加载更新选择时保留其目标和版本并阻断。启动事务结果未确认时，不依据旧标记开放派发，也不记录完整退场。 |

首次登记未决来源或恢复时发现目标失效，协调器在停止宿主前拒绝完整退场，其他配置仍可派发。宿主移除配置前应先了结其耐久来源待办，再记录完整退场。若配置已移除，当前没有绕过该配置的了结入口；不得删除或覆盖整个存储来清除阻断，应先由能登记原配置的可信宿主恢复并核对。

`durable_source_switch` 用同步存储回调、合成配置和跨次启动核对上述交错。`durable_source_intent_and_route_receipts` 与 `persistence_projection_route_turn_hardening` 另验待办写入失败、损坏记录和终态写入期间的派发限制。回退前暂停并排空受影响配置，核实两次写入结果和当前版本。只有用户明确确认原路径且终态已写入后，才可启用旧客户端。未决记录保持阻断。

## 复跑命令

```bash
# 在 KeyFabric/KeyNexus 目录执行（支持独立克隆）
cargo fmt --manifest-path Cargo.toml --all --check
cargo clippy --manifest-path Cargo.toml --locked --workspace --all-targets -- -D warnings
cargo clippy --manifest-path Cargo.toml --locked --workspace --all-targets --all-features -- -D warnings
RUSTDOCFLAGS='-D warnings' cargo doc --manifest-path Cargo.toml --locked --workspace --all-features --no-deps
# 默认本地构建（不启用 control 特性）
cargo test --manifest-path Cargo.toml --locked --test durable_source_switch
cargo test --manifest-path Cargo.toml --locked --test durable_source_intent_and_route_receipts
cargo test --manifest-path Cargo.toml --locked --workspace
# 启用 control 特性（含 ApproveGrant 审计与活跃 grant 影响摘要验证）
cargo test --manifest-path Cargo.toml --locked --all-features --test durable_audit_policy
cargo test --manifest-path Cargo.toml --locked --workspace --all-features
cargo +1.88.0 test --manifest-path Cargo.toml --locked --workspace
cargo +1.88.0 test --manifest-path Cargo.toml --locked --workspace --all-features
cargo test --manifest-path Cargo.toml --locked --workspace --release --all-features \
  --test durable_source_switch --test existing_and_managed_e2e --test routing_projection \
  --test persistence_cleanup --test local_persistence --test persistence_projection_route_turn_hardening \
  --test durable_source_intent_and_route_receipts --test runtime_barriers_g16_g17 \
  --test zero_alloc_admission --test zero_alloc_route_admission
cargo test --manifest-path Tests/runtime/Cargo.toml --locked
cargo test --manifest-path Tests/sdk-check/Cargo.toml --locked
cargo +1.85.0 test --manifest-path Tests/sdk-check/Cargo.toml --locked
dotnet run --file Tests/runtime/VerifyHttpsHandoff.cs
# 可选的快速性能采样
cargo run --manifest-path Cargo.toml --locked --release --all-features --example perf_nexus_alloc -- --quick
cargo run --manifest-path Cargo.toml --locked --release --all-features --example perf_nexus_latency -- --quick
```

## 边界说明

- KF-13 与 KF-19 的本轮证据覆盖内存参考后端。支持混合来源的其他后端须在启动事务中同步保留待确认记录。平台密钥库、磁盘掉电、跨进程互斥及未知写入的最终核实仍需分别验证，见 [本地保存与恢复](i5-local-persistence-checks.md)。
- 本轮未改变公共线协议、固定向量、存储结构版本、依赖或 C 接口。
- 本页交付严格限定于 A 线写域（`KeyFabric/KeyNexus/crates/{keynexus-types,keynexus-host}` 与 `KeyFabric/KeyNexus/Docs/`），不修改 B 线 `KeyScout`、平台/传输层或跨组件契约夹具。
