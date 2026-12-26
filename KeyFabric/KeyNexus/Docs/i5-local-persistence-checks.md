# I5 · KF-19 可选本地保存、故障注入与条件自动恢复复跑说明（G13）

本页记录 A 线 **KF-19（可选本地保存与回退 / G13）** 在 `KeyFabric/KeyNexus/` 独立仓库内的实现范围与复跑命令，对应 [持久化与恢复合同](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/18-implementation-review.md#持久化与恢复)、[宿主操作和影响范围](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/20-release-readiness.md#宿主操作和影响范围) 与 [G13 门禁](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/07-validation.md)。

## 已实现范围

- **无 I/O 持久化值类型（`keynexus-types`）**
  - 新增 `SecretRefId`、`StorageTaskId`、`AutoRecoveryApprovalId`，以及 `PersistedEntryState`、`PendingStorageOpKind`、`PendingStorageIntent`、`AutoRecoveryApproval`、`VaultRecordMetadata`、`PersistedMetadataRecord`、`RunExitMarkerState`、`CleanExitMarker`、`StorageError`、`PersistenceStageOutcome`、`RecoveryHoldReason`、`EntryRecoveryOutcome`、`StartupRecoveryReport` 与 `PERSISTENCE_SCHEMA_VERSION`。
- **可插拔安全库/元数据接口与参考故障注入后端（`keynexus-host`）**
  - `keynexus-core` 继续保持零文件系统/环境/网络 I/O；`keynexus-host::persistence` 定义 `SecretVaultBackend`（安全存储）与 `MetadataStoreBackend`（非秘密事务元数据）抽象，并提供带故障注入与删除清零的 `InMemoryPersistenceBackend`。
  - `LocalPersistenceManager` 在 `ProfileDirectory`/`SlotCore` 锁外执行全部存储 I/O，按 `settingId` 串行化写入任务：
    - **保存与应用分离**：`save_local_credential` 默认停在 `SavedUnapplied` 不自动激活；`save_and_apply_local_credential` 在运行 `SetLocal` CAS 冲突时报告 `SavedNotApplied`；`apply_saved_credential` 校验精确 `storageRev`、绑定作用域与状态，用完即清空临时缓冲。
    - `disable_saved_entry` 和 `delete_saved_entry` **先阻断运行准入**，按作用域推进 `rev` 或 `dispatchRev` 使迟到应用失效，再登记耐久意图并提交停用或删除标记。启动时只重放能核实的待办。停用保留保存项，删除标记一经确认就拒绝加载。物理清理失败可通过 `reconcile_pending_cleanups` 重试。
    - **条件自动恢复与外写互斥（G13）**：`approve_auto_recovery` 仅允许精确已应用的 `Baseline` 本地版本且 `external_writes_allowed == false`；`allow_external_checked` 在存在自动恢复批准或未确认撤销时拒绝开启外写；`recover_on_startup` 在校验 schema、退场标记（排除崩溃与备份恢复）并原子写入 `Running` 标记（必要时耐久废止旧批准）后才按需加载，二次正常退场不复活已废止批准。
  - `NexusBuilder::register_restored_local_setting` 支持跨宿主重启按已保存的 `(settingId, slotId)` 恢复非秘密目录，slot 初始仍为 `Blocked` / `rev = 0`。
- **本地回归证据（参考后端）**
  - `local_persistence` 覆盖保存/应用 CAS、配额、保存写入未知、运行优先停用、删除待清理、共享槽保护、自动恢复、崩溃/备份恢复、持久停用/删除待办的重放、未知 schema，以及停用/删除耐久结果未知时对应用、启用和 `CleanExit` 的 fail-closed 行为。
  - `local_persistence` 验证停用再启用后，应用和批准要求当前 `storageRev`（例：3），显式应用与重启恢复仍按 `activeSecretStorageRev`（原写入版本，例：1）读取并核对完整绑定。
  - 原写入版本缺失时显式应用返回 `NotFound`（未找到），为零或晚于当前版本时返回 `DestinationMismatch`（绑定不符），均不读取安全存储。新批准或复用批准返回 `Conflict`（冲突）。完整退场后重启遇到这类异常时，旧批准不能自动恢复；再次完整退场前须撤销旧批准并推进元数据版本。
  - 运行态阻断与设置 `dispatchRev` 在同一宿主登记下提交；持久化失败不会重新开放条目，已确认的重试按当前记录和当前绑定复核，不覆盖未决意图。
  - `persistence_cleanup` 在元数据提交前注入失败，在提交后模拟回执丢失。它还覆盖部分删除后重启、空记录、重复及跨条目引用、旧快照、清理重入、恢复和退场互斥。所有凭证均为合成输入。

### 重用协调器时的停用与删除

旧宿主停止后，若新宿主沿用同一协调器，启动恢复先按原配置、设置、槽、绑定和目的地阻断相符的运行设置。待办必须匹配原操作及已知的目标版本。只有核实耐久终态或成功重放对应待办，才能逐项解除未确认状态。启动快照漏项时报告该设置的 `BlockedError`（阻断错误）和 `NotFound`（未找到）。原记录仍可用但缺少相符证据时报告 `LockConflict`（冲突）。此前禁止该槽外写和完整退场，可在核对权威记录后显式重试原操作。其他已确认的设置可以独立恢复。

| 新运行的目录与启动快照 | 逐项结果与恢复办法 |
|---|---|
| 原配置下同一设置更换槽、绑定或目的地，快照仍有该项 | 报告 `ScopeMismatch`（范围不符）。不把旧阻断施加到新绑定，不重放旧待办。即使后端记录也被替换，同一设置的保存、应用、批准及启用仍被拒绝。显式重试返回 `Conflict`（冲突）。 |
| 新目录不再登记原设置，记录没有能核实的待办或终态 | 报告 `LockConflict`，显式重试返回 `NotFound`。若已有可核实的耐久待办或终态，仍按原范围核对，不要求重新创建已删除的设置。 |
| 启动快照也缺少该项 | 报告 `NotFound`，不以目录状态推断后端结果。 |

未决期间原槽外写及完整退场仍被拒绝。先核对原记录，停止当前宿主，沿用协调器并恢复原目录后重新启动。确认已有待办或终态时按原目标结算，仍缺提交证据时显式重试原操作。不可用丢弃协调器代替确认。启动事务失败、格式未知或快照重复等范围级错误继续适用整批阻断规则。

已生成待办时，协调器还保留任务标识、目标版本、原引用及其不可变写入版本。启动重放和显式重试都核对仍在记录中的待办标识。停用终态核对原引用与写入版本，删除终态核对删除标记及剩余清单中的目标引用。清理完毕的终态不再含有任务标识或引用，不能据此证明真实后端已终结所有迟到写入。目标不符时显式重试返回 `Conflict`（冲突），不修改记录或清理引用。

若待办写入前失败，异常启动撤销原批准可能将元数据版本从 1 推进到 2。撤销本身不能确认停用。原引用和写入版本仍相符时，显式重试可将停用提交到版本 3。若重试前元数据已多前进一版，即使引用和写入版本相同，也拒绝重试。后续重试读不到格式时不得抹掉先前已记住的任务与版本。

在 KeyNexus 根目录执行 `cargo test --locked --all-features --test persistence_cleanup startup_`。用例覆盖写入前失败、漏项、待办及终态回执丢失、同批版本或绑定不符、操作和任务错配、引用替换与撤销后重试。未写入后端的操作只能由原协调器保留；进程退出或销毁协调器后不能从空记录重建意图。真实系统存储和掉电恢复须另行验收。

## 设计评审对照

本节说明 I5 现有证据能支撑 KF-19 的哪些判定，避免把内存参考后端误当成生产后端验收。

| [威胁模型](22-local-persistence-threat-model.md#提交点与中断后判定)场景 | 当前测试与判定 |
|---|---|
| 替换保存项时，元数据提交前中断或提交回执丢失 | `persistence_cleanup` 对照两种结果：原指针未切换时只清理未发布的新引用，指针已切换时只清理退役的旧引用 |
| 宿主退出后，后端才完成旧写入或确认删除 | `persistence_cleanup` 的可控假服务跨宿主协调器重建保留已接收的合成写入。首次精确查询不存在时保留待办，旧写迟到生效后，删除回执丢失仍保留待办；确认删除后只清理未发布引用，原版本仍可显式应用。该用例验证宿主如何处理适配器返回的结果，不证明独立系统服务能提供终结证据 |
| 保存后应用，运行值发生 CAS 冲突 | `local_persistence` 验证 `SavedNotApplied`（已保存、未应用）并核对配额与写入未知，不覆盖较新的运行值 |
| 停用或删除先阻断，再提交耐久标记 | `local_persistence` 验证运行先阻断，标记未确认时不得启用或记录完整退场；`persistence_cleanup` 验证重启后继续处理已记录的待办 |
| 删除标记已确认，物理清理或清单回写失败 | `local_persistence` 与 `persistence_cleanup` 验证 `DeletedPendingCleanup`（已删除、待清理）保留剩余清单，部分清理可恢复，重复与跨条目引用拒绝清理 |
| 精确批准与外写互斥，崩溃、备份或启动标记异常 | `local_persistence` 验证批准绑定当前版本，旧批准不可继承；正常退场、异常退出、备份恢复、未知 schema 与外写互斥逐项核对 |
| 混合来源切换待办、终态与备份恢复 | `durable_source_switch` 验证初次写入确定未提交时释放预留、终态写入未知时不复用可能已提交的版本。`durable_source_intent_and_route_receipts` 与 `persistence_projection_route_turn_hardening` 补验恢复前保留阻断，不自动切回旧来源 |

## 清理与恢复的判定

| 中断位置 | 宿主行为与复核依据 |
|---|---|
| 新引用写入后，保存指针未确认 | 重读后端已终结的记录。仍有保存意图时核对设置、原引用与下一存储版本，只回收未发布的新引用。新指针已提交时只回收记录中的旧引用。 |
| 替换完成，清理回执未确认 | 保存返回最近确认的清单。应用运行值后如需更新已应用状态，先核实同一版本及清单，避免重新登记已清理的引用。 |
| 运行已阻断，停用或删除标记尚未确认 | 报告 `RuntimeBlockedDurabilityUnconfirmed`，保持阻断，在核实前拒绝完整退场。 |
| 删除标记已确认，物理清理或清单写回失败 | 报告 `DurablyDeletedPendingCleanup`，保留已确认的存储版本。部分清理时同步更新删除意图与剩余清单。后续一次明确失败不能消除上次未知的结果。 |
| 已删除条目的清单已清空 | 确认 `DeletedCleaned`。首次保存因配额不足只留下空记录时，删除直接提交该终态。启动或重试可收尾旧版已提交的空清单，不增加存储版本。 |

一个存储范围由一个协调器独占写入，即时清理与批量重试共用一个清理名额。名额忙时保留已提交的待办。批量重试从检查版本到写回结果都与启动和完整退场互斥，先在非秘密元数据快照中核对归属，再逐条取得写入权并重读。引用重复、仍在使用或删除意图与清单矛盾时拒绝清理。作业忙或快照过期返回 `LockConflict`，调用方应重新读取后重试。返回数只统计本次确认清理的引用，零项也可能仍有待办。

删除标记回执丢失时，两次读取相同仍不足以确认原任务。批量清理在条目写入权内按启动恢复的规则核对协调器记住的操作、范围及已知的任务、版本和引用。冲突时返回 `LockConflict`，不触碰该条目的物理引用或清单，也不收尾空清单。已完成的其他条目不会回滚。原记录经核实后可重新清理，但仍须显式重试原操作或经启动恢复结算，才能记录完整退场。

在 KeyNexus 根目录执行 `cargo test --locked --all-features --test persistence_cleanup batch_cleanup_`。用例保留一次性删除故障，核对冲突期间没有发出删除，另测未确认的停用任务不能被同编号的删除标记替换。

协调器已记录未决停用或删除的精确引用时，旧保存待办和同级设置均不能取得该引用的删除权。原删除清单缺项或直接变成已清理终态，不能代替密钥库确认。仅当同一协调器已收到精确删除成功，才认可原引用的消失；即使随后清单写回丢失回执，也可按原任务重试剩余的旧版本。该证据只在未决操作存续期间保留，不跨协调器恢复。复跑 `cargo test --locked --test persistence_cleanup batch_cleanup_`。

批量清理接受任意顺序的清单。设置标识严格递增时，相邻比较即可证明唯一，省去临时设置索引。遇到相等或逆序时仍为整批建立索引，不能只核对剩余记录。两条路径均在首笔删除前核对全部引用和待办。列出快照、核对待回收引用和后端读写仍可能分配内存。

取得条目写入权并重读相符后，批量清理直接更新本次调用持有的快照。内容无变化时不写回。有变化时，只有后端确认提交后才计入结果并按原条件释放恢复屏障。以上命令同时覆盖合法逆序、相邻及隔项重复、删除无进展和写回失去确认后的幂等重试。

运行标记的读取、核对与首次写入共用一个协调器级名额，不等待正在持有该名额的任务。保存遇到名额占用返回 `LockConflict`（锁冲突），未写条目待办、未访问密钥库，可在原任务结束后重试。`persistence_cleanup` 在后端读取标记时同步重入另一条目的保存，核对外层操作正常提交、内层不留状态、随后重试成功；这不代表跨进程锁或生产后端的重入保证。

保存、保存并应用、显式应用与批准自动恢复，在首次读取元数据版本前取得条目和存储范围预留。读取中若同步重入同条目的保存或启动恢复，返回 `LockConflict`，完整退场返回 `Busy`（忙）且不请求宿主停止。拒绝未知版本时归还名额，不登记待办或写入密钥库。运行 `cargo test --manifest-path Cargo.toml --locked --test persistence_cleanup schema_ -- --test-threads=1`，核对四个入口的预留、外层成功提交和未知版本修正后重试。

直接撤销自动恢复时，若本运行期已登记该条目的恢复屏障，先在内存中标记撤销未确认，再验证元数据版本。未知版本不写待办、不修改原批准，也不删除已保存值。清空和急停仍先阻断运行值，再返回耐久撤销未完成的错误。

- 版本修正后，未确认撤销前再次批准或完整退场均返回 `Conflict`（冲突），退场标记不变。重试确认撤销只推进元数据版本，随后可完整退场。
- 未重试就停止宿主时，下次启动按非正常退场处理，撤销旧批准，保留已保存值并等待显式应用。没有恢复屏障的条目不会仅因版本检查失败而阻止后续完整退场。
- 协调器在写入批准前登记一次恢复屏障。后端明确未提交时释放屏障，允许按原版本重试。写入结果未知时保留屏障并登记撤销未确认状态，再次批准与完整退场均被拒绝。
- 显式撤销时，若核实原写入已终结且没有提交批准，则释放屏障，元数据版本不变。若批准已提交但回执丢失，则在撤销提交后推进版本并释放屏障。两种情况下都能按当前版本重新批准。已提交但回执丢失后直接崩溃重启时，启动事务撤销旧批准，保留保存值并等待显式应用。

启动事务确认后，在同一存储范围的独占预留内，按原条目和预期版本收尾 `RevokeAutoRecovery`（撤销自动恢复）待办。终态确认后仍等待显式应用，不读取或删除保存值；版本不符或提交失败报告条目阻断，不把待办当成已撤销。修复后可显式重试撤销。后端必须先满足待决写入已终结或隔离的接口合同。复跑 `cargo test --manifest-path Cargo.toml --locked --test persistence_cleanup startup_finishes_only_confirmed_pending_recovery_revocations`。

撤销待办只能属于已保存的条目。若停用或删除状态与批准矛盾，不新建撤销待办；若已有矛盾的待办，启动先对已停用、已删除待清理或已删除且清理完毕的设置落实运行阻断，再报告 `BlockedError`（条目阻断）。同级设置不受影响，原待办、版本与保存引用不变。显式重试返回 `LockConflict`（锁冲突），批量清理在删除前拒绝，完整退场仍被阻断。核实并修复记录后，下一版本的待办只推进一次，已在当前版本撤销的待办不再递增。

在 `KeyFabric/KeyNexus` 下单独复跑持久化清理、版本拒绝、重试与矛盾待办用例：

```bash
cargo test --manifest-path Cargo.toml --locked --test persistence_cleanup -- --test-threads=1
```

以上是参考后端的行为。对生产候选，取得写入权不代表旧的后端操作已终结。回收未发布引用时，在验证归属及无人引用之外，还须先确认原写入不会迟到；已发出删除时须确认删除终结，再按精确引用重读。确认不存在后才耐久清除待办，任何一步无法确认则保留待办。逐平台证据和故障用例见[威胁模型](22-local-persistence-threat-model.md#6-g13-逐后端验证计划)。

### 参考后端故障矩阵

以下回归均可用上面的 `persistence_cleanup` 命令复跑。测试包装器在参考后端确认提交后丢弃回执；重读时旧操作已终结，不模拟生产服务的迟到提交。

| 切片 | 验收条件 |
|---|---|
| 1. 停用 | 待办或终态回执丢失都保持运行阻断；重试确认原版本后才能显式启用。 |
| 2. 删除 | 待办或删除标记回执丢失时保留引用，拒绝加载；重试只清理被删除条目的引用。 |
| 3. 重新启用 | 明确失败或回执丢失均不解除运行阻断；重试后只推进一次元数据版本，仍需显式应用。 |
| 4. 显式撤销 | 待办或终态回执丢失都拒绝外写、重新批准和完整退场；显式重试释放原批准屏障。 |
| 5. 启动标记 | 新 `Running` 标记已写入但回执未确认时，本代不自动恢复、不允许完整退场；下一代按异常退场撤销旧批准。 |
| 6. 退场标记 | 明确未提交和已提交但回执丢失都返回错误；下一代只按耐久标记和当前有效批准决定是否恢复。 |
| 7. 显式加载 | 不存在、绑定不符和不可用保留不同错误，不修改槽位或保存状态，故障消除后可重试。 |
| 8. 恢复隔离 | 错误的密钥库引用只阻断受影响条目，正确条目仍可恢复；不删除任一引用。 |
| 9. 批次撤销 | 任一需撤销条目版本耗尽时，启动事务不写新运行标记，也不部分撤销其他批准。 |
| 10. 重启撤销重放 | 重放终态已写入但回执丢失时，启动仍报告条目阻断；核实后允许应用，不再次推进版本。 |

### 已知备份恢复与版本错位

从 KeyNexus 目录运行 `cargo test --manifest-path Cargo.toml --locked --test persistence_cleanup known_backup_ -- --test-threads=1`。两项都从一份有效批准和完整退场标记开始，由内存后端显式告知发生了备份恢复。

- **启动回执丢失。** 撤销与新运行标记已提交，但宿主不能报告已确认，也不能写入完整退场标记。下一代按异常退场处理，再正常退场一次仍须显式应用。预留的单次读取错误只在最后显式应用时触发，重试成功也不自动重新批准。
- **只恢复旧元数据。** 原引用已被替换。撤销旧批准后，备份的元数据版本恰好等于现行版本，但两者的不可变记录版本及引用不同。显式应用原引用返回 `NotFound`（未找到），不会代用或清理新版本。

这里验证宿主收到恢复信号后的行为，不证明宿主能识别未标记的完整旧副本，也不证明数据库、系统密钥库或备份机制符合生产要求。[选型条件](22-local-persistence-threat-model.md#5-后端候选与尚未决定事项)

### 元数据归属与完整退场：20 项反例

在 `KeyFabric/KeyNexus` 目录运行 `cargo test --manifest-path Cargo.toml --locked --test persistence_cleanup -- --test-threads=1`。下表中的名字是测试名，单独复跑时把名字放在 `--` 前，后面加 `--exact`。例如：

```bash
cargo test --manifest-path Cargo.toml --locked --test persistence_cleanup scope_exit_requires_every_tracked_approval_record -- --exact --test-threads=1
```

| 序号 | 合成用例 | 通过条件 |
|---|---|---|
| 1 | `lookup_apply_rejects_another_setting_before_loading` | 同配置、同版本但设置不符，读取安全存储前返回 `WrongTarget`（目标错误）。 |
| 2 | `lookup_enable_preserves_disabled_sibling` | 错位记录不能启用同级设置或推进其版本。 |
| 3 | `lookup_approval_never_reuses_sibling_approval` | 同级设置已有批准也不能代替当前批准。 |
| 4 | `lookup_revoke_never_writes_sibling_record` | 撤销遇到错位记录返回 `ScopeMismatch`（范围不符），保留原屏障供重试。 |
| 5 | `lookup_missing_fenced_entry_keeps_invalidation_unconfirmed` | 清空和急停先阻断运行值；受保护记录缺失不算撤销成功。从未保存且无屏障时不报撤销失败。 |
| 6 | `replay_disable_cannot_replace_deletion` | 停用待办不能覆盖删除终态，即使版本正好接续。 |
| 7 | `replay_pending_deletion_requires_its_intent` | 待清理的删除缺少对应意图时不得推断删除已确认。 |
| 8 | `replay_cleaned_deletion_rejects_residual_references` | 已清理终态仍有现用指针或清单时拒绝完整退场。 |
| 9 | `replay_save_requires_distinct_and_exact_references` | 保存待办必须指向被替换的原引用，并使用独立新引用。 |
| 10 | `replay_stale_block_intent_keeps_runtime_closed` | 停用或删除版本错位，保持本设置运行阻断，不推进版本，不影响同级设置。 |
| 11 | `claim_inline_respects_sibling_approval_reference` | 同级批准仍引用待删版本，即时删除只确认删除标记。 |
| 12 | `claim_inline_respects_sibling_replacement_reference` | 同级替换待办仍指向待删版本，原引用不得回收。 |
| 13 | `claim_inline_respects_sibling_deletion_reference` | 同级删除意图与清单不一致，保留有争议的引用。 |
| 14 | `claim_batch_preserves_version_in_stale_approval` | 本条目旧批准与退役引用冲突，整批清理拒绝；修正后只回收退役版本。 |
| 15 | `claim_batch_rejects_duplicate_setting_before_first_delete` | 快照出现同设置的不同版本，第一笔物理删除前停止。 |
| 16 | `scope_duplicate_startup_record_holds_recovery_before_loading` | 启动事务返回重复设置，本代不加载、不开放写入；下一代按实际运行标记撤销旧批准。 |
| 17 | `scope_duplicate_exit_record_rejects_before_stop` | 即使两条记录完全相同也拒绝退场，不停止宿主，重新读取后可重试。 |
| 18 | `scope_exit_requires_every_tracked_approval_record` | 快照漏列有恢复屏障的条目，不能写完整退场；重试时复核运行中失效的批准。 |
| 19 | `scope_exit_distinguishes_ambiguous_and_retired_references` | 待清理引用和现用引用冲突时拒绝退场；普通已确认删除的清理仍可延后。 |
| 20 | `scope_missing_running_marker_never_initializes_twice` | 本代启动已确认后标记消失，不按首次初始化处理。标记恢复前不写入、不确认空库退场。 |

这些检查能发现可见的矛盾和已登记屏障对应的缺项，不能从快照本身证明后端没有遗漏其他记录。生产后端仍须保证全范围一致读取、单写者和事务耐久性；上述反例不替代系统密钥库、掉电或跨进程验收。

回退前先阻断受影响条目，核实未确认写入，保留删除标记和待办。按已确认的版本完成清理后再回退宿主。恢复时重新核对绑定和版本，已撤销的自动恢复批准需要用户重新授权。

## 复跑命令

```bash
# 在 KeyFabric/KeyNexus 目录执行（支持独立克隆）
cargo fmt --manifest-path Cargo.toml --all --check
cargo clippy --manifest-path Cargo.toml --locked --workspace --all-targets -- -D warnings
cargo clippy --manifest-path Cargo.toml --locked --workspace --all-targets --all-features -- -D warnings
RUSTDOCFLAGS='-D warnings' cargo doc --manifest-path Cargo.toml --locked --workspace --all-features --no-deps
cargo test --manifest-path Cargo.toml --locked --test persistence_cleanup --test durable_source_switch -- --test-threads=1
cargo test --manifest-path Cargo.toml --locked --all-features --test local_persistence \
  --test persistence_projection_route_turn_hardening --test durable_source_intent_and_route_receipts -- --test-threads=1
cargo test --manifest-path Cargo.toml --locked --workspace
cargo test --manifest-path Cargo.toml --locked --workspace --all-features
cargo +1.88.0 test --manifest-path Cargo.toml --locked --workspace
cargo +1.88.0 test --manifest-path Cargo.toml --locked --workspace --all-features
cargo test --manifest-path Cargo.toml --locked --workspace --release --all-features \
  --test persistence_cleanup --test local_persistence --test persistence_projection_route_turn_hardening \
  --test durable_source_intent_and_route_receipts --test runtime_barriers_g16_g17 \
  --test zero_alloc_admission --test zero_alloc_route_admission
cargo test --manifest-path Tests/runtime/Cargo.toml --locked
cargo test --manifest-path Tests/sdk-check/Cargo.toml --locked
cargo +1.85.0 test --manifest-path Tests/sdk-check/Cargo.toml --locked
```

整仓入口见 [合并请求检查](https://github.com/lalanbv/KeyFabric/blob/main/.github/workflows/pr-checks.yml)。

## 边界说明

- 当前证据仅覆盖内存参考安全库与参考元数据后端，以及本页列出的确定性故障注入。G13 的平台后端、掉电和跨进程竞态仍需单独验收。
- `SecretVaultBackend` / `MetadataStoreBackend` 仍是生产适配边界。具体平台原生密钥库（Windows DPAPI/Credential Manager、Linux Secret Service、macOS Keychain）、磁盘 SQLite WAL 掉电、后端未知写结果的终结协议、备份保留/清理能力，必须逐平台和逐后端完成故障演练后才能列为生产支持。
- 本轮清理与故障恢复在 macOS ARM64 上用 Rust 1.100.1 和最低支持版本 1.85.0 验证。此前的 Windows x64 参考后端记录仅适用于当时的源版本。本轮未复测 Windows、Linux 实机或 KeyScout 可执行互操作，发布范围须按实际适配器证据收窄。
