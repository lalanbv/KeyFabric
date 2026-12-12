# I5 · KF-19 可选本地保存、故障注入与条件自动恢复复跑说明（G13）

本页记录 A 线 **KF-19（可选本地保存与回退 / G13）** 在 `KeyFabric/KeyNexus/` 独立仓库内的实现范围与复跑命令，对应 [持久化与恢复合同](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/18-implementation-review.md#持久化与恢复)、[宿主操作和影响范围](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/20-release-readiness.md#宿主操作和影响范围) 与 [G13 门禁](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/07-validation.md)。

## 已实现范围

- **无 I/O 持久化值类型（`keynexus-types`）**
  - 新增 `SecretRefId`、`StorageTaskId`、`AutoRecoveryApprovalId`，以及 `PersistedEntryState`、`PendingStorageOpKind`、`PendingStorageIntent`、`AutoRecoveryApproval`、`VaultRecordMetadata`、`PersistedMetadataRecord`、`RunExitMarkerState`、`CleanExitMarker`、`StorageError`、`PersistenceStageOutcome`、`RecoveryHoldReason`、`EntryRecoveryOutcome`、`StartupRecoveryReport` 与 `PERSISTENCE_SCHEMA_VERSION`。
- **可插拔安全库/元数据接口与参考故障注入后端（`keynexus-host`）**
  - `keynexus-core` 继续保持零文件系统/环境/网络 I/O；`keynexus-host::persistence` 定义 `SecretVaultBackend`（安全存储）与 `MetadataStoreBackend`（非秘密事务元数据）抽象，并提供带故障注入与删除清零的 `InMemoryPersistenceBackend`。
  - `LocalPersistenceManager` 在 `ProfileDirectory`/`SlotCore` 锁外执行全部存储 I/O，按 `settingId` 串行化写入任务：
    - **保存与应用分离**：`save_local_credential` 默认停在 `SavedUnapplied` 不自动激活；`save_and_apply_local_credential` 在运行 `SetLocal` CAS 冲突时报告 `SavedNotApplied`；`apply_saved_credential` 校验精确 `storageRev`、绑定作用域与状态，用完即清空临时缓冲。
    - **运行优先停用与删除**：`disable_saved_entry` / `delete_saved_entry` 先登记有界的耐久待办，再阻断运行态并推进 `rev`/`dispatchRev` 挡住迟到应用，最后提交停用或 `DeletedPendingCleanup`；启动恢复会重放未完成待办。删除状态立即拒绝加载，再执行安全库物理删除，清理失败保持待清理并由 `reconcile_pending_cleanups` 重试，绝不重新激活。
    - **条件自动恢复与外写互斥（G13）**：`approve_auto_recovery` 仅允许精确已应用的 `Baseline` 本地版本且 `external_writes_allowed == false`；`allow_external_checked` 在存在自动恢复批准或未确认撤销时拒绝开启外写；`recover_on_startup` 在校验 schema、退场标记（排除崩溃与备份恢复）并原子写入 `Running` 标记（必要时耐久废止旧批准）后才按需加载，二次正常退场不复活已废止批准。
  - `NexusBuilder::register_restored_local_setting` 支持跨宿主重启按已保存的 `(settingId, slotId)` 恢复非秘密目录，slot 初始仍为 `Blocked` / `rev = 0`。
- **本地回归证据（参考后端）**
  - `local_persistence` 覆盖保存/应用 CAS、配额、保存写入未知、运行优先停用、删除待清理、共享槽保护、自动恢复、崩溃/备份恢复、持久停用/删除待办的重放、未知 schema，以及停用/删除耐久结果未知时对应用、启用和 `CleanExit` 的 fail-closed 行为。
  - 运行态阻断与设置 `dispatchRev` 在同一宿主登记下提交；持久化失败不会重新开放条目，已确认的重试按当前记录和当前绑定复核，不覆盖未决意图。

## 复跑命令

```bash
# 在 KeyFabric/KeyNexus 目录执行（支持独立克隆）
cargo fmt --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-features
cargo test --locked --all-features --test local_persistence
cargo test --locked --release --test zero_alloc_admission
```

提交前还应对该清单运行 `cargo fmt --check` 与 `cargo clippy --locked --all-targets -- -D warnings`；整仓入口见 [PR checks](https://github.com/lalanbv/KeyFabric/blob/main/.github/workflows/pr-checks.yml)。

## 边界说明

- 当前证据仅覆盖内存参考安全库与参考元数据后端，以及本页列出的确定性故障注入；不能据此宣称所有 G13 后端、掉电和跨进程竞态均已验收。
- `SecretVaultBackend` / `MetadataStoreBackend` 仍是生产适配边界。具体平台原生密钥库（Windows DPAPI/Credential Manager、Linux Secret Service、macOS Keychain）、磁盘 SQLite WAL 掉电、后端未知写结果的终结协议、备份保留/清理能力，必须逐平台和逐后端完成故障演练后才能列为生产支持。
- 当前本机已验证 Windows x64 的 stable/MSRV 与参考后端；Linux/macOS 原生密钥库、真实跨进程后端、KeyScout 可执行互操作和真实网络/证书环境不在本次可复现证据内，发布范围须按实际适配器证据收窄。
