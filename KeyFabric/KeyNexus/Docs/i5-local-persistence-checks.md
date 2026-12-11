# I5 · KF-19 可选本地保存、故障注入与条件自动恢复复跑说明（G13）

本页记录 A 线 **KF-19（可选本地保存与回退 / G13）** 在 `KeyFabric/KeyNexus/` 独立仓库内的实现范围与复跑命令，对应 [持久化与恢复合同](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/18-implementation-review.md#持久化与恢复)、[宿主操作和影响范围](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/20-release-readiness.md#宿主操作和影响范围) 与 [G13 门禁](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/07-validation.md)。

## 已实现范围

- **无 I/O 持久化值类型（`keynexus-types`）**
  - 新增 `SecretRefId`、`StorageTaskId`、`AutoRecoveryApprovalId`，以及 `PersistedEntryState`、`PendingStorageOpKind`、`PendingStorageIntent`、`AutoRecoveryApproval`、`VaultRecordMetadata`、`PersistedMetadataRecord`、`RunExitMarkerState`、`CleanExitMarker`、`StorageError`、`PersistenceStageOutcome`、`RecoveryHoldReason`、`EntryRecoveryOutcome`、`StartupRecoveryReport` 与 `PERSISTENCE_SCHEMA_VERSION`。
- **可插拔安全库/元数据接口与参考故障注入后端（`keynexus-host`）**
  - `keynexus-core` 继续保持零文件系统/环境/网络 I/O；`keynexus-host::persistence` 定义 `SecretVaultBackend`（安全存储）与 `MetadataStoreBackend`（非秘密事务元数据）抽象，并提供带故障注入与删除清零的 `InMemoryPersistenceBackend`。
  - `LocalPersistenceManager` 在 `ProfileDirectory`/`SlotCore` 锁外执行全部存储 I/O，按 `settingId` 串行化写入任务：
    - **保存与应用分离**：`save_local_credential` 默认停在 `SavedUnapplied` 不自动激活；`save_and_apply_local_credential` 在运行 `SetLocal` CAS 冲突时报告 `SavedNotApplied`；`apply_saved_credential` 校验精确 `storageRev`、绑定作用域与状态，用完即清空临时缓冲。
    - **运行优先停用与删除**：`disable_saved_entry` / `delete_saved_entry` 先阻断运行态并推进 `rev`/`dispatchRev` 挡住迟到应用，再写耐久元数据；删除先落盘 `DeletedPendingCleanup` 立即拒绝加载，再执行安全库物理删除，清理失败保持待清理并由 `reconcile_pending_cleanups` 重试，绝不重新激活。
    - **条件自动恢复与外写互斥（G13）**：`approve_auto_recovery` 仅允许精确已应用的 `Baseline` 本地版本且 `external_writes_allowed == false`；`allow_external_checked` 在存在自动恢复批准或未确认撤销时拒绝开启外写；`recover_on_startup` 在校验 schema、退场标记（排除崩溃与备份恢复）并原子写入 `Running` 标记（必要时耐久废止旧批准）后才按需加载，二次正常退场不复活已废止批准。
  - `NexusBuilder::register_restored_local_setting` 支持跨宿主重启按已保存的 `(settingId, slotId)` 恢复非秘密目录，slot 初始仍为 `Blocked` / `rev = 0`。

## 复跑命令

```bash
# 在 KeyFabric/KeyNexus 目录执行（支持独立克隆）
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo test --locked --test local_persistence
cargo test --locked --release --test zero_alloc_admission
```

## 边界说明

- 本切片通过内存参考安全库与事务元数据后端完成 G13 全套故障注入、崩溃/备份恢复、未知 schema、清理待办与外写互斥闭环验证；具体平台原生密钥库（Windows DPAPI/Credential Manager、Linux Secret Service、macOS Keychain）及磁盘 SQLite WAL 掉电实测仍需逐平台验收后方可列为生产支持。
