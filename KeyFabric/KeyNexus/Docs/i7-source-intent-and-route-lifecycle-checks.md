# I7 · 混合来源耐久切换恢复、路由回执状态、`NoAuth` 回环与槽位影响摘要核对

本页记录 A 线在 `KeyFabric/KeyNexus/` 独立工作区内完成的四项宿主可靠性与运维边界能力：**混合来源（`Existing`/`Nexus`/`NoAuth`）两阶段耐久切换与重启/备份恢复（`14-existing-app-integration.md` §4、`18-implementation-review.md` §持久化与恢复 #4）、权威路由安装回执查询与 `RestartRequired`/`Unknown` 阻断状态（`11-routing.md` §3-4）、`NoAuthTarget` 本地回环 HTTP 支持（`16-provider-catalog.md` §认证绑定），以及破坏性操作前的规范槽位影响摘要 `SlotDependencySummary` 与完整 14 类宿主审计事件闭环（`20-release-readiness.md`、`05-security.md` §4）**。

## 已实现范围

- **混合来源两阶段耐久切换与 G13 启动恢复（`keynexus-types::persistence`、`keynexus-host::persistence`）**
  - 在 `MetadataStoreBackend` 新增默认兼容的 `get_source_intent` / `put_source_intent` 接口，并在 `InMemoryPersistenceBackend` 实现确定性故障注入（`next_source_intent_put_err`、`next_source_intent_get_err`、`schema_version_override` 与 `simulate_backup_restore`）。
  - 在 `LocalPersistenceManager` 新增：
    - `record_initial_source_intent`：首次纳入混合来源管理时从宿主权威状态耐久记录初始 `SourceIntentRecord`。
    - `switch_source_durably`：按「进入 `PendingSwitch` 暂停新派发 → 锁外耐久写入待切换意图 → 排空在途派发并提交运行选择 → 锁外耐久写入最终意图」两阶段执行；确定未提交故障时安全回退原路径（`AbortedUncommitted`），`WriteOutcomeUnknown` 或提交后落盘失败时显式进入 `BlockedPendingConfirmation(SwitchOutcomeUnknown)`，绝不静默回退到 `Existing`。
    - `restore_mixed_source_intent_on_startup`：记录缺失或 schema 损坏时进入 `CorruptedOrIncompleteIntent`（绝不当作从未启用）；备份恢复（`restored_from_backup == true`）时即便原为 `Active(Existing)` 也要求人工确认；仅对经核验、非备份恢复的 `Active(Existing | NoAuth)` 或 `Unselected` 直接放行恢复。
- **路由安装回执查询、`RestartRequired` / `Unknown` 状态与叶子投影联动（`11-routing.md` §3-4）**
  - 在 `keynexus-types::limits` 新增 `MAX_ROUTE_RECEIPTS_PER_ROUTE = 8`，`RouteRecord` 按固定上限保存权威 `RouteInstallReceipt`。
  - 在 `LocalNexusRuntime` 新增 `route_install_receipt(profile_id, route_id, route_intent_gen)`（丢失发布回包时按原意图代际向权威发送端核对）、`mark_route_restart_required` 与 `mark_route_unknown`（立即关闭活动投影并推进代际以阻断旧票据与受管派发）。
  - 在 `publish_route_projection`、`admit_route_attempt_record_into`、`admit_catalog_page_auth_into` 与 `admit_probe_auth_into` 统一强制校验叶子设置处于 `ProjectionApplyState::Applied`（纯枚举比对，Release 热路径保持 `0` 堆分配）。
- **`NoAuthTarget` 回环 HTTP 支持与槽位影响摘要 `SlotDependencySummary`（`16-provider-catalog.md`、`20-release-readiness.md`）**
  - `NoAuthTarget` 升级承载类型隔离的 `NoAuthDestination`，新增 `NoAuthTarget::https` 与 `NoAuthTarget::loopback_http`（仅允许 `http://127.0.0.1`、`http://[::1]`、`http://localhost`，拒绝远程明文 HTTP，与受管 API Key 的 `CanonicalDestination` 强隔离）。
  - 在 `keynexus-types::snapshot` 新增无秘密的 `SlotDependencySummary`，并通过 `LocalNexusRuntime::slot_dependency_summary(slot_id)` 报告引用该槽位的设置、是否为 Profile 当前活动选择、受影响的活动路由 ID 以及当前活跃外部 grant 数量，供可信宿主界面在 `BlockAndDisarm` 或 `close_canonical_slot` 前清晰展示影响范围。
- **全量 14 类宿主审计事件闭环（`05-security.md` §4）**
  - 补齐 `HostAuditAction::SourceSwitch`、`HostAuditAction::RouteProjectionPublish` 与 `HostAuditAction::ApproveGrant` 的锁外无秘密事件记录，实现 `HostAuditAction` 全部 14 类生命周期动作全覆盖。

## 复跑命令

```bash
# 在 KeyFabric/KeyNexus 目录执行（支持独立克隆）
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo clippy --locked --all-targets --all-features -- -D warnings
# 默认本地构建（不启用 control 特性）
cargo test --locked --test durable_source_intent_and_route_receipts
cargo test --locked
# 启用 control 特性（含 ApproveGrant 审计与活跃 grant 影响摘要验证）
cargo test --locked --all-features --test durable_audit_policy
cargo test --locked --all-features
cargo test --locked --release --test zero_alloc_admission
cargo test --locked --release --test zero_alloc_route_admission
cargo run --locked --release --all-features --example perf_nexus_alloc -- --quick
cargo run --locked --release --all-features --example perf_nexus_latency -- --quick
```

## 边界说明

- 本页交付严格限定于 A 线写域（`KeyFabric/KeyNexus/crates/{keynexus-types,keynexus-host}` 与 `KeyFabric/KeyNexus/Docs/`），不修改 B 线 `KeyScout`、平台/传输层或跨组件契约夹具。
