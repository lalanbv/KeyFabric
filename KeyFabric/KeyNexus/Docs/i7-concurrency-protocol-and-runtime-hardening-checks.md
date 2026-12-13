# I7 · 并发锁序、64+64 隔离、控制协议与持久化/路由/回合边界加固核对

本页记录 A 线在 `KeyFabric/KeyNexus/` 独立工作区内完成的两轮高优先级并发安全与规范合规加固：

1. **第一轮（`feat/a-track-deadlock-isolation-and-protocol-hardening`）**：修复撤权 AB-BA 死锁、落实 64 本地 + 64 控制关联宿主登记池隔离、消除 `Acquire`/`ApproveGrant`/`ApproveKeyRead` 提前烧号 DoS、强制本地查看 4096 B 前置容量与组织策略一致门禁，并收口分页游标、首页 `CURSOR_STALE`、`GetKey` 优先级 5 处理期限、连接懒回收、时钟溢出永久闩锁、单调线协议 `id` 及锁外复制准备。
2. **第二轮（`feat/a-track-persistence-projection-route-and-turn-hardening`）**：收口混合来源两阶段耐久切换排空/落盘顺序、备份恢复标记跨 `recover_on_startup` 留存、运行时先阻断的停用/删除、两阶段设置投影 `dispatchRev` 围栏、槽位复用不可变绑定与百分号编码校验、跨兄弟设置的宿主模型阻断与探测复核、对话回合无 TOCTOU 开轮与条件回合票据守卫、路由 `selectionRev`/来源状态复核与 `Failed` 状态，以及 `RequestAdmitter` 的 `Leased` 槽位与守卫支持。

## 已实现范围

- **并发锁序与 64+64 资源隔离（`keynexus-core::{gate,clock,slot}`、`keynexus-host::{runtime,builder,control}`）**
  - 修复 `LocalSlotAdmin::remove_grant` 先持 `active_control` 再锁 `profile.inner` 引发的 AB-BA 死锁，并在 `BlockAndDisarm`/`CloseSlot` 后锁外清理已撤 grant 的游标与对象 ACL；`verify_dependent_grant_live` 保留瞬态资源/时钟错误。
  - `RuntimeGate::new_partitioned(64, 64)` 与 `register_control_linked()` 将宿主普通登记隔离为 64 本地 + 64 控制关联分组，在 `HostResourceWatermarks` 中分别报告 `host_local_registrations` 与 `host_control_registrations`。
- **控制面错误优先级、零提前烧号与本地 4096 B 语义（`keynexus-core::slot`、`keynexus-host::{control,directory,wire}`）**
  - `Acquire` 仅在 Step 5 真正提交新租约时分配 `leaseId`，硬配额在 Priority 4 优先于 CAS 冲突；`ApproveGrant` 与 `ApproveKeyRead` 先复核确认/策略/版本再分配 ID。
  - 本地 `get_key_into` 前置校验 `N >= 4096`，不泄露实际密钥长度并消除 `Baseline -> Leased` 竞态；关闭 `organization_allows` 同步关闭外部写门控并拒绝 `GetSlot`/`ApproveGrant`/`Redeliver`。
  - 单 grant 满 2 条活跃分页游标链时拒绝新链（`Busy`）；首页（`cursor = null`）禁止返回 `CURSOR_STALE`；`GetKey` 在槽位锁内 Priority 5 核对处理期限且超时保留批准；`accept_connection`/`bind_target` 懒回收过期连接；时钟溢出通过 `ControlClockGuard::deadline_after` 永久闩锁 epoch；已绑定连接 `FORBIDDEN` 后仍推进请求 `id`；`UpdateOwnSetting(removeModel)` 过期重试返回 `OUTCOME_EXPIRED`；`CopySetting` 锁外准备模型快照与新 ID；`SettingId` 纳入目录级 `IssuedIdRegistry`；`BindingConfirmation` 校验 1024 B `baseUrl` 上限与控制/双向字符。
- **持久化、投影、绑定、模型阻断与目录（`keynexus-types::binding`、`keynexus-host::{persistence,builder,directory,catalog,runtime}`）**
  - `switch_source_durably` 登记存储任务、持作用域读锁并校验 schema，在最终 `Active` 意图持久落盘完成前保持 `PendingSwitch` 暂停新派发；`recover_on_startup` 闩锁 `restored_from_backup` 使随后的 `restore_mixed_source_intent_on_startup` 仍要求确认；`block_saved_entry` 先阻断运行态与退场内存值再落盘 `pending_intent`；`NexusBuilder::restore_source_intent` 保留 `selection_rev`。
  - `publish_setting_projection` 额外校验 `entry.dispatch_rev == expected_dispatch_rev`；`approve_setting_binding_and_use` 校验槽位未关闭、完整不可变 `ProviderBinding` 一致及依赖 grant 仍存活；`CanonicalDestination` 拒绝 `%3f`/`%23`/`%40`/`%0d`/`%0a`；`set_host_model_block` 向同 `bindingId` 的全部兄弟设置广播 `dispatch_rev` 并在探测准入与提交点复核；带 `next_page_token` 的提前终页目录报告 `PartialTruncated`。
- **对话连续性、路由投影与 `RequestAdmitter`（`keynexus-types::conversation`、`keynexus-host::{conversation,routing,plugin,runtime}`）**
  - `open_conversation_turn` 消除 `profile.inner` 解锁重锁 TOCTOU 并补齐全部对话变更的短提交许可与关停封口；带截止时间的迁移提议省略 `now_ms` 时失败关闭，并校验 `ApprovedLocalSummary` 类别；纯偏好重排前准备的旧回合步骤在准入时以 `Conflict` 拒绝而不封死回合，新增 `admit_conditional_turn_ticket_guarded_into` 持有登记直至交接完成并核对 `expected_route_rev`。
  - 路由准入核对 `selection_rev` 与 `source_state`，新增 `reprepare_route_retry`、`mark_route_failed`、跨路由全 profile 128 组上限、`Gateway` 模式一致性及完整 `StructuralScope`（含 `adapter_id`、别名目标类型、嵌套拓扑与 `OpaqueExternal` 切换）。
  - `RequestAdmitter` 支持 `Leased` 槽位、首准入订阅唤醒与 `admit_auth_guarded_into` 生命周期守卫。

## 复跑命令

```bash
# 在 KeyFabric/KeyNexus 目录执行（支持独立克隆）
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --test persistence_projection_route_turn_hardening
cargo test --locked
cargo test --locked --all-features --test deadlock_isolation_and_protocol_hardening
cargo test --locked --all-features --test persistence_projection_route_turn_hardening
cargo test --locked --all-features
cargo test --locked --release --test zero_alloc_admission
cargo test --locked --release --test zero_alloc_route_admission
cargo run --locked --release --all-features --example perf_nexus_alloc -- --quick
cargo run --locked --release --all-features --example perf_nexus_latency -- --quick
```

## 边界说明

- 本页全部改动严格限定在 A 线写域（`KeyFabric/KeyNexus/`），未修改 B 线 `KeyScout`、平台/传输层或跨组件契约夹具，Release 准入热路径继续保持零堆分配。
