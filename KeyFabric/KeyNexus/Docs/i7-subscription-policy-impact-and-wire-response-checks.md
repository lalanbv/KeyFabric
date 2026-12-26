# I7 · 订阅游标耗尽与首次准入观测、策略变更影响预览及线协议应答核对

本页记录 A 线在 `KeyFabric/KeyNexus/` 独立工作区内完成的四项收口加固：**本地订阅游标 `u64::MAX` 耗尽代际终止（`18-implementation-review.md` §版本与提交点）、仅在 `lastAdmittedCredentialRev` 实际变化时唤醒订阅（`15-visibility-getkey-sharing-hotreload.md` §通知与热更新）、`SetAccessPolicy` 变更前按 grant 预览能力恢复/撤销影响（`15-visibility-getkey-sharing-hotreload.md` §公有、私有及操作开关），以及 `keynexus-host::wire` 应答上限守卫与 `credential-responses-4` 冻结规范交叉核对**。

## 已实现范围

- **本地订阅游标耗尽代际终止与首次准入观测通知（`keynexus-core::slot`、`keynexus-host::subscription/runtime`）**
  - 修复 `SubscriptionHub` 在 `global_seq == u64::MAX` 时的饱和卡死风险：耗尽后立即终止该代际所有在册订阅（`wait_change` 返回 `Err(NexusError::CursorStale)` 提示宿主重取权威快照并重新订阅），新订阅者无缝进入下一代际，且永不阻塞 `BlockAndDisarm` 或状态提交。
  - 代际失效时一次性归还该代际全部订阅名额，无需等待旧句柄注销。旧句柄迟到释放不会减掉新代际的占用。当前订阅共用一份发布水位，各自记录已读水位。若最终代际耗尽，原订阅继续返回 `CursorStale`（游标已失效），新订阅返回 `Unavailable`（不可用），宿主状态提交继续进行。
  - 宿主在 `request_stop`（请求停止）中关闭订阅。关闭与发布共用同一把锁。关闭时冻结代际和水位，唤醒全部等待者，`subscriptions_active`（活跃登记数）归零。调用方可仍持有句柄，外部回调与连接仍须分别排空。即使停机超时重试，迟到的控制期清理也不能再发布或换代。
  - 有效代际的每个句柄可再领取一次关闭前已发布的最新未读水位，随后等待始终返回 `RuntimeStopping`（运行时正在停止）。已经失效的句柄仍返回 `CursorStale`。仅停止控制期时宿主继续服务，本地订阅仍能收到该次清理的通知。
  - 在 `SlotCore` 新增 `admit_attempt_auth_with_observation_into` 返回 `observation_changed: bool`，宿主准入热路径（`admit_prepared_auth_record_with_rev_into` 与 `admit_route_attempt_record_into`）在释放所有业务锁后仅于 `last_admitted_credential_rev` 实际跃迁时触发一次合并通知；同凭证版本的稳态重复请求零唤醒且全路径保持 Release 零堆分配。
- **策略变更前影响预览与无分配活跃 grant 计数（`keynexus-types::control`、`keynexus-core::slot`、`keynexus-host::runtime`）**
  - 在 `GrantCapabilities` 新增 `effective_under(policy)`、`difference(other)` 与 `is_empty()`，新增无秘密结构体 `GrantPolicyImpact` 与 `PolicyChangeImpact`。
  - 在 `LocalSlotAdmin` 新增 `preview_policy_change_impact(proposed)`：校验新策略合法性，准确报告关闭 `inspect`/`write_credential` 时是否将自动暂停外部凭证写（`will_pause_external_writes`）、重开时外写门控是否继续保持暂停（`external_writes_stay_paused`），以及每条未失效 grant 将恢复或失去的具体能力（含 `regains_get_key_eligibility`）。
  - 在 `SlotCore` 补齐零分配 `active_grant_count` 与时钟故障降级读取 `retained_grant_count`，并加固 `ProfileDirectory::apply_restored_source_intent` 与 `restore_mixed_source_intent_on_startup` 对 `selection_rev < u64::MAX` 及目标合法性的核验。
- **线协议应答预算守卫与冻结 `credential-responses-4` 交叉核对（`keynexus-host::wire`）**
  - 在 `encode_get_slot_response_frame` 强制校验 `remainingMs <= MAX_LEASE_TTL_MS`（`900_000`）；在 `encode_settings_page_response_frame` 与 `encode_setting_models_page_response_frame` 强制校验 `result` 对象 UTF-8 字节数不超过 `MAX_PAGE_RESULT_BYTES`（`12_288` 字节，超限返回 `LIMIT_EXCEEDED`）。
  - 使用独立冻结校验器 `KeyFabric/Tests/contract/verify_responses.py` 对 `ControlRuntime::dispatch_wire_frame` 生成的 14 个方法及全部主要状态（`BindTarget`、`GetSlot` 基线/自有租约/他方租约、`GetKey`、`Acquire`/`Rotate`/`Renew`/`Release`、`ListSettings`/`PreviewConfig`/`ListSettingModels`、`CreateSetting`/`CopySetting`/`UpdateOwnSetting` 成功与 `CONFLICT`、`GetOperation` `complete`/`notSeen`/`outcomeExpired`/`SEQ_GAP`）共 **20/20** 真实线帧逐条通过。

## 复跑命令

```bash
# 在 KeyFabric/KeyNexus 目录执行（支持独立克隆）
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked -p keynexus-host --lib
cargo test --locked --test security_egress_projection_and_audit
cargo test --locked --all-features --test wire_protocol_dispatch
cargo test --locked
cargo test --locked --all-features
cargo test --locked --release --test zero_alloc_admission
cargo test --locked --release --test zero_alloc_route_admission
cargo run --locked --release --all-features --example perf_nexus_alloc -- --quick
cargo run --locked --release --all-features --example perf_nexus_latency -- --quick
```

## 边界说明

- 本页交付严格位于 A 线写域（`KeyFabric/KeyNexus/`），未修改任何 B 线代码或跨组件契约夹具。
