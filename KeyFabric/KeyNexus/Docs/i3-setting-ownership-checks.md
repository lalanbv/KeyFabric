# I3 · KF-15 设置所有权与多配置目录复跑说明

本页记录 A 线 **KF-15（设置所有权、共享与复制）** 在 `KeyFabric/KeyNexus/` 独立仓库内的复跑范围、通过条件与未覆盖边界，对应 [设置目录与写入合同](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/Contracts/0/settings.md)、[访问策略与共享设置](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/15-visibility-getkey-sharing-hotreload.md) 与 [单应用多配置与多模型](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/17-multi-config-catalog.md)。

## 已实现范围

- **类型与协议契约（`keynexus-types`）**
  - 新增 `OwnerId`、`UseAuthId`、`SettingOwner`、`OwnerRelation`、`CredentialRelation`、`CatalogEvidence`、`SettingUseAuthority`（独立本地 `IndependentLocal` 与同 slot 控制 grant 依赖 `GrantDependent`）、`SettingObjectAcl`（`view` / `copy`）、封闭投影 `ExternalSettingProjection` / `ExternalModelProjection`、分页页结构 `ExternalSettingsPage` / `ExternalSettingModelsPage`、`SettingChange`（`rename`、`addModel`、`renameModel`、`setModelEnabled`、`removeModel`）与 `NexusError::CursorStale`。
  - 扩展 `OperationOutcome` 支持 `CreateSetting`、`CopySetting`、`UpdateOwnSetting`，固定协议预算常量（`MAX_PAGE_ITEMS = 16`、`MAX_PAGE_RESULT_BYTES = 12_288`、`MAX_CURSOR_BYTES = 256`、`MAX_ACTIVE_CURSOR_CHAINS_PER_GRANT = 2`、`CURSOR_TTL_MS = 30_000`、`MAX_DRAFTS_PER_GRANT = 8`、`MAX_COPY_MODELS = 128`、`MAX_COPY_TYPED_BYTES = 64 KiB`）。
- **核心规范字节、共用回执池与零分配 `use` 准入（`keynexus-core`）**
  - 扩展 `WriteMethodKind`（tag `5/6/7`）与 `EpochMacKey` 规范 MAC 计算（`mac_create_setting`、`mac_copy_setting`、`mac_update_own_setting`），通过全部 9 条 `credential-requests-4` 设置写黄金 MAC 向量逐字节校验。
  - 设置写与凭证写共享同一 grant 的 `highWater` 与 8 槽回执池，临时凭证写暂停（`external_writes_allowed == false`）不阻断设置写；`GetOperation` 与历史重放按原方法与原对象逐次复核权限。
  - `ControlAdmissionContext` 支持可选 `required_use_grant`，在单 slot 锁内零分配校验同 slot 依赖 grant 有效性（无需锁第二个 slot）。
- **宿主目录、对象 ACL、分页游标与控制方法（`keynexus-host`）**
  - `ControlRuntime` 实现 `list_settings`、`preview_config`、`list_setting_models`、`create_setting`、`copy_setting`、`update_own_setting`，以及 `approve_grant_with_owner` / `approve_config_targets_with_owner`。
  - 实现每 grant 最多 2 条有效游标链、30 秒链截止（不超过 grant 截止且续页不延长）、不可见对象修改不推进调用方可见代际、严格 16 字节 ID 升序与 12 KiB 紧凑 JSON 字节预算裁剪，并在返回前再次复核权限与可见代际。
  - `CopySetting` 仅复制安全字段与模型定义，不复制密钥、slot/binding 引用、ACL 或 `use`，并将模型 `catalogEvidence` 重置为 `unverified`。
  - `LocalNexusRuntime` 实现 `approve_setting_binding_and_use`、`revoke_setting_use`、`set_setting_object_acl`、`delete_setting`、`close_canonical_slot`、`set_model_catalog_evidence`；`LocalSlotAdmin::remove_grant` 同步清理对应 grant 的游标与对象 ACL。

### 分页额度与续页

设置目录和模型列表共用每份授权的两个游标名额。续页先确认范围与对象权限，错用其他授权或方法的游标不会消费原链。识别出到期或可见代际变化时，宿主返回 `CURSOR_STALE`（游标已失效）并立即回收该链。再次提交已清理的令牌返回 `FORBIDDEN`（拒绝访问）。新链准入前会清理同一授权下已失效的链，仍有效的另一类查询可以继续。

宿主从有序索引的前页末项之后开始扫描，每次最多复制请求条数加一项。额外一项用于判定是否还有下一页。按字节预算裁剪时，游标记录最后一条实际返回的标识，下一页会重新读取被裁掉的项目。分页结果仍会分配存储空间。

### 所有者变更和共享查看的连续性

设置列表分别核对当前授权的所有者关联、自有目录和共享目录三个版本。即使两个所有者的目录修改次数相等，或先解除再恢复同一个所有者，旧页也不能继续。重复确认当前所有者保留原页。改派不改变槽版本、草稿归属或历史写入结果，读取回执仍按当前对象权限判断。

模型页只核对该设置的模型版本和查看依据。自有模型页跟踪所有者关联，共享模型页跟踪该授权对该对象本次连续查看的起点。撤销查看期间返回 `FORBIDDEN`，重新授予后仍可识别的旧链返回 `CURSOR_STALE`。新开链会回收已失效的名额，其他授权和无关对象的模型页仍可继续。单独调整复制权保留只读页，复制写入、重试和原回执查询立即按当前复制权检查。

取页和送出前复核使用同一版次规则。组页期间投影发生变化且仍有权查看时，首页返回 `BUSY`，续页返回 `CURSOR_STALE`。当前已无权查看时优先返回 `FORBIDDEN`。可见版本到达计数上限时停止该范围的新分页，保留撤权能力。以上版本只存在于宿主内存，控制期结束时清理对应授权记录，线协议及游标格式不变。

### 共享授权、使用权和关槽的提交顺序

宿主给设置授予查看或复制权时，依据该设置的管理槽核对当前控制期、指定授权、组织策略和截止时间。仅调整复制权或重复授予也要重新核对。失败时保留原权限和分页版本。清空共享只需要宿主仍在运行，控制已停止、授权已失效或控制时钟故障时仍能清理。实际预览和复制仍须逐次检查当前操作开关、能力及对象权限。

宿主批准使用权时，先核对同一配置下来源槽的完整规范绑定和模型操作。控制器设置限原管理槽。可信宿主可将本地设置改绑到另一个来源槽，原共享范围不随之移动。依赖授权的使用权只接受来源槽上的指定授权，独立本地使用权不取控制时钟。批准不要求槽内已有活动值，也不代替实际发送准入。

两种批准都先锁配置，再锁一个槽，并在短许可内写入。槽锁和短许可释放后，宿主在同一配置锁下更新分页版本。关闭规范槽时，存在使用引用且未确认强制关闭就返回 `Conflict`（引用冲突）。确认后先检查全部依赖的派发版本，持有配置锁直到关槽和撤权完成。版本耗尽、停机先行或关槽失败不会部分停用设置。关槽一旦成功，新批准和迟到的批准都不能恢复引用。游标清理、通知和审计在锁外执行。

核心库新增 `SlotCore::close_slot_for_catalog`，供已核对引用的宿主在槽锁内取得本地提交许可。紧急关槽仍走 `LocalSlotAdmin::close_slot`，不等待目录检查或控制资源。既有宿主接口签名、控制协议和固定向量保持不变。

### 删除设置和清理目录任务

删除设置时，宿主先锁定目录管理器，再锁定配置。短许可只覆盖移除该行的提交步骤。宿主在两把锁下更新受影响的可见版本、清空该行的共享权限、取消刷新和探测，并归还对应的并发名额。移除失败时，原任务、缓存和设置保持不变。锁外释放模型列表、目录前缀和探测历史，再通知订阅者。

宿主按设置标识清理。即使另一行引用同一来源槽、同一绑定和同名模型，它的续页、历史和并发名额也保留。删除不关闭来源槽，不改变用户选择。已删除行的投影构建票据再提交时返回 `NotFound`（找不到设置）。宿主不会把迟到的结果应用到另一行。

同一所有者在原管理槽用相同标签和模型重建设置时，新行不继承原共享查看或复制权。重授新行后，旧模型游标不能用于原行或新行；重发旧复制写入和读取旧回执仍按原来源拒绝。之前已经生成的独立副本及其模型续页保留。重授前被拒绝的新复制不占用写序号，上述设置操作不推进槽版本。

刷新和探测先解析来源，再申请名额。申请时重新核对该行是否仍存在及派发版本是否一致。删除先完成时返回 `NotFound`，版本已变化时返回 `Conflict`（状态冲突），都不占名额。若任务已登记，删除时的取消、历史清理和关停等待按[目录与探测复跑说明](i3-catalog-and-probes-checks.md#删除设置后的任务与缓存)核对。

## 复跑命令

```bash
# 在 KeyFabric/KeyNexus 目录执行（支持独立克隆）
cargo fmt --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-features
cargo test --manifest-path Cargo.toml --locked --all-features --test setting_ownership
cargo test --manifest-path Cargo.toml --locked -p keynexus-host --lib setting_commit_tests
cargo test --manifest-path Cargo.toml --locked -p keynexus-host --test catalog_lifecycle deleting_setting
cargo test --manifest-path Cargo.toml --locked -p keynexus-core --lib catalog_close
cargo test --manifest-path Cargo.toml --locked --all-features --test deadlock_isolation_and_protocol_hardening --test runtime_barriers_g16_g17
cargo test --manifest-path Cargo.toml --locked -p keynexus-host --all-features --lib setting_page_tests
cargo test --locked --release --test zero_alloc_admission
```

## 边界说明

- 本切片验证内存内宿主目录、控制方法受理、共享回执池、游标分页与零分配 `use` 准入；真实跨进程 IPC/mTLS 传输、KeyScout 客户端设置编排及原生路由兼容（`route_compat`）仍由 B 线及后续联调验收。
- 所有测试使用合成密钥与合成模型名，不触碰外部网络。
