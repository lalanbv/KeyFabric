# I7 · 宿主安全审计、出站边界校验、两阶段设置投影与条件回合票据核对

本页记录 A 线在 `KeyFabric/KeyNexus/` 独立工作区内完成的四项安全与运行时缺口收口：**`GetKey` 审计脱敏修复与宿主结构化审计环/持久化审计策略（`05-security.md` §4）、出站 IP 分类（含 IPv4-mapped IPv6）/代理/TLS/重定向/连接池策略纪元与 `NoAuth` 回环 HTTP 校验（`16-provider-catalog.md` §认证绑定）、两阶段设置投影与 RT-04 有界退役投影池（`15-visibility-getkey-sharing-hotreload.md`、`runtime-budgets.md`），以及对话迁移截止时间与单次条件发送回合票据（`21-conversation-continuity.md` §2 & §4）**，对应 [安全模型](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/05-security.md)、[Base URL 与认证绑定](16-provider-catalog.md)、[对话固定与热路由](21-conversation-continuity.md) 与 [逐池资源预算](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/Contracts/0/runtime-budgets.md)。

## 已实现范围

- **宿主安全审计修复与持久化审计门禁（`05-security.md` §秘密生命周期与事件响应 #4）**
  - 修复 `KeyReadAuditEvent` 字段缺陷：移除规范明令禁止记录的 `read_id`，改为无秘密的 `recorded_at_ms` 与 `grant_id` / `credential_rev` / `slot_id`。
  - 在 `keynexus-types::audit` 新增无秘密结构化事件 `HostAuditEvent`（`HostAuditActor`、`HostAuditAction`、`HostAuditOutcome`、`elapsed_us`），严禁出现 `readId`、密钥原文或长度、认证头或原始错误。
  - 在 `keynexus-host::audit` 新增 `HostAuditSink` trait 与固定上限 `BoundedHostAuditLog`（`MAX_HOST_AUDIT_EVENTS = 256`），所有审计记录严格发生在槽位锁之外，并在 `HostResourceWatermarks` 中报告 `audit_dropped_events` 与 `audit_sink_failures`。
  - 新增 `LocalNexusRuntime::set_host_audit_sink`、`set_require_durable_audit_for_get_key` 与 `drain_host_audit_events`。当组织策略要求持久化审计时，外部 `GetKey` 在 `approve_key_read` 与 `commit_get_key` 两阶段均拒绝依赖不可用的持久化后端。提交阶段持久化失败时拒绝返回明文并立即清零缓冲。
  - 配置替换先进入宿主回调作用域并取得宿主登记，再交换配置及在锁外析构旧后端。停止先行时拒绝新配置，被拒绝的新后端析构仍受回调保护。旧后端析构中的同步停止返回 `CallbackReentrancy`，析构未结束时并发停止保持 `Draining`。三项 `audit_sink` 回归分别覆盖旧后端自停、停止后的新后端析构及阻塞析构期间的并发停止，不把这些合成线程结果作为实机或发行验收。
  - 直接 `CloseSlot` 与无时钟 `RemoveGrant` 不新增登记前置，提交仍可在停机后完成。提交后先把事件写入本地审计环，仅为外部转发尝试取得宿主登记；停止先行或登记不可用时不调用外部后端，本地事件与已提交结果均保留。可登记时审计回调返回前并发停止只能保持 `Draining`，回调退出后才完成排空并归零登记。目录关槽沿用已有登记，不重复占用名额。四项生命周期回归分别覆盖两个入口的阻塞写入与停止先行，另以一项目录关槽对照核对不重复登记；不把合成线程结果作为实机或发行验收。
  - 本地 `BlockAndDisarm` 提交并释放槽锁后，只尝试写入预分配审计环，无需等待环锁或调用外部后端。环锁不可用时丢弃当前事件，环满时覆盖最早事件，两种情况均增加 `audit_dropped_events`。可信宿主可通过 `drain_host_audit_events` 取出事件，再交给独立归档流程。
  - 持续归档可用 `LocalNexusRuntime::drain_host_audit_events_into` 复用预留缓冲：按先入先出顺序追加，批大小不超过输出剩余容量，返回移出条数。满缓冲返回零，未取出的事件仍占用环容量并遵守覆盖规则。先完成排出，再在环锁外归档、清空输出并复用。此路径不扩容、不调用审计后端，不能替代外部取钥的强制持久审计；既有一次性排出入口仍可用。
  - 归档频率应结合事件量和环容量调整，尽量低频分批排出，避免空转轮询。若急停恰逢归档持有环锁，即使环有空位也会丢弃本次急停事件，已经提交的急停仍然生效。在同一宿主运行期内，对比 `LocalNexusRuntime::resource_watermarks` 成功返回的 `audit_dropped_events` 计数，发现增长时重新读取相关槽位的当前快照。计数本身无法区分锁争用与满环覆盖，归档中缺少急停记录也无法证明槽位仍然可用。
- **出站 IP 分类、代理/TLS 边界、重定向禁止、连接池纪元与 `NoAuth` 回环 HTTP（`16-provider-catalog.md` §认证绑定）**
  - 在 `keynexus-types::binding` 新增 `IpAddressClass`、`classify_ip_addr`（显式拆包 IPv4-mapped IPv6 `::ffff:a.b.c.d`，防止绕过回环/私网/链路本地/CGNAT 策略）、`EgressNetworkPolicy` 与 `NoAuthDestination`（独立类型，仅允许明确 `NoAuth` 本地源使用 `http://127.0.0.1` / `http://[::1]` / `http://localhost`，与受管 API Key 的 `CanonicalDestination` 强隔离）。
  - 在 `keynexus-host::dispatch` 新增 `DialedConnectionEvidence`、`VerifiedConnection::verify_with_egress_policy` 与 `verify_route_with_egress_policy`，在发送准入前统一核对实际解析 IP 类别、批准的代理/TLS 终止边界、零重定向与连接池策略纪元一致性。
- **两阶段设置投影与 RT-04 有界退役投影池（`15-visibility-getkey-sharing-hotreload.md`、`runtime-budgets.md`）**
  - 在 `keynexus-types::settings` 新增 `ProjectionApplyState`（`Applied`、`PendingApply { expected_dispatch_rev, task_seq }`、`NeedsRestart { required_dispatch_rev }`、`Unknown`），并在 `SettingSnapshot` 中暴露；非 `Applied` 设置显式阻断受管发送（`NexusError::Unavailable`）而不改动 `selection_rev` 或影响同 Profile 的兄弟设置。
  - 在 `LocalNexusRuntime` 新增 `begin_setting_projection_update`、`publish_setting_projection`、`mark_setting_projection_needs_restart`、`mark_setting_projection_unknown` 与 `acquire_setting_projection_lease`。
  - 落实预算常量 `MAX_CONCURRENT_PROJECTION_BUILDS = 4` 与 `MAX_RETIRED_PROJECTIONS = 8`（RT-04）：过期/被覆盖的构建票据返回 `Conflict`；旧投影被读租约钉住占满 8 槽退役池时，新发布返回 `Busy` 且不阻塞 `BlockAndDisarm`，释放任一读租约后即可恢复发布，水位通过 `HostResourceWatermarks::{projection_builds, retired_projections}` 可观测。
- **对话迁移提案截止时间与单次条件发送回合票据（`21-conversation-continuity.md` §2 & §4）**
  - 为 `MigrationProposal` 新增可选单调截止时间 `deadline_ms`，新增 `propose_conversation_switch_with_deadline` 与 `apply_conversation_switch_at`：到期后自动拒绝并清理挂起提案。
  - 新增 `ConditionalTurnTicketId`、`ConditionalTurnTicket`（无秘密、无上下文、有界 `MAX_CONDITIONAL_TURN_TICKETS = 64`）、`LocalNexusRuntime::issue_conditional_turn_ticket`、`admit_conditional_turn_ticket_into` 与 `admit_conditional_turn_ticket_with_egress_into`：单次消费、核对截止时间/回合活跃态/`dispatch_rev`/`credential_rev`/出站证据，重放、超时或回合内换钥均 fail-closed 且清空 `AuthBuffer`。

## 连接核验迁移

以下四个 `VerifiedConnection` 方法保留签名和原判定，新增编译期弃用提示。将警告视为错误的调用方须先迁移。提示不会使已签发的旧令牌失效，也不会替调用方补做出网核验。

| 原入口 | 受管请求使用的入口 |
|---|---|
| `verify` | `verify_with_egress_policy` |
| `verify_route_attempt` | `verify_route_with_egress_policy` |
| `verify_catalog_page` | `verify_catalog_page_with_egress_policy` |
| `verify_probe` | `verify_probe_with_egress_policy` |

保留本次尝试。可信传输适配器完成握手后，从同一条连接取得实际目的地、对端地址、证书名与链验证结果、代理边界、重定向和连接池纪元，组成 `DialedConnectionEvidence`。另从宿主取得已批准的 `EgressNetworkPolicy`，不可从连接结果反推授权。核验失败停止交付，清空缓冲并清理资源，不退回旧入口。重拨须重新核验。

按[独立对照](../Tests/sdk-check/tests/egress_entries.rs)复验兼容行为，按[目录与探测用例](i3-catalog-and-probes-checks.md)复验拒绝与恢复。两个[旧回合票据入口](i4-controlled-turns-checks.md#条件票据的兼容边界)另行评审。若调用方编译受阻，可单独撤回四项提示，保留已迁移的核验和排空责任。

## 复跑命令

```bash
# 在 KeyFabric/KeyNexus 目录执行（支持独立克隆）
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo clippy --locked --all-targets --all-features -- -D warnings
# 默认本地构建（不启用 control 特性）
cargo test --locked -p keynexus-types
cargo test --locked --test security_egress_projection_and_audit
cargo test --locked
# 启用 control 特性（含持久化 GetKey 审计门禁与 readId 脱敏验证）
cargo test --locked --all-features --test durable_audit_policy
cargo test --locked --all-features
cargo test --locked --release --test zero_alloc_admission
cargo test --locked --release --test zero_alloc_route_admission
cargo run --locked --release --all-features --example perf_nexus_alloc -- --quick
cargo run --locked --release --all-features --example perf_nexus_latency -- --quick
```

## 审计合成标记对照

`durable_audit_policy` 将同一合成输入用于设置、交付核对和两处审计检查：专用读取事件及模拟持久后端留存的事件。`security_egress_projection_and_audit` 在初始值和每次轮换值中保留同一标记，再检查满环后排出的事件。即使最早的事件已被覆盖，标记仍对应当前留存事件的输入。

两项检查都针对上述事件集合的 `Debug` 输出，匹配完整标记文本和以该标记开头的 Rust 默认十进制字节列表。`audit_marker_detects_both_renderings_with_and_without_rotation_suffix` 用相同及不同标记、带后缀及无后缀的输入校验判据。标记断言不输出被测内容。这不是对部分片段、其他编码、外部归档文件或生产日志的检查。[复验记录 #137](https://github.com/lalanbv/KeyFabric/issues/137)

## 秘密类型的编译期约束

从本 SDK 根目录执行。默认构建检查借用输入、持有缓冲、认证和查看缓冲（默认容量及 8 字节）与控制期校验密钥；开启 `control` 后再检查写入命令、取钥准备、收发缓冲、请求、派发动作和连接。使用现有工作区测试入口，不需要新依赖。

```sh
cargo test --manifest-path Cargo.toml --locked -p keynexus-host --test secret_type_contract
cargo test --manifest-path Cargo.toml --locked -p keynexus-host --features control --test secret_type_contract
```

[类型约束回归](../crates/keynexus-host/tests/secret_type_contract.rs)逐类型、逐特性核对 `Clone`、`Debug`、`Display`。如果新增任一实现，测试目标在编译时会出现标记推导歧义；即使是脱敏格式化也要先复核设计。通过后还会核对持有者存在析构逻辑。`needs_drop` 不能证明实际擦除或释放顺序，仍需配合缓冲清零和交付回归。这里不检查第三方序列化、主动取出的原始切片、所有自定义容量或系统内存副本。

## 边界说明

- 本页交付全部位于 A 线写域（`KeyFabric/KeyNexus/crates/{keynexus-types,keynexus-core,keynexus-host}` 与 `KeyFabric/KeyNexus/Docs/`），不引入外部依赖，不修改 B 线 `KeyScout`、传输/平台层或跨组件契约夹具；`admit_prepared_auth_record_into` 与 `admit_route_attempt_record_into` 热路径继续保持 Release 零堆分配。
