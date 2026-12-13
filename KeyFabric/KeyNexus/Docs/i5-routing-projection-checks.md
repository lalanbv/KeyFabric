# I5 · KF-17 路由投影安装、票据生命周期与发送准入复跑说明（G14 / G15）

本页记录 A 线 **KF-17 宿主权威侧（路由草稿审批、单次安装票据、预索引活动投影与零分配发送准入）** 在 `KeyFabric/KeyNexus/` 独立仓库内的实现范围与复跑命令，对应 [原生路由兼容](11-routing.md)、[Rust 应用 API](rust-sdk.md#可选的路由适配入口) 与 [G14 / G15 门禁](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/07-validation.md)。

## 已实现范围

- **无 I/O 路由投影与兼容等级类型（`keynexus-types`）**
  - 新增 `RouteId`、`RouteTicketId`、`RouteAdapterId`、`ProjectionDigest`（32 字节非秘密规范摘要），以及 `IntegrationLevel`、`RouteMode`、`RouteEntryState`、`RoutePolicyKind`、`RouteLeafTarget`、`RouteGroupMemberRef`、`RouteGroupDef`、`RouteAliasTarget`、`RouteAliasDef`、`UninterpretedSemantic`、`RouteDraft`、`RouteProjectionTicket`、`PreparedRouteProjection`、`RouteInstallReceipt` 与 `RouteProjectionSnapshot`。
  - 固定路由图限额：`MAX_ROUTES_PER_PROFILE = 64`、`MAX_ROUTE_GROUPS_PER_PROFILE = 128`、`MAX_ROUTE_GROUP_DIRECT_MEMBERS = 64`、`MAX_ROUTE_GROUP_DEPTH = 8`、`MAX_ROUTE_GROUP_EXPANDED_LEAVES = 256`、`MAX_ROUTE_TOTAL_EDGES = 1024`、`MAX_ROUTE_PROJECTION_BYTES = 256 KiB`。
- **宿主权威审批、发送端串行安装与零分配复核（`keynexus-host`）**
  - 新增 `keynexus-host::routing`（`compute_route_projection_digest`、`compile_route_projection`、`PreparedRouteAttempt`），在 `VerifiedConnection` 新增 `verify_route_attempt`。
  - `LocalNexusRuntime` 新增 `approve_route_draft`、`cancel_route_intent`、`disable_route_entry`、`publish_route_projection`、`route_projection_snapshot`、`prepare_route_attempt`、`admit_route_attempt_record_into` 与 `admit_route_attempt_into`：
    - **结构校验与安全门槛**：拒绝含 `uninterpreted_semantics` 的草稿、未明确接受不透明下游的网关叶子、`Bridge`/`Manual` 等级、组环、深度 > 8、直接成员 > 64、展开叶子 > 256、总边 > 1024 及字节超限。
    - **意图与活动投影分离（G15）**：结构性更新在审批时立即封闭活动投影（`PendingApply`）；纯偏好更新仅在结构范围严格一致时保留旧活动投影直至发送端安装；C 取代 B 后即便 C 尚未安装，B 也无法发布；取消 C 推进 `routeIntentGen` 且绝不复活 B；过期、重放、摘要失配或叶子依赖失效均在发送端提交域拒绝。
    - **别名与急停边界（G14）**：严格区分大小写匹配具体 `wireModelId`；停用的具体别名返回 `ModelDisabled` 且绝不回落至显式默认；单 slot 急停（`block_and_disarm`）无需重编译路由即立即阻断该叶子，无关叶子继续服务。
    - **单逻辑视图零分配热路径**：`admit_route_attempt_record_into` 在 `RouteManager → ProfileDirectory → 单 SlotCore → CommitPermit(s)` 内对预索引排序叶子表做 `O(log N)` 二分核验，不扫描组结构且在 release 构建下实测成功与失败路径均为 0 次堆分配。

## 路由审批与回收边界

- 同一配置最多保留 64 条路由记录、128 个组。替换同一路由时只计算新投影的组数。纯偏好更新保留活动投影，两者共用组名额。即使两个组展开的成员完全相同，别名改指另一组也需要结构审批。
- 宿主使用同一单调时基签发和安装票据，签发时刻可用，截止时刻失效。安装前核对票据全部字段、编译摘要与批准的字节估计。安装失败不消费原票据，没有待安装意图时取消返回冲突。普通审计回调同步等待本宿主停机时返回重入错误。
- 新审批成功时，在同一把路由锁内撤销本配置其他路由的过期意图并推进意图代际。过期的纯偏好更新保留现有服务。过期的结构更新保持关闭，释放组名额，保留路由标识、历史代际和回执。审批失败不改动其他路由。
- 组别名共享有序成员下标，字节估计包含全局去重叶子和各组的下标。编译、审批和外接审计后端可分配内存。未接外部后端时，专项测试分别统计首次安装、回执队列轮换、重复票据拒绝及发送准入成功与取消的堆分配次数，要求各为零。

## 复跑命令

```bash
# 在 KeyFabric/KeyNexus 目录执行（支持独立克隆）
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo test --locked --test routing_projection
cargo test --locked --release --test zero_alloc_route_admission
cargo test --locked --manifest-path Tests/sdk-check/Cargo.toml
```

## 边界说明

- 本切片交付 A 线持有的路由审批、单次票据、发送端投影安装与零分配准入边界，不修改 `keyfabric/0` 线协议，也不在 SDK 内执行外部选路或故障转移策略。
- CC Switch / magpie 具体产品非秘密映射（`route_compat`）、假数据面与第三方真实版本试点归 B 线 KF-17 / KF-18，通过本页已评审宿主入口接入。
