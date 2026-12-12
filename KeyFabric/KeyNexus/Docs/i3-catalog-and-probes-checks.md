# I3 · KF-14 宿主目录提交、分页代际与探测门禁复跑说明（G8 / G17）

本页记录 A 线 **KF-14 宿主权威侧（目录提交、分页代际、探测并发与缓存预算）** 在 `KeyFabric/KeyNexus/` 独立仓库内的实现范围与复跑命令，对应 [Base URL、协议测试与模型目录](16-provider-catalog.md) 与 [G8 / G17 门禁](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/07-validation.md)。

## 已实现范围

- **无 I/O 目录与探测值类型（`keynexus-types`）**
  - 新增 `CatalogTaskId`、`ProbeTaskId`，以及 `CatalogSourceRef`、`AuthGeneration`、`CatalogSourceKind`、`CatalogCompleteness`、`CatalogQueryScope`、`CatalogIsolationKey`、`UpstreamPageToken`、`CatalogModelItem`、`CatalogPageDraft`、`CatalogSnapshot`、`ProbeKind`、`ProbeResultCode` 与 `ProbeEvidence`。
  - 固定协议/宿主预算常量：`MAX_HOST_CONCURRENT_PROBES = 4`、`MAX_PROFILE_CONCURRENT_PROBES = 2`、`MAX_SETTING_CONCURRENT_REFRESHES = 1`、`MAX_CATALOG_PAGE_ITEMS = 256`、`MAX_CATALOG_PAGE_BYTES = 1 MiB`、`MAX_CATALOG_PAGES_PER_ROUND = 8`、`MAX_HOST_REFERENCE_CATALOG_CACHE_BYTES = 8 MiB`、`MAX_UPSTREAM_PAGE_TOKEN_BYTES = 512`。
  - `UpstreamPageToken` 拒绝空值、URL scheme（`://`）、路径穿越（`..`）、控制字符与空白，禁止当作 URL 或原始透传外部控制面。
- **两阶段目录提交、逐页准入与探测门禁（`keynexus-core` & `keynexus-host`）**
  - `SlotCore::verify_grant_active` 在双短许可下核验共享设置依赖 grant 的实时活性，支持无活动 Key 场景下对撤销 grant 的精确阻断。
  - `LocalNexusRuntime` 新增 `begin_catalog_refresh`、`prepare_catalog_page_attempt`、`admit_catalog_page_auth_into`、`commit_catalog_refresh_page`、`cancel_catalog_refresh`、`catalog_snapshot`，以及 `begin_probe`、`prepare_probe_attempt`、`admit_probe_auth_into`、`commit_probe_evidence`、`probe_evidences`。
  - 完整隔离键 `(hostRunId, profileId, settingId, sourceId, bindingId, dispatchRev, authGeneration, refreshGeneration, queryScope)` 隔离同 Base URL、同模型名的不同配置；两阶段提交在 `ProfileDirectory → 单 SlotCore → CommitPermit(s)` 下复核精确代际、任务身份、`use` 与依赖 grant，拒绝换 Key、禁用、删配置或撤销 grant 后的迟到页。
  - 逐页重新核验 `VerifiedConnection` 并检测重复/循环上游分页 token；触达 8 页上限标 `PartialTruncated` 而非空目录；8 MiB 全局参考目录缓存仅按 LRU 驱逐非权威参考页，绝不驱逐手工模型定义或 ACL。
  - `TestBaseUrl` 与 `PublicReference` 在空槽/`Blocked` 下可用且禁止取钥；`TestInference` 须显式确认计费并校验启用且未阻断的模型；401/403 不吊销活动 Key 或修改宿主选择；活动刷新/探测持有宿主登记直至释放或取消，排空停机等待其结束。

## 复跑命令

```bash
# 在 KeyFabric/KeyNexus 目录执行（支持独立克隆）
cargo fmt --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-features
cargo test --locked --all-features --test catalog_and_probes
cargo test --locked --release --test zero_alloc_admission
```

## 边界说明

- 本切片交付 A 线持有的宿主目录提交、分页代际、隔离键、预算与探测证据权威边界，不引入外部网络 I/O 或方言解析器。
- OpenAI / Anthropic / Gemini 的具体 HTTP 方言适配器（`keynexus-ai`）与上游假 HTTPS 端到端协议对照归 B 线 KF-14，按本页公开宿主入口接入。
