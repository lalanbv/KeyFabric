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
  - 目录页与探测通过 `VerifiedConnection::verify_catalog_page_with_egress_policy` 与 `verify_probe_with_egress_policy` 核验实际地址类别（含 IPv4 映射 IPv6）、TLS 边界、代理授权、重定向、池策略纪元、目的地与服务器名。任一不符返回 `DestinationMismatch` 且不签发令牌。宿主测试覆盖合法直连、九类拒绝、显式批准的代理隧道，另核对重定向和私网被拒后修正单一字段即可恢复。无策略入口无法识别重定向或私网，兼容行为由[独立对照](../Tests/sdk-check/tests/egress_entries.rs)保留。合成证据不替代实机、生产及发行验收。
  - `TestBaseUrl` 与 `PublicReference` 在空槽/`Blocked` 下可用且禁止取钥；`TestInference` 须显式确认计费并校验启用且未阻断的模型；401/403 不吊销活动 Key 或修改宿主选择；活动刷新/探测持有宿主登记直至释放或取消，排空停机等待其结束。

## 刷新时限和取消顺序

每轮从宿主登记刷新时开始计时，最多 30 秒。首页的 5 秒从登记时开始，续页的 5 秒从上一页提交时开始，均受整轮截止约束。排队、连接、读取和解析都计入预算。例如前六页已用 29.4 秒，第七页最多还可用 600 毫秒。恰好到期也会拒绝。

适配器可在连接和每次读取前调用 `CatalogPageAttempt::remaining_budget()` 获取剩余时间，返回零时结束尝试。适配器负责限制网络等待并清理传输资源。宿主以 `Instant`（本地单调时钟）限制处理耗时，授权和租约仍走原有控制时钟。这里没有跨平台挂起计时保证。

| 场景 | 宿主处理与适配器责任 |
|---|---|
| 准备首页和续页 | 首页不传令牌。续页传上一页给出的令牌。错误令牌、重复准备和循环令牌返回 `Conflict`（状态冲突）。尝试池满时未领取本页，释放容量后可在原期限内重试。 |
| 提交需要续页的结果 | `is_final=false` 且仍有续页预算时必须附后继令牌，缺失返回 `InvalidArgument`（参数无效）。已发布前缀、当前尝试和原期限保持有效，适配器可更正同一页。触及页数或缓存上限时可直接封存 `PartialTruncated`（部分结果），累计模型正好填满缓存也会结束续页。真正的末页正好填满缓存，若无截断及后继令牌，仍判为完整。主动停止且仍有后继令牌时传 `is_final=true`，也会封存部分结果。 |
| 到期与中止 | 已过期的刷新在下次申请名额、检查页、读取目录或统计在途任务时清退。已发布的本轮前缀转为 `PartialTruncated`（部分结果）并通知订阅者。还没有发布时保留先前目录。旧票据不得影响后续轮次。 |
| 认证准入 | 翻页、票据取消或析构会封闭未准入的旧尝试。若在槽内发现到期，返回 `Busy`（处理超时），已封闭的尝试返回 `Forbidden`（拒绝访问）。失败时清空输出。已交接的请求仍按实际交接结果处理。 |
| 单次探测 | 每份票据只能成功准备一次。准备后取消尝试时，只能提交 `Cancelled`（已取消）记录。取消或完成探测后，尚未准入的尝试失效。 |
| 清理和关停 | 适配器须释放旧票据和独立的尝试句柄。即使已归还刷新名额，未释放的宿主登记仍计入关停等待。重试已取消或超时的任务需申请新票据，计费探测重新确认。 |

宿主为已接受的续页令牌保留至多八个位置，可信适配器直接提交类型化页时也检查页码、循环和期限。直接交页不能证明实际网络请求已发送。准备候选目录时，任务和缓存共享上一页的不可变快照。宿主在取得配置锁和提交许可之前准备模型列表和表容量，在短许可内复核时间、封闭旧尝试并替换缓存引用。调用者收到独立的快照副本。缓存被逐出后，在途任务仍可保留有界前缀继续刷新。测试用缓存限额只能在 8 MiB 以内调整。

显式取消或丢弃旧票据后，同一设置可以立即登记新的刷新与探测任务。测试保留原来的页和探测尝试，验证迟到取消与释放不扣减新任务名额、不替换新目录或探测记录。新任务完成后，仍未释放的旧尝试继续占用宿主排空登记，直到适配器归还该句柄。

## 删除设置后的任务与缓存

[设置删除](i3-setting-ownership-checks.md#删除设置和清理目录任务)从宿主撤下该行的参考目录、刷新代际和探测记录。后续查询目录返回 `Ok(None)`（无快照），查询探测历史返回空列表。若缓存已被逐出，只释放仍在途的前缀，不再扣减缓存字节。此前已交给调用者的快照副本仍由调用者持有。

删除会封闭该行准备中的尝试，归还所有刷新和探测名额。已失效的票据在提交合法续页或探测结果时返回 `Conflict`（状态冲突），包括提交已取消的探测结果。旧票据的取消和释放不会再次扣减名额。已交接的传输不能撤回，适配器仍须结束尝试并释放句柄。关停继续等待尚未归还的宿主登记。

## 发布与撤权的先后顺序

宿主按任务捕获的授权预约控制资源，再取得配置锁，逐项比对来源、绑定、派发版本、使用权和依赖授权。核心层新增 `SlotCore::lock_for_catalog_commit`（取得目录提交守卫）。守卫将槽锁和所需短许可保留到目录引用替换或探测证据写入完成。提交期间不读取密钥，不更新首次发送观测。此改动保留原有宿主调用签名，公共线协议和 C 接口不变。

| 先发生的操作 | 对本次发布和历史读取的影响 |
|---|---|
| 更换活动凭证 | 原认证页和探测不能提交为当前结果。已发布的旧凭证记录标为过期。 |
| 撤销共享设置依赖的授权 | 即使凭证版本未变，该设置的认证和无钥结果也不能按原授权发布。独立设置继续使用自己的权限。 |
| 关闭槽位的组织策略 | 新探测、刷新、公开页准备和结果提交都被拒绝。读取旧记录时标为过期。仅清空或急停槽位时，只要组织策略和使用权仍允许，就可进行无钥查询。 |
| 在有效权限下先完成发布 | 随后换钥或撤权时，读取端按当前状态重新判断有效性。提交返回值只反映发布时点。 |

租约认证和依赖授权的操作需要宿主与控制双许可。独立的无钥操作只取宿主许可，即使源槽有租约也不采样控制时钟。关停封闭等待已取得的短许可归还。守卫持有期间不可等待其他锁、调用用户代码或分配内存。

每个设置保留最近 64 份探测证据，按成功提交顺序排列。登记时预留所有并存票据所需的队列容量。取消或拒绝不挤掉旧记录，满额成功提交才替换最早一份。返回值和历史分别接收票据与任务已持有的模型名，旧记录在锁外释放。

## 复跑命令

```bash
# 在 KeyFabric/KeyNexus 目录执行（支持独立克隆）
cargo fmt --manifest-path Cargo.toml --all --check
cargo clippy --manifest-path Cargo.toml --locked --workspace --all-targets --all-features -- -D warnings
cargo test --manifest-path Cargo.toml --locked --all-features
cargo test --manifest-path Cargo.toml --locked --test catalog_lifecycle
cargo test --manifest-path Cargo.toml --locked -p keynexus-host --lib setting_commit_tests
cargo test --manifest-path Cargo.toml --locked --all-features --test catalog_and_probes
cargo test --manifest-path Cargo.toml --locked -p keynexus-core catalog_commit_guard
cargo test --manifest-path Cargo.toml --locked --release --test zero_alloc_admission
cargo test --manifest-path Cargo.toml --locked --release --test zero_alloc_route_admission
```

`catalog_lifecycle`（目录生命周期）在默认和全特性构建下均可运行。宿主单元测试用指定时刻核对截止边界、续页预算和旧轮次清退，核心单元测试核对到期时的缓冲清理与首次准入观测。分配测试覆盖既有准入路径，目录准备、模型复制和缓存驱逐另行计量。

`zero_alloc_admission`（准入分配核对）还检查租约和共享授权的提交守卫在释放前后持有的许可数。`zero_alloc_route_admission`（路由与探测分配核对）连续运行 10 轮独立场景。每轮串行复用调用线程计数器，在本地设置上分 33 组逆序提交两张带模型的探测票据。每次完整调用 `commit_probe_evidence`（提交探测证据）要求零次堆分配，最后核对保留的 64 条记录及模型名。计数不含申请票据、网络、历史查询或目录构建。

分配器分别记录普通分配、清零分配和重新分配的调用，三者合计必须为零。仅判定同步调用线程。进程总数的差值包含其他线程活动，只作对照，有分配时可加 `-- --nocapture` 查看窗口位置及两种读数。用例另核对三种入口各计一次、另一线程分配不影响判定，以及嵌套被拒后能重新计数。若将工作移交其他线程，应另设覆盖这些线程的量测，不能沿用本项作为整条异步链路或整个进程的零分配证据。

## 边界说明

- 本切片交付 A 线持有的宿主目录提交、分页代际、隔离键、预算与探测证据权威边界，不引入外部网络 I/O 或方言解析器。
- OpenAI / Anthropic / Gemini 的具体 HTTP 方言适配器（`keynexus-ai`）与上游假 HTTPS 端到端协议对照归 B 线 KF-14，按本页公开宿主入口接入。
