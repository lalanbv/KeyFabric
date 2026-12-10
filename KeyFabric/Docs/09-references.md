# 09 · 论文、标准、平台文档与决策依据

日期：2026-11-30。此页补足 [开源样本](01-research-open-source.md)、[商业采用](02-research-commercial.md) 与 [接入矩阵](06-integration.md) 的工程证据。引用不等于重用许可、不等于 KeyFabric 互操作，更不等于作者或厂商背书。

## 论文与工程知识库

| 文献 | 可用于本设计的结论 | 对应决策与边界 |
|---|---|---|
| Herlihy & Wing (1990), [Linearizability: A Correctness Condition for Concurrent Objects](https://cs.brown.edu/people/mph/HerlihyW90/p463-herlihy.pdf) | 并发对象可用调用和应答间的单一生效点建模；不同对象可分别推理。 | 单 slot 锁内提交和准入；不把 TCP/HTTP 是否已送达或多个 slot 合并进证明。 |
| Gray & Cheriton (1989), [Leases: An Efficient Fault-Tolerant Mechanism for Distributed File Cache Consistency](https://dl.acm.org/doi/10.1145/74851.74870) | 有截止时间的权限减少持有者失踪后无限等待。 | 外部 lease 上限和本机时钟；不复制论文的分布式缓存或时钟同步假设。 |
| Burrows (2006), [The Chubby Lock Service for Loosely-Coupled Distributed Systems](https://research.google/pubs/the-chubby-lock-service-for-loosely-coupled-distributed-systems/) | 在锁之外保护外部资源需使旧持有者不能继续作用，不能只相信锁名。 | epoch/rev 挡住本地过时写与尝试；官方供应商未校验 KeyFabric fence，因此不宣称端到端撤销。 |
| Saltzer & Schroeder (1975), [The Protection of Information in Computer Systems](https://web.mit.edu/saltzer/www/publications/protection/) | 默认拒绝、最小权限、每次使用与权限检查。 | Discovery、身份、grant、准入分层；不把身在本机等同于授权。 |
| Newcombe et al. (2015), [How Amazon Web Services Uses Formal Methods](https://www.amazon.science/publications/how-amazon-web-services-uses-formal-methods) | 简化状态模型可发现评审遗漏的复杂交错，不能取代实现验证。 | M0 明确模型动作与向量，M1 做模型、Rust 并发和真实 IPC 的对应验证；记录抽象假设。 |
| AWS Builders' Library, [Making Retries Safe with Idempotent APIs](https://aws.amazon.com/builders-library/making-retries-safe-with-idempotent-APIs/) | 调用方标识意图；变参重试与迟到请求必须明确处理。 | 授权内递增序号、固定结果窗口、窗口外拒绝重执行；无跨重启 exactly-once 声明。 |
| OWASP, [Secrets Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html) | 敏感信息需受生命周期、访问控制、审计和轮换策略管理。 | 安全默认值、不回显、短租约、回收；不能借零化声称消除后端或进程中的所有副本。 |

## 标准与官方文档

| 证据 / 官方参考 | 本项目使用方式 |
|---|---|
| IETF [RFC 8446 · TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446)、[RFC 7301 · ALPN](https://www.rfc-editor.org/rfc/rfc7301) / [rustls](https://docs.rs/rustls/) | 在本机字节流上用成熟 TLS 实现做双向认证和版本协商；无自制加密或未认证回退。 |
| IETF [RFC 8259 · JSON](https://www.rfc-editor.org/rfc/rfc8259)、[RFC 4648 · Base-N](https://www.rfc-editor.org/rfc/rfc4648) | 控制协议用受限 JSON、规范 base64url；对重复键和大整数另作安全约束。 |
| IETF [RFC 6750 · Bearer](https://www.rfc-editor.org/rfc/rfc6750)、[RFC 9700 · OAuth 安全 BCP](https://www.rfc-editor.org/rfc/rfc9700) | 使用平台指定认证传输位置；OAuth 需要独立的授权、受众及刷新模型，不能拼成 API key 字符串。 |
| [MCP](https://modelcontextprotocol.io/specification/) / [ACP](https://agentclientprotocol.com/get-started/introduction) / [A2A](https://a2a-protocol.org/) | 上下文/工具、Agent 客户端与 Agent 互操作是独立协议域；不携带本项目的密钥和授权。 |
| [SPIFFE](https://spiffe.io/docs/latest/spiffe-specs/spiffe/) | 未来讨论 workload identity 的参考，不在当前本机协议或发布门禁内。 |
| Linux [Unix sockets / SO_PEERCRED](https://man7.org/linux/man-pages/man7/unix.7.html)、[clock_gettime / CLOCK_BOOTTIME](https://man7.org/linux/man-pages/man2/clock_gettime.2.html)、[XDG Base Directory](https://specifications.freedesktop.org/basedir-spec/latest/) | 本机 Linux UID、目录归属和含睡眠单调时钟的依据。 |
| Apple [confstr](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man3/confstr.3.html)、[getpeereid](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man3/getpeereid.3.html)、[mach_continuous_time](https://developer.apple.com/documentation/kernel/1646199-mach_continuous_time)、[Keychain Services](https://developer.apple.com/documentation/security/keychain_services) | macOS 运行目录、IPC 和时钟设计；Keychain 是未来安全持久化候选，不是已实现后端。 |
| Microsoft [Named Pipe Security](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights)、[CreateNamedPipeW](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createnamedpipew)、[QueryInterruptTimePrecise](https://learn.microsoft.com/en-us/windows/win32/api/realtimeapiset/nf-realtimeapiset-queryinterrupttimeprecise)、[CredWriteW](https://learn.microsoft.com/en-us/windows/win32/api/wincred/nf-wincred-credwritew) | Windows 本机通信、登录隔离及计时；仅将 Credential Manager 列为未来候选。 |
| freedesktop.org [Secret Service API](https://specifications.freedesktop.org/secret-service/latest/) | Linux 桌面持久化是可选能力；headless/锁定后端不降级至文件。 |
| [Node-API](https://nodejs.org/api/n-api.html)、[PyO3](https://pyo3.rs/)、[Rust](https://www.rust-lang.org/) | 分离原生核心与语言适配的性能、ABI 和内存所有权；不把宿主 GC 部分计为 0GC。 |
| [Rustonomicon · FFI](https://doc.rust-lang.org/nomicon/ffi.html)、[`zeroize`](https://docs.rs/zeroize/latest/zeroize/)（2026-12-01 增补） | 用平台 C ABI、固定布局和不透明句柄明确所有权。卸载前排空回调；限制 panic 与异常越过 ABI；零化仅覆盖被清理的内存，不回收重分配和第三方副本。 |
| [git subtree](https://github.com/git/git/tree/master/contrib/subtree)、[git push](https://git-scm.com/docs/git-push)、[Actions 安全](https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions) | 镜像从单一源拆分并快进，逐侧回读。PR 检查固定 action 版本并使用最小权限。 |

## 多目标控制与外部数据面的补充调研

资料核对：2026-11-30；2026-12-01 补充 CC Switch 和 magpie。以下区分上游公开行为和 KeyFabric 设计推导；不重复计入前两页样本数量，不代表任何第三方接入或背书。

| 官方来源 | 有依据的做法 | KeyFabric 取舍 |
|---|---|---|
| [Kubernetes API Concepts](https://kubernetes.io/docs/reference/using-api/api-concepts/) | `resourceVersion` 用于防丢失更新，过时写入冲突；有版本的 get/list → watch，历史不可用时重新取快照。 | slot CAS；宿主本地快照加版本通知，外部有界轮询，不依赖持久事件日志或最后写入胜出。 |
| [Envoy xDS 协议](https://www.envoyproxy.io/docs/envoy/latest/api-docs/xds_protocol) | 配置有版本，ACK 表明资源通过验证、有意应用，但不等于应用成功。 | 分离「已提交、已准入、上游已验证」；引用版本和有序发布思路，不引入完整 xDS 或共享 secret 分发。 |
| [CC Switch 官方说明](https://github.com/farion1231/cc-switch#supported-features-by-tool)、[magpie 参考手册](https://github.com/yetone/magpie/blob/main/docs/reference.md) | 前者按工具区分 Direct、Routing、Aggregation 和生效/重启条件；后者区分配置适配、本地网关与 provider 池，不能由配置变动推断在途行为。 | 将 KeyScout 的独立目标面板与原 provider 管理分开；不把既有上游能力当成 KeyFabric 发现、接管或请求生效证据。 |
| [Istio 流量管理](https://istio.io/latest/docs/concepts/traffic-management/) | VirtualService 的有序规则选择目的地，DestinationRule 与目的地流量策略分开。 | 将路由投影、实际选路和认证准入分开；可选宿主模块只校验已选叶子，不执行外部路由计划，也不部署服务网格作为 v0 前提。 |
| [LiteLLM Virtual Keys](https://docs.litellm.ai/docs/proxy/virtual_keys) | 为代理发放虚拟 key，可按 key 控制模型访问和记录用量；管理角色与推理路由权限需区分。 | 网关 key 与上游 key 分离，不授权宿主拿管理 key。未验证具体发行版的授权和保留策略前，不列为已支持。 |
| [Portkey Gateway](https://docs.portkey.ai/docs/product/ai-gateway) | 提供条件路由、故障转移、负载均衡和重试等数据面能力。 | 把多跳和聚合留给可选的数据面。核验所选网关的默认重试、日志和故障边界，不复制所有功能或依赖其营销性能数据。 |
| [OpenRouter BYOK](https://openrouter.ai/docs/guides/overview/auth/byok) | BYOK 可按 key 设置优先级和共享容量回退；默认可能使用共享端点与平台额度。 | 不把 BYOK 当成固定数据目的地、专用额度或本机持钥保证。跨供应商、跨额度的回退必须单独批准且能被约束。 |
| [AWS Secrets Manager 轮换](https://docs.aws.amazon.com/secretsmanager/latest/userguide/rotate-secrets_lambda-functions.html) | 创建、设置、测试与完成分阶段，待生效值与当前值有独立标记。 | 采用「准备、测试、提交、退役」区分，不复制持久旧密钥历史或承诺供应商支持双 key 无缝切换。 |
| [OWASP SSRF 防护](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html) | 适用时使用 allowlist，禁用自动重定向，校验实际连接地址而非只判断域名。 | 将目标、DNS 结果、连接和 TLS 身份绑定，限制代理和私网目标；分别验证每一跳。 |
| [VS Code 扩展数据存储](https://code.visualstudio.com/api/extension-capabilities/common-capabilities#data-storage) | 支持 `ExtensionContext.secrets`，密文存储且不在设备间同步。 | 原生适配可保留上游自有存储，不因此获得打开其他扩展存储或即时重载的权限。 |
| [Claude Code 网关接入](https://code.claude.com/docs/en/llm-gateway-connect) / [Codex 网关兼容](https://learn.chatgpt.com/docs/enterprise/gateway-compatibility) | 前者的 helper 取值存在缓存；后者要求保存 Responses 的流式、续接与工具语义。 | 兼容按版本和执行表面验证；配置成功或「OpenAI-compatible」不等于热切换或方言兼容。 |

取舍结论：先采用宿主单写入点和本机授权，而非中心 broker 或双向同步密钥库。先实现固定目标，再以类型化的模型、组和绑定接入宿主或已审核的数据面。由外部实际选路、转发和聚合，保留既有应用设置，不让 KeyScout 处理业务流量。[多目标协作合同](10-multi-control.md) · [原生路由兼容](../KeyNexus/Docs/11-routing.md)

## 受控查看、目录与热更新补充

2026-12-03 增补。参考已有 35 个高星开源项目、30 个独立开源工程样本和 34 个商业采用案例的工程观察，下表专门核对本轮争议；不重新计数，也不把资料可用性当成 KeyFabric 的商用验证。

| 来源 | 可借鉴的机制 | 不引入的行为 |
|---|---|---|
| [AWS Secrets Manager GetSecretValue](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_GetSecretValue.html) | 明文读取是单独权限；审计记录动作而不是秘密响应字段。 | 不支持批量取钥、历史值、默认明文缓存；采用目标和版本绑定的一次性外部读取。 |
| [Cherry Studio 的模型服务](https://docs.cherryai.com.cn/docs/en-us/pre-basic/providers/providers) · [VS Code 的模型提供方](https://code.visualstudio.com/docs/agent-customization/model-providers) · [Continue 的角色模型](https://docs.continue.dev/customize/models) | 独立配置 API Key、端点和多个模型，用途决定可选模型。 | 不照搬隐式多 Key 轮转，不把「模型能看到」等同「当前 Key 已验证」。 |
| [Continue IDE Reload config](https://docs.continue.dev/customize/models#example-model-setup-instructions) | 配置与生效是两个动作；官方示例要求显式 reload。 | 作为桥接候选，按发送证据验证。原生接入走宿主自动通知，不照搬环境变量取值。 |
| [OpenAI Models](https://developers.openai.com/api/reference/resources/models/methods/list/) · [Anthropic List Models](https://platform.claude.com/docs/en/api/models/list) · [Gemini List Models](https://aistudio.google.com/api-reference/models/list-models) · [OpenRouter 用户目录](https://openrouter.ai/docs/api/api-reference/models/list-models-filtered-by-user-provider-preferences-privacy-settings-and-guardrails) | 返回形状、分页、操作能力以及对用户权限的过滤各异。 | 不用单个 `/models` 成功证明所有供应商、操作或模型支持；按同 Key 和绑定记录证据。[详细矩阵](../KeyNexus/Docs/16-provider-catalog.md) |
| [Envoy xDS](https://www.envoyproxy.io/docs/envoy/latest/api-docs/xds_protocol) · [Kubernetes API Concepts](https://kubernetes.io/docs/reference/using-api/api-concepts/) | 最新状态重取与分层确认。 | 宿主不重启的准入要以实际发送边界证明；不把版本 ACK、事件到达或磁盘写入当作请求已用新值。 |

## 单应用多配置补充

[多配置对照表](17-multi-config-catalog.md#1-调研与选型) 核对 Cherry Studio、OpenCode、Pi、LibreChat、VS Code、T3 Code 和 magpie 的公开资料。共同点是将连接身份与同连接下的模型分组；差异在于模型级端点覆盖、目录发现、账户与协议作用域。KeyFabric 采用独立配置及稳定模型 ID，不继承其他产品的凭证查找、全局优先级、文件导入或路由规则。此补充是设计依据，不作为第三方接入证据或重复计数。

## 实施审查补充

2026-12-03 核对，以下是机制证据，不增加样本数或扩大已支持范围。

| 官方资料 | 设计推导与限制 |
|---|---|
| [SQLite Atomic Commit](https://www.sqlite.org/atomiccommit.html) | 单库事务的恢复语义不覆盖独立的系统密钥库。采用待处理引用、非秘密元数据提交和分阶段清理；存储、内存提交及上游接受不混同。[恢复合同](18-implementation-review.md#持久化与恢复) |
| [Reqwest ClientBuilder](https://docs.rs/reqwest/latest/reqwest/struct.ClientBuilder.html#method.retry) | 默认重试包括协议 NACK，默认构造不能提供「一次真实尝试」。按依赖版本验证关闭重试、代理和重定向，并绑定实际可验证的连接；做不到则不用于受管路径。 |
| [RFC 7541 §7.1.3](https://www.rfc-editor.org/rfc/rfc7541.html#section-7.1.3) | HTTP/2 头压缩动态表有独立敏感数据风险；若扩到 HTTP/2，验证 Key 头不进动态表，不能只把普通日志的脱敏当作传输端保护。首个参考切片优先 HTTPS/HTTP/1.1。 |
| [Windows Interrupt Time](https://learn.microsoft.com/en-us/windows/win32/sysinfo/interrupt-time) | Windows 区分含休眠偏差和不含休眠的计时，后者不适合作为 v0 lease 时钟。仍需实测挂起、休眠和时钟不可用，文档引用不替代验收。 |

## 路由兼容专项补充

2026-12-03 [路由专项](19-routing-compatibility-research.md) 固定 CC Switch、magpie 的源码快照，另对照 LiteLLM、Portkey、Envoy、Kong、OpenRouter、Azure APIM、Bedrock 与 Cloudflare。用 [RFC 9110 §9.2.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.2.2) 区分连接失败、未交付和非幂等操作的重放；用产品源确认默认项、目录、组成员以及重载表面。只借鉴机制，不按名称或一次成功推断安全兼容。

## 失效栅栏与恢复补充

| 官方资料（2026-12-04 核对） | 对本项目的约束 |
|---|---|
| [SQLite WAL · Performance Considerations](https://www.sqlite.org/wal.html#performance_considerations) | WAL 模式的 `NORMAL` 可在断电后丢失部分已提交事务，不能用返回成功就声称耐久停用。选择并验证相应同步策略，仍不跨系统密钥库原子提交。默认保留人工启用，不把旧快照当启动许可。[恢复合同](18-implementation-review.md#持久化与恢复) |
| [Tokio · Graceful Shutdown](https://tokio.rs/tokio/topics/shutdown) · [TaskTracker::close](https://docs.rs/tokio-util/latest/tokio_util/task/task_tracker/struct.TaskTracker.html#method.close) | 区分发出取消和等待任务退出；`close()` 并不阻止登记新任务。本项目另用运行门控排序登记和短提交许可，以封闭、归还和清理共同判定排空；Rust 核心不要求依赖 Tokio。[运行与卸载](12-rust-sdk.md#6-运行与卸载) |

## 运行时与计时补充

2026-12-07 核对的机制资料，不增加开源或商业样本数。平台接口是待验证候选，不代表已支持。[时间与交接合同](27-runtime-lifecycle-contract.md)

| 原始资料 | 适用与限制 |
|---|---|
| [Rust `Instant`](https://doc.rust-lang.org/std/time/struct.Instant.html) · [Linux `clock_gettime(2)`](https://man7.org/linux/man-pages/man2/clock_gettime.2.html) | Rust 未规定系统挂起是否计入经过时间；Linux `CLOCK_BOOTTIME` 明确计入，不可用不含该时间的 `CLOCK_MONOTONIC` 作为等价替代。`clock_getres` 给出接口报告的时钟分辨率，不能单独证明完整设备/虚拟化误差上界。 |
| [Linux `unix(7)`](https://man7.org/linux/man-pages/man7/unix.7.html) | 路径型地址必须以 NUL 终止，路径连同终止字节不得超过 `sun_path`；Linux 路径 socket 的目录搜索/写权限和 socket 文件写权限会影响连接，但可移植安全边界依赖受限父目录与对端验证。 |
| [Windows Interrupt Time](https://learn.microsoft.com/en-us/windows/win32/sysinfo/interrupt-time) · [`QueryInterruptTimePrecise`](https://learn.microsoft.com/en-us/windows/win32/api/realtimeapiset/nf-realtimeapiset-queryinterrupttimeprecise) · [Windows Time](https://learn.microsoft.com/en-us/windows/win32/sysinfo/windows-time) | 用含睡眠偏差的高精度 interrupt time 作候选；`GetTickCount64` 含睡眠但受系统定时器粒度约束。官方说明不是所支持设备的误差上界或实现鉴证。 |
| [Apple XNU `mach_time.h`](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/mach_time.h) | `mach_continuous_time` 注明在睡眠中推进；仍须验证最低 SDK/OS、换算与真机挂起。不由源代码推断所有虚拟化环境支持。 |
| [Tokio Loom · 实现与限制](https://github.com/tokio-rs/loom) | Loom 不覆盖完整 C11 内存模型；用有限并发交错检查门控和计数，另用屏障、进程/实机和 CPU 争用测试验证 I/O、调度与余量。 |
