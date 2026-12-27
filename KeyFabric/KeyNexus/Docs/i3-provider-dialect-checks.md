# I3 · 供应商方言适配复跑说明（KF-14，B 线）

本页说明可选 crate `keynexus-ai` 的实现范围、结果含义和复跑方法。票据、准入、并发、期限和目录提交由宿主决定，见 [目录提交与探测门禁](i3-catalog-and-probes-checks.md)。设计依据是 [Base URL、协议测试与模型目录](16-provider-catalog.md)。

I0 尚未冻结，这里是候选实现。目前有 OpenAI、Anthropic 和 Gemini 原生三种方言，**只用回环假上游和合成 Key 验证过，没有连接过任何真实厂商**，不表示已支持这三家或任何兼容服务。

## 用法

```rust
let client = ProviderClient::new(&[root_ca_der], EgressNetworkPolicy::public_direct(), Arc::new(SystemResolver))?;
let target = SettingTarget { runtime: &runtime, profile_id: &profile_id, setting_id };

client.test_base_url(target, &cancel)?;
let evidence = client.test_model_list(target, OperationKind::OpenAiResponses, &cancel)?;
let catalog = client.fetch_models(target, OperationKind::OpenAiResponses, &cancel)?;
```

- 信任根由宿主以 DER 传入，不读取系统证书库或环境变量。
- 调用会阻塞当前线程，宿主应放在工作线程中。`cancel` 约每 50 毫秒检查一次。
- 方言由传入的操作决定，不猜测。绑定不允许该操作时，宿主在联网前拒绝。
- 策略要求代理时，构造即返回 `InvalidPolicy`。

## 一次请求的顺序

1. 解析名称，选第一个符合出网策略的地址，连接后再核对实际对端。不符合的地址不会拨号。
2. 完成 TLS 1.3 证书链和名称校验，不复用连接或会话。
3. 确认仍未取消、未超时，将实际对端地址、证书校验名称和直连证据交给宿主，按同一出网策略核准后才取 Key。交给 TLS 前、解析响应后及发布目录页前复核取消与期限。
4. Key 只写入该方言的认证头，交给 TLS 后清除编码缓冲和认证缓冲。TLS 库内部的副本不在清除范围内。
5. 读取有界响应并归类。不跟随重定向，不重试，不换地址。

## 三种方言

| | OpenAI | Anthropic | Gemini 原生 |
|---|---|---|---|
| 操作 | `openai.responses`、`openai.chat_completions` | `anthropic.messages` | `gemini.generate_content`、`gemini.embed_content` |
| Base URL 示例 | `https://api.openai.com/v1`，含版本 | `https://api.anthropic.com`，**不含** `/v1` | `https://generativelanguage.googleapis.com/v1beta`，含版本，也可用 `/v1` |
| 认证头 | `Authorization: Bearer` | `x-api-key` | `x-goog-api-key` |
| 固定请求头 | 无 | `anthropic-version: 2026-10-21` | 无 |
| 模型列表 | `GET models`，按 `after` 续页 | `GET v1/models`，按 `after_id` 续页 | `GET models`，按 `pageToken` 续页 |
| 列表必需字段 | `object` 为 `list`、`data` 及各项 `id` | `data`、`has_more` 及各项 `id`，且 `type` 为 `model` | `models` 或 `nextPageToken`，及各项 `name` |
| 候选操作 | 列表不说明，留空 | 列表不说明，留空 | 取自 `supportedGenerationMethods` |
| 推理测试 | `POST responses` 或 `chat/completions`，要求不留存 | `POST v1/messages` | `POST models/{model}:generateContent` 或 `:embedContent` |
| Key 无效 | 401 | 401 | **400**，且错误详情含 `API_KEY_INVALID` |
| 模型不存在 | 404 且错误码为 `model_not_found` | 404 且错误类型为 `not_found_error` | 404 且错误状态为 `NOT_FOUND` |

三种方言互不接受对方的列表和推理应答。用于判定目录和推理成功的字段只接受一次，即使一次是空容器也不能重复。对错误响应，重复的错误对象或详情字段不能提供更具体的分类，仍按通用状态码处理。未知扩展字段继续跳过。

Anthropic 的几点说明：

- 官方也接受 `Authorization: Bearer`，但两种头只能发一种。这里用 `x-api-key`，官方文档已将它称为旧式写法，若停用须改这里。
- 归属整个组织的 Key 还必须带 `anthropic-workspace-id` 头，目前不支持。请使用归属单个工作区的 Key。
- 官方对路径错误和模型不存在使用同一错误类型。Base URL 多写了 `/v1` 时，推理测试也会得到 `ModelNotFound`，而模型列表测试会得到 `ProtocolIncompatible`。

Gemini 的几点说明：

- Key 不放在地址里。官方示例中的 `?key=` 写法不采用。
- 目录只移除一次 `models/` 前缀，手动推理允许省略该前缀。两条路径都要求余下部分为单个非空路径段。含 `/`、`?`、`#` 等字符的 ID 会在连接前被拒绝，因此不支持 `tunedModels/` 等其他资源，列表中遇到时标为部分结果。
- 嵌入应答必须包含唯一的非空有限数值数组。缺项、重复字段或混入其他类型均拒绝。
- 提示词被拦截时没有候选回答，但请求已经往返成功，仍记 `Verified`。
- 所在地区不能用免费额度时，官方返回 400 `FAILED_PRECONDITION`，目前归为 `ProtocolIncompatible`。
- 官方的 OpenAI 兼容入口（`/v1beta/openai`）属于 OpenAI 方言，须另建绑定。

## 方法与结果

| 方法 | 请求 | 成功含义 |
|---|---|---|
| `test_base_url` | 只握手，不发 HTTP 请求，不需要 Key | `Verified`：地址、证书和名称符合绑定 |
| `test_authentication` | 模型列表，`limit=20` | 仅上表三家的官方地址记 `Verified`。其他地址可能不检查 Key，记 `AuthUnverified` |
| `test_protocol` | 无 | 固定为 `Unsupported`。这些操作没有免费的专用探测，也不会联网 |
| `test_model_list` | 模型列表，`limit=20` | `Verified`：本次列表可读，不说明模型可用 |
| `fetch_models` | 模型列表，`limit=256`，逐页续取 | 发布目录。候选操作只取自列表本身，不说明模型可用 |
| `test_inference` | 固定输入 `ping`，生成类操作的输出上限 16 | `Verified`：该 Key、模型和操作本次往返成功，不论模型因何停止。可能计费，须由用户确认 |

| 结果码 | 情形 |
|---|---|
| `BindingMismatch` | 地址不符合策略，或证书链、名称不符 |
| `TransportFailed` | 解析、连接、超时、响应截断，以及上游 5xx（目前没有专用结果码） |
| `UnexpectedRedirect` | 任何 3xx |
| `ProtocolIncompatible` | 媒体类型、响应格式或必需字段不符，重复的续页令牌，其余状态码 |
| `ResponseLimitExceeded` | 响应头超过 32 KiB，或正文超过 1 MiB |
| `AuthRejected401` / `AuthRejected403` | 401 / 403；Gemini 的 400 `API_KEY_INVALID` 也记为前者，因为没有不带状态码的结果码 |
| `RateLimited` | 429，以及表示额度或账单问题的 402 |
| `ModelNotFound` | 推理返回 404，且应答如上表指明模型 |
| `ModelPermissionDenied` | OpenAI 推理返回 403，且错误码为 `model_not_found` |

目录只在完整读完时标为完整。一页超过 256 项、含宿主不接受的模型 ID、说明还有下一页却给不出可用令牌，或到达 8 页上限时，都标 `PartialTruncated`。OpenAI 兼容服务没有分页字段时按单页处理。中途失败时，已发布的页保留并标为部分结果。

探测限时 5 秒，推理 30 秒，目录按宿主给出的每页和整轮剩余时间。解析完成后必须由等待方再次检查取消与期限，才可发起一次连接。系统的名称解析无法中断，超时或取消后该线程可能仍在等待，但不会再发起连接。同一客户端最多保留 8 个解析或连接线程，用满后立即返回 `TransportFailed`。

字段和限制取自 2026-12-27 查阅的官方页面：[模型列表](https://developers.openai.com/api/reference/resources/models/methods/list/)、[Responses](https://developers.openai.com/api/reference/resources/responses/methods/create)、[Chat Completions](https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create) 和 [错误码](https://developers.openai.com/api/docs/guides/error-codes)，以及 Anthropic 的 [模型列表](https://platform.claude.com/docs/en/api/models/list)、[Messages](https://platform.claude.com/docs/en/api/messages/create)、[API 版本](https://platform.claude.com/docs/en/api/versioning)、[Key](https://platform.claude.com/docs/en/manage-claude/api-keys) 和 [错误](https://platform.claude.com/docs/en/api/errors)，以及 Gemini 的 [模型列表](https://aistudio.google.com/api-reference/models/list-models)、[generateContent](https://aistudio.google.com/api-reference/generate-content/generate-content)、[embedContent](https://aistudio.google.com/api-reference/embeddings/embed-content)、[API 版本](https://ai.google.dev/gemini-api/docs/api-versions)、[Key](https://ai.google.dev/gemini-api/docs/api-key) 和 [错误](https://aistudio.google.com/docs/api-errors?generate-content=true)。

## 复跑

```bash
# 在 KeyFabric/KeyNexus 目录执行（支持独立克隆）
cargo fmt -p keynexus-ai --check
cargo clippy -p keynexus-ai --locked --all-targets -- -D warnings
cargo test -p keynexus-ai --locked
```

库可用 Rust 1.85 构建，测试的证书依赖要求 1.88。单元测试核对 JSON、HTTP 分帧和各方言的字段。`tests/openai.rs`、`tests/anthropic.rs` 与 `tests/gemini.rs` 用真实宿主运行期、临时 CA 和回环 HTTPS 上游，检查请求原文、连接数、结果码和宿主名额归还。连接、限额和取消等公用行为只在 `openai.rs` 中测试。

## 未验证范围

- 真实的 OpenAI、Anthropic 与 Gemini 端点、公网证书、真实 DNS，以及任何兼容服务。`test_authentication` 对官方地址的 `Verified` 判断只有单元测试。
- 只支持 TLS 1.2 的服务、代理、HTTP/2、压缩响应和流式响应，目前均不支持。
- 系统解析阻塞时间没有固定上界。停机时等待方停止交接，工作线程保留宿主登记直到退出，超时则宿主保持排空状态。回环测试覆盖阻塞解析的退出，不代表真实网络时延。
- 挂起恢复。
