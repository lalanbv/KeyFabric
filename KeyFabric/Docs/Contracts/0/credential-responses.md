# I0 · 凭证应答候选

`credential-responses-4` 待评审，覆盖 `credential-requests-4` 的八个凭证方法和六个设置方法。固定向量使用合成数据。 [本机协议](../../04-protocol.md#2-帧与数据类型) · [应答 schema](../../../Contracts/keyfabric/0/response-schema.json) · [固定向量](../../../Contracts/keyfabric/0/response-vectors.json)

## 帧和当前请求

应答使用 [请求帧](README.md#请求帧) 的长度、UTF-8、JSON 深度和成员约束。根对象必须恰有 `id` 及 `result` 或 `error` 之一。每个嵌套对象也必须恰有规定成员，并拒绝解码后重名。错误对象仅含字符串 `code`。按 JSON 解码后的字符串精确匹配错误码，合法转义与对应的字面字符等价。例如 `FORB\u0049DDEN` 与 `FORBIDDEN` 表示同一个错误码。`null`、数组和省略字段均不能替代必需的对象。

接收端用当前待答请求的 `id` 校验每条应答。成功的写入或查询应答还须携带与该请求相同的 `seq`。两者均为非零、规范的十进制 `u64` 字符串。关联失败属于无效应答。完整恢复还须匹配本地连接代次、已认证目标与 grant，并遵守 [未知写入恢复候选](write-recovery.md#恢复决定)。

离线向量以本地 `context` 提供当前方法、连接请求 `id`、适用的 `seq`，以及查询待决写时已知的 `originalMethod`。`GetOperation` 使用原方法和原设置请求的关联字段解释已保留的回执。原方法和相关参数留在调用方上下文，wire 仍只按 `seq` 查询。`Rotate`、`Renew` 和 `Release` 的成功回执形状相同，原方法由本地待决记录确定。

## 方法和结果

| 方法 | 成功的顶层 `result` | 准入条件 |
|---|---|---|
| `BindTarget` | 空对象 `{}`。 | 该连接的首帧。核对对端身份、精确目标和有效 grant，并成功占用绑定额度。 |
| `GetSlot` | 关联当前请求目标的非秘密快照。 | 已绑定连接。核对当前 grant、目标和时限，以及 `inspect` 开关与能力。 [快照候选](slot-snapshot.md) |
| `GetKey` | 专用秘密结果 `{credentialRev, apiKey}`。 | 已绑定连接。公有目标开启 `getKey`，当前 grant 有 `get_key`，本次批准有效并可单次消费。 [受控读取候选](get-key.md) |
| `Acquire` | `complete`。业务成功为 `outcome.result={rev, leaseId}`。 | 新写需要有效 `inspect`、`write` 能力及凭证写门控。受理后检查 `ifRev`、`mode` 对应的状态以及可分配的租期。 |
| `Rotate`、`Release` | `complete`。业务成功为 `outcome.result={rev}`。 | 新写需要有效 `inspect`、`write` 能力及凭证写门控。受理后检查 `ifRev`、活动 lease 和持有 grant。 |
| `Renew` | `complete`。业务成功为 `outcome.result={rev}`。 | 另需有效 `renew` 能力，受理后同时检查续租时限。 |
| `ListSettings`、`PreviewConfig`、`ListSettingModels` | 设置页、单条设置投影或指定设置的模型页。 | 已绑定连接，当前有预览能力和对应对象的查看权。 |
| `CreateSetting`、`CopySetting`、`UpdateOwnSetting` | `complete`。成功结果按原方法和编辑类型解释。 | 已绑定连接，通过设置写开关、能力、对象授权、容量和版本检查。 [设置候选](settings.md) |
| `GetOperation` | `complete` 原业务回执，或仅含 `status`、`seq` 的 `notSeen` 或 `outcomeExpired`。 | 保留结果按原操作的当前权限返回；其他查询须满足当前适用写权限。查询与授权有效的历史重发均独立于临时外写门控。 |

`complete` 恰有 `status:"complete"`、`seq`、`outcome`。`outcome` 恰有业务成功的 `result` 或 `error:{code:"CONFLICT"}`。业务成功的 `rev` 使用规范十进制字符串 `1..18446744073709551614`，`leaseId` 使用请求契约的 `id16`。业务冲突消耗序号。`complete` 记录该次写的原决定，当前状态须另行读取。

## 拒绝顺序与错误层级

按 [版本、时钟和幂等](../../04-protocol.md#5-版本时钟和幂等) 的服务端顺序，先在锁外校验帧预算、结构和值，再于最终决定点校验运行许可、身份、精确目标、grant 和时限。无法确定可安全回应的连接与请求 `id` 时关闭连接。离线判定声明帧长超限为 `LIMIT_EXCEEDED`，其他结构或关联失败为 `BAD_REQUEST`。离线分类仅供测试，服务端是否可以回送错误还需满足安全应答条件。

| 顺序 | 决定 | 可安全回送的应答 |
|---|---|---|
| 1 | 先校验声明帧长，再校验 JSON、字段和类型。 | 声明帧长超限按 `LIMIT_EXCEEDED` 分类，结构或字段错误按 `BAD_REQUEST` 分类。 |
| 2 | 取得运行许可，按最终采样核对身份、目标和有效 grant。 | 运行不可用为 `UNAVAILABLE`，未知目标、失效授权或越权统一为 `FORBIDDEN`。 |
| 3 | 处理历史结果时先复核可见权限，再解释同序号的输入或返回原回执。 | 无权为 `FORBIDDEN`。保留期内等价重发返回原 `complete`，变参为顶层 `SEQ_REUSE`。仍获准时，过期重发为顶层 `OUTCOME_EXPIRED`，查询以 `result.status=outcomeExpired` 表示。 |
| 4 | 新写先检查方法开关、临时门控和权限，再判断序号、结果容量和处理期限。查询先校验适用权限，再解释未受理的序号。 | 因权限拒绝为 `FORBIDDEN`，暂停外写为 `UNAVAILABLE`。获准检查时，越过下一序号返回 `SEQ_GAP`，查询恰好落在下一序号返回 `result.status=notSeen`。结果池满或处理期限已到为 `BUSY`，硬配额为 `LIMIT_EXCEEDED`。 |
| 5 | 只有具备结果槽和提交资格的新写才检查业务 CAS 与 lease 前置条件。 | 新受理结果用 `complete`，包括已受理的 `CONFLICT`。安全计数器触发作用域终止时返回 `UNAVAILABLE`，并按协议结算。 |

十四个方法的顶层错误共用 `BAD_REQUEST`、`FORBIDDEN`、`BUSY`、`LIMIT_EXCEEDED`、`UNAVAILABLE`。七个写方法另允许 `SEQ_GAP`、`SEQ_REUSE`、`OUTCOME_EXPIRED`，`GetOperation` 另允许 `SEQ_GAP`。分页方法仅在续页时允许 `CURSOR_STALE`。顶层错误与已受理业务结果分开，收到顶层错误后仍按恢复合同处理先前未知的写入。

## 连接与配对

登记、提议、批准与绑定说明由配对材料候选定义。平台端点、实际身份校验和 TLS 握手在双端联调验收。 [配对材料](pairing.md)

Rust 与 Python 对同一份固定应答向量分别实现验证。向量通过只证明离线帧结构和当前请求关联。权限顺序须结合运行时夹具与后续真实连接验收。 [复跑说明](../../i0-contract-checks.md#应答向量)
