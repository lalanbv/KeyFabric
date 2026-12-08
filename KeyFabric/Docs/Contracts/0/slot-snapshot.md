# I0 · GetSlot 快照候选

`credential-requests-2` 与 `credential-responses-2` 新增 `GetSlot`。它在已绑定连接上读取目标槽位的非秘密快照。服务端须核对已认证对端、当前 grant、目标与时限，以及当前 `inspect` 开关和能力。未知目标、失效授权和越权统一使用 `FORBIDDEN`。 [本机协议](../../04-protocol.md#3-slot-状态与方法)

请求的 `params` 为必填的空对象。成功应答的 `id` 须匹配当前待答请求，`result` 的 `instanceId`、`epoch`、`profileId`、`slotId` 须逐一匹配该请求的目标。错误应答只使用共用顶层错误。此读取没有 `seq`，也不生成凭证写入的规范字节或历史回执。 [应答信封](credential-responses.md#帧和当前请求)

## 快照字段

`result` 中的 20 个字段均必填。带 `?` 的 schema 类型允许显式 `null`。所有对象均拒绝重复或额外成员。 [应答 schema](../../../Contracts/keyfabric/0/response-schema.json)

| 字段 | 约束 |
|---|---|
| `instanceId`、`epoch`、`slotId` | 规范无填充 base64url 的 16 字节 ID，按解码后的值匹配当前目标。 |
| `profileId`、`applicationId`、`providerId`、`endpointId` | 1–64 字节 ASCII 标签，允许英文字母、数字、点、下划线和连字符。目标的 `profileId` 精确匹配。 |
| `applicationVersion`、`keynexusSdkVersion` | 与标签同样限长，另允许加号。不可用时填 `null`。 |
| `displayName`、`slotLabel` | `null` 或解码后最多 64 UTF-8 字节的文本。空字符串可保留。禁止 Unicode `Cc` 和双向格式控制字符（U+061C、U+200E–U+200F、U+202A–U+202E、U+2066–U+2069）。 |
| `authMode`、`state` | 认证值固定为 `api-key`。成功快照的状态为 `blocked`、`baseline` 或 `leased`。关闭的目标使用拒绝应答。 |
| `rev`、`policyRev` | 规范十进制字符串，范围从零到 `u64::MAX - 1`，且 `policyRev <= rev`。 |
| `credentialRev`、`lastAdmittedCredentialRev` | `null` 或至多为 `rev` 的正十进制版本字符串。`blocked` 的当前凭证版本为 `null`，其余两个状态须有当前版本。有活动值时，历史准入版本至多为当前凭证版本。清空后可保留历史准入版本。 |
| `capabilities` | 调用方 grant 的去重数组，顺序任意。成员限于 `inspect`、`write`、`renew`、`get_key`、`preview_config`、`edit_own_settings`。成功应答须含 `inspect`，另按通用能力依赖验证。 |
| `externalWritesAllowed` | JSON 布尔值，表示目标槽位的写门控。只有 `inspect` 能力的调用方也可能读到 `true`。 |
| `lease` | 仅 `leased` 时为对象，其余状态填 `null`。 |

## 租约投影

持有者收到 `{relation:"self", leaseId, remainingMs}`。其他 grant 只收到 `{relation:"other", remainingMs}`，即使 `leaseId` 填空值也拒绝该应答。`remainingMs` 是向下取整的保守剩余时间，使用 0 至 900000 的无符号 JSON 整数记法。亚毫秒租期可显示为 0。授权决定仍取服务端的当前样本。快照只含 schema 允许的字段，Key 和其他控制方的身份均没有应答字段。 [到期与时钟](../../27-runtime-lifecycle-contract.md#2-到期时间与平台合同)

## 对照边界

固定应答向量在本地 `context.target` 中保存请求四元组，校验器以 `{"kind":"slot"}` 表示通过结构、版本关系与目标关联。测试覆盖自有与他方租约、被清空的凭证、版本上限、解码后的标签字节边界和无权应答。真实连接身份、服务端授权和实际字段来源由后续集成验收验证。 [复跑说明](../../i0-contract-checks.md#应答向量)
