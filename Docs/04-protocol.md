# 04 · 本机协议与生命周期

**`keyfabric/0` 草案。** 支持同一台机器、同一 OS 用户内的显式接入，Windows 还限定登录会话。每个 `(instanceId, epoch, profileId, slotId)` 可同时有多个独立的 `inspect` 或 `write` grant，但最多一个生效的凭证版本和一个活动 lease。每个 grant 对应一个可重连的 `TargetSession`。同一 slot 的会话共享服务端 `rev`，各自维护操作序号；v0 用轮询同步无密钥状态。

本协议只适用于启用对外管理的运行期和其明确开放的受管 slot。本地模式不发布清单、不启动控制 IPC；私有 slot 不参与发现、配对或 wire 请求，外部身份也不能引用其句柄。本地 Key 与模型选择属于宿主侧，不增加 v0 字段。[原生 AI 接入](13-native-ai-onboarding.md)

## 1. 登记、发现、配对

| 阶段 | 规则 |
|---|---|
| 启动控制 | 受管准入默认关闭；生成新的随机 `instanceId` 和 `epoch`，创建私有监听并核验权限，就绪后原子发布清单。启动或发布失败则关闭本次控制运行，受管入口保持阻断，不开启任何本地回退。 |
| 登记 | 在本机每用户目录安全创建临时文件，原子发布到 `registry/<instance-hex>.json`。JSON 只含 `versions`（v0 为 `[0]`）、`instanceId`、`epoch` 及可选 `label`。`label` 为经宿主筛选的公开显示名。 |
| 发现 | Scout 检查目录、文件、命名和字段后显示「候选」。登记可能为残留或伪造。只有连接认证及授权查询成功，才建立可操作的目标句柄。 |
| 配对 | 使用可信宿主与控制器的界面确认实例、profile、slot、对端身份、权限与时限。每次批准生成独立 `grantId`。宿主在批准 `write` 前向用户展示该权限允许显式替换其他控制方的活动 lease。 |
| 接入 | 从已验证的配对材料取得 `(instanceId, epoch, profileId, slotId, grantId)`。用该会话的身份建 mTLS，成功执行 `GetSlot` 并核对完整目标和该 grant 的权限后才可提交写操作。 |

`<instance-hex>` 为 `instanceId` 解码后的 **32 个**小写十六进制字符，用于 Unix 的 `sock/<instance-hex>.sock` 和 Windows 的 `\\.\pipe\keyfabric-<instance-hex>`。登记名须与内容一致。Scout 只根据当前安全运行目录和该 ID 派生端点。公开清单字段禁止包含密钥、slot、URL、PID、路径或配对身份。

### 配对引导

1. Scout 为用户选择的候选生成短期配对提议与独立客户端 TLS 身份。公开提议含 `version`（`0`）、`offerId`、`instanceId`、`epoch`、`clientCaDer`、`clientLeafSha256`。提议仅定位实例，具体 profile 和 slot 由使用者在可信宿主界面中选定。
2. 宿主展示待批准的对端指纹、profile、slot、权限、时长和所见 `rev`，在本地执行一次 `ApproveGrant`。成功后交付批准材料，含 `version`、匹配的 `offerId`、`instanceId`、`epoch`、`profileId`、`slotId`、`grantId`、`capabilities`、`grantTtlMs`、`serverCaDer`、`serverLeafSha256`。`grantTtlMs` 是批准时的时长，剩余有效时间以宿主为准。
3. 双方在可信应用界面显式传递材料并核对对端完整指纹。Scout 仅接受绑定当前未完成提议及已确认目标的批准，然后用该身份建连并查询 `GetSlot`。两种材料均为严格 UTF-8 JSON 对象，每份最多 8 KiB。公开根证书为 DER 的规范无填充 base64url，leaf 指纹为证书 DER 的 SHA-256（64 个小写十六进制字符）。私钥和 API Key 禁止进入配对材料。证书验证见 [安全配置](05-security.md)。

`ApproveGrant` 属于可信宿主本地接口。每次配对使用新提议及独立客户端 leaf 身份。同一实例中，每个提议或 leaf 只能绑定一份有效 grant。每条连接的首条请求必须是 `GetSlot`；成功后固定目标四元组和 `grantId`，后续逐次复核连接身份与授权。各 grant 使用自己的身份、连接和序号空间。[多控制方接管](10-multi-control.md)

## 2. 帧与数据类型

- IPC 是**有序字节流**上的 TLS 1.3，ALPN 为 `keyfabric/0`。未协商到同版本则关闭。每条连接同一时刻至多一个未完成请求，响应沿用请求 `id`。写入发送后超时或断线，调用方按结果未知处理。
- 帧是 `u32` 大端字节长度，紧接该长度的 UTF-8 JSON 对象，长度 `1..16384` 字节；无压缩、BOM 或尾随数据。必须处理拆包/合包；在分配和处理前限长。拒绝重复和未知字段、未知方法、错误型别、非合法 UTF-8、超过四层的 JSON 嵌套（根对象为一层）。不允许凭证条目或任意 key/value 的扩展映射。版本间新增字段须另行协商，不默默忽略。
- `id`、`seq`、`rev`、`ifRev`、`credentialRev` 和 `lastAdmittedCredentialRev` 的数值使用十进制 ASCII `u64` 字符串，无符号、无前导零（`"0"` 除外）。`seq` 从 `"1"` 开始。单连接 `id` 从 `"1"` 递增，用尽后重连。实例、epoch、slot、grant、lease 和 `offerId` 各由 16 个 CSPRNG 字节编码为规范无填充 base64url（22 字符）。
- 请求顶层为 `id`、`method`、`instanceId`、`epoch`、`profileId`、`slotId`、`grantId`、`params`。`profileId` 是必填目标键的一部分，不能由 `slotId` 省略或推断；同一 profile 内的 `slotId` 才要求唯一。响应顶层是 `id`，以及互斥的 `result` 或 `error: {code}`。协议错误在无法安全回复时直接关闭；其余错误用固定枚举，不回显报文或异常链。
- `apiKey` 解码后是非空 ASCII 可见字节（`0x21..0x7e`），最多 4096 字节，适配器可按认证语法收紧。发送端仅转义 JSON 必须转义的引号、反斜杠，序列化副本用可清理的秘密缓冲区承载。`ttlMs` 与 `grantTtlMs` 为 JSON 整数，分别允许 `1000..900000` 与 `1000..3600000`，不接受客户端指定绝对过期时间。

## 3. Slot 状态与方法

| 状态 | 准入语义 | 允许的状态转移 |
|---|---|---|
| `blocked` | 默认阻断受管业务请求。 | 所有者可应用自设值。外部写开启且授权有效时可 `Acquire`。 |
| `baseline` | 使用当前 epoch 的宿主自设值。 | 所有者可阻断或重新设置。外部写开启且授权有效时可 `Acquire`。 |
| `leased` | 使用当前 lease 的认证，同时校验范围、时钟及截止时间。 | 持有者可 `Rotate`、获准时 `Renew` 或 `Release`；其他 `write` grant 可显式替换 lease。宿主可自设或撤销。该 lease 释放、到期或其持有者失权后进入 `blocked`。 |
| `closed` | 终止该 slot 的准入、配对与控制。 | 重新登记创建新 slot ID。 |

`externalWritesAllowed` 是 slot 的外部写门控，默认 `false`，由可信本地动作控制。批准 `write` 或受理新的外部写入须开启门控。仅 `inspect` 的 grant 可在门控关闭时批准，也可与多个 `write` grant 共存。`capabilities` 表示获批权限，不表示写门控当前开启。变更单个控制方的权限（含从 `inspect` 升级为 `write`）须撤销其旧 grant，再按新身份批准新 grant，不影响其他控制方的授权。

`rev` 从 `"0"` 起，是该 slot 的共享控制版本。每次提交改变凭证、授权、租期、状态或门控时递增一次。一次时钟采样发现的到期项在同一临界区结算，有状态变化时只递增一次。到期的 grant 及其结果被移除。活动 lease 自身到期或其持有者到期时，清除当前外部值并转为 `blocked`。非持有者到期时当前值和其他有效 grant 保留。结果到期、读取、准入观测和失败写入本身保持 `rev`，但操作可能先触发独立的到期提交。进入 `blocked` 不自动恢复旧值，也不修改宿主持久化设置。`u64::MAX` 保留给 `closed`，常规变更触及上限时原子关闭该 slot，清理凭证、授权和历史结果，返回 `UNAVAILABLE`，后续旧授权请求拒绝。

`credentialRev` 等于当前值由 `SetLocal`、`Acquire` 或 `Rotate` 提交时的 `rev`，无活动值时为 `null`。重复提交相同字节也生成新版本，无需比较密钥。`lastAdmittedCredentialRev` 记录最近一次成功准入取到的凭证版本，尚无成功准入时为 `null`。续租、批准和开门控只更新控制版本 `rev`。只有两项凭证版本相等且当前 `credentialRev` 非空时，快照才能说明当前值曾被宿主准入一次，不能说明它是当前选择、已发出请求或已被上游接受。

| 方法 | 严格 `params` | 提交条件和结果 |
|---|---|---|
| `GetSlot` | `{}` | 需要该 slot 的 `inspect`。返回 `instanceId, epoch, profileId, slotId, applicationId, displayName, applicationVersion, keynexusSdkVersion, slotLabel, providerId, endpointId, authMode, state, rev, credentialRev, lastAdmittedCredentialRev, capabilities, externalWritesAllowed, lease`。 |
| `Acquire` | `seq, ifRev, mode, ttlMs, apiKey` | 需 `write`、匹配 `rev`、状态符合 `mode`。为当前 grant 分配新 `leaseId`，同一次提交移除旧 lease 与 SDK 持有的原值，不撤销原 grant。返回 `rev, leaseId`。 |
| `Rotate` | `seq, ifRev, leaseId, apiKey` | 需 `write`、同一 grant 的有效 lease 和匹配 `rev`；替换认证值并返回新 `rev`，截止时间不变。 |
| `Renew` | `seq, ifRev, leaseId, ttlMs` | 需 `write` 和 `renew`、同一 grant 的有效 lease 和版本；从本次服务端采样计算新截止时间，且必须晚于当前截止并不晚于 grant 截止；否则拒绝。返回新 `rev`。 |
| `Release` | `seq, ifRev, leaseId` | 需 `write`、同一 grant 的有效 lease 和版本；切到 `blocked`，清理旧值，返回新 `rev`。不会撤销 grant；若要阻止重新申请，所有者须撤销 grant。 |
| `GetOperation` | `seq` | 仅查询本连接绑定的有效 `write` grant 的结果，外部写暂停时仍可查询。`status` 为 `complete` 时附带 `outcome`（历史原 `result` 或 `error`，不带旧 `id`）；`notSeen` 或 `outcomeExpired` 时只返回 `status`。 |

`Acquire.mode` 必填，只有 `unleased`（当前为 `blocked` 或 `baseline`）和 `replace`（当前为 `leased` 且由其他 grant 持有）两种。`replace` 属于已披露的 `write` 权限，控制端须基于用户明确确认的快照发送 `ifRev`。发生冲突后须刷新并重新确认。服务端以共享 `rev` 锁定所见状态，以单次提交将活动值、租期和 lease 归属切到新 grant。原 grant 和自己的序号、结果仍保留。持有者轮换自身值用 `Rotate`。

`Rotate`、`Renew` 和 `Release` 都必须同时匹配活动 lease 的 `leaseId` 和持有者 `grantId`。已受理的新请求遇任一不匹配返回 `CONFLICT`，即使 `ifRev` 已匹配当前版本。

`state` 使用状态表的小写枚举。`closed` 是宿主终止状态，外部查询返回 `FORBIDDEN`。`authMode` 固定为 `api-key`。`applicationId`、`profileId`、`providerId` 和 `endpointId` 为 1–64 字节 ASCII 标签，字符限定为字母、数字、`.`、`_`、`-`。`applicationVersion` 与 `keynexusSdkVersion` 同样限长并允许 `+`，不可用时为 `null`。`displayName`、`slotLabel` 和清单的可选 `label` 限 64 UTF-8 字节，禁用控制字符及双向文本格式控制。快照的可空显示字段用 `null`，清单没有 `label` 时省略该字段。显示字段须通过宿主的非秘密字段筛选，Scout 当作纯文本处理。

`capabilities` 是调用方 grant 的非空去重数组，成员只允许 `inspect`、`write`、`renew`。`write` 需要 `inspect`，`renew` 需要 `write`。`externalWritesAllowed` 是布尔值。`lease` 在 `leased` 时，对持有者为 `{relation: "self", leaseId, remainingMs}`，对其他 grant 为 `{relation: "other", remainingMs}`。其余状态下 `lease` 为 `null`。`remainingMs` 是服务端采样并向下取整的非负整数，用于显示。控制方身份、grant 清单与其他控制方的 lease ID 仅供可信宿主管理。服务端对未知目标、过期授权或越权统一返回 `FORBIDDEN`。授权由服务端用实际时钟逐次检查。

### 宿主本地动作

以下动作定义在受管 slot 上的语义。私有 slot 只提供本地设值、清除、关闭与准入，不允许开启外写或批准 grant。

- `SetLocal(ifRev, secret)` 校验组织策略及版本，提交自设值为 `baseline`，并在同一提交中暂停外部写、移除活动 lease。仍有效的 grant 和各自的历史结果保留。暂停期间，控制方可继续查询状态和自己的历史结果。
- `AllowExternal(ifRev)` 校验策略及版本后打开门控。仍有效的写 grant 恢复提交能力并沿用原时限。新写须基于重开后的 `rev` 提交。宿主界面须在重新打开前提示哪些有效写 grant 会恢复。
- `ApproveGrant(ifRev, approval)` 消费宿主本地确认凭据，复核其绑定的提议、对端、目标四元组、用户所见 `rev`、权限、时限和配额。宿主界面逐份确认配对，每 slot 同时容纳一份待确认凭据，至多有效 60 秒。在使用、替换、`rev` 改变或紧急阻断时作废。已有会话在此期间可继续运行。批准材料在证书验证准备完成且 grant 提交后才交付。
- `RemoveGrant(expectedGrantId)` 仅撤销该 slot 内与参数匹配的 grant，不需有效时钟。清除其操作结果及序号状态，不撤销其他 grant 或清除其结果。仅当它持有当前 lease 时才清除外部值并进入 `blocked`，否则当前值不变。门控不变。不匹配不移除任何 grant，保持 `rev`。
- `BlockAndDisarm()` 无条件关闭外部写、撤销该 slot 的全部 grant（含仅 `inspect`）、作废待确认凭据、清理活动 lease 与值并进入 `blocked`。此动作无需已知版本、有效时钟、存储、审计或 IPC。已阻断且无变化时保持 `rev`。对 `closed` 返回已终止。

只有可信宿主可按 grant 分别列出身份指纹、权限、剩余时限、是否持有活动 lease 和用户在宿主侧填写的可选显示名。显示名不是身份凭据，不进入 wire 或审计。[多控制方流程](10-multi-control.md)

## 4. 版本、时钟和幂等

1. **检查与提交。** 每 slot 用同一把短锁序列化批准、提交、到期、准入和本地撤销。正常操作在锁内检查运行门控，采样含睡眠单调时钟并结算到期。外部请求复核连接身份、目标和方法所需权限，再处理本 grant 的历史序号。新写同时检查外部写门控、序号与容量，受理后检查 CAS（`ifRev == rev`）及状态前置条件。授权、凭证、版本和受理结果按状态模型一次发布。校验失败时清理锁外准备的认证值。
2. **时间。** `Acquire` 截止时间取服务端采样时间 + `ttlMs` 与 grant 截止的较早者，实际有效期不足 1 秒时返回 `CONFLICT`。`Renew` 超出 grant 截止时拒绝。到期判定使用 `now >= deadline`，不依赖后台扫描及时执行；扫描负责清理闲置 slot 中的过期值。时钟不可验证时拒绝依赖时间的操作，确认时钟倒退后，该运行期不得重新启用旧授权。纯本地撤权始终可执行。TLS 证书另按证书时钟校验。
3. **操作序号。** 每个 grant 的最高已受理序号 `highWater` 独立从 `0` 起。`TargetSession` 跨连接只保留一项待决写入，由 SDK 管理 `seq`。新写入仅接受 `seq == highWater + 1`。非法字段、未授权、写门控关闭、序号缺口、容量或其他受理前拒绝不推进序号；受理后 CAS 或状态前置条件失败仍记终局。最高序号、可能的 slot 变更和结果在同一临界区提交。写序号用尽后，历史查询仍按原期限可用，此控制方的新写需要新 grant，不影响其他控制方。
4. **有限重试。** 本 grant 的结果保留 60 秒，失权时提前清除。同一 `seq` 与同一方法、目标和参数重试返回历史结果。使用内存中每 epoch 独立随机密钥，对含 `grantId`、目标、序号、方法和参数的规范编码计算 HMAC-SHA-256 并常量时间比对，忽略连接 `id`。摘要仅存于宿主内存。同序号但输入不同返回 `SEQ_REUSE`。窗口结束返回 `OUTCOME_EXPIRED`，已受理序号始终不得再次执行。当前 lease 以最新 `GetSlot` 为准。
5. **未知结果。** 已发送的请求超时后，同一 `TargetSession` 重连，先 `GetSlot` 核验原授权，再查 `GetOperation(seq)`。`seq > highWater` 为 `notSeen`，只表示查询时还未受理，原请求可能仍在处理。意图仍有效时只可按同一 `seq` 和全部原参数重试。原内容无法恢复时暂停该会话的写入，必要时由宿主撤销该 grant 以隔离迟到请求。`outcomeExpired` 说明原序号已受理而结果过期，刷新快照后由用户决定是否用下一序号提交新意图。Scout 进程中止后，宿主可单独撤销遗留 grant 或等其到期。新进程可按策略和配额重新配对并获得独立 grant。新 epoch 一律重新配对。

错误码候选：`BAD_REQUEST`（协议/字段）、`FORBIDDEN`（身份或范围）、`CONFLICT`（CAS、slot/lease 前置条件或续租边界）、`SEQ_GAP`、`SEQ_REUSE`、`OUTCOME_EXPIRED`、`BUSY`（尚未受理的容量限制）、`UNAVAILABLE`（新写被门控暂停、受管策略、时钟或终止状态）。不把历史成功应答当成当前状态。

## 5. 与真实请求的边界

- **线性化范围。** 同 epoch 内，一个 slot 的外部写入、宿主动作和本地请求准入共享同一提交顺序。两个已获准的写入基于同一 `rev` 竞争时，首个状态变更成功后，后续已受理的旧版本写入得到 `CONFLICT`。新的尝试须以新快照和明确意图为依据。外部业务流量及其他 slot 各自运行。
- **准入。** 适配器在每次发送前提供已由宿主验证且与实际传输绑定的目的地，以及固定容量的输出缓冲。先清理缓冲的旧内容，锁内验证当前状态并复制认证值，复制成功才记录 `lastAdmittedCredentialRev`。失败输出为空。业务适配器独立发送，不预放凭证到队列，也不在异步流生命周期内持锁。
- **撤销。** 撤下活动值后，新准入无法取得旧值。已准入尝试（含尚未实际发送的尝试）由宿主按策略尽力取消。撤销 grant 后，后续请求在锁内校验时拒绝该 grant，撤销前已生成的无密钥响应仍可能迟到。供应商撤销和计费由各自系统处理。HTTP/SSE 每次重试或重连都要重新准入。认证绑定连接或会话的协议延后。
- **退出与恢复。** 停止外部管理时先关受管门控，禁止新准入和写入，再撤下清单、关闭受管 slot 和 IPC 并清理对应凭证与配对状态；私有 slot 不随控制停止被清除。已在锁内通过运行门控的操作按各 slot 的先后顺序完成。超过停止等待期限时保持 `Draining` 直至资源确已回收。新受管启动用新实例与 epoch，从 `blocked`、外部写关闭开始。[运行与卸载](12-rust-sdk.md#6-运行与卸载)

## 6. 初始上限与握手验收

容量候选由 [性能验收](07-validation.md) 实测校准。

- 每实例最多 64 个 slot、128 个有效 grant，每 slot 最多 8 个有效 grant（各类权限合计）和一个活动 lease。满额时保留现有授权并拒绝新批准。到期结算或扫描回收已失效条目的池资源。
- 每个写 grant 隔离保留至多 8 条未过期结果，批准前预留该 grant 的结果容量。结果池满只让该 grant 的新写返回 `BUSY`，其序号保持不变。读取、结果查询、其他 grant 的写入和宿主撤销不占用该池。
- 每实例最多 16 条并发控制连接，其中最多 4 条正在握手或等待首个 `GetSlot` 绑定。每 grant 同时最多一条已绑定连接，每连接一个未完成请求。重连遇到旧连接尚未回收时退避。满载按上限拒绝或关闭连接。本地撤权绕开外部连接和请求队列。
- 候选每轮最多检查 256 个目录项、每份至多 2 KiB，触及上限报告结果不完整。TLS 握手、首个及后续帧的完整读取、等待控制处理各设 2 秒期限，空闲连接 30 秒关闭。若处理期限与受理竞争且结果不可知，按未知结果恢复。

最小帧测试：JSON 消息体 `{"id":"1","error":{"code":"FORBIDDEN"}}` 为 39 个 ASCII 字节，长度前缀 `00 00 00 27`（协议应答示例；非 TLS 线上的明文字节）。输入 `00 00 40 01` 的帧长必须在读取 payload 前被拒绝。完整行为验证见 [发布验收](07-validation.md)。
