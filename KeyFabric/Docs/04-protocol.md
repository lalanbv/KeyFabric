# 04 · 本机协议与生命周期

**`keyfabric/0` 草案。** 支持同机同 OS 用户的显式接入，Windows 还限定登录会话。每个 `(instanceId, epoch, profileId, slotId)` 可同时有多个独立 grant，但最多一个生效的凭证版本和一个活动 lease。每个 grant 对应一个可重连的 `TargetSession`，共享 slot 的 `rev`，独立维护写操作序号；v0 外部用轮询同步无密钥状态。

外部操作检查控制运行门控和 [SlotAccessPolicy](15-visibility-getkey-sharing-hotreload.md#公有私有及操作开关)。本地模式无需登记或 IPC。私有 slot 不自动发现，也不接受外部 `GetKey`，仍可按开关定向配对、查询或写入。公有 slot 也须逐项开启并授权。宿主本地 Key/模型/路由选择、路由投影及请求数据不进入 wire。

## 1. 登记、发现、配对

| 阶段 | 规则 |
|---|---|
| 启动控制 | 生成新的随机 `instanceId` 和 `epoch`，核验本机监听及权限。没有开启发现的公有 slot 时，可以有监听但不发布候选。控制启动失败关闭外部门控并回收该运行期，不改变本地值或选择。 |
| 登记 | 有开启 `discover` 的公有 slot、且监听就绪时，在每用户目录安全创建临时文件并原子发布到 `registry/<instance-hex>.json`。JSON 只含 `versions`（v0 为 `[0]`）、`instanceId`、`epoch` 和可选公开 `label`。取消最后一个可发现 slot 后撤下登记；发布或撤下失败报告运行状态，不降低授权要求。 |
| 发现 | Scout 校验目录、文件、命名和字段后显示「候选」。登记可能残留或伪造，既不列 slot，也不赋予查询或配对权。定向接入由用户交付宿主定位材料，不依赖候选存在。 |
| 配对 | 使用可信宿主与控制器的界面核对实例、profile、slot、对端身份、权限和时限，并检查 `pair`。每次批准生成独立 `grantId`。批准 `write` 前向用户展示允许显式替换其他控制方的活动 lease。 |
| 接入 | 从已验证的配对材料取得目标四元组及 `grantId`，用该会话身份建立 mTLS 并执行 `BindTarget`。是否能执行 `GetSlot`、`GetKey` 等操作独立按策略检查。 |

`<instance-hex>` 为 `instanceId` 解码后的 **32 个**小写十六进制字符，用于 Unix 的 `sock/<instance-hex>.sock` 和 Windows 的 `\\.\pipe\keyfabric-<instance-hex>`。登记名须与内容一致。Scout 只根据当前安全运行目录和该 ID 派生端点。公开清单字段禁止包含密钥、slot、URL、PID、路径或配对身份。

Linux 路径型 Unix socket 必须在绑定前按文件系统路径的原始字节数检查 `sun_path`，包含结尾 NUL 后不得超过该目标 ABI 的 `sun_path` 容量。运行目录过长时，宿主拒绝启动控制运行期；不得截断、改写实例名、改用 abstract socket 或降级到通用临时目录。此检查使用最终派生路径，而非对 `$XDG_RUNTIME_DIR` 字符数作估算。

### 配对引导

1. Scout 根据用户选择的候选，或可信宿主确认的 `versions, instanceId, epoch` 定向定位材料，生成短期提议与独立客户端 TLS 身份。公开提议含 `version`（`0`）、`offerId`、`instanceId`、`epoch`、`clientCaDer`、`clientLeafSha256`。具体 profile 和 slot 由用户在可信宿主界面选定，不允许远端自动枚举。
2. 宿主展示对端、目标、实际认证接收方、权限、时长和所见 `rev`，在本地执行一次 `ApproveGrant`。成功后交付 `PairingApproval`：`version, offerId, instanceId, epoch, profileId, slotId, grantId, capabilities, grantTtlMs, serverCaDer, serverLeafSha256`。`grantTtlMs` 是获批时长，剩余有效时间以宿主为准。只审批配对或普通查询不隐含批准展示 Base URL。
3. **对所有外部写入或取钥，包括已有 slot，确认实际绑定。** 带 `write` 或 `get_key` 的批准必须随附 `BindingConfirmation`，关联 `offerId`、目标四元组、`grantId`，含不可变 `bindingId` 与用户批准展示的认证受众、规范 Base URL、方言/版本、认证方案、作用域及代理/TLS 终止边界。若不能明确确认接收边界，不发相应能力；可在可信宿主自设。Scout 检查完整匹配后才启用写入、取钥，不用 `endpointId` 或产品名代替绑定。新建条目另外确认 `settingId`，见 [建档流程](17-multi-config-catalog.md#3-从新增到可用)。
4. 材料的来源和内容都须经可信界面验证：核对完整证书指纹与目标/权限/绑定，或使用能验证整份材料完整性和来源的可信交付通道。仅从同一未验证文件读取指纹并回显不构成核对。Scout 只接受当前未完成提议的材料，不提前发送 Key。提议、批准与附属确认各为严格 UTF-8 JSON，每份最多 8 KiB。公开根证书是 DER 的规范无填充 base64url，leaf 指纹是证书 DER 的 SHA-256（64 个小写十六进制字符）；无私钥或 API Key。[信任与证书](05-security.md#配对与平台约束)

`ApproveGrant` 属于可信宿主本地接口。每次配对使用新提议及独立客户端 leaf。宿主导入提议后给该行一个不超过 60 秒的本地确认窗口；接受只消耗可信本地确认，不由输入材料里的时间戳或 `offerId` 授权。对成功提交的 `offerId` 和 leaf 保留本 epoch 内的已用记录，撤销或过期后不得再兑现；记录满即停止新批准，不能逐出后重用。首个请求必须为 `BindTarget`；成功后连接固定四元组与 grant，后续逐次复核。`BindTarget` 不附带查询能力，不受新配对开关控制。[多控制方接管](10-multi-control.md)

**同一应用的多条配置。** 一个 Scout 可在本地分组并管理同一实例的多个 `TargetSession`。可信宿主可在同一界面审核多份独立提议，按行新建配置与 slot 并批准 grant；已建条目也可分别配对。新条目的授权、审批摘要和失败回执各自绑定原 `offerId` 与目标，不能互换。此流程不新增应用级 wire 会话、全目录查询或以旧 grant 创建其他目标的权限；对外仍用单目标配对材料和帧。[建档与批准流程](17-multi-config-catalog.md#3-从新增到可用)

五类材料的闭对象、关联检查与拒绝顺序见 [登记与定向配对候选](Contracts/0/pairing.md)。

## 2. 帧与数据类型

- IPC 是**有序字节流**上的 TLS 1.3，ALPN 为 `keyfabric/0`。未协商到同版本则关闭。每条连接同一时刻至多一个未完成请求，响应沿用请求 `id`。写入发送后超时或断线，调用方按结果未知处理。
- 帧是 `u32` 大端字节长度，紧接该长度的 UTF-8 JSON 对象，长度 `1..16384` 字节；无压缩、BOM 或对象以外的尾随字节。必须处理拆包/合包；在分配和处理前限长。拒绝重复和未知字段、未知方法、错误型别、非合法 UTF-8、超过六层的 JSON 容器嵌套（根对象为一层，数组计一层）。所有方法用定型字段，不接受任意 key/value 扩展映射。新增字段须另行版本化，不默默忽略。
- `id`、`seq`、`rev`、`ifRev`、`policyRev`、`credentialRev`、`lastAdmittedCredentialRev`、`expectedCredentialRev`、`settingRev`、`ifSettingRev` 均使用十进制 ASCII `u64` 字符串，无符号、无前导零（`"0"` 除外）。`seq` 从 `"1"` 开始。发送方在每条连接上从 `"1"` 开始逐一递增 `id`，用尽后重连。重连只重置 `id`，不重置 `seq`。`instanceId, epoch, slotId, grantId, leaseId, offerId, readId, settingId, bindingId, modelEntryId` 由 16 个 CSPRNG 字节编码为规范无填充 base64url（22 字符）。相同类型和作用域内不重用已发 ID；检查分配冲突，不跨代际解释旧 ID。`profileId` 是受限标签，不属于随机 ID。
- 接收端在同一连接上拒绝重放和倒退的 `id` 并关闭连接。现有 [KeyNexus 接收实现](../KeyNexus/Docs/i7-wire-plugin-and-feature-checks.md) 对首帧检查正数，对后续帧检查严格递增，因而能处理跳号。发送方不能依赖该容错，首帧仍须以 `"1"` 发送 `BindTarget`，后续每次加一。请求编号只关联本次应答，写入序号的连续性、重发和 `SEQ_GAP` 判定另按 §5 执行。
- 请求顶层为 `id`、`method`、`instanceId`、`epoch`、`profileId`、`slotId`、`grantId`、`params`。`profileId` 是必填目标键的一部分，不能由 `slotId` 省略或推断；同一 profile 内的 `slotId` 才要求唯一。响应顶层是 `id`，以及互斥的 `result` 或 `error: {code}`。协议错误在无法安全回复时直接关闭；其余错误用固定枚举，不回显报文或异常链。
- `apiKey` 解码后是非空 ASCII 可见字节（`0x21..0x7e`），最多 4096 字节，适配器可按认证语法收紧。发送端仅转义 JSON 必须转义的引号、反斜杠，序列化副本用可清理的秘密缓冲区承载。`ttlMs` 与 `grantTtlMs` 为 JSON 整数，分别允许 `1000..900000` 与 `1000..3600000`，不接受客户端指定绝对过期时间。

## 3. Slot 状态与方法

| 状态 | 准入语义 | 允许的状态转移 |
|---|---|---|
| `blocked` | 当前无可准入的值。 | 所有者可应用自设值。外部写开启且授权有效时可 `Acquire`。 |
| `baseline` | 使用宿主运行期当前自设值，不依赖对外控制运行期。 | 所有者可阻断或重新设置。外部写开启且授权有效时可 `Acquire`。 |
| `leased` | 使用当前 lease 的认证，同时校验范围、时钟及截止时间。 | 持有者可 `Rotate`、获准时 `Renew` 或 `Release`；其他 `write` grant 可显式替换 lease。宿主可自设或撤销。该 lease 释放、到期或其持有者失权后进入 `blocked`。 |
| `closed` | 终止该 slot 的准入、配对与控制。 | 重新登记创建新 slot ID。 |

`externalWritesAllowed` 表示本 slot 而非本 grant 的新外部凭证写门控，为控制门控、有效 `inspect` 与 `writeCredential` 策略和临时门控（默认关）的交集；调用方还需 `inspect` 与 `write` 能力。批准 `write` 时可暂不打开临时门控；暂停不妨碍查询仍获准的历史结果，也不暂停独立的设置写。`capabilities` 只表示获批上限。变更单个控制方的能力，先撤销该旧 grant 再用新提议批准；若旧 grant 持有 lease，该值随之撤下，不继承到新 grant。其他 grant 不撤销，仍会观察到共享 `rev` 变更。

`rev` 为 slot 生命周期的共享控制版本，初建为 `"0"`。凭证、授权、租期、状态或门控的变更每次递增一次；成功清空或急停本身也是提交栅栏，即使原 slot 已空也推进一次。重开控制不重用外部地址或 grant。`policyRev` 初始 `"0"`，在有效访问策略变化时取本次 `rev`。一次时钟采样发现的到期项在同一临界区结算，有状态变化时只递增一次。到期 grant 的批准及结果作废；若到期的是 lease 或持有它的 grant，立即撤下外部值并转 `blocked`，非持有者到期不影响当前值。结果或读批准自身到期、读取、准入观测及失败写入本身保持 `rev`，但操作可能先触发到期处理。`blocked` 不自动恢复旧值或修改持久设置。`u64::MAX` 保留给 `closed`；常规变更触及上限时原子关闭、清理凭证与授权，返回 `UNAVAILABLE`。

`credentialRev` 等于当前值由 `SetLocal`、`Acquire` 或 `Rotate` 提交时的 `rev`，无活动值时为 `null`。重复提交相同字节也生成新版本，无需比较密钥。`lastAdmittedCredentialRev` 记录最近一次成功准入取到的凭证版本，尚无成功准入时为 `null`。续租、批准和开门控只更新控制版本 `rev`。只有两项凭证版本相等且当前 `credentialRev` 非空时，快照才能说明当前值曾被宿主准入一次，不能说明它是当前选择、已发出请求或已被上游接受。

| 方法 | 严格 `params` | 提交条件和结果 |
|---|---|---|
| `BindTarget` | `{}` | 首帧；需要有效身份与该目标的有效 grant，返回 `{}`，不暴露 slot 状态。 |
| `GetSlot` | `{}` | 需要 `inspect` 开关及能力。返回 `instanceId, epoch, profileId, slotId, applicationId, displayName, applicationVersion, keynexusSdkVersion, slotLabel, providerId, endpointId, authMode, state, rev, policyRev, credentialRev, lastAdmittedCredentialRev, capabilities, externalWritesAllowed, lease`。 |
| `GetKey` | `readId, expectedCredentialRev` | 独立的单次读取，不进入写序号与结果池。只按 [GetKey 合同](#4-getkey) 返回当前 Key。 |
| `Acquire` | `seq, ifRev, mode, ttlMs, apiKey` | 需 `write`、匹配 `rev`、状态符合 `mode`。为当前 grant 分配新 `leaseId`，同一次提交移除该 slot 的旧活动值/lease，不动并列条目或旧 grant。返回 `rev, leaseId`。 |
| `Rotate` | `seq, ifRev, leaseId, apiKey` | 需 `write`、同一 grant 的有效 lease 和匹配 `rev`；替换认证值并返回新 `rev`，截止时间不变。 |
| `Renew` | `seq, ifRev, leaseId, ttlMs` | 需 `write` 和 `renew`、同一 grant 的有效 lease 和版本；从本次服务端采样计算新截止时间，且必须晚于当前截止并不晚于 grant 截止；否则拒绝。返回新 `rev`。 |
| `Release` | `seq, ifRev, leaseId` | 需 `write`、同一 grant 的有效 lease 和版本；切到 `blocked`，清理旧值，返回新 `rev`。不会撤销 grant；若要阻止重新申请，所有者须撤销 grant。 |
| `GetOperation` | `seq` | 仅查本 grant。保留的结果须通过原操作的当前策略、能力与对象权限检查（不受临时外写暂停影响）。`complete` 附 `outcome`（原业务 `result` 或 `error`）；`notSeen`、`outcomeExpired` 仅有 `status, seq`，仍须有当前有效的某类写权限，并按下文判定序号。 |

`Acquire.mode` 必填，只有 `unleased`（当前为 `blocked` 或 `baseline`）和 `replace`（当前为 `leased` 且由其他 grant 持有）两种。`replace` 属于已披露的 `write` 权限，控制端须基于用户明确确认的快照发送 `ifRev`。发生冲突后须刷新并重新确认。服务端以共享 `rev` 锁定所见状态，以单次提交将活动值、租期和 lease 归属切到新 grant。原 grant 和自己的序号、结果仍保留。持有者轮换自身值用 `Rotate`。

`Rotate`、`Renew` 和 `Release` 都必须同时匹配活动 lease 的 `leaseId` 和持有者 `grantId`。已受理的新请求遇任一不匹配返回 `CONFLICT`，即使 `ifRev` 已匹配当前版本。

`state` 使用状态表的小写枚举。`closed` 是宿主终止状态，外部查询返回 `FORBIDDEN`。`authMode` 固定为 `api-key`。`applicationId`、`profileId`、`providerId` 和 `endpointId` 为 1–64 字节 ASCII 标签，字符限定为字母、数字、`.`、`_`、`-`。`applicationVersion` 与 `keynexusSdkVersion` 同样限长并允许 `+`，不可用时为 `null`。`displayName`、`slotLabel` 和清单的可选 `label` 限 64 UTF-8 字节，禁用控制字符及双向文本格式控制。快照的可空显示字段用 `null`，清单没有 `label` 时省略该字段。显示字段须通过宿主的非秘密字段筛选，Scout 当作纯文本处理。

`capabilities` 是调用方 grant 的去重数组，成员只允许 `inspect`、`write`、`renew`、`get_key`、`preview_config`、`edit_own_settings`。`write` 和 `preview_config` 各需要 `inspect`，`renew` 需要 `write`，`edit_own_settings` 需要 `preview_config`；`get_key` 不要求 `inspect`。仅配对的 grant 数组可为空。`externalWritesAllowed` 是布尔值。`lease` 在 `leased` 时，对持有者为 `{relation: "self", leaseId, remainingMs}`，对其他 grant 为 `{relation: "other", remainingMs}`；其余为 `null`。`remainingMs` 是服务端采样并向下取整的非负整数。控制方身份、grant 清单与其他方的 lease ID 仅供可信宿主管理。未知目标、过期授权或越权统一返回 `FORBIDDEN`。

### 宿主本地动作

这些本地动作不经外部 wire；公有/私有均可在宿主自设、查看、选择、清除和准入。外部操作按当前策略判断。

- `SetLocal(ifRev, secret)` 校验组织策略及版本，提交自设值为 `baseline`，并在同一提交中暂停外部写、移除活动 lease。仍有效的 grant 和各自的历史结果保留。暂停期间，控制方可继续查询状态和自己的历史结果。
- `ClearLocal(ifRev)` 移除现行 `baseline` 并转为 `blocked`，同时关闭临时外写门控。在 `blocked` 也可提交：推进 `rev`，防止清空前准备的 `SetLocal` 或保存后应用迟到。处于 `leased` 时返回 `CONFLICT`，用撤权或紧急阻断处理外部值。不删除保存项；支持自动恢复的宿主在清空栅栏废止旧恢复许可，耐久结果另报。[可选的本地自动恢复](18-implementation-review.md#可选的本地自动恢复)
- `SetAccessPolicy(ifRev, policy)` 复核可信本地意图、组织策略和版本，提交整份策略。切至私有须关闭 `discover`、`getKey`；关闭 `inspect` 或 `writeCredential` 时同时关闭临时写门控。变化推进 `rev` 与 `policyRev`，作废待批准的配对和秘密读取，已有 grant 按当前开关检查。普通操作开关收紧不等于撤下活动值；如果组织策略不再允许向该受众使用该值，须在真实准入处同步拒绝并启动撤下流程。登记在锁外协调，不用文件生效作为授权边界。
- `PauseExternal(ifRev)` 只关临时外写门控，不中断合规的现行 lease 或配置写。`AllowExternal(ifRev)` 须控制已就绪、`inspect` 与 `writeCredential` 均开启、组织允许且没有自动恢复许可或待决转换；先提示哪些仍有效的授权会恢复。门控发生改变才推进 `rev`，不复活旧 lease。
- 宿主将单个 slot 的组织开关设为禁止时，须清退待确认的配对和秘密读取，并关闭临时外写门控。已消费批准但尚未越过发送准入栅栏的读取也须失效，且重新允许后不得恢复。仅当门控从开变关时，此动作才推进一次 `rev`。门控原本已关、重复禁止或重新允许均不推进版本。重新允许不恢复原确认或临时外写，须分别重新导入或显式执行 `AllowExternal`。单独切换组织开关不改写 slot 的访问策略，`policyRev` 不变。
- `ApproveGrant(ifRev, approval)` 复核提议、对端、绑定、目标、用户所见 `rev`、组织与 slot 策略、时限及配额。临时写门控不参与批准。每 slot 同时一份待确认，最多 60 秒。有效确认占用期间，后续导入由宿主以 `BUSY` 拒绝。可信宿主可显式取消当前确认后再导入。到期、`rev` 改变、组织禁止、紧急阻断或控制停止时清退。迟到的批准或取消不影响新确认，即使重新导入的是同一提议。
  - 精确匹配当前确认后，若组织策略不允许、`pair` 关闭、所批能力不被允许、缺少必需的绑定确认，或 `offerId`、客户端叶证书任一已用，拒绝并清退该确认。再次申请须重新导入并确认。
  - 仅因容量不足或批准材料暂时无法备齐而失败，不消费仍有效的确认，也不延长原期限。重试须重新核对全部条件。拒绝本身不发布 grant、批准材料或已用记录，不推进 `rev`。[确认与批准的决定点](27-runtime-lifecycle-contract.md#登记配对和绑定的决定点)
  - 证书、材料和回执容量在提交前准备好。批准成功时，在同次提交中消费确认，将 `offerId` 和客户端叶证书记为已用，写入 grant 和原批准材料，并递增一次 `rev`。提交后才交付。丢失批准只可在可信宿主重取原有效材料，不能再创建 grant。
- `RemoveGrant(expectedGrantId)` 仅撤销该 slot 内与参数匹配的 grant，不需有效时钟。匹配时递增一次 `rev` 并清除该 grant 的操作结果及序号状态，其他授权及其结果仍可用。仅当它持有当前 lease 时才清除外部值并进入 `blocked`，否则当前值不变。门控不变。不匹配时保持 `rev`。
- `BlockAndDisarm()` 无条件关闭全部外部开关及临时写门控，撤销该 slot 全部 grant，作废待批准事项，清理活动 lease 与值并进入 `blocked`。无需有效时钟、存储、审计或 IPC；即使已阻断也推进 `rev`，使旧版本的待应用值失效。对 `closed` 返回已终止。`CloseSlot` 由宿主执行同样的阻断并进入不可逆 `closed`；引用随后整理，不能因清理未完成而推迟阻断，也不能让旧句柄命中新 slot。已发布的引用在准入时拒绝。耐久停用和删除是另外的可信宿主流程。[停用的影响范围](20-release-readiness.md#宿主操作和影响范围)

只有可信宿主可按 grant 分别列出身份指纹、权限、剩余时限、是否持有活动 lease 和用户在宿主侧填写的可选显示名。显示名不是身份凭据，不进入 wire 或审计。[多控制方流程](10-multi-control.md)

### 设置目录与写入

设置方法仅访问宿主在目标 profile 中挂到该 slot 的对象，经 `inspect`、`preview_config`、slot 开关和对象授权检查。`ListSettings(cursor, limit)` 返回 `items, nextCursor`；`PreviewConfig(settingId)` 返回同类单对象投影；`ListSettingModels(settingId, cursor, limit)` 分页展示获准的模型定义，目录证据只投影为单项的有限枚举，不透传上游字符串。首页 `cursor=null`；`limit` 为 `1..16` 的整数上限；按稳定 ID 前进，每页最多 12 KiB（整体帧最多 16 KiB），未到尾页须推进至少一项并给下一游标，末页 `nextCursor=null`。单项不允许超过页预算。投影只含获准的标签、版本、绑定信息、对象关系及模型字段，不返回密钥、用户选择、列表总数或上游 token。游标是不透明的、至多 256 ASCII 字节，绑定 epoch、grant、目标、查询和**该调用方获准的投影**；翻页重新授权，续页不延长整条游标链截止时间。已授权的合法游标在可见版本过期时返回 `CURSOR_STALE`；无权、未知对象或错用他人的游标返回 `FORBIDDEN`。不可见对象变化不作废当前游标或改变页结果。

`CreateSetting(seq, ifRev, label)` 在当前目标的管理范围内创建本人草稿；`CopySetting(seq, ifRev, settingId, ifSettingRev, label)` 基于获准源版本复制非秘密字段为本人草稿。两者不产生可用凭证引用、slot 或 grant。使草稿独立可用须由可信宿主重新按建档流程核准，复用当前 slot 也须显式批准 `use`。`UpdateOwnSetting(seq, ifRev, settingId, ifSettingRev, change)` 只编辑本人的对象。`change` 是有 `kind` 的封闭联合：`rename(label)`、`addModel(providerModelId, label, operations)`、`renameModel(modelEntryId, label)`、`setModelEnabled(modelEntryId, enabled)`、`removeModel(modelEntryId)`。`addModel` 由宿主分配 ID；操作必须属于宿主批准的绑定能力，真实模型 ID 不可原位改绑。标签最多 64 UTF-8 字节；真实模型 ID 最多 256 UTF-8 字节，禁止控制字符，不作为 URL。不得覆盖整表、目的地、凭证引用、ACL 或本地选择。

设置写要求当前 `inspect` 与 `previewConfig` 开关和相应 grant 能力、`edit_own_settings`、`writeConfig` 及相应对象授权；复制另需源对象 `copy`。`ifRev` 复核 slot 控制态，`ifSettingRev` 检验目标或复制源。业务成功结果为 `settingId, settingRev`，添加模型另返回 `modelEntryId`。初建 `settingRev="0"`；有效设置编辑推进 `settingRev`，不改 slot `rev` 或 `credentialRev`。复制从锁外准备的有界快照建新对象；提交复核源和目标授权、原版本与资源，不在锁内复制整目录。超出单次复制预算时拒绝且不留下半份草稿，用户可建空草稿后逐项添加。严格投影字段、操作枚举及极限向量在 M0 冻结。[所有权、复制与存储](15-visibility-getkey-sharing-hotreload.md#多-keyscout-共享与独立编辑)

六个设置方法的完整闭对象、分页预算、操作枚举、写入规范字节与原结果关联见 [设置候选](Contracts/0/settings.md)。

## 4. GetKey

宿主可本地调用 `get_key_into`，只在可信用户查看动作中读取当前值，不消费外部批准。外部读取须当前为公有、`getKey` 开启、grant 有 `get_key` 并且用户在宿主确认这一次交付。宿主提交 `ApproveKeyRead(grantId, expectedPolicyRev, expectedCredentialRev)` 后，经可信确认通道向该控制方交付 `readId` 和已确认的 `expectedCredentialRev`，无需先执行 `GetSlot`。每 grant 同时最多一份，有效期不超过 30 秒及当前 grant 和活动 lease（如有）的剩余有效期。批准绑定目标、证书身份、grant、`policyRev`、`credentialRev`；更换值、改变策略、撤权、关闭或超时均使旧批准失效。

在锁外预备可清理应答缓冲与有界审计额度；在 slot 锁内取得短提交许可、复核批准、当前值、时限与审计预留，同步登记「准许返回」、消费批准并复制唯一当前值。这是读取提交点；未能预留则返回 `BUSY`，不消费批准、不返回任何值。失效或重复批准为 `FORBIDDEN`。`GetKey` 不改变 `seq`、`rev` 或准入观测，唯一成功结构为 `{"id":"…","result":{"credentialRev":"…","apiKey":"…"}}`。SDK 发起前清空输出并验证能容纳最大 Key（不足时不发帧，不披露实际长度）；本地读取遵守相同缓冲语义但无外部批准。

专用编解码不经通用 JSON 树、日志或回执历史。编码后的秘密响应仅由该在途操作持有，不进共享发送队列。交给 TLS 前须再次在原 slot 锁内取得所需运行期的短许可，核对绑定连接与 grant、有效访问策略和组织策略、`policyRev`、`credentialRev` 与原读取截止时间；续租不延长原批准。复核失败则清理、关闭该次连接，不恢复已消费批准。这是**发送准入**，不在锁内 I/O。越过该栅栏后只能尽力取消正在交付的响应，不能保证拦下已经交给传输的字节。

Scout 按该次读取操作的已认证会话、连接、请求 `id` 和预期凭证版本校验完整响应，在本地交付点再检查查看操作仍有效、未取消、会话未关闭且未超过本地 deadline；只有通过才向调用者交付。若取消或关闭先赢得本地栅栏，迟到响应只清理、不交付。在可信 UI 中关闭或切换查看视图也使旧查看操作失效。超时、截断、取消或发送失败均不输出部分值、不重发；需查看时另行批准。客户端无法确认自己尚未观测到的服务端撤权；已越过本地交付栅栏的明文由可信调用者清理。审计记录准许返回，不证明交付或显示成功。

请求的 `expectedCredentialRev` 和成功结果的 `credentialRev` 均为 `1..18446744073709551614` 的规范十进制字符串。请求与成功结果各使用封闭对象，按普通请求 `id` 和已批准的凭证版本关联。字段、拒绝顺序及复跑用例见 [受控读取候选](Contracts/0/get-key.md)。

## 5. 版本、时钟和幂等

1. **检查顺序。** 锁外做有界解析、值验证和准备；报告语法错误不回显内容。入锁后按 [运行契约](12-rust-sdk.md#6-运行与卸载) 取得短提交许可，检查完整身份、目标、grant 和到期；涉及设置时按「profile 配置锁 → slot 锁」。历史请求先检查原结果是否还有权查询。新请求检查方法开关、临时门控、对象权限、顺序、容量和服务端处理截止时间，再按 CAS 和状态前置条件决定业务结果。已达处理截止的请求不受理，不分配新序号；客户端单方面超时或断线不能替代此判定。不等待 I/O 或调用用户代码。
2. **时间。** 持相关锁和短许可，按最终决定时的同一次服务端单调时间采样判定 grant、lease、批准及处理期限，不使用读帧、入队或锁等待前的时间。`Acquire` 的截止取本次采样加 `ttlMs` 与 grant 截止的较早者，实际有效期不足 1 秒返回 `CONFLICT`。`Renew` 超出 grant 截止时拒绝。`now >= deadline` 即到期，不依赖扫描及时；时间换算、加法和差值均校验溢出。无法验证含睡眠单调时钟时，封闭该控制 epoch，不恢复其中旧授权；纯本地撤权和不依赖该时钟的本地值仍可用。证书在握手用证书时钟校验，不能延长 grant。
3. **受理与应答分层。** 每 grant 的 `highWater` 从 `0` 起；新写只接受紧邻的 `seq`。能安全应答时，未受理的写请求返回顶层 `error`，不占新序号；已受理只返回 `result:{status:"complete",seq,outcome:{result:…}}` 或 `result:{status:"complete",seq,outcome:{error:{code:…}}}`。序号、配置/slot 变更和固定大小结果元数据同一锁内提交；受理后的 CAS 或 lease 状态冲突仍消耗序号。若安全计数器耗尽终止作用域，按终止处理，不保留成功回执，不回绕。写序号用尽只禁该 grant 的新写，已保留结果仍按权限查询。
4. **有限重试。** 每个结果最多保留 60 秒，不得超过 grant 截止。在此期间，同一 `seq`、方法、目标和全部规范参数得到同一个 `complete` 结果，不检查历史 `ifRev` 或要求仍持有旧 lease；须检查当前方法能力与对象授权。复制结果须仍能查看源和新对象，编辑结果须仍可查看和编辑目标；撤权后的历史结果不能成为旁路。参考实现使用每 epoch 独立随机密钥，对含 grant、目标、序号、方法和规范化参数的无歧义编码计算 HMAC-SHA-256，忽略连接 `id`，常量时间比对。MAC 不出内存、不写遥测，不能作 Key ID。不同输入返回 `SEQ_REUSE`；已到期的序号重提交返回 `OUTCOME_EXPIRED`，不再执行。
5. **未知结果。** 每 grant 在 Scout 只有一个逻辑 `TargetSession` 发号，同一时刻只保留一项待决写。可能已发出时，超时、断线、关闭会话和取消批次都不意味着原服务端工作已终止。若继续核对，重连同一目标并 `BindTarget`，查 `GetOperation(seq)`，不得跳到新序号、用新输入填同一序号或自动补偿。`notSeen` 是查询时尚未受理；原请求可在查询与重试之间提交。只在原意图仍有效、完整输入仍在时按原 `seq` 和规范参数有限重试；其顶层拒绝不能排除首次提交。输入丢失、意图取消或失去查询权时清理重试输入并保持写阻断。需要恢复写入却仍不能确认原结果时，由可信宿主核实旧 grant 已撤销或旧 epoch 已封闭后重新配对，刷新状态再确认新意图。撤销不是回滚。只按 `complete`、`outcomeExpired` 或宿主可核实的权威结果处理待决；`outcomeExpired` 后须重新读获准状态与确认意图。新进程或新 epoch 不重放旧意图。

时间采样必须按平台核对休眠、恢复、粒度及读数滞后；`std::time::Instant` 不提供统一的休眠计时保证。时钟不确定时不得让权利生效得更久。M0 的精确/保守时间判法、失信边界和平台验收见 [运行时计时](27-runtime-lifecycle-contract.md#2-到期时间与平台合同)。

`GetOperation` 在本 grant 的提交域内按下列规则读取结果；不要求临时凭证写门控开启或仍持有历史 lease，也不因为连接、查询或容量压力推进 `highWater`：

| 当前状态 | 查询的含义 |
|---|---|
| `seq <= highWater`，结果仍在保留期 | 按原操作的有效权限返回 `complete`，否则 `FORBIDDEN`；不以过期状态代替权限检查。 |
| `seq <= highWater`，结果确已过期 | 当前仍有适用的写权限才返回 `outcomeExpired`。只证明曾受理，不证明业务成功或现行状态；原序号不得重新执行。 |
| `seq` 等于可表示的 `highWater + 1` | 当前仍有适用的写权限才返回 `notSeen`。它不是取消栅栏。 |
| `seq` 越过下一个序号 | 获准查询者收到 `SEQ_GAP`，不把未来序号记成历史；序号耗尽时没有可表示的下一位。 |

候选规范编码从**已严格校验的类型化输入**生成：域分离标记、完整目标、grant、`seq`、方法及每个有意义的参数（含 Key），按方法 schema 的固定字段顺序编码；数值用固定宽度大端，变长字段用字节长度前缀，联合用显式 tag，区分缺失、`null` 和空值。数组按字段合同决定保序或集合语义。JSON 字段顺序、合法转义和连接 `id` 不参与比对，不擅自消除 Unicode、大小写或其他语义差异。锁外在已登记的受控缓冲计算 MAC；不保存规范明文供事后重放。具体字节布局、每个方法的字段表及独立语言 golden vectors 在 M0 冻结，草案不构成 `WIRE_COMPATIBLE`。[验收计划](07-validation.md)

错误码候选：`BAD_REQUEST`（字段/协议）、`FORBIDDEN`（身份、策略或对象范围，未知与未授权对象不区分）、`CONFLICT`（受理后的 CAS 或状态不符）、`SEQ_GAP`、`SEQ_REUSE`、`OUTCOME_EXPIRED`、`CURSOR_STALE`、`BUSY`（受理前的暂时容量限制或服务端处理期满）、`LIMIT_EXCEEDED`（输入超预算或受理前发现的硬配额）、`UNAVAILABLE`（暂停、时钟、终止或构建未启用能力）。通信超时后的 `UnknownResult` 属于客户端状态，不是服务端声明的结果。不把历史成功应答当成当前状态。

## 6. 与真实请求的边界

- **线性化范围。** 同 epoch 内，一个 slot 的外部写入、宿主动作和本地请求准入共享同一提交顺序。两个已获准的写入基于同一 `rev` 竞争时，首个状态变更成功后，后续已受理的旧版本写入得到 `CONFLICT`。新的尝试须以新快照和明确意图为依据。外部业务流量及其他 slot 各自运行。
- **准入。** 适配器在每次发送前提供与实际传输绑定的已验证目的地，以及有固定上限的输出缓冲。先清理旧内容；在提交区核对有效策略、当前状态和门控，将认证值复制到该次尝试的缓冲，成功才记录 `lastAdmittedCredentialRev`。失败输出为空。送出和回收由可信业务适配器负责，不把凭证预放到请求队列，不在异步流生命周期内持锁。[绑定与传输](../KeyNexus/Docs/16-provider-catalog.md#认证绑定)
- **路由兼容不改变 v0 schema。** 直连、路由、聚合及组成员最终仍指向具体的发送绑定。`TargetSession` 只管理获准的单 slot；不新增组方法、路由能力、`routeRev` 字段或组成员投影。`preview_config` 和 `edit_own_settings` 不扩大为预览或编辑路由图；允许设置内的模型编辑不扩大路径授权。未知方法/字段/能力按既有严格合同拒绝，不借扩展 map 绕过。未来若支持外部读取或提议路由组，另评审并显式协商新版 wire。[原生路由兼容](../KeyNexus/Docs/11-routing.md)
- **撤销。** 撤下活动值后，新准入无法取得旧值。已准入尝试（含尚未交给传输的尝试）由宿主尽力取消；到期判断约束准入时点，不保证物理发送发生在截止前。已经生成的无密钥响应与已交付的明文副本无法保证回收。撤销 grant 后服务端拒绝其新操作。供应商侧撤销和计费独立；HTTP/SSE 重试或重连均要重新准入。[实际交接](27-runtime-lifecycle-contract.md#3-准入不是送达)
- **退出与恢复。** 停止请求先禁止新登记和新短提交许可，可同时停监听、撤清单并发取消。旧短许可退出后，依赖该控制期的新提交和租约准入才算最终封闭；随后逐 slot 清理 grant、读取批准、操作结果和外部活动值，不承诺跨 slot 单次清理。旧在途操作只能按各栅栏结算，迟到回包不能进入新会话。仍有效的 `baseline` 保留；不恢复被替换的值。排空期间保持 `Draining`，不可启动新的控制 epoch。重开控制只换 wire 的 `instanceId` 和 `epoch`，不重建宿主和本地 slot 或重置其 `rev`；进程重开才创建新宿主运行代际及运行 slot。旧 wire 目标、配对和待写意图失效，外部写默认暂停。[运行与卸载](12-rust-sdk.md#6-运行与卸载)

## 7. 初始上限与握手验收

容量候选由 [性能验收](07-validation.md) 实测校准。

- 每实例最多 64 个 slot、128 个有效 grant，每 slot 最多 8 个有效 grant（各类权限合计）和一个活动 lease。满额时保留现有授权并拒绝新批准。到期结算或扫描回收已失效条目的池资源。
- 每个含 `write` 或 `edit_own_settings` 的 grant 隔离保留至多 8 条未过期结果，凭证写和设置写在同一 grant 内共用一条序号与结果池。结果池在批准前预留，满只让本 grant 新写返回 `BUSY`，其序号保持不变；读取、结果查询、其他 grant 写和本地撤权不占用该池。
- 每实例最多 16 条并发控制连接，候选分配为最多 4 条握手或待 `BindTarget`、12 条已绑定。`BindTarget` 成功前从预绑定池切换到已绑定池；已绑定池无空间则不绑定、不改 grant，能安全回复时返回 `BUSY` 后关闭。每 grant 同时最多一条已绑定连接，每连接一个未完成请求；以已认证的有效 grant 为单位轮转已就绪请求，握手与慢读写不得独占处理队列，不因重连扩大容量。握手满载可直接关闭；已验证请求在提交前遇暂时容量限制或处理期满返回 `BUSY`（能安全回复时），不占序号。重连退避，不驱逐其他有效授权；控制器可轮流连接空闲目标，断开不撤销 grant 或 lease。宿主准入和本地撤权不走此队列，不承诺未绑定目标在持续洪泛下必能接入。
- 候选每轮最多检查 256 个目录项、每份至多 2 KiB，触及上限报告结果不完整。TLS 握手、等待绑定/完整读帧、控制处理和完整写帧分别设 2 秒期限，不被分片进度无限延长；控制处理从完整收帧起计，含解析、排队与锁等待。候选连接上限为绑定后最长 60 秒及空闲 30 秒；到限关闭，不延长 grant 或 lease。仅凭客户端看到的超时仍按未知结果处理。OS/CPU 调度并不保证任意负载下的时限达成。[过载验收](07-validation.md#新增失效与过载向量)
- 宿主同时至多审核 8 行建档，提议和 leaf 的已用记录候选上限为每 epoch 各 2048。达到已用记录硬上限，保留有效 grant，关闭新批准，提示用户在受控停机后开新 epoch；不清表继续使用旧信任。单 grant 最多 2 个有效分页查询游标链，游标最长 30 秒且不超过 grant 截止；满时拒绝新链，复制/持久化预算见 [设置容量](17-multi-config-catalog.md#5-保存原有配置与容量)。

### 帧级对照向量

以下为 TLS 内部消息体示意，不是 TLS 线上的明文字节。输错目标或身份时不得返回 slot 是否存在；输入 `00 00 40 01`（16385 字节）在读取消息体前拒绝。

```json
{"id":"1","error":{"code":"FORBIDDEN"}}
```

该消息体为 39 个 ASCII 字节，长度前缀 `00 00 00 27`。下例为 `seq=3` 已受理但业务 CAS 冲突；重连查询同一 grant 时，响应只替换连接 `id`，不重复执行：

```json
{"id":"7","result":{"status":"complete","seq":"3","outcome":{"error":{"code":"CONFLICT"}}}}
```

完整行为验证见 [发布验收](07-validation.md)。

当前十四个方法的闭对象、应答关联与错误层级见 [应答候选](Contracts/0/credential-responses.md)、[槽位快照候选](Contracts/0/slot-snapshot.md)、[受控读取候选](Contracts/0/get-key.md) 和 [设置候选](Contracts/0/settings.md)。
