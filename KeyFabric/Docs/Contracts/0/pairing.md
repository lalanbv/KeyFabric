# I0 · 登记、定向配对与连接绑定候选

A 线 KF-02 的第三个检查点基于 `d2001f1`。`pairing-materials-1` 定义握手前的五种 JSON 材料及关联规则。TLS 内的请求和应答沿用 `keyfabric/0` 的信封。 [请求候选](README.md) · [两人开发计划](../../29-two-person-development-plan.md#i0--启动与冻结) · [材料 schema](../../../Contracts/keyfabric/0/pairing-schema.json) · [固定向量](../../../Contracts/keyfabric/0/pairing-vectors.json)

## 材料编码

每份材料都是一个闭合 UTF-8 JSON 对象，无 BOM，首尾字节为 `{` 和 `}`，最多六层容器。字段顺序任意，按解码后的成员名拒绝重名。除表中可选项外，所有字段必填。文件先读有界字节，再检查结构和值。登记每份最多 2048 字节，其余材料各自最多 8192 字节。时间和协议版本使用 JSON 的无符号整数记法。 [本机协议](../../04-protocol.md#1-登记发现配对)

| 材料 | 必填字段 | 可选字段 |
|---|---|---|
| `Registry` | `versions, instanceId, epoch` | `label` |
| `DirectedTarget` | `versions, instanceId, epoch` | 无 |
| `PairingOffer` | `version, offerId, instanceId, epoch, clientCaDer, clientLeafSha256` | 无 |
| `PairingApproval` | `version, offerId, instanceId, epoch, profileId, slotId, grantId, capabilities, grantTtlMs, serverCaDer, serverLeafSha256` | 无 |
| `BindingConfirmation` | `version, offerId, instanceId, epoch, profileId, slotId, grantId, bindingId, audience, baseUrl, dialect, apiVersion, authScheme, scope, tlsBoundary` | `settingId`，用于此次批准原子创建的设置 |

- `versions` 恰为 `[0]`，`version` 恰为整数 `0`。ID 使用规范无填充 base64url 编码的 16 字节值。`profileId`、`dialect` 为 1 至 64 字节，仅含 ASCII 字母、数字、点、下划线和连字符。
- 登记文件名为 `<instance-hex>.json`。`instance-hex` 是从 `instanceId` 解码所得 16 字节的 32 个小写十六进制字符。`label` 省略或为 0 至 64 UTF-8 字节的公开文本。文本按纯文本展示，拒绝 Unicode `Cc` 和双向格式控制 U+061C、U+200E–U+200F、U+202A–U+202E、U+2066–U+2069。
- `clientCaDer`、`serverCaDer` 是专用公开根证书的规范无填充 base64url，解码后 1 至 4096 字节。对照工具检查字节表示。可信导入和握手另须验证其为合规的 X.509 CA DER。两个 `LeafSha256` 字段是对应 leaf DER 的 SHA-256，恰为 64 个小写十六进制字符。
- `capabilities` 是去重集合，可为空。`write` 依赖 `inspect`，`renew` 依赖 `write`，`preview_config` 依赖 `inspect`，`edit_own_settings` 依赖 `preview_config`，`get_key` 独立。`grantTtlMs` 范围为 `1000..3600000`，从宿主批准提交时计算，实际有效性以宿主最后取时为准。
- `audience` 和非空 `scope` 使用与 `label` 相同的字符约束，长度为 1 至 128 UTF-8 字节。`scope` 无适用范围时填 `null`。`apiVersion` 为 `null` 或 1 至 64 ASCII 字节，允许字母、数字、点、下划线、加号和连字符。`authScheme` 为 `bearer`、`x-api-key`、`x-goog-api-key` 之一。`tlsBoundary` 为 `direct`、`proxy-tunnel`、`approved-termination` 之一。
- `baseUrl` 是经可信宿主批准可展示的 HTTPS 规范地址，材料校验检查 9 至 1024 可见 ASCII 字节、`https://` 和非空 authority，并拒绝 query、fragment、反斜杠和 `@`。可信宿主仍按真正的规范地址、作用域和代理边界核对，实际发送方按同一绑定校验连接。 [认证绑定](../../../KeyNexus/Docs/16-provider-catalog.md#认证绑定)

## 关联与操作顺序

1. **发现或定向。** 宿主核验监听和本地身份条件后才开放控制。有可发现的公有槽位时发布实例登记。Scout 只将登记视为候选，定向材料走可信宿主确认渠道。端点由当前已验证的运行目录及实例 ID 派生。
2. **提议。** Scout 保存当前未完成提议的实例、epoch、`offerId` 和独立客户端身份。宿主只给匹配现行实例和 epoch 的提议建立确认，可信界面明确关联对端与选定目标。同一 slot 有有效待确认时，可信宿主保留现有确认并以本地 `BUSY` 拒绝新导入。用户可显式取消当前确认再导入。确认窗口最长 60 秒，到达截止时即失效。
3. **批准。** 宿主复核本地确认、完整目标、对端身份、当时可见的 `rev`、`pair` 与拟授权能力、期限和额度。批准成功在同次提交中发布 grant、原材料和已用记录，并推进一次 slot `rev`。`RemoveGrant` 实际移除匹配授权时也推进一次 `rev`。提议文件、登记和网络请求均不能代替本地确认。用户只可在可信界面重取原批准材料，且需仍能验证该 grant、目标、身份和适用权限。
4. **导入与绑定。** Scout 核对当前提议、可信目标及批准中的共享字段。`BindingConfirmation` 若出现，逐项匹配批准的 `version, offerId, instanceId, epoch, profileId, slotId, grantId`。批准含 `write` 或 `get_key` 时必须有匹配且经可信渠道确认的绑定说明。其他批准的绑定说明也须有明确的可信披露许可。认证成功后的首个完整请求须为 `BindTarget`，关联该连接的认证对端、当前 epoch、完整目标和有效 grant。
5. **逐次复核。** 已绑定连接处理请求时仍检查同一连接和 grant、精确目标、当前权限与时间。关闭 `pair` 只停止新配对。已有 grant 的方法权限独立判断，连接中断归还连接额度，grant 和 lease 按自己的时限结算。 [运行与回收](../../27-runtime-lifecycle-contract.md#登记配对和绑定的决定点)

## 拒绝与分帧

| 决定 | 结果 |
|---|---|
| 材料超过对应上限 | 已观测输入超限，离线分类为 `LIMIT_EXCEEDED`。 |
| 材料结构、编码、值或登记文件名不合规 | `BAD_REQUEST`。展示固定原因时不回显材料。 |
| 材料结构通过，授权材料与可信选择、当前提议或相应批准错配，或欠缺所需绑定说明 | `FORBIDDEN`。清理该次导入准备。 |
| 同槽授权满额，确认仍有效 | 仅因容量不足而拒绝时保留原确认和原截止。若随后由同槽授权到期腾出名额，按[槽位版本规则](../../04-protocol.md#3-slot-状态与方法)在同次采样中结算并推进一次 `rev`，旧确认失效。须按新版本重新导入、确认并批准。 |
| 批准时确认已到期、代际或所见 `rev` 失效 | 宿主返回本地 `FORBIDDEN`，清退该失效确认并释放预约资源。 |
| 握手开始前预绑定池已满 | 可直接关闭新连接。 |
| 未通过平台身份、mTLS、ALPN，或无法安全关联请求 | 关闭连接。 |
| 认证后首个完整请求的方法为 `BindTarget` 以外的方法 | 直接关闭连接并归还预绑定额度。 |
| 已认证且可安全回应的请求含错目标、错身份、旧代际或失效 grant | `FORBIDDEN`。绑定失败后关闭该连接。 |
| 已认证且可安全回应的绑定遇临时连接容量不足 | `BUSY` 后关闭该连接。 |

TLS 内先收满 4 字节大端前缀，在读取正文前判定长度，再收对应正文。拆包可以跨多次读取，合包时保持下一帧字节边界。先完成当前应答再处理下一请求，服务端禁止流水化受理。部分前缀、部分正文、读取期限到达或不能安全关联时关闭。超限前缀在读取正文之前拒绝。离线分帧以合成字节流检查读取边界，平台身份、TLS 协商与真实连接由 KF-06 和 KF-12 验收。 [复跑说明](../../i0-contract-checks.md#登记与配对材料)
