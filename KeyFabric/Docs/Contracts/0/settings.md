# I0 · 设置目录、写入与恢复候选

A 线 KF-02 的第二个检查点基于 `74135c2`。`credential-requests-4` 与 `credential-responses-4` 在 `keyfabric/0` 下加入六个设置方法。设置写与凭证写共享 grant 内的写序号和结果池。 [两人开发计划](../../29-two-person-development-plan.md#i0--启动与冻结) · [请求 schema](../../../Contracts/keyfabric/0/request-schema.json) · [应答 schema](../../../Contracts/keyfabric/0/response-schema.json)

## 请求与授权

下表列出每个 `params` 对象的全部必填字段。所有调用绑定同一目标和 grant，核对组织策略、当前 `inspect` 与 `previewConfig` 开关及对应的 `inspect`、`preview_config` 能力。写入还要求 `writeConfig` 开关及 `edit_own_settings` 能力。

| 方法 | `params` | 对象条件 |
|---|---|---|
| `ListSettings` | `cursor, limit` | 仅遍历当前目标管理范围内申请方可见的设置。 |
| `PreviewConfig` | `settingId` | 指定设置在目标范围内并且允许当前调用方查看。 |
| `ListSettingModels` | `settingId, cursor, limit` | 与预览相同的对象条件，仅遍历该设置的获准模型。 |
| `CreateSetting` | `seq, ifRev, label` | 调用方须获准在当前目标管理范围创建自己的草稿。 |
| `CopySetting` | `seq, ifRev, settingId, ifSettingRev, label` | 创建自己的草稿，另须有同一范围内对源设置的 `view` 与 `copy` 权限。 |
| `UpdateOwnSetting` | `seq, ifRev, settingId, ifSettingRev, change` | 设置属于由宿主确认的调用方所有者。指定模型时，该模型也须属于此次设置。 |

`settingId`、`bindingId`、`modelEntryId` 采用规范 `id16`。`seq` 与 `ifRev` 沿用既有写入合同。`settingRev`、`ifSettingRev` 是 `0..18446744073709551614` 的规范十进制字符串。标签限定为 1 至 64 个 UTF-8 字节，`providerModelId` 限定为 1 至 256 个 UTF-8 字节。两者排除 Unicode `Cc` 和双向格式控制字符 U+061C、U+200E–U+200F、U+202A–U+202E、U+2066–U+2069。真实模型 ID 作为绑定内的模型标识传递。`limit` 是 `1..16` 的 JSON 无符号整数。游标为显式 `null` 或 1 至 256 个可见 ASCII 字节（`0x21..0x7e`）。

## 可见投影与分页

- 预览的 `result` 与列表中单个设置都只含 `settingId, settingRev, ownerRelation, bindingId, credentialRelation, label, providerId, endpointId`。`ownerRelation` 为 `self` 或 `shared`，后者仅表示该调用方获准查看他人对象。`bindingId`、`providerId`、`endpointId` 要么同时为 `null`，要么同时是已获准展示的绑定 ID 与受限标签。`credentialRelation` 为 `none` 或 `target`。`target` 表示该行引用当前目标 slot 且有已投影的绑定。草稿的值为 `none`。
- `ListSettings` 的 `result` 为 `{items,nextCursor}`，`ListSettingModels` 的 `result` 为 `{settingId,items,nextCursor}`。模型项只含 `modelEntryId, providerModelId, label, operations, enabled, catalogEvidence`。`enabled` 为布尔值。`catalogEvidence` 取 `unverified`、`publicCatalog` 或 `authenticatedCatalog`。后两者分别表示宿主可复核的公开目录条目和经认证目录条目，粒度仅限当前组合。目录证据也不赋予任何派发权限。
- `operations` 是非空去重集合。wire 数组顺序任意，规范字节按下表 tag 排序。`openai.responses` 和 `openai.chat_completions` 分别受绑定约束。宿主仍须校验新增模型所声明的全部操作都在获准绑定能力内。
- 一页按解码后的 16 字节稳定 ID 严格升序，条数不得超过本次 `limit`。`result` 对象的原 UTF-8 JSON 编码最多 12,288 字节，另受整个正文 16,384 字节上限约束。非尾页至少含一项，`nextCursor` 为新的不透明游标。若其解码值与本次请求的非空 `cursor` 相同，接收方须拒绝整条应答。尾页 `nextCursor=null`，允许空尾页。模型逐项通过分页获取。
- 游标绑定 epoch、目标、grant、方法、设置 ID（适用时）、获准投影代际与推进位置。当前请求关联成功后，客户端以原查询使用游标。每 grant 至多两条有效链，整条链的截止取首次签发后 30 秒与 grant 截止的较早时点。续页不延长。缺乏当前范围或当前对象权限时统一 `FORBIDDEN`，再检查已授权、可识别且绑定正确的游标，其期限或可见代际失效时返回 `CURSOR_STALE`。已清理且无法辨认的游标按未知游标处理。不可见对象的变更不推进该调用方的投影代际。宿主在发送前再次核对投影及权限，丢弃失效的准备结果。

| 操作值 | tag |
|---|---|
| `openai.responses` | 1 |
| `openai.chat_completions` | 2 |
| `anthropic.messages` | 3 |
| `gemini.generate_content` | 4 |
| `gemini.embed_content` | 5 |

## 设置写的规范字节

沿用同一写入域、目标和序号前缀。方法 tag 后按下表追加字段，数字为大端 `u64`，ID 为解码后的 16 字节，文本为 `u16` 大端 UTF-8 字节数加原字节。`ifRev` 比较 slot 控制版本，`ifSettingRev` 比较原设置版本。Unicode 转义与对象字段顺序不影响规范字节。标签和模型 ID 保留解码后的原字符序列，不做 Unicode 规范化。预组字符 `é` 和分解序列 `e` 加 U+0301 因此产生不同的规范字节。 [公共写入前缀和 MAC](README.md#写操作的规范字节)

| 写方法 | tag | 追加字段顺序 |
|---|---|---|
| `CreateSetting` | 5 | `ifRev, label` |
| `CopySetting` | 6 | `ifRev, settingId, ifSettingRev, label` |
| `UpdateOwnSetting` | 7 | `ifRev, settingId, ifSettingRev, change` |

`change` 恰含 `kind` 和下表适用字段。先写一字节 `kind` tag，接着按表中顺序编码。布尔值 `false`、`true` 分别写一字节 `0`、`1`。`operations` 写一字节成员数，再写各成员的升序 tag，每个 tag 一字节。

| `kind` | tag | 字段顺序 |
|---|---|---|
| `rename` | 1 | `label` |
| `addModel` | 2 | `providerModelId, label, operations` |
| `renameModel` | 3 | `modelEntryId, label` |
| `setModelEnabled` | 4 | `modelEntryId, enabled` |
| `removeModel` | 5 | `modelEntryId` |

创建和复制生成独立草稿，回执 `{settingId,settingRev}` 的初始版本为 `"0"`。复制分配新的设置 ID，只复制获准的安全字段和模型定义。草稿的使用须经可信宿主另行批准。编辑成功回执使用原 `settingId` 与正的 `settingRev`，`addModel` 另含宿主分配的 `modelEntryId`。设置信息和写入回执只使用 schema 的字段。 [设置所有权](../../15-visibility-getkey-sharing-hotreload.md#多-keyscout-共享与独立编辑)

## 拒绝顺序与原结果

| 顺序 | 条件 | 可安全回应时的处理 |
|---|---|---|
| 1 | 帧超限，或帧、类型、成员、字段值无效。 | 按通用规则返回 `LIMIT_EXCEEDED` 或 `BAD_REQUEST`。 |
| 2 | 运行、最后取时或短许可不可用。当前身份、目标或 grant 不可用。 | 运行和时钟故障为 `UNAVAILABLE`。身份、目标、当前 grant 或范围拒绝为 `FORBIDDEN`。 |
| 3 | 读取的当前对象不可见，或读取错用游标。 | 统一 `FORBIDDEN`。有权的合法续页发现投影或截止失效时返回 `CURSOR_STALE`。 |
| 4 | 已保留原写。 | 按原方法和原对象的当前权限复核。获准查询时返回原结果。获准重发时，仅原规范输入可取原结果，变参或跨方法复用 `seq` 返回 `SEQ_REUSE`。 |
| 5 | 尚未受理的新写。 | 检查当前写权限、`seq`、结果容量、处理期限及草稿/复制预算。跳序为 `SEQ_GAP`，临时资源不足为 `BUSY`，硬配额为 `LIMIT_EXCEEDED`。未受理不消耗序号。 |
| 6 | 已具备受理条件，提交时发现版本冲突。 | 原子记入 `complete.outcome.error.code=CONFLICT` 并消耗该序号。成功时在同一提交中保留业务回执。 |

已过期的历史结果按既有 `outcomeExpired` / `OUTCOME_EXPIRED` 合同处理。历史设置结果须逐次检查原方法权限，编辑须仍有原对象的查看和编辑权，复制须仍有源的查看和复制权及新草稿的查看权。`GetOperation` 按当前关联的 `id`、原 `seq`、原写方法及原设置参数解释回执。设置写丢失结果时整个 grant 暂停后续写入，恢复预算沿用现有窗口。 [未知写入恢复候选](write-recovery.md#设置写与凭证写共用恢复记录)

## 交接证据

固定请求向量覆盖写入 tag、UTF-8 字节边界、联合字段、转义、集合重排和跨方法规范字节差异。固定应答向量覆盖封闭投影、分页预算、游标错误、错误设置关联及原写回执。确定性验收覆盖分页代际和混合写入恢复。B 线按同一候选独立核对字节与拒绝结果，真实授权、连接与排空由后续联调验收。 [复跑说明](../../i0-contract-checks.md) · [I0 冻结产物](../../24-implementation-contract-audit.md#m0-冻结产物)
