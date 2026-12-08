# 17 · 单应用多配置与每条多模型

**状态：v0 设计草案，未实现。** 一个 KeyScout 可以为同一个已集成 KeyNexus 的应用，在同一个 profile 下创建、配置和管理多条独立连接配置；每条配置有自己的端点、协议、凭证来源，以及零到任意多条同配置的模型。用户按场景自选配置与模型，也可通过可选宿主模块选择路由、聚合别名或组；优先级和实际调度依旧归外部数据面。[原生路由兼容](../KeyNexus/Docs/11-routing.md)

## 1. 调研与选型

资料核对：2026-12-03。以下只有公开配置行为与设计推导，不代表第三方已接入、认可或通过联调，也不增加现有调研样本计数。

| 一手来源 | 公开行为 | 借鉴与约束 |
|---|---|---|
| [Cherry Studio · 自定义服务商](https://docs.cherryai.com.cn/docs/en-us/pre-basic/providers/zi-ding-yi-fu-wu-shang) | 有多条服务商配置，可用预设区分账号或项目；每条可获取模型列表、手填和删除模型。 | 服务商类型不等于配置身份；以「配置 → 模型」分组。允许先建条目再配置模型，不照搬同 UI 分组混用不同认证端点。 |
| [OpenCode · Providers](https://opencode.ai/docs/providers/#custom) | 自定义 provider ID 对应运行时、端点和 `models` 映射；`provider/model` 可区分选择，模型别名和真实模型 ID 可不同。 | 配置与模型各有稳定 ID；不使用模型名做全局键，不允许普通模型编辑覆盖认证头或发往新目标。 |
| [Pi · 兼容端点](https://github.com/earendil-works/pi/blob/main/packages/coding-agent/docs/models.md#configure-a-compatible-endpoint) | provider 条目含 `baseUrl`、协议和 `models[]`；打开选择器时重读配置，按 provider 作用域覆盖模型。 | 复用现有 provider 与模型表的形状；不继承命令取钥、假 Key 或改 Base URL 时隐式沿用 Key。 |
| [LibreChat · 自定义端点](https://www.librechat.ai/docs/configuration/librechat_yaml/object_structure/custom_endpoint) | `endpoints.custom` 是数组；各条目分别设置端点、Key、`models.default` 与发现选项，部分协议仍要求手工模型。 | 手工名单与上游目录分开；不因目录拉取失败，把手填项误报为已获权或把请求切换到另一配置。 |
| [VS Code · Custom Endpoint](https://code.visualstudio.com/docs/agent-customization/model-providers#_custom-endpoint-configuration-reference) | 用组名展示一组模型，支持动态发现或模型数组，并有模型级 URL 与 API 类型覆盖。 | 同认证边界下合并模型；原有模型若改用另一端点或方言，适配时拆成独立绑定，可保留原 UI 分组。 |
| [T3 Code · 多账户实例](https://github.com/pingdotgg/t3code/blob/main/docs/user/providers-codex.md#use-multiple-accounts) · [magpie · Providers](https://github.com/yetone/magpie/blob/main/docs/reference.md#providers-and-the-gateway) | 前者展示同一 Harness 的多个账户实例；后者区分 provider/model、可暴露模型与网关。 | 同品牌、同端点仍可有多个账号配置；外部网关只是独立绑定候选，不成为原生接管前提。 |

| 方案 | 取舍 |
|---|---|
| 给每个模型单独建 Key 或 slot | 同一连接重复存值和轮换，零模型无法建配置。同绑定多模型不采用。 |
| 应用级万能 grant 或远端整表覆盖 | 导入简单，但一条授权会影响未选择的条目，过时快照容易覆盖本地和他人修改。不采用。 |
| **宿主拥有目录，Scout 按应用分组、按目标授权** | 同一 Scout 可批量提议、逐条管理；宿主一次可审核多条。新目标、目的地和共享均单独验证，保留单 slot 原子提交。推荐。 |

## 2. 对象与身份

```text
宿主 app → 0..N 由宿主管理的 profile → 0..N 配置 SettingObject
每条配置 → 1 个已批准的 ProviderBinding + 1 个凭证来源
每条配置 → 0..N ModelRef（模型条目）
独立受管配置 → 默认 1 个专用凭证 slot → 0..N grant / 至多 1 个活动 lease
一个 KeyScout → 按宿主实例分组 → 多个独立 TargetSession
```

- **配置 `SettingObject`。** `settingId` 是可稳定保存的逻辑 ID，与 profile、宿主确认的 `ownerId`、`settingRev` 及批准后的 `bindingId` 一起记录。同名、同提供方、同 Base URL 仍是不同条目。对外管理范围和请求凭证来源是两个字段：草稿可挂在获准目标下供编辑，但没有可用凭证来源，不能准入。运行授权使用 `(instanceId, epoch, profileId, slotId)`，不能用 `settingId` 代替，也不能按名称在新实例重连。
- **认证绑定与来源。** 已发布配置引用 `Existing`、`NexusSlot` 或显式本地 `NoAuth`，不直接含密钥。同提供方的工作 Key 与个人 Key 默认是两个 slot；用户明确批准后，才可在同 profile、同一 `bindingId` 下让多条配置引用同一 slot。各条配置的模型与所有权仍独立，可分别选择；轮换共用 slot 会影响所有依赖它的配置。`api-key` 未填值是阻断态，不等于 `NoAuth`。真正无认证的配置只走已批准目的地的宿主请求适配器；外部管理无认证元数据另行协商，不在 v0 slot 协议里填假 Key。[认证绑定](../KeyNexus/Docs/16-provider-catalog.md#认证绑定)
- **模型 `ModelRef`。** 在配置内用稳定的 `modelEntryId` 标识，记录真实上游 `providerModelId`／deployment、允许的操作、显示名和启停状态。真实 ID 随该条目的已批准绑定发送，不能当作 URL、认证头或另一个配置的索引。改显示名不改目标；修改真实 ID 相当于新建模型并停用旧条目，不把既有选择暗换成另一模型。诸如推理强度的选项只用适配器认可的有类型字段。
- **组与聚合别名不是模型的附加认证字段。** 精确的叶子引用到某条配置和某个 `ModelRef`；网关条目里保存的是该网关认可的公开模型/组 ID。多个别名可引用同一叶子，不复制 Key；组可引用多条配置，但不拥有它们的 `use` 或 grant。对同表面发生别名重映射，沿用宿主确认、受影响路线门控和投影换代，不按字符串更新现有选择。[路由对象](../KeyNexus/Docs/11-routing.md#2-rust-宿主模型与适配器)
- **三类模型数据。** `ModelRef` 决定宿主配置了哪些模型；上游目录是当前条目、绑定、Key 版本的发现结果；可用性证据另按操作、模型和时间记录。支持手填、分页搜索和从目录选取加入；目录刷新不覆盖手工配置、不取消已选模型、也不证明每项推理可用。模型列表和连接测试各用条目对应的 Key，Scout 只看授权后的结果投影。[模型目录与测试](../KeyNexus/Docs/16-provider-catalog.md)
- **所有权和权限。** `ownerId` 是宿主在 profile 内确认的控制方记录（或本地所有者），不是 `grantId`、产品名或远端自报身份。每份短期 grant 由宿主显式关联该记录；编辑检查目标、访问策略、配置所有权和 CAS。另一个 Scout 可以获准预览、共用、复用或复制，但不能编辑原对象。设置 `use`、凭证 `write` 与 `GetKey` 分别核准，任何一个都不隐含其他权限。[访问与共享](15-visibility-getkey-sharing-hotreload.md)

## 3. 从新增到可用

1. **在同一应用视图新增。** KeyScout 将已验证为同一运行实例的目标分组；列出的是已经导入并仍获准的配对，不是宿主的全量目录。可对现有条目直接申请定向配对；也可准备多份 `ConfigDraft`，每份记录拟建标签和候选端点、方言与认证用途，并生成独立的 v0 `PairingOffer` 与客户端 leaf。草稿不含 Key、认证头、文件引用或可执行扩展，不触发网络探测。零模型可以提交；模型可在获批后添加。
2. **在可信宿主逐项核准。** 用户导入提议，逐条确认 profile、规范 Base URL、方言、实际认证受众、作用域、所有者、对端指纹、访问开关、能力及期限。每批最多 8 行；同页可通过或拒绝若干行，每行独立确认。`ApproveConfigTargets` 是可信本地入口，复用 `ApproveGrant` 的提议、身份、时钟、权限、一次性确认与配额规则；旧 slot 的 grant 不能创建其他目标。也可先自行建档，再对现有 slot 定向配对。
3. **逐条发布可管理目标。** 锁外校验绑定、准备固定结果和预留资源；锁内复核仍在同一控制 epoch、所选 profile 可用、相关组织策略未变，以及确认绑定的精确草稿版本和归一化结果。一次提交发布设置行、独立 `blocked` slot、grant 和已用材料记录：设置及初始策略版本为 `0`，初建 slot 随首份 grant 提交的 `rev=1`，`credentialRev=null`，临时外写关闭。单行失败不留下可配对半成品；已建条目不受其他行失败影响。仅在提交后交付标准批准及关联同份批准的 `BindingConfirmation` 和 `settingId`。若宿主改了候选端点或受众，Scout 先向用户展示批准的实际绑定并重新确认，不自动提交 Key。
4. **各写各的 Key 与模型。** Scout 核对可信摘要与标准批准一致，逐条认证及 `BindTarget`，有权查询时取得当前 `rev`。仅对已确认的实际认证目的地提交相应 Key，不能确认时由宿主填 Key，不能用 `endpointId` 标签代替核对。写入使用获准的 `Acquire`；宿主另行开启临时外写门控，批次批准不隐式打开。经 `edit_own_settings` 在自己的对象逐项添加、停用或移除模型；发现或探测由宿主按 [端点合同](../KeyNexus/Docs/16-provider-catalog.md#测试接口与结果) 执行。首次写失败或没有模型时仍保留获准条目，分别显示「无可用 Key」或「未配置模型」，不伪装成可运行。
5. **宿主应用选择与后续维护。** 宿主用户可看到权限内的原有、自设、Scout 和获准共用条目及完整非秘密字段；明文仍经本地 `get_key_into`，外部仅公有 slot 可获当次 `GetKey`。用户按工作区、会话或操作明确选择 `settingId + modelEntryId + operation`，运行再复核绑定、配置版本与凭证。新增、轮换、改模型、撤权或同步目录均不自动改选。关闭一条独立配置不关闭同一 Scout 的其余目标。

**重复、取消与丢失。** 同一 `offerId` 或已用 leaf 在该 epoch 不能创建第二行。成功行只可从可信宿主重取仍获准的原材料（不续期、不建档），失效后核对现有 `settingId` 再用新提议配对。拒绝、取消或过期的本地确认不能用于提交；要继续须重新确认。批量取消只中止未提交项；部分成功不跨行回滚。并发两次确认、预留失败、关闭门控和 profile 删除均有明确拒绝；不存在等待重启才能判断的半个 slot。

`ManagedApplication` 是 Scout 的本地分组，不是会话或授权；不新增匿名全目录、通配 grant 或远端建目标的 wire 方法。按「配对协调锁 → profile 配置锁 → 新 slot 锁」串行化已用材料、目录发布和授权。配对协调锁只在可信审批/核销使用，准入和紧急撤权不获取；锁内无 I/O。详细 [配对和设置合同](04-protocol.md) 的草稿序列化、投影与错误向量在 M0 冻结。

## 4. 修改、并发与边界

| 操作 | 提交与影响范围 |
|---|---|
| 改标签、添加或停用模型 | 用目标 `ifRev` 保护授权状态，用 `ifSettingRev` 保护整个配置的编辑版本；逐项补丁推进 `settingRev` 和相应目录版本，不改凭证版本。旧批次或整表快照不作覆盖写。模型 ID 或能力必须符合原绑定；不接受模型级任意 URL、认证头、租户或代理覆盖。 |
| 同配置测试、刷新、换 Key | 测试与分页捕获当前绑定及适用的凭证代际。独立新请求使用当前值；已采用旧凭证的活动回合停止后续派发，不隐式接上新 Key。模型定义保留，旧值的目录与认证证据变为历史，迟到结果不能写回当前版本。独立配置不受影响，即使模型名和 URL 相同。[回合切换](../KeyNexus/Docs/21-conversation-continuity.md) |
| 改 Base URL、认证受众或方言 | Scout 提议替代配置，宿主重新核准目的地并创建独立绑定、slot 和 grant。默认旧配置和选择留在原位；旧 Key、授权与访问证据不迁移，用户经可信宿主明确选择后再切换。 |
| 共用、复制和移除 | 共用引用按宿主批准的 `use` 准入；复制创建无凭证、无 ACL、无证据草稿。撤对象查看、解除引用和删除规范 slot 是三种动作。删除一条设置先在提交点阻断该行、失效待应用/刷新任务，保留所选 ID 但标为不可用，再移除该行；不得级联删除别人的行。还有有效引用时，默认拒绝删除规范 slot；用户明确确认影响后才可先阻断所有依赖并关闭该 slot。 |

选择记录只含稳定引用及代际，不缓存 Key。宿主在 profile 配置锁中复核所选配置、模型及 `dispatchRev`，再取一个 slot 锁执行准入。所选模型被停用或删掉即阻断该组合，不改变 `selectionRev` 或把用户改选为其他模型。准备新投影只阻断受影响设置；旧任务不得写回。已准入的旧尝试仍用原组合；续试须按原选择、投影和凭证版本重新准入。锁内无 I/O、整表扫描或用户回调。[热更新](15-visibility-getkey-sharing-hotreload.md#通知与热更新)

## 5. 保存、原有配置与容量

- **保存配置不是保存活动 Key。** 宿主可保存非秘密条目、模型、稳定所有者与共享意图；原有配置沿用原存储。v0 grant 最长 1 小时、lease 最长 15 分钟，不持久化外部活动 Key、TLS 私钥、运行期 ACL、grant、lease、结果或读批准。仅重开控制保留当前宿主目录和选项；先前用 lease 的组合仍选中但阻断，待同一槽按新授权重新设值后才可用于新请求。宿主进程重启时，仅从元数据或待确认的选择意图恢复外部管理条目，不复用运行句柄。宿主显式关联新配对与已保存的 `ownerId` 才可再次授权，不能按同名进程或旧材料自助恢复。
- **需要重启后保留 Key。** 用户可在可信宿主自设、存到经审查的系统安全存储。下次默认显式应用经核对的保存值，无需重输。自动恢复仅适用于获附加批准的本地版本，且须通过耐久检查。外部 lease 只在内存中使用。[自设保存](../KeyNexus/Docs/13-native-ai-onboarding.md#6-安全存储目的地和退出)
- **接入已有多配置/多模型产品。** 用其稳定连接 ID 映射 `Existing`，在原 UI 下保留多个配置与原模型定义，既不复制密钥也不限制成一个默认 provider。KeyNexus 只追加明确采用或新建的条目。遇到每模型独立 URL、项目、凭证或协议的旧结构，保留原界面分组，但在真实请求边界拆分成已批准的独立绑定；无法在发送时识别真实组合的旧客户端不标为原生接管或原生热更新。[既有应用接入](14-existing-app-integration.md)
- **多条不等于无限常驻。** 目录与模型用稳定索引分页、按需载入；上游、宿主和 Scout 游标不互换。没有「每条必须一个模型」或由凭证池决定的模型基数，但有磁盘和内存配额。参考实现候选：持久元数据按宿主限 64 MiB、配置草稿每 grant 8 条、每次复制至多 128 个模型且不超过 64 KiB 的类型化记录，超限不留半份结果；宿主可创建空草稿并分次填入。再用 [发布验收](07-validation.md) 校准容量，变化不隐式驱逐有效授权。已授权 slot 的投影单独分页；隐私、时限与帧限见 [协议](04-protocol.md#7-初始上限与握手验收)。准入只校验已经解析的单一组合，不随配置、模型或分页大小扫描；零分配目标仅限实测的 Rust 准入。

## 6. 示例与验收

同一个 Scout 给应用「工作台」的 `work` profile 新增三条设置，另有宿主自己已有的「个人」设置。表中 Key 和模型均为合成测试标签。

| 配置 | 认证绑定 | 当前值 | 模型条目 |
|---|---|---|---|
| A · 工作 OpenAI | OpenAI Base URL / Responses | Key A | 快速、标准 |
| B · 工作 Claude | Anthropic Base URL / Messages | Key B | 长文、高质量 |
| C · 自定义网关 | 独立 HTTPS Base URL / Chat Completions | 可先未填写，再设专用 Key C | 零条，可随时增添 |
| 宿主个人 | 原有客户端与绑定 | 原有存储引用 | 原有模型列表 |

验收先用假 HTTPS 上游：一个 Scout 在同一宿主添加 A、B、C，一条拒绝后可独立补批；再建同 Base URL、同模型 ID 但不同 Key 的 A2，证明确实按所选配置取 Key。应用继续使用原有设置直到用户明确选择。只换 B 的 Key、删 B 的模型、或丢 B 的写回执，不影响 A 的模型、Key、结果与连接；同一 slot 的第二个 Scout 则仍按独立授权竞争。并测丢审批、重复材料、配额、旧页迟到、选中模型禁用、共享撤销、先阻断再删除，以及重启只恢复非秘密配置。对每次假上游发送核对 `(settingId, bindingId, credentialRev, operation, providerModelId)`，不得混配或静默回退。[发布门禁](07-validation.md)
