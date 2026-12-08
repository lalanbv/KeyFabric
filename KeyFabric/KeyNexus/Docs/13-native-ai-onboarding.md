# 13 · 无 KeyScout 的原生 AI 接入与凭证选择

**状态：设计草案，SDK 和上游适配器均未实现。** 原本没有 AI 功能的桌面应用、CLI 或服务，可集成 KeyNexus 与可选 Rust AI 适配器，提供「配置 API Key → 测试当前协议与端点 → 获取并选择模型 → 发起请求」。本地使用不需要 KeyScout；外部管理按 slot 策略单独授权。只安装库而不接真实请求层，应用不会自动获得 AI 能力。

本文以新接入 AI 的宿主为例。已实现 API Key 设置的应用可 [保留原有认证与客户端](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/14-existing-app-integration.md)，并列加入受管来源，不必把原 Key 迁到私有 slot。

## 1. 对比与决策

| 方案 | 好处 | 不能满足的边界 | 决策 |
|---|---|---|---|
| 只集成凭证核心，宿主自己做请求 | 依赖小；已有 AI 的宿主可复用原有 SDK、模型目录与 UI。 | 对没有 AI 的宿主，只登记 Key 仍然不能发请求或解释结果。 | 保留为已有 AI 应用的首选路径。 |
| 核心内置所有提供方与模型路由 | 单一入口，初次配置少。 | 凭证层耦合 HTTP、模型协议、路由及计费；增加升级、重试和密钥误发风险。 | 不采用。 |
| 用 KeyScout 或本地网关接入所有请求 | 可复用管理器或网关的聚合能力。 | 新宿主变成依赖外部进程，KeyScout 也会被迫承担数据面。 | 不作为原生接入前提；宿主可自行选择外部网关。 |
| 凭证核心 + 可选 Rust 请求适配器 | 新宿主可用小量业务代码接入；既有宿主不必换客户端；控制权限保持不变。 | 只兼容逐个验证的提供方、协议和操作；宿主仍负责 UI、业务输入与响应。 | **推荐**。在 KeyNexus 子树提供独立 `keynexus-ai` crate，凭证核心不依赖它。 |

| 参考证据 | 借鉴与不照搬 |
|---|---|
| [Cherry Studio · 模型服务设置](https://docs.cherryai.com.cn/docs/en-us/pre-basic/providers/providers) 区分同一提供方的多把 Key、Key 标签和模型 ID。 | 学习独立条目和可见状态；不照搬明文拼接或复制 Key，也不默认按 Key 轮转。 |
| [Continue · 模型配置](https://docs.continue.dev/customize/models) 按聊天、编辑、补全、嵌入等用途配置模型；[VS Code · 模型提供方](https://code.visualstudio.com/docs/agent-customization/model-providers) 将 BYOK、模型选择与客户端接入边界区分。 | 选择项要包含操作能力及 API 方言；可见的模型名不代表所有宿主功能都兼容。 |
| [rust-genai](https://github.com/jeremychone/rust-genai) 提供 Rust 多提供方适配；[Vercel AI SDK · OpenAI](https://ai-sdk.dev/providers/ai-sdk-providers/openai) 区分 Responses 和 Chat Completions。 | 借鉴可替换适配器和方言分离，不直接继承默认重试、认证缓存或目标选择。第三方 Rust SDK 只有能逐次注入认证、验证目标并控制副本时才可采用。 |
| [OpenAI · Responses](https://developers.openai.com/api/reference/resources/responses/methods/create/)、[Anthropic · API 概览](https://platform.claude.com/docs/en/api/overview)、[Gemini · Models](https://ai.google.dev/api/models) 分别定义请求和模型能力。 | 每个方言独立验证，模型发现不能代替实际推理权限；不能因协议形似就跨端点发同一把 Key。 |

表中来源支持设计取舍，不代表这些产品接入或认可 KeyFabric。更广的开源与商业比较见 [开源生态](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/01-research-open-source.md)、[商业案例](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/02-research-commercial.md)。

## 2. 组件边界与两种运行模式

| 组件 | 责任 |
|---|---|
| 宿主应用 | 提供可信设置页或本地交互入口；决定启用哪些 AI 功能；让用户确认提供方、模型和凭证条目；发起业务操作、处理结果及告知计费和数据去向。 |
| KeyNexus 核心 | 管理凭证 slot、版本、访问门控及逐次准入。不理解 prompt、模型列表、供应商响应或路由计划。 |
| 可选 `keynexus-ai` | 在真实请求进程执行单次指定尝试、连接/协议测试或拉取模型页；绑定端点、逐次准入、解析响应。也可由经验证的宿主客户端替代。[提供方与目录合同](16-provider-catalog.md) |
| 可选 `route_compat` | 用同一选择器表示直连、受限网关、聚合别名与已获准的组；复核已选叶子后使用同一准入。无 KeyScout 也可用，不承担路由器逻辑。[原生路由兼容](11-routing.md) |
| KeyNexus 对外控制 + KeyScout | 宿主按策略开放入口；Scout 发现或定向配对，按权限读状态、预览、修改和显式 `GetKey`。不选择业务模型、不读取业务正文、不代理流量。 |

**本地模式为默认。** 宿主仅装载本地凭证与请求所需组件，私有 slot 可直接自设与准入。不创建控制清单、本机 IPC 或配对证书，也不依赖 KeyScout 或控制时钟；实际访问供应商仍须通过正常的 HTTPS 验证。控制传输按构建配置可不纳入本地制品。

**对外管理是独立运行期。** 宿主显式启用监听并建立新 `instanceId`/`epoch`，只在公有发现开启时发布实例候选。私有 slot 可按开关定向配对、查询和管理，禁止自动发现及外部 `GetKey`。控制停止会撤下外部值与授权，保留仍有效的本地自设值；已选的失效外部条目不静默改选。Scout 断线不会撤销仍有效的租约。选择经过的路由或组不依赖对外管理，也不授予组成员的外部权限。[访问策略](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/15-visibility-getkey-sharing-hotreload.md)

## 3. 数据模型：一个 Key 条目对应零到多个模型

| 对象 | 内容与边界 |
|---|---|
| `ProviderBinding` | 宿主批准的 `providerId`、`endpointId`、API 方言、认证方案、HTTPS 目的地及传输约束。更换认证受众、端点或认证规则须使用新的绑定和 slot，不拷贝原密钥。 |
| `NexusSlot` | 绑定一种认证用途；默认仅供宿主自设和查看，可原位切换策略并分配多个 grant。每次只准入一个当前值。用户若想同时保留「公司 Key」和「个人 Key」供选择，应为它们分别创建条目和 slot。[v0 协议](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/04-protocol.md) |
| `SettingObject` | 表示用户可选设置；指定模型定义与绑定，并引用凭证。可并列看到自设、原有、Scout 设置和获准复用的条目，不复制活跃 Key。 |
| `ModelRef` | 按 `settingId` 与稳定 `modelEntryId` 定位，含绑定 ID、提供方实际模型 ID（某些平台是 deployment ID）和适用操作；显示名不用于请求。记录能力和证据的来源；同名模型不能跨配置、端点或方言混用。 |
| `ModelCatalog` | 宿主按条目和绑定管理零或多条关联。多个条目可引用同一模型定义，但可选状态和访问证据独立。原始目录不属于 slot 或 wire；仅获准元数据可由 Scout 分页预览。 |
| `Selection` | 用户在可信宿主提交来源、设置引用、绑定、操作、模型及 `selectionRev`。可暂无选择；发推理必须明确一个条目及一个模型。逐次复核引用、用途与绑定；不含 Key，不保存过期句柄。 |

**模型数量与凭证数量彼此独立。** 一个条目可没有模型，也可在同一绑定下使用任意数量的模型，不因新增模型复制 Key 或创建新 slot。例如「我的 Key」可先配置，再逐步添加「快速」「高质量」两个模型；「公司受管 Key」即使暂时没有任何模型，也能独立配对、接管和轮换。同一宿主可同时有多条这样的配置，包括同一 Scout 提议、宿主逐条批准的多条受管配置。[多配置建档](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/17-multi-config-catalog.md) 模型或 deployment 超出该条目已批准的认证受众、端点或路径范围时，须使用另一个匹配的绑定。首个文本生成用例只需要一个当前选择，不限制每个条目的模型数，也不妨碍宿主在其他操作或会话中显式选择不同模型。

### 模型目录的来源、状态与容量

- **来源。** 目录可来自宿主现有模型配置、本地手动添加或提供方模型查询；展示内容不等于运行权限。对已有应用复用原目录。远端发现不自动授权、选择、删除配置或发送试跑请求。
- **空目录。** 区分「已加载、无匹配模型」「未加载」「查询不支持」「失败或仅加载部分」。只有完整结果才能显示匹配为空；任何一种状态都不说明 Key 无效。用户可先保存 Key；如果没有明确可选的模型则禁止发推理请求。方言和宿主策略允许时，可手填真实模型 ID 并在确认后使用，不能擅自挑第一个模型或回退到别的 Key。
- **动态更新。** 远端结果按条目、绑定、刷新及凭证代际隔离；对 Nexus slot 使用宿主代际和 `credentialRev`。换钥后旧目录仅是历史，迟到刷新不得覆盖新结果。明确禁用所选模型时，推进该设置的 `dispatchRev` 并立即阻断组合；`selectionRev` 只随用户明确选择或清除而变。远端缺项不等于模型被禁用，目录也不扩展受管 grant。
- **无固定模型总数上限。** 目录不是定长字段，也不随 slot 一起装入内存。宿主用分页、按需搜索和有界缓存处理大目录；限制单页字节和条数、并发和时限。上游无分页或触及预算时报告结果不完整，不把截断显示成完整集合或空目录。请求热路径只校验已选模型、绑定和有效状态，不枚举目录，凭证准入成本不随模型总数增长。

同一用途可并列「我的 Key」与「外部受管 Key」。不把两把 Key 塞进同一个 slot，也不通过复制密钥换选项。受管 slot 仍支持既有 `SetLocal`：若宿主明确在该**受管入口**内自设，它会原子移除活动 lease、暂停该 slot 的外写，并将其显示为「受管入口 · 本地设值」；这不是「我的私有 Key」，不会移动、清除或暴露任何私有 slot。普通本地设置的默认目标是私有 slot。[同 slot 的提交规则](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/10-multi-control.md#4-应用自设与外部接管)

## 4. 用户流程和可见状态

1. **独立接入。** 用户在宿主配置提供方、Base URL、方言和 Key。默认仅在本次运行中应用，不开外部监听。详情显示完整非秘密配置，Key 默认遮蔽，仅明确点击查看时通过本地 `get_key_into` 获取当前值。
2. **测试与选择。** 宿主用当前绑定与 Key 执行用户指定的测试，展示目录及可用证据，允许用户手填或选择。明确不兼容的组合拒绝；未验证的候选如实标记。用户可显式刷新目录或预先开启有界自动刷新。[测试方法](16-provider-catalog.md#测试接口与结果)
3. **明确应用和运行。** 用户通常选择一条已配置的 Key 和一个模型；启用路由兼容时也可选择已批准的别名或组入口，真实发送前由其数据面解析一条叶子。配置或配对本身不触发推理或探测。请求前展示实际可验证的服务、正文可能交付的范围与计费风险；网关受理不等于其供应商已接受。
4. **可选外部接管。** 用户为独立受管入口启用控制并配对。Scout 提交 Key 后，宿主仅更新该条目的状态：已有有效模型和投影时可选，仍区分「没有 Key」「未配模型」「待应用」。当前选择和并列的本地 Key 不变。动态更新后独立的新请求可用新版；采用旧凭证的活动回合停止后续动作，续开须遵循[对话合同](21-conversation-continuity.md#3-生效准入与并发)。要长期并列可选，应分设条目，不在同 slot 相互覆盖。
5. **撤销和降级。** 受管 Key 过期、释放或被撤销时，若它仍被选中，显示「已选择 · 当前不可用」，新尝试拒绝，不擅自用本地 Key、改模型或换提供方。同一控制运行期内且同 slot 重新取得有效值后，独立的新请求可用该已选条目，不复活旧回合或自动重发失败请求。用户也可明确另选就绪的 Key 和模型。

可信宿主 UI 同时展示原有、自设及外部来源、对应配置与模型，并区分「已保存」「已应用」「当前选择」「最近请求结果」。原生宿主接收本地版本通知，自动应用已获准修改；不会因此改选 Key 或模型。`leased` 和 `lastAdmittedCredentialRev` 不能证明应用选择或上游接受。外部可按权限预览设置，不读取宿主选择。[通知与热更新](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/15-visibility-getkey-sharing-hotreload.md#通知与热更新)

## 5. 切换、并发和请求提交

- **版本分工。** 每个选择范围用 `selectionRev` CAS 提交完整的 Key 条目、模型及操作。设置用 `dispatchRev` 区分影响请求的改动，slot 用 `rev`/`credentialRev` 区分控制变更和凭证。配对、续租、轮换或模型停用不改 `selectionRev`；关闭或换绑不重用旧句柄。版本耗尽封闭相应范围，不回绕。[版本与提交点](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/18-implementation-review.md#版本与提交点)
- **先准备，再准入。** 请求只携带不含秘密的选择快照。编码、解析模型能力和准备传输在锁外完成。发送前短暂持有 profile 配置锁，复核选择范围、`selectionRev`、当前配置的请求投影、所选模型及其绑定和操作，再获取所选 slot 的锁。slot 内检查门控、目的地、有效状态及版本并写入短生命期认证缓冲；失败输出为空。不在锁内枚举目录、等待 I/O、调用用户代码或 `await`，也不反向取锁或同时持有两把 slot 锁。
- **线性化只到准入。** 选择切换在线性化点之前提交，旧快照不得准入；准入先完成，已准入尝试只能尽力取消。切换完成后的新请求读新选择；该 slot 的后续轮换使用自己的 CAS，不覆盖选择，也不更新其他 slot。没有跨 slot 事务或已经发送的业务请求回滚。
- **不隐式重放。** 首版适配器关闭自动重试、重定向、故障转移和 SSE 重连。宿主明确允许同一逻辑请求续试时，每次都重新验证实际目的地，并按「profile 配置锁 → 所选 slot 锁」核对原选择、请求投影与凭证版本，通过后才复制凭证；版本不符则停止，由用户发起新请求。续租不改变 `credentialRev`。已发送或投递不确定时不自动重放，避免重复计费和跨账号继续上游会话。
- **已选路由不扩大准入。** 可选模块另复核已应用的 `routeRev` 及叶子资格。独立请求仅按获准的策略与回退合同另行从新成员准入，不复用原叶子的 Key 或会话；受保护的回合续试只允许同叶子。[路由合同](11-routing.md#3-应用准入与并发)
- **不把远端会话带到新组合。** 首版为无远端会话状态的文本请求。后续若加入会话续接，提供方会话 ID 和缓存按绑定、操作、模型、slot 与凭证代际隔离，不在切换时静默复用；要向不同目的地发送旧对话须由宿主另行取得用户确认。

上述切换合同只覆盖单次尝试。对会发起下一次模型调用或执行工具的宿主，另见 [模型切换与在途任务](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/15-visibility-getkey-sharing-hotreload.md#模型切换与在途任务)。

## 6. 安全存储、目的地和退出

| 边界 | 实施要求 |
|---|---|
| 自设保存 | 首版默认仅在当前进程内保留。宿主可选择其已审查的系统安全存储，按应用/用户、逻辑条目及绑定版本隔离。普通配置只记非秘密配置和不透明引用；不把 Key 写入明文文件、命令行、环境、日志、剪贴板或提示词。[平台依据](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/09-references.md) |
| 保存与应用 | 「仅应用」和「保存并应用」为可信本地动作。先持久提交非秘密引用，再复核所见 slot 版本应用；失败只报告对应阶段。保存成功但运行 CAS 失败时显示「已保存、未应用」，不能在重启时偷换成活动值。存储操作按条目串行，锁外 I/O，提交校验存储任务、条目与运行代际。[持久化与恢复](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/18-implementation-review.md#持久化与恢复) |
| 重开与删除 | 用户可应用经核对的本地保存项，无需重输。显式批准后可按后端验收结果启用自动恢复，异常退出后等待确认。停用或删除先阻断运行态及迟到任务，再写耐久标记。确认耐久删除后，仅清理精确保存引用。[启动恢复选项](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/18-implementation-review.md#可选的本地自动恢复) |
| 真实传输 | 首个适配器只接受已验证的 HTTPS 端点和固定 API 路径。先选取与绑定匹配、通过验证的 TLS 连接，再准入并只在该次请求附加认证。不得单凭 `endpointId` 或 Host 准入，不自动用其他连接继续已准入的尝试。默认不采用环境代理、不跟随重定向、不将 Key 带入 URL。自定义 HTTPS 目标须另验实际连接策略，并由可信用户确认接收方及数据用途；不能验证则拒绝。宿主若选网关，用独立的网关凭证，不发送供应商 Key。 |
| 明文与副本 | 可信设置经本地 `GetKey` 查看，外部只经独立批准的 `GetKey` 读取。准入输出写入请求方短生命期缓冲；不设置全局认证，不跨尝试复用认证头或输出原始错误。各完成路径均清理可控副本，不承诺第三方库、OS 或已发送数据无副本。 |

关停请求先禁止新登记与提交许可，并取消订阅和探测；旧许可全部归还后才确认封闭新准入。任务、控制资源和可控秘密按实际进度排空后才能释放句柄。仅停止对外管理不销毁仍有效的自设值。超期维持排空，不强行卸载。[Rust 生命周期](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/12-rust-sdk.md#6-运行与卸载) · [威胁模型](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/05-security.md)

## 7. Rust 参考接入与首版范围

以下为宿主侧伪代码，名称未定。发送使用当前准入，不要求 UI 先查看明文：

```rust
let nexus = builder.start_local()?;
nexus.local_admin(private_slot)?.set_local(expected_slot_rev, secret_input)?;

let selection = host_settings.confirm_selection(expected_selection_rev, SelectionSpec {
    setting_id: private_setting_id,
    model_entry_id: selected_model_entry_id,
    operation: Operation::TextGeneration,
})?;
let result = ai_client.generate_once(&nexus, &selection, user_request).await?;
```

最小实现切片：本地可信设置、两把合成 Key（一条关联多模型、一条目录为空）、一个假 HTTPS 上游及单次文本适配器。随后在同一安全准入边界实现端点探测、指定协议测试与实时模型列表，分别验收 OpenAI、Anthropic、Gemini 和自定义兼容端点。先按操作验证，不把首个闭环当作流、订阅登录、工具或多模态支持。已有 AI 的宿主可接同一准入合同，不必更换客户端。[交付门禁](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/07-validation.md)

Rust 核心无追踪式 GC，零堆分配目标仍只针对已初始化的凭证准入。另测选择复核的锁竞争和分配；请求编码、HTTPS/JSON、托管语言绑定、模型目录和存储各自量测，不包含在零分配承诺。Windows/Linux x64 首验，macOS 及其他平台逐项确认；本地可编译不能推导跨应用控制或安全存储已支持。

## 8. 验收用例

| 场景 | 可观察的通过证据 |
|---|---|
| 仅本地接入 | 不装 KeyScout，不依赖控制传输构建，也不创建本机控制端口、清单或证书；宿主可独立配置、选择并让假上游收到匹配的合成 Key 与模型 ID。 |
| 本地与外部并列 | 本地 A/M1 工作时，两个控制方可获准在另一 slot 配置 B；私有 A 按开关允许定向配对或查询，无法被外部 `GetKey`。不切换时仍用 A/M1，用户可选择 B/M2 再切回 A/M1，不用重新输入。 |
| 零模型、多模型与大目录 | 零模型的条目能正常自设或接管，但不能在未选模型时推理；同一条目在两个可选模型间切换不新增 slot、不写入 Key。分页测试覆盖大目录、截断和迟到页；不得把未加载、部分结果或刷新失败误报为空。 |
| 同 slot 并发与失效 | 多写方仍以同一 `rev` 竞争，一次只准入一个值；未被选中的 slot 也可独立更新。受管选择在租约到期、撤销、控制初始化失败或控制重启后不可用且不回退；无关的本地选择不受影响。 |
| 切换和重试竞态 | 用可控屏障交错选择更新、轮换、准入与停止；旧选择不串成「新 Key + 旧模型」。已准入结果按原快照报告；续试遇到选择、凭证版本或目的地变化停止。 |
| 模型与安全证据 | 模型同名、错误方言、兼容性未知、未获权限、伪造/重定向目的地、存储锁定和上游错误均分开处理。未经允许的假目标收不到 Key；秘密哨兵不出现在 registry、控制快照、错误输出、请求 URL、日志或遥测。 |
| 保存与重启 | 注入存储成功但运行 CAS 失败、删除与晚到加载、退出和重启。只恢复用户明确授权的私有存储条目；不恢复外部值、旧 grant 或失败请求，UI 不将已保存显示为已生效。 |

上述测试均用自有假上游和合成密钥；与 [发布门禁](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/07-validation.md) 联动，实装前不标为完成。实现评审重点是首个提供方和 API 版本、各平台可审查的本地保存后端，以及可信设置与取消回调在示例宿主中的具体接线。
