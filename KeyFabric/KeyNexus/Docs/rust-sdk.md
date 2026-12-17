# KeyNexus 应用 API

以下是拟定的默认本地 slot API，符号尚未发布。已有 AI 的宿主可 [保留原有凭证解析器与客户端](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/14-existing-app-integration.md#3-如何接到既有客户端)，只为选中 KeyNexus slot 的请求调用该准入合同；没有 AI 的宿主可选择 [可选请求适配器](13-native-ai-onboarding.md#7-rust-参考接入与首版范围)。

```rust
let mut builder = NexusBuilder::new(application_id).application_version(version);
let profile = builder.register_profile(profile_id, profile_label)?;
let local_slot = builder.register_slot(profile, SlotSpec {
    provider_id,
    endpoint_id,
    auth_mode: AuthMode::ApiKey,
    audience_policy,
    access_policy: SlotAccessPolicy::private(),
})?;

let runtime = builder.start_local()?;
let admin = runtime.local_admin(local_slot)?;
admin.set_local(expected_rev, SecretInput::from_bytes(key_bytes))?;
let admitter = runtime.request_admitter(local_slot)?;

{
    let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
    admitter.admit_auth_into(prepared_attempt.verified_destination(), &mut auth)?;
    let result = prepared_attempt.send_with_auth(auth.as_bytes());
    auth.clear();
    result?;
}

runtime.stop(ShutdownDeadline::from_millis(2_000))?;
```

设计约束：

- 注册声明认证用途和初始可见策略，不先持有密钥。`start_local` 不启动 IPC 或发布候选；宿主可显式启动 `start_control`。运行中以 `set_access_policy` 切换同一 slot 的访问权限。私有可启用定向配对与查询，但不会发布候选或允许外部 `GetKey`；公开登记只在公有 `discover` 开启时发布。
- 本地配置、受控查看与请求准入使用不同用途的句柄，交给各自受信调用者。`SlotSpec` 固化认证受众；已验证目的地句柄由可信传输基于本次已选并验证的连接构建，不是接受任意 URL 的公共构造器。示例中的 `prepared_attempt` 已完成传输验证，发送不得换连接或自动重试。改 Base URL、Host、代理、方言或租户须由宿主核准新绑定；Scout 可提议但不能直接改活动绑定。[传输合同](16-provider-catalog.md#认证绑定)
- `SecretInput<'a>` 借用调用者字节；不实现 `Clone`、`Debug`、`Display`、`Serialize` 或 `Deserialize`。由 SDK 持有的值进入固定容量的 `SecretBuffer`；尽可能原位初始化、不扩容，用 `zeroize` 清理已拥有的内存。
- `AuthBuffer` 只由可信请求适配器使用，应有显式 `clear` 和 Rust `Drop` 清理。准入失败后输出为空；成功返回 `{credential_rev, len}`，不返回长期持有秘密的句柄。调用者需清理输入及它自己交给客户端的可控副本。
- 设置页通过 `set_local` 写入，显式查看走可信本地 `get_key_into(expected_credential_rev, &mut RevealBuffer)`。已有应用的原设置可留在独立路径。对同一 slot 自设与外部写入共用 `SlotState`：移除活动 lease、暂停外部凭证写并保留有效 grant，`allow_external` 经本地确认恢复。Nexus 路径不使用原客户端的全局认证。
- 只有受信本地管理句柄可列出此 slot 的各 grant（身份指纹、权限、剩余时限与持有状态），可用 `remove_grant` 逐个撤销，或用 `block_and_disarm` 撤销全部并阻断准入；远端会话不提供这些方法。
- 提供 Key/模型选择的应用须使用宿主派发入口，按「profile 配置锁 → 所选 slot 锁」检查 `selectionRev`、`dispatchRev`、配置/模型有效性及具体 `use`，再调用底层 slot 准入。直接调用示例的底层 slot 函数并不能证明已验证宿主选择或使用权。配对、轮换、热更新不改 `selectionRev`。续试要重新核对原选择、运行投影与凭证版本，禁止跨来源沿用认证或上游会话。准入不证明已经发送、上游接受或仍被选中。
- `keynexus-host` 提供无密钥配置快照和本地订阅；宿主按 `changeSeq` 重取与应用，目录、对象分享和准备工作不进入凭证准入热路径。可选 `keynexus-ai` 以当前 `ProviderBinding` 提供 `TestBaseUrl`、`TestAuthentication`、`TestProtocol`、`FetchModels` 和显式 `TestInference` 的宿主调用，不代选路。[通知与热更新](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/15-visibility-getkey-sharing-hotreload.md#通知与热更新) · [上游接口](16-provider-catalog.md)
- 按 profile 维护多条 `SettingObject`，通过稳定 `settingId` 和 `modelEntryId` 解析待发送组合。`ApproveConfigTargets` 是本地管理协调入口，不交给请求适配器或远端。一次有界审核可按行核准新绑定、独立 slot 和 grant；每条配置的发布独立，允许零模型和初始未填 Key，不能自动移交宿主选择。[多配置流程](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/17-multi-config-catalog.md)

### 可选的路由适配入口

`route_compat` 不依赖 `control` 或 `keynexus-ai`；纯 Rust 宿主可用自己的数据面。接口名是实施提案，具体行为见 [路由合同](11-routing.md#3-应用准入与并发)：

| 本地能力 | 权威与约束 |
|---|---|
| `prepare_route_draft(source_view, limits)` | 受信产品适配器在锁外用版控的白名单将来源转换为无密钥草稿，报告不可解释的语义。无网络探测、无写入、无自动发布。 |
| `approve_route_draft(draft, expected_route_rev, expected_intent_gen)` | 可信宿主管理句柄核对绑定、规则、约束及确认；推进当前 `routeIntentGen`。非纯偏好更新先封闭受影响路径并设待应用代际；纯偏好保留活动投影。返回绑定宿主、路由、源、适配器、基准和期望代际、批准的投影身份及期限的单次应用票据。 |
| `publish_route_projection(ticket, prepared_projection)` | 只在可信实际发送端，在同一提交域核对运行门控、当前意图、源及依赖版本，消费票据、安装实际投影并产生回执。纯偏好在此同时推进活动 `routeRev`。关停、失权、过期、重复或冲突不得安装；观察端收到回执只更新证据，不替发送端执行提交。 |
| `admit_route_attempt(selection, prepared_attempt, &mut AuthBuffer)` | 确认已解析获准叶子、操作、版本与传输对象，在既有锁序下执行单 slot 准入。绑定传输的句柄不从原始 URL、外部模型串或 Scout 参数直接构造。 |

Rust 首验，独立 ABI 审核后再为发送适配器提供相应的 opaque handle，不用 v0 的裸 slot 函数绕开路由准入。Go 或其他运行时不能在本机调用结束后持有 Rust 借用指针、票据或秘密缓冲的未约定副本；调度、过期及退出同样要验。第三方 SDK 不能证明覆盖其所有真实尝试时，只将已接线表面列为支持。

### 不提供的 KeyNexus API

除受控查看与逐次发送的专用缓冲外，不导出密钥；不提供批量读取、历史密钥、带秘密的快照或自动复制密钥的 API。经许可复制设置只复制非秘密配置，引用关系另批。持久化使用经审查的安全存储，与运行应用分别报告。

## 宿主插件

KeyNexus 的 provider 适配器可以以受信插件实现，但插件只能接收：

- 已验证的目的地、认证模式、操作与选定模型；
- 本次发送回调内对宿主固定容量认证缓冲的只读借用；
- 无密钥的 `credential_rev`（凭证版本）和实时取消信号。插件返回一个不含秘密的发送结果。

宿主在回调正常或错误返回后清空认证缓冲，在 Rust 异常展开时由缓冲析构清空。插件只在原连接交接一次，不保留认证副本。回调异常退出后，已准入的尝试仍不可再次交接。调用者负责按实际投递证据处理结果，并在清理完成后结束尝试。 [插件与排空复跑](i6-plugin-and-ffi-boundary-checks.md)

它不能取得一个永久秘密句柄、修改 slot 策略、发起控制配对、创建 grant 或决定路由。适配器无法证明自己是实际请求边界时，最高只能作为 `BRIDGE`，不能标记 `NEXUS_HOST`。

## KeyNexus 宿主与可选控制运行期

```text
Created
  -> Configured
  -> Starting
  -> Serving
  -> Draining
  -> Stopped
```

1. 宿主与控制有独立门控。宿主 `Configured` 不持有运行秘密；`Starting` 校验策略和容量；`Serving` 获得新 `hostRunId`，不要求 IPC、证书或租约时钟。控制只在宿主 `Serving` 启动，校验目录、ACL、证书、时钟及容量并准备监听；监听就绪且门控打开后才可发布候选。启动任务须登记；若停止先封住发布许可，迟到准备不能开启运行门控。已开始的清单 I/O 仍可能完成，由原登记跟踪并清理；清单从不赋予访问权。初始化失败不改本地值。
2. **先登记，再调度。** 每个运行作用域同步检查精确代际和接收位并预留在途登记；停止请求在同一同步域关接收位。任务、延迟提交和回调在排队前持有登记；向子任务移交前也要确保子任务已登记。封闭后原登记只做获准的收尾和必要清理，不能创建未登记的后台任务。清理与回调返回后才归还登记。等待不持业务锁；仅发取消信号或关闭任务追踪器不等于封闭。[排空依据](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/09-references.md#失效栅栏与恢复补充)
3. **登记不是提交许可。** 锁外准备时携带精确代际和资源版本。在业务锁内、最后决定前，为此次短窗口取得所依赖运行期的提交许可，再复核权威状态、版本、权限与截止时间。如果当前值或 `use` 依赖的控制期与准备阶段不同，而任务未持对应登记，拒绝本次尝试并重新准备，不能用旧登记取值。许可只覆盖有限内存变更、准入复制、秘密发送准入或本地交付，不跨业务锁等待、I/O、`await`、分配或用户回调。多个运行期按「宿主 → 控制」取得许可，Scout 按「Scout → 会话」；非阻塞试取，任一失败即释放已取许可，不进入提交。不依赖控制的本地路径不取控制登记或许可。到期不靠计时任务先运行；若 panic 可能使提交不完整，在其他线程观察状态前封闭受影响范围，不能清除锁中毒后继续使用。
4. **停止请求与最终封闭分开。** 每个作用域的停止请求与新登记、新提交许可的取得用同一原子状态转换或等效同步域排序。请求停止时禁止两者新增并进入 `Draining`；已经取得该作用域许可的短窗口可按前置条件完成或拒绝，计入旧运行期。只有最后一份短许可归还后，最终提交栅栏才算封闭；一次读到门控为开不是许可。封闭后不会再提交任何依赖该运行期的新写入、准入或交付许可。停机可在请求时发取消，不以取消作为封闭或完成证明。两个阶段的等待均不持业务锁；超时返回 `BUSY`，不声称已完成，也不重开旧代际。
5. **控制停机。** 停监听、撤清单并取消外部传输和审批；最终提交栅栏封闭后逐 slot 回收 grant、依赖它的 ACL、回执、批准和活动外部值。依赖外部 lease 或某 grant 派生 `use` 的业务，在复制凭证前还须登记到相应控制 epoch，直到认证缓冲完成交接与清理且不再持有控制资源。只停控制时保留 `baseline`、独立本地使用权和本地选择；不阻断无关本地业务。`BlockAndDisarm` 仍在原 slot 内排序，不等待控制排空、外部任务或队列。旧控制线程、回调、在途清单操作及可控秘密（含 TLS 与幂等密钥）回收后才允许新 `instanceId/epoch`。已交接且不再持有该 epoch 资源的流仍由宿主跟踪，不必为它等待整个流才重开控制。宿主 slot 和本地 `rev` 不重置，外部值、授权与临时写门控不恢复。
6. **宿主停机。** 请求封住宿主的登记与提交许可，并停控制、取消待建档、订阅、存储准备、探测和投影。业务登记随完整响应、流或取消后的清理持有，不能收到响应头就释放；传输设总时限和流空闲时限，认证缓冲只保留到实际交给传输，不在流全程保留。最终提交栅栏封闭，且相关任务、线程、回调和可控秘密资源都归还后才进 `Stopped`。超时保持 `Draining`，允许重等，不强卸载或强杀线程。不能中止的后端调用保持被跟踪；回调不得同步等待包含自身的排空。

参考实现候选：每运行期用预置的关闭位、在途登记计数和短许可计数；在同一状态上条件增加计数，关闭位置位后不可撤回，计数不回绕也不丢唤醒。额度按作用域隔离，宿主在 `Serving` 的本地急停用同步安全入口，不竞争控制任务或普通队列额度。短许可的归还晚于内存提交、早于任务登记归还。在途归零不能代替对清单、句柄及可控秘密的清理。实现须通过 G16 的搁置线程、双门控、关停重入和缺额向量；不以全局锁或持锁等待 I/O 换取正确性。[本轮复审与门禁](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/24-implementation-contract-audit.md)
