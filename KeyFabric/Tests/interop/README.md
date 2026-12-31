# 跨 SDK 向量对照

用公共契约向量和 B 侧独立解码器核对 KeyNexus 与 KeyScout 的公开线协议接口，属于 KF-04 独立互操作对照、KF-11 的 Scout 侧验收，以及 KF-12 的收发帧与真实端点对照。A 线检查页 [I7 线协议桥接](../../KeyNexus/Docs/i7-wire-plugin-and-feature-checks.md) 与 [I7 应答核对](../../KeyNexus/Docs/i7-subscription-policy-impact-and-wire-response-checks.md) 记录的“请求向量 197/197、配对单文档 108/108、真实线帧 20/20”是线下核对结果。本目录把这些核对，以及写入 MAC 的对照，放进 CI，每个 PR 都会复跑。

请求与配对材料的预期取自 `KeyFabric/Contracts/keyfabric/0/` 的向量文件。向量集不能为空，每条配对向量至少包含一份文档。应答帧由 `KeyFabric/Tests/contract` 的独立解码器按 `credential-responses-4` 判定，每步的预期种类由契约文字推出。两者都不从 KeyNexus 的输出反推。输出只打印向量或步骤名称，不打印帧、规范字节、MAC 或密钥。

## 复跑

在仓库根目录执行：

```bash
cargo test --manifest-path KeyFabric/Tests/interop/Cargo.toml --locked -- --nocapture
```

本目录依赖 `KeyFabric/KeyNexus/` 和 `KeyFabric/KeyScout/` 子树中的 crate，只在总仓运行，不随 SDK 镜像发布。

## 两类对照

| 类别 | 运行环境 | 实际执行 | 不执行 |
|---|---|---|---|
| 材料与会话对照：除 `scout_host_transport` 外的全部测试 | 任意平台，单进程。双方直接交换字节，或经内存字节流收发帧 | 编解码、规范字节、MAC、配对材料的关联检查、会话与恢复规则 | 系统端点、TLS 握手、证书核对、对端身份核验、登记目录扫描 |
| 真实端点对照：`scout_host_transport` | 只在 Windows 与 Linux 上编译，其他平台运行 0 项 | 命名管道或 Unix socket、同用户核验、TLS 1.3 与双方证书核对、登记的发布与发现、控制期停止。前 7 个场景、设置共享与 C ABI 在单进程内，第 8–10 个场景跨两个进程 | 见“未覆盖” |

前一类通过不能说明端点可用；后一类的结论只适用于实际运行过的平台。

## 覆盖

| 测试 | 被测接口 | 判定 |
|---|---|---|
| `every_request_vector_decodes_to_the_expected_method_or_error` | `keynexus_host::wire::decode_wire_request_frame` | `request-vectors.json` 每条向量：预期接受的须解码为同一方法，预期拒绝的须给出同一错误码 |
| `every_write_vector_macs_over_the_contract_canonical_bytes` | `keynexus_core::EpochMacKey` 的 7 个写方法 MAC | 每条预期接受的写向量均须提供 `canonicalHex` 与 `macHex`。按解码字段算出的 MAC 须等于参照实现对规范字节的计算结果 |
| `single_document_vectors_decode_like_the_contract` | `keynexus_host::wire` 的五个配对材料解码函数 | `pairing-vectors.json` 的单文档向量：有效的须解码成功，无效的须给出同一错误码；`registryName` 与 `expectedTarget` 一并核对 |
| `every_scripted_response_frame_passes_the_independent_decoder` | `ControlRuntime::dispatch_wire_frame` 与 `handoff_get_key_wire_frame` | 按脚本发出 43 次请求，每帧应答交 `response::evaluate`，须判为契约规定的种类 |
| `capacity_deadline_and_clock_errors_follow_the_contract` | 同上 | 另起宿主，发出 138 次请求，覆盖取钥审计额度、游标链截止与时钟故障 |
| `keyscout_and_keynexus_meet_at_the_real_endpoint` | `keyscout_transport::open`、`keynexus_transport::TlsAcceptor::serve` 对 `ControlRuntime` | 见下方“真实端点” |
| `every_accepted_request_vector_is_reproduced_by_the_scout_encoder` | `keyscout_core::encode_request` | 见下方“KeyScout 请求编码” |
| `every_response_vector_is_judged_like_the_contract` | `keyscout_core::ResponseDecoder` | 见下方“KeyScout 应答解码” |
| `two_target_sessions_against_the_keynexus_control_runtime` | `keyscout_core::TargetSession` 对 `ControlRuntime::dispatch_wire_frame` | 见下方“KeyScout 会话” |
| `target_session_recovery_against_the_keynexus_control_runtime` | 同上，未知写恢复 | 见下方“KeyScout 恢复” |
| `recovery_poll_and_final_disconnect_do_not_allocate` | `TargetSession` 恢复轮询与最后一次断线 | 使用运行期夹具的线程分配计数器，分别核对已初始化的开窗轮询 1 024 次、额度耗尽断线清理 1 次、关窗轮询 1 024 次。每次均不得分配，不含连接、编解码、宿主处理和传输。 |
| `key_views_against_the_keynexus_control_runtime` | `TargetSession` 的取钥交付与取消，对 `ControlRuntime` 的批准与发送准入 | 见下方“KeyScout 取钥” |
| `every_pairing_vector_is_judged_like_the_contract` | `keyscout_core` 的配对材料解码、`TrustedTarget` 与 `PendingOffer` | 见下方“KeyScout 配对” |
| `scout_offer_to_host_approval_to_bound_session` 等 2 项 | 同上，对 `ControlRuntime` 的配对导入与批准 | 见下方“KeyScout 配对” |

**应答脚本。** 用公开接口搭宿主与控制运行期，批准两个 grant，覆盖全部 14 个方法：

- `BindTarget`；`GetSlot` 的基线、自有租约、他方租约三种视图；
- `Acquire` / `Rotate` / `Renew` / `Release` 成功，其中 `rev` 逐次加一，`Acquire` 带 `leaseId`；
- 过期 `ifRev` 的业务冲突（`complete` 内 `CONFLICT`）、同序号不同输入（`SEQ_REUSE`）、跳号（`SEQ_GAP`）；
- `GetOperation` 的原冲突、`notSeen`、`SEQ_GAP`、设置写回执，以及保留期过后的 `outcomeExpired`；
- `GetKey` 经两道发送栅栏写入专用缓冲后的应答；
- `CreateSetting`、`UpdateOwnSetting`（`addModel` 与版本冲突）、`CopySetting`、`PreviewConfig`、`ListSettingModels`，以及 `ListSettings` 的首页和续页；
- 顶层错误，依据 [凭证应答](../../Docs/Contracts/0/credential-responses.md) 的服务端顺序、[设置](../../Docs/Contracts/0/settings.md)、[取钥](../../Docs/Contracts/0/get-key.md) 与 [运行预算](../../Docs/Contracts/0/runtime-budgets.md)：

  | 错误 | 触发方式 |
  |---|---|
  | `OUTCOME_EXPIRED` | 保留期过后原样重发 `Acquire` |
  | `FORBIDDEN` | 预览不存在的设置；以未知批准 `GetKey` |
  | `CURSOR_STALE` | 取得游标后新建自己的草稿，再用旧游标续页 |
  | `LIMIT_EXCEEDED` | 每 grant 第 9 条草稿（结果池仍有空槽） |
  | `BUSY` | 8 个结果槽在保留期内占满后再写 |
  | `UNAVAILABLE` | 宿主暂停外写后 `Acquire` |

- 请求 `id` 取 `u64::MAX` 时的应答。

**容量、期限与时钟脚本。** 依据 [取钥](../../Docs/Contracts/0/get-key.md) 第 5 条、[运行预算](../../Docs/Contracts/0/runtime-budgets.md) 与 [设置](../../Docs/Contracts/0/settings.md)：

| 情形 | 预期 |
|---|---|
| 审计额度内（参考配置 128 条）连续 `GetKey` | 每次 `keyRead` |
| 审计额度用尽后的 `GetKey` | `BUSY`，并保留有效批准 |
| 排空审计事件后，以同一批准重发 | `keyRead` |
| 游标链首次签发 30 秒后用旧游标续页 | `CURSOR_STALE`（仍可辨认）或 `FORBIDDEN`（已清理，按未知游标处理），两者契约均允许 |
| 时钟故障时的请求 | `UNAVAILABLE` |

`BUSY`、`UNAVAILABLE` 等对任何方法都是合法错误码，单靠解码器无法发现错码；脚本按契约给出每步的确切预期，所以错码也会被报出。

脚本里的 `rev` 起点按契约推出：新 slot 的 `rev` 为 0，每次成功批准推进一次。前序步骤失败时，后续步骤照常执行并各自报告，第一条失败即根因。

**写入 MAC 的对照方式。** 契约测试密钥是 33 字节，`EpochMacKey` 只接受 32 字节，不能直接复算向量里的 `macHex`。因此先用测试密钥确认向量自身的规范字节与 MAC 一致，再换一把 32 字节的合成对照密钥，比较 KeyNexus 的 MAC 与参照实现（`hmac` + `sha2`）对 `canonicalHex` 的 HMAC。两者相等，说明 KeyNexus 的字段解码和规范字节构造都与契约一致。

**配对向量的范围。** 解码器逐份检查单个文档，所以按向量划分：

- 单文档、预期不是 `FORBIDDEN` 的向量，逐条判定；
- 多文档有效向量，整组有效意味着每份文档单独有效，逐份须解码成功。按组统计通过数，按文档报告失败原因。
- 其余向量（`FORBIDDEN`，或多文档无效）取决于文档之间、或文档与可信目标之间的关系，属于捆绑检查，不在单文档解码范围内，只计数。

**KeyScout 请求编码。** `request-vectors.json` 中 51 条预期接受的向量覆盖全部 14 个方法，其中 36 条是写入。每条向量的字段先经 KeyScout 的公开类型重建成请求，任何字段被 KeyScout 拒绝都算失败。编码后的帧逐条核对：

- 正文解析后的值与向量正文相同，不比较成员顺序、空白和转义写法。`operations` 按集合比较，因为契约允许任意顺序，而 KeyScout 固定按 tag 顺序写出。
- B 侧独立请求解码器 `keyfabric_contract_check::evaluate` 接受该帧，方法相同；写入的规范字节等于向量的 `canonicalHex`。
- KeyNexus 的 `decode_wire_request_frame` 接受该帧，方法相同。

预期拒绝的 149 条向量考的是解码方，不适用于编码器。值层面的拒绝（ID 尾位、标签控制字符、`ttlMs` 与 `limit` 范围等）由 KeyScout 自己的单元测试覆盖。

**KeyScout 应答解码。** 两种对照：

- **公共向量。** `response-vectors.json` 共 367 条。每条的 `context` 先换成 KeyScout 的待答请求（`Pending`）：`GetOperation` 经 `Pending::for_query` 带上原写方法，设置写带上原设置 ID 和变更种类。KeyScout 对每条的判定都须与 `expect` 一致，包括种类、错误码、`rev` 与 `leaseId`；预期 `BAD_REQUEST` 的须判为 `Invalid`，预期 `LIMIT_EXCEEDED` 的须判为 `TooLarge`。另核对：取钥以外的判定之后，`RevealBuffer` 必须为空。
- **真实宿主应答。** 上面两个应答脚本共 181 帧（43 + 138）。每帧除交独立解码器外，还按同一请求上下文交 KeyScout 判定，两者的种类、`rev` 与 `leaseId` 须一致。

**KeyScout 会话。** 同一 slot 上批准两个 grant，各由一个 `TargetSession` 驱动。请求帧全部由会话编码，经 `dispatch_wire_frame` 处理后把应答交回会话，共 8 步：

1. 两个会话各自绑定，读到同一 `rev`。
2. 顺序一：一方的 `Acquire` 先到宿主，另一方的应答先交回。先到者受理，后到者因 `ifRev` 过时得到已受理的 `CONFLICT`；两边都推进到序号 2，快照中一方为自有 lease、另一方为他人 lease。
3. 顺序二：反过来，另一方的 `CreateSetting` 先到宿主，一方的 `Renew` 应答先交回；设置写与凭证写各在自己的序号 2 结算。
4. 外写暂停时 `Renew` 得到 `UNAVAILABLE`，序号 3 不被占用；恢复外写后宿主按同一序号 3 受理。
5. 写已送达但应答丢失：会话转为结果未知并阻断新写。另开连接按原写 `GetOperation` 查到宿主已提交；重连后请求 `id` 从 1 起，新快照不结算未知写。
6. 另一会话不受阻断，继续在自己的序号 3 写入。
7. 写从未送达也按未知处理，宿主对原序号答 `notSeen`。
8. 关闭会话后，宿主上的 grant 仍可绑定查询，lease 仍在。

这里的 `GetOperation` 查询在会话之外进行，只用来证明宿主一侧的事实；会话自身的恢复见下一节。

**KeyScout 恢复。** 依据 [未知写入恢复](../../Docs/Contracts/0/write-recovery.md)（`write-recovery-2`）与 [协议](../../Docs/04-protocol.md#5-版本时钟和幂等) §5。另批准四个 grant，每个场景用一个会话。应答丢失由测试丢弃应答帧并断开连接来模拟，未送达则不投递请求帧。控制方时钟与宿主时钟各自独立。共 7 步：

1. 写已送达、应答丢失：在新连接上绑定即算一次查询尝试。查询原 `seq` 得原 `Acquire` 回执并结算，下一写用序号 2。
2. 写未送达：查询得 `notSeen`，在同一连接上原样重发一次。重发的请求体去掉 `id` 后与原写相同，请求 `id` 为 3；宿主受理。
3. 重发的应答丢失：输入已随重发交出。再开一次尝试查询，得重发的回执。
4. 宿主暂停外写时，查询照常得 `notSeen`；凭证写的重发得 `UNAVAILABLE`，会话仍为未知。再次查询仍是 `notSeen`，但输入已交出，不能再重发，写保持阻断。
5. 宿主时钟越过 60 秒结果保留期：查询得 `outcomeExpired`，原序号算作已用。须先读到新快照、再确认新意图；下一写用序号 2，宿主受理。
6. 三次尝试都在绑定后断线：重连不补额度。第四条连接不能查询，保留的输入已清除，写保持阻断。
7. 控制方时钟越过 10 秒窗口：此后绑定不再算尝试，不能查询，写保持阻断。

查询被拒（`FORBIDDEN`）、应答关联失败、时钟不可信、关闭会话等情形，由 KeyScout 自己的 `write_recovery` 测试用手写应答覆盖。

**KeyScout 配对。** 依据 [配对材料](../../Docs/Contracts/0/pairing.md)（`pairing-materials-1`）。两种对照：

- **公共向量。** `pairing-vectors.json` 共 129 条，包括 KeyNexus 单文档对照只计数的 17 条捆绑向量。KeyScout 按控制方实际的顺序判定：先逐份解码（次序：登记、定向、提议、批准、绑定说明），任一份出错即以该错误码作答；再用可信目标核对定向材料，用 `PendingOffer::restore` 载入提议，用 `PendingOffer::import` 导入批准与绑定说明。登记不参与关联。向量只给一部分文档时，缺的部分按已有文档补齐：可信目标取 `expectedTarget`，没有时取已有文档的运行期、profile 与 slot；没有提议时按目标新建，`offerId` 取自批准或绑定说明；只有绑定说明时，合成一份不含能力的批准。补齐只取已有文档中的值，所以已有文档之间的不一致仍由导入检查发现。判定须与 `expect` 一致。
- **真实宿主配对。** KeyScout 写出提议，宿主用 `wire::decode_pairing_offer_json` 读入，各字段须与写出的一致。宿主再经 `import_pairing_offer` 与 `approve_grant_with_owner` 批准，用公开编码函数写出批准和绑定说明，交 KeyScout 导入。导入结果的 grant、能力、期限、服务端证书固定值和绑定说明须与宿主批准逐项一致，所得目标直接交 `TargetSession`，须能绑定，且快照中的能力与批准一致。共三份批准：全能力加绑定说明、只读不附绑定说明，以及一份用于交叉的全能力批准。另核对：
  - 6 种交叉材料都被拒为 `FORBIDDEN`：含 `write`/`get_key` 却缺绑定说明、别的提议的批准（两个方向）、别的 grant 的绑定说明、只读批准附上别的 grant 的绑定说明、重新载入的提议导入别的提议的批准；
  - 宿主重新交付（`redeliver_grant_material`）的原材料导入结果不变；
  - 宿主的登记候选经 KeyScout 读取后，与定向材料指向同一运行期。

**KeyScout 取钥。** 依据 [取钥](../../Docs/Contracts/0/get-key.md) 与 [协议](../../Docs/04-protocol.md#4-getkey) §4。两个会话各持一个 grant，宿主用 `approve_key_read` 逐次批准，应答帧来自宿主的两道栅栏。每次交回后都核对应答帧已清零，且只有交付成功时缓冲才有内容。共 10 步：

1. 一份批准交付一次，内容与写入的 key 相同（含须转义的字符），写序号与 `rev` 不变。
2. 重复使用同一批准得 `FORBIDDEN`。
3. 另一 grant 不能使用这份批准，也不会消费它；原 grant 随后仍可读取。
4. 两个会话同时取钥，一方取消。两种应答顺序下，取消方只清理，另一方照常交付；被取消的批准不恢复。
5. 控制方时钟到达查看时限：应答只清理，批准已消费。
6. 宿主时钟经过 30 秒：批准到期，得 `FORBIDDEN`。
7. 应答丢失：重连不补发，旧批准不能再用。
8. 批准消费之后、发送准入之前凭证被替换：宿主不发应答并关闭连接，批准不恢复。
9. 写结果未知期间仍可取钥，写阻断不变。
10. 先关闭会话，迟到应答只清理。

时钟不可信、应答关联失败、句柄混用、时钟回调中断等情形，由 KeyScout 自己的 `get_key` 测试覆盖。

**KeyScout 收发帧。** 依据 [协议](../../Docs/04-protocol.md#2-帧与数据类型) §2 与 [拒绝与分帧](../../Docs/Contracts/0/pairing.md#拒绝与分帧)。控制方用 `keyscout_transport::FrameConnection` 收发，宿主用自己的 `FrameReadAccumulator` 收帧并受理。中间是一段内存字节流，不是 IPC，也没有 TLS。两项：

- 每次分别最多搬运 1、3、1 000 字节或不限，绑定、读快照、写入和取钥的结果都相同。
- 写入的应答在前缀之前、前缀中间或正文中间断线或超时：连接关闭，写转为“结果未知”；重连后查询原 `seq`，得原回执并结算。

## 未覆盖

- **其余错误路径。** `GetKey` 的硬配额（外部并发 12 项，单线程脚本无法构造）未覆盖。控制期停止只在真实端点场景 6 中核对连接与资源的归还，应答脚本不核对停止后的逐项错误码。
- **KeyNexus 侧捆绑规则。** KeyNexus 单文档对照只计数的 17 条捆绑向量，已由 KeyScout 配对对照判定；宿主导入流程对这些向量的判定未单独对照。
- **取钥应答的传输边界。** 真实端点场景 2 经 TLS 交付一次取钥；取钥的 10 步细则仍在会话之间直接交换帧。写出中途断开未在真实端点上覆盖。第 9 个场景与 C ABI 场景扣住应答用的是测试自己的服务循环，不经 `serve` 的写回路径；宿主正在写回应答时停止控制期，见真实端点对照的“写回卡住时停止”。
- **身份与登录会话。** 真实端点只核对同一用户、同一登录会话内的连接。另一账户、另一登录会话、远程客户端和容器未覆盖。
- **挂起与真实时钟。** 端点场景使用可控的合成时钟，不覆盖睡眠、休眠和平台时钟误差。
- **原写与重发都到达宿主。** 宿主对每个 grant 只允许一条已绑定连接，单线程脚本无法让原写在查询之后才到达。同一输入只生效一次，由契约恢复测试 `Tests/contract/tests/recovery.rs` 覆盖。
- **连接级行为。** 宿主侧的合包、连接时限、请求 `id` 单调等由 KeyNexus 自己的 `wire_protocol_dispatch` 测试覆盖，本目录不重复。

## 修订号

本对照依据 `credential-requests-4`、`credential-responses-4`、`pairing-materials-1` 与 `write-recovery-2`。向量文件的 `revision`，或独立应答解码器声明的修订号（`response::REVISION`）变化时，测试直接失败，需按新契约重新核对本目录的判定方式。

**真实端点。** 依据 [配对与平台约束](../../Docs/05-security.md#配对与平台约束) 与 [协议](../../Docs/04-protocol.md#2-帧与数据类型) §2。两侧经真实的命名管道或 Unix socket、同用户核验与 TLS 1.3 相连，宿主一侧是真实的 `ControlRuntime`。前 7 个场景在同一进程的不同线程中运行，第 8–10 个场景的宿主在另一个进程里：

1. 宿主发布登记后，KeyScout 的 `discover` 能找到；撤下后找不到。
2. 两个控制方各自配对并绑定，读到同一 `rev`。先到的写入被受理，按旧 `rev` 写入的得到冲突；受控取钥交付一次；断线重连后沿用原写序号。
3. 同一 slot 上 8 个控制方同时绑定，各连续请求 300 次，没有连接因未轮到而中断。
4. 宿主证书与批准不符时，控制方拒绝；客户端身份与提议不符时，宿主在握手中拒绝；停止监听后返回“无人监听”。
5. 撤权后，已有连接的下一次请求被拒，同一身份的新连接止于握手；宿主时钟越过空闲期后连接由宿主关闭，可以重连；停机不被空闲连接拖住。
6. 停止控制期前，客户端分别保持静默、仅写出握手记录头、握手后未绑定、绑定后空闲和连续请求。确认至少一次请求成功及连接名额就位后，核对 1 秒内停止，名额、登记与授权全部归还，旧身份查不到信任根。同一宿主随即开启新的控制期，重新配对后可用，外部值没有留下。未观测宿主是否已读取握手头，也不保证停止瞬间有在途请求。
7. 一个 `Scout` 管理同一宿主的三条配置，分别有零个、一个和两个模型。三条逐一配对；一批写入中用过时 `rev` 的那项得到冲突，其余生效；各会话只取到自己写入的值；撤销其中一份授权不影响另外两份。整体停止后，未完成的提议作废，会话拒绝新调用，宿主上的授权与外部值保留。
8. **宿主先退出，再尝试写入。** 确认宿主进程已被强制结束后，在既有连接上尝试写入失败，控制方保守记录为“结果未知”，不会自行重发。宿主此时没有收到这次写入，所以本场景不能证明“宿主已收件而未应答”，那种情况见第 9 个场景。留下的登记仍被列为候选，但端点无人监听。另起的宿主是新实例，旧授权与外部值都不恢复，重新配对后可用。宿主撤权后，同一身份无法重连，重新配对后恢复。正常停机时，宿主只撤下自己的登记，不动别人留下的。
9. **宿主已执行写入，控制方没拿到应答**（[#188](https://github.com/lalanbv/KeyFabric/issues/188)）。控制方是 KeyScout 运行期给出的 `ScoutSession`，连接、绑定和是否重发都由它自己决定。宿主子进程对指定连接改用测试自己的服务循环：它和 `TlsAcceptor::serve` 一样经公开的 `WireConnection` 驱动，只把写入的应答扣住不发。宿主报告扣住时，控制方仍在等应答；宿主自己的快照显示 `rev` 恰好加一、`credentialRev` 已有值，由此确认已受理并执行，不从控制方的错误倒推。之后分两种结局：
   - 宿主放开，不带应答关闭连接：控制方报告结果未知。宿主对解密后的字节另行拆帧，整条连接上只有一次 `BindTarget` 和一次 `Acquire`，没有多余字节；关闭前连续 200 毫秒没有新内容。再次写入在连接之前就被拒，宿主没有接到新连接。使用方调用 `recover` 后，宿主多接到一条连接，控制方得到原 `seq` 的回执并结算，宿主仍只执行过一次。
   - 宿主扣着应答时被强制结束：控制方同样报告结果未知。另起的宿主是新实例，旧授权连不上，`recover` 失败，结果仍是未知。新实例没有旧的外部值，这也不作为旧写入的结果。

   宿主端点只看得到到达它的内容。没有到达的发送尝试由 KeyScout 自己的 `a_write_without_a_reply_was_offered_to_the_stream_once` 核对：它记录每一次交给流的字节（含失败的调用）和每一次连接，不同的应答丢失方式都只有一次写入。

10. **只凭定向材料使用私有 slot**（[#58](https://github.com/lalanbv/KeyFabric/issues/58)）。宿主唯一的 slot 从一开始就是私有的，宿主给不出登记内容，`discover` 始终找不到它。控制方只凭宿主交来的定向材料，用 KeyScout 运行期配对，随后查询和写入。
   - 带取钥的授权批不下来；同一目标去掉取钥就能批准。控制方照样请求取钥时被拒，缓冲保持为空。
   - 关闭配对后，新的提议被拒，已有授权照常查询。关闭查询立即生效；恢复后仍在原连接上继续，宿主没有接到新连接。
   - 撤权后，已有连接的下一次请求被拒，它写入的外部值随之清除；重新配对后恢复。
   - 宿主换一个控制期：实例与代际都更换，仍不发布登记；旧会话找不到端点，按旧材料的提议被拒，拿到新的定向材料并重新配对后可用。最后正常停机，新旧两个实例都不留文件。

   两个进程属于同一系统用户，定向材料经测试管道交付。不覆盖跨账户，也不代表宿主的可信交付界面已经实现。

第 8–10 个场景的宿主子进程从创建起就由夹具负责回收（[#157](https://github.com/lalanbv/KeyFabric/issues/157)）。无论正常退出、被强制结束还是中途失败，都先结束子进程、收取退出状态，再收回读输出的线程。等宿主的首行、等每次应答、等正常退出，各有 20 秒上限。夹具必须在截止前观察到结果，轮询间隔取剩余预算与 10 毫秒的较小值。即使应答已排队或退出状态已缓存，到达截止点也按超时处理（`expired_waits_reject_even_ready_results`）。清理和进程调度用时另计。`a_host_child_is_always_reclaimed` 用替身子进程核对七种结局，包括一言不发就退出、首行无效、输出无法按 UTF-8 读取、一直沉默（等回应和等退出各一次）、正常退出、被强制结束。每种结局都核对了退出状态已收取、读线程已结束，原来的失败信息照旧传出。

**设置共享与复制**（KF-15 的控制方部分，与前 7 个场景在同一进程）。依据 [设置契约](../../Docs/Contracts/0/settings.md) 与 [共享说明](../../Docs/15-visibility-getkey-sharing-hotreload.md)。甲、乙管理同一目标，丙管理同一应用的另一个目标，且与甲属于同一所有者。全程经 `ScoutSession` 发请求，共享与删除由宿主的公开入口完成：

- 未共享时互相看不到。只给查看权时不能复制，也不能修改。获准复制后，过时的源版本得到冲突，正确的版本得到独立副本。
- 副本没有绑定、凭证关系和共享权限，模型 ID 全部重新分配，目录证据清空。此后双方的修改互不影响。
- 撤下共享后立即看不到，已有副本保留。宿主删除后重建同名设置，不继承原来的共享。
- 每个授权的 8 个结果槽用满后，该授权的下一次写入返回 `BUSY`，另一方照常；保留期过后恢复。第 9 条草稿返回 `LIMIT_EXCEEDED`。被拒的写入不占用序号。
- 丙始终看不到第一个目标的设置，拿着设置 ID 也被拒绝。移除甲的授权后，乙的副本和丙的会话照常。
- 全部设置写都不改变 slot 的 `rev`，外部凭证写关闭时也能进行。

未覆盖：设置写的应答丢失与恢复、并发复制同一来源、批准 `use` 后的实际发送，以及超过一页字节预算的列表。

**C ABI**（[#333](https://github.com/lalanbv/KeyFabric/issues/333)，KF-18，与前 7 个场景在同一进程）。依据 [C ABI](../../Docs/12-rust-sdk.md#4-c-abi-与动态库) 与 [keyscout.h](../../KeyScout/crates/keyscout-ffi/include/keyscout.h)。控制方只调用 `keyscout-ffi` 导出的 C 函数，由 Rust 测试直接链接，不是另一种语言，也不经动态库加载：

- 发现、定向材料、配对、绑定说明、快照。暂停外写时写入被明确拒绝，过时的 `rev` 得到冲突，随后写入、换钥、续期、释放。取钥一次批准交付一次，先取消的不发请求。撤销授权后读取失败。
- 宿主执行了写入而应答没有送达：得到 `KF_UNKNOWN_RESULT`，期间拒绝新写入，恢复后取回原序号的结果，`rev` 只前进一次。
- 取钥等待应答时由另一线程取消，随后宿主断开：缓冲为空，等待期间会话、批准与运行期都不能释放，之后会话仍可用。
- 设置方法：建草稿、五种修改、复制、预览，按每页 1、16、40 条的容量各读一遍。旧的设置版本得到冲突；保留的结果满 8 条后得到 `KF_BUSY`，不消耗序号，保留期过后继续；列表变化后旧游标得到 `KF_EXPIRED`；授权不含预览的控制方一律被拒。slot 的 `rev` 不变。
- 批次：三个 slot 各一项，全部十一种写入都经批次执行一次以上，并核对落在各自的 slot、lease、设置和模型上。过时的 `rev` 只使自己那一项冲突。
- 批次的第一项被扣住应答时由另一线程取消：第一项结果未知，由它自己的会话恢复，写入只生效一次；其余两项没有开始，也没有用掉序号。等待期间批次句柄、三个会话与运行期都不能释放。

另有 Go 程序经动态库对同一个宿主子进程走一遍，见 [go-scout](../go-scout/README.md)。

**时钟失信时退场**（[#195](https://github.com/lalanbv/KeyFabric/issues/195)，与前 7 个场景在同一进程）。两个控制方都已绑定，其中一个写过外部值，之后都不再发请求。让宿主的合成时钟报错，不调用任何停止入口：核对宿主在 1 秒内自行结束两条连接，原因由宿主给出且至少一条为 `ClockFault`，控制期离开 `Serving`。宿主本身继续服务，本地管理可用。时钟恢复后，旧控制期仍为失信，也不接待旧身份。显式停止后，名额、登记与授权全部归还；同一宿主随即开启新的控制期，重新配对后可用，外部值没有留下。时钟是合成的，不覆盖真实睡眠、休眠，也不说明系统多快能发现失信。

**写回卡住时停止**（[#176](https://github.com/lalanbv/KeyFabric/issues/176)，与前 7 个场景在同一进程）。KeyScout 每次发完请求都会读应答，所以这里的控制方是 rustls 的普通客户端，用合成证书走宿主的配对流程。它绑定后接连发 `GetSlot`、从不读应答；以送出的请求连续 200 毫秒不再增长作为写回停滞的间接证据。此时停止控制期，核对 1 秒内停止（宿主给这次写入的期限约 2 秒），连接的结束原因由宿主给出，名额、登记与授权全部归还，同一宿主随即开启新的控制期，KeyScout 重新配对后可用。另在连续写入中途触发异常，检查宿主仍存活时守卫已停止控制期并回收写入线程。

真实端点报告保留 1–10 号场景，另列时钟失信、异常清理和八轮写回停滞核对。每轮使用独立宿主。发出过请求后，连续 200 毫秒未观察到发送数增加，检查写入线程尚未结束、已绑定名额仍占一个，再复读计数。计数有进展则重新观察。这个条件不能直接证明内核写入所处的阶段。

成功时读取同一行 `KF176` 输出。两个数组按执行顺序一一对应，均从本轮调用 `stop_control` 前的同一个单调时刻起算，单位为纳秒。

- `stop_ns` 记录调用返回耗时。每轮须成功且小于一秒。
- `drained_ns` 记录确认连接由宿主结束、连续写入线程已收回、两池与在途请求、授权及登记归零、监听线程已收回的累计耗时。包含夹具轮询与调度，不含下一控制期的启动和配对。随后必须确认新实例不同并重新配对、绑定成功。

仅采用整个用例通过且两个数组各有八项的结果。按平台与工具链分列全部读数和最大值，不从八轮推算生产环境的尾部分位数。

宿主证书在 `start_control_with_identity` 的回调中按预留的实例生成，客户端根证书在每次握手时经 `ControlRuntime::client_ca_der` 查询。测试不改动配对材料，也不另存信任根。

运行时会在本用户真实的运行目录中短暂发布一份合成登记，结束时撤下，并删除由它新建的空目录；Linux 使用临时的 `XDG_RUNTIME_DIR`。
