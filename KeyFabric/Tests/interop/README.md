# 跨 SDK 向量对照

用公共契约向量和 B 侧独立应答解码器核对 KeyNexus 的公开线协议接口，属于 KF-04 独立互操作对照。A 线检查页 [I7 线协议桥接](../../KeyNexus/Docs/i7-wire-plugin-and-feature-checks.md) 与 [I7 应答核对](../../KeyNexus/Docs/i7-subscription-policy-impact-and-wire-response-checks.md) 记录的“请求向量 197/197、配对单文档 108/108、真实线帧 20/20”是线下核对结果。本目录把这些核对，以及写入 MAC 的对照，放进 CI，每个 PR 都会复跑。

请求与配对材料的预期取自 `KeyFabric/Contracts/keyfabric/0/` 的向量文件；应答帧由 `KeyFabric/Tests/contract` 的独立解码器按 `credential-responses-4` 判定，每步的预期种类由契约文字推出。两者都不从 KeyNexus 的输出反推。输出只打印向量或步骤名称，不打印帧、规范字节、MAC 或 key。

## 复跑

在仓库根目录执行：

```bash
cargo test --manifest-path KeyFabric/Tests/interop/Cargo.toml --locked -- --nocapture
```

本目录依赖 `KeyFabric/KeyNexus/` 子树中的 crate，只在总仓运行，不随 SDK 镜像发布。

## 覆盖

| 测试 | 被测接口 | 判定 |
|---|---|---|
| `every_request_vector_decodes_to_the_expected_method_or_error` | `keynexus_host::wire::decode_wire_request_frame` | `request-vectors.json` 每条向量：预期接受的须解码为同一方法，预期拒绝的须给出同一错误码 |
| `every_write_vector_macs_over_the_contract_canonical_bytes` | `keynexus_core::EpochMacKey` 的 7 个写方法 MAC | 带 `canonicalHex` 的每条写向量：KeyNexus 按解码出的字段算出的 MAC，须等于参照 HMAC-SHA-256 对向量规范字节的结果 |
| `single_document_vectors_decode_like_the_contract` | `keynexus_host::wire` 的五个配对材料解码函数 | `pairing-vectors.json` 的单文档向量：有效的须解码成功，无效的须给出同一错误码；`registryName` 与 `expectedTarget` 一并核对 |
| `every_scripted_response_frame_passes_the_independent_decoder` | `ControlRuntime::dispatch_wire_frame` 与 `handoff_get_key_wire_frame` | 按脚本发出 27 次请求，每帧应答交 `response::evaluate`，须判为契约规定的种类 |

**应答脚本。** 用公开接口搭宿主与控制运行期，批准两个 grant，覆盖全部 14 个方法：

- `BindTarget`；`GetSlot` 的基线、自有租约、他方租约三种视图；
- `Acquire` / `Rotate` / `Renew` / `Release` 成功，其中 `rev` 逐次加一，`Acquire` 带 `leaseId`；
- 过期 `ifRev` 的业务冲突（`complete` 内 `CONFLICT`）、同序号不同输入（`SEQ_REUSE`）、跳号（`SEQ_GAP`）；
- `GetOperation` 的原冲突、`notSeen`、`SEQ_GAP`、设置写回执，以及保留期过后的 `outcomeExpired`；
- `GetKey` 经两道发送栅栏写入专用缓冲后的应答；
- `CreateSetting`、`UpdateOwnSetting`（`addModel` 与版本冲突）、`CopySetting`、`PreviewConfig`、`ListSettingModels`，以及 `ListSettings` 的首页和续页。

脚本里的 `rev` 起点按契约推出：新 slot 的 `rev` 为 0，每次成功批准推进一次。前序步骤失败时，后续步骤照常执行并各自报告，第一条失败即根因。

**写入 MAC 的对照方式。** 契约测试密钥是 33 字节，`EpochMacKey` 只接受 32 字节，不能直接复算向量里的 `macHex`。因此先用测试密钥确认向量自身的规范字节与 MAC 一致，再换一把 32 字节的合成对照密钥，比较 KeyNexus 的 MAC 与参照实现（`hmac` + `sha2`）对 `canonicalHex` 的 HMAC。两者相等，说明 KeyNexus 的字段解码和规范字节构造都与契约一致。

**配对向量的范围。** 解码器逐份检查单个文档，所以按向量划分：

- 单文档、预期不是 `FORBIDDEN` 的向量，逐条判定；
- 多文档有效向量，整组有效意味着每份文档单独有效，逐份须解码成功；
- 其余向量（`FORBIDDEN`，或多文档无效）取决于文档之间、或文档与可信目标之间的关系，属于捆绑检查，不在单文档解码范围内，只计数。

## 未覆盖

- **应答的错误分支。** 脚本只走到 `SEQ_REUSE`、`SEQ_GAP` 和业务冲突；`FORBIDDEN`、`BUSY`、`UNAVAILABLE`、`CURSOR_STALE`、`LIMIT_EXCEEDED` 等顶层错误还没有覆盖。
- **捆绑规则。** 上面只计数的配对向量需要按文档之间的关系判定，归 Scout 侧配对检查（KF-11）与宿主导入流程。
- **连接级行为。** 拆包合包、连接时限、请求 `id` 单调等由 KeyNexus 自己的 `wire_protocol_dispatch` 测试覆盖，本目录不重复。

## 修订号

本对照依据 `credential-requests-4`、`credential-responses-4` 与 `pairing-materials-1`。向量文件的 `revision`，或独立应答解码器声明的修订号（`response::REVISION`）变化时，测试直接失败，需按新契约重新核对本目录的判定方式。
