# `keyfabric/0` · 凭证请求契约候选

**`credential-requests-1`，未冻结。** 本切片覆盖 `BindTarget`、`Acquire`、`Rotate`、`Renew`、`Release`、`GetOperation` 的**请求帧**及四种凭证写的内存幂等输入。不改变[协议草案](https://github.com/lalanbv/KeyFabric/blob/main/Docs/04-protocol.md)中的权限。不能据此启用控制、宣称 SDK 互操作或放行 I0。

## 请求帧

`request-schema.json` 定义封闭对象：`request` 中每项恰出现一次，`method` 必须是 `methods` 的成员，`params` 按该方法的 `fields` 校验。字段顺序不影响解码；重复字段按**解码后**的成员名判定。`pattern` 匹配整个字符串；`maxDecimal` 是 ASCII 十进制 `u64` 的数值上限；`integer` 指 JSON 的整数记法，不接受小数、指数、布尔值或字符串。`id16` 限 22 个字符，末符号 `A/Q/g/w` 保证多余位为零。`seq` 与连接 `id` 非零；序号是否连续属于运行态，不由本切片判定。

候选帧为 4 字节大端无符号正文长度和精确该长度的 UTF-8 对象。正文首末字节分别为 `{`、`}`，允许内部 JSON 空白；拒绝外层填充、BOM、截断、无效 UTF-8、非对象、深度超限和字段不合规。根对象深度为 1，数组也计入。离线对照器每次只接受**一个已切出的完整帧**；串流的拆包、合包与安全应答判定不在本切片。

先校验长度前缀（超过上限时不读正文），再校验实际长度、JSON 和类型。向量中的 `LIMIT_EXCEEDED` 表示声明的帧长超限；其余结构拒绝记 `BAD_REQUEST`。这是**离线分类**，不是越过认证直接返回 wire 错误的规则。完整应答/错误优先级、`GetSlot`、`GetKey`、目录、配对材料以及未知结果的恢复状态机仍待补齐；尤其 `GetOperation` 的可解析性不表示 `notSeen` 允许下一次写。

## 凭证写的规范字节

对已验证的写请求，按顺序拼接，**不**加入 JSON 字节、连接 `id` 或帧长度：

1. 域分离字节 `keyfabric/0/write` 加一个 `00`。
2. `instanceId`、`epoch`、`profileId`、`slotId`、`grantId`；ID 为解码的 16 原始字节，`profileId` 为 `u16` 大端字节数加原 ASCII 字节。
3. `seq` 为 `u64` 大端，接一个方法 tag 字节（`Acquire=1`、`Rotate=2`、`Renew=3`、`Release=4`）。
4. 按该方法在 schema 的 `fields` 顺序、略过已编码的 `seq` 写余下参数。`ifRev` 为 `u64` 大端；`ttlMs` 为 `u32` 大端；`leaseId` 为 16 原始字节；`mode` 用一个 tag 字节（`unleased=0`、`replace=1`）；`apiKey` 用 `u16` 大端字节数加**解码后的**原 ASCII 字节。

只用 `HMAC-SHA-256` 计算上述字节的 MAC。重排字段、改变 JSON 合法转义或换连接 `id` 不改变 MAC；不折叠其他有意义的差异。生产草案要求每 epoch 独立随机 MAC Key、规范明文和 MAC 只在受控内存中使用。本目录的 Key、ID、正文及 MAC **全为合成测试资料**，对照工具不处理真实凭证，不是生产编解码器。

## 对照向量

`request-vectors.json` 固定 `prefixHex` 和精确正文（`body` 解码为字符串后以 UTF-8 编码；`bodyHex` 可表示非 UTF-8 原始字节）。`padAfterOpen` 如存在，则在正文首字节后插入指定数量的 ASCII 空格。每条向量只给方法或拒绝分类；写方法另给预期规范字节和固定测试密钥的 HMAC。预期按上述布局独立组装，不由被测解码器生成。
