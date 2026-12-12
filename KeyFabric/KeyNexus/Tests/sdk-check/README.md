# KeyNexus SDK 独立核对

本目录由 B 维护，测试只调用 KeyNexus SDK 的公开 API，预期取自公开标准或独立参照实现。不读取 SDK 内部状态，也不用 SDK 的输出反推预期。本 crate 自成工作区，不改动 SDK 工作区的清单与锁文件。参照实现只作为开发依赖引入，不进入 SDK 的依赖树。

通过这些检查只说明所列接口与参照一致，不表示 SDK 已冻结、已通过安全审计或可用于生产。

## 复跑

从 `KeyFabric/KeyNexus/` 或独立 KeyNexus 镜像根目录执行，要求 Rust 1.85+：

```bash
cargo test --manifest-path Tests/sdk-check/Cargo.toml --locked
```

## 覆盖

| 测试 | 对象 | 预期来源 |
|---|---|---|
| `crypto_reference` | `keynexus_core::{sha256, hmac_sha256, constant_time_eq_32}` | 见下 |

`crypto_reference` 的预期来源：

- `sha256`：FIPS 180-4 示例（空串、`abc`、56 字节、112 字节）与一百万个 `a`。另与 RustCrypto `sha2` 逐长度对照，覆盖 0–1024 字节的每个长度和 64 KiB 附近，含各填充与分组边界。
- `hmac_sha256`：RFC 4231 第 4 节全部七个用例，其中用例 5 只比较公布的 128 位。另与 RustCrypto `hmac` 对照，密钥 0–200 字节，各配 13 种数据长度。测试还核对：密钥长于 64 字节时，结果等于以其摘要作密钥；恰为 64 字节时直接使用该密钥。
- `constant_time_eq_32`：相等时为真；任一字节任一位不同，两种参数顺序都为假。

未覆盖：

- 512 MiB 以上输入的长度字段；
- 实际执行时间是否与数据无关（本测试只核对结果）；
- 状态清零。
