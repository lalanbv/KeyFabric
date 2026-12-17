# KeyScout 开发文档

KeyScout 负责控制器侧发现、配对、会话隔离和已授权操作。控制器当前处于 SDK 设计阶段，工作区已有请求编码、应答解码、不含 I/O 的 `TargetSession`（含未知写恢复与取钥交付）、配对材料核对，以及登记扫描、端点打开、对端同用户核验和收发帧。已能按批准中的证书建立 TLS 1.3 连接；已在测试中经真实端点与另一进程里的 KeyNexus 控制运行期通信，尚未完成平台验收。

- [Rust 应用 API](rust-sdk.md) 说明候选选择、`TargetSession`、控制器插件、交付取消和排空。
- 协议字段、状态和权限遵循 [KeyFabric 本机协议](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/04-protocol.md)、[未知写入恢复契约](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/Contracts/0/write-recovery.md) 和 [配对材料契约](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/Contracts/0/pairing.md)。
- 在本目录根执行 `cargo test --locked` 运行 SDK 自身测试。与公共向量、KeyNexus 解码器的逐条对照放在主仓库 [跨 SDK 向量对照](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Tests/interop/README.md)。
- 双端写入恢复与帧向量从 KeyFabric 主仓库复跑。 [公共契约验收](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/i0-contract-checks.md)
