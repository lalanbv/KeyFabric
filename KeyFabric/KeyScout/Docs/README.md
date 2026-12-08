# KeyScout 开发文档

KeyScout 负责控制器侧发现、配对、会话隔离和已授权操作。控制器当前处于 SDK 设计阶段。

- [Rust 应用 API](rust-sdk.md) 说明候选选择、`TargetSession`、控制器插件、交付取消和排空。
- 协议字段、状态和权限遵循 [KeyFabric 本机协议](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/04-protocol.md) 和 [未知写入恢复契约](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/Contracts/0/write-recovery.md)。
- 双端写入恢复与帧向量从 KeyFabric 主仓库复跑。 [公共契约验收](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/i0-contract-checks.md)
