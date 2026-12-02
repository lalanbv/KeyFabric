# KeyNexus

KeyNexus 是 KeyFabric 规划的原生 Rust「插座」SDK。应用无需 KeyScout 即可设置私有 API Key、选择模型并通过已有客户端或可选的 Rust 请求适配器调用 AI。在真实请求边界启用受管入口后，用户也可选择外部管理的 Key，原有私有 Key 仍保留且不会对外开放。

> Host-side SDK proposal for opt-in, scoped API key configuration.

- 协议和 SDK 处于设计阶段。私有模式不创建控制监听；可选 AI 适配器只执行宿主已选定的请求，不做路由、代理或故障转移。[原生 AI 接入](https://github.com/lalanbv/KeyFabric/blob/main/Docs/13-native-ai-onboarding.md)
- 已有 API Key 功能的宿主保留原设置、存储和客户端配置，只为已验证的真实请求入口加入独立受管选项；本地无需装 KeyScout。[既有应用接入](https://github.com/lalanbv/KeyFabric/blob/main/Docs/14-existing-app-integration.md)
- 同一 `(instanceId, epoch, profileId, slotId)` 的受管入口可授权多个控制方。对同一 slot 的本地与外部写入共享提交点，最多一个活动租约；宿主可暂停外写或逐个撤销。外部接口不返回已有密钥。[多控制方接管](https://github.com/lalanbv/KeyFabric/blob/main/Docs/10-multi-control.md) · [Rust SDK 契约](https://github.com/lalanbv/KeyFabric/blob/main/Docs/12-rust-sdk.md)
- 本仓库发布主库中的对应 subtree。请在主库提交问题和变更。[KeyFabric 源目录](https://github.com/lalanbv/KeyFabric/tree/main/KeyNexus)
