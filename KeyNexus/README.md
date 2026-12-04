# KeyNexus

KeyNexus 是 KeyFabric 规划的原生 Rust「插座」SDK。应用无需 KeyScout 即可设置、查看和选择 API Key，按当前 Base URL 和协议测试连接、获取模型，并通过已有客户端或可选 Rust 适配器调用 AI。一个应用可并列原有、自设和同一 Scout 管理的多条外部配置，每条配置可关联零到多个模型，由宿主用户选择。[多配置设计](https://github.com/lalanbv/KeyFabric/blob/main/Docs/17-multi-config-catalog.md)

> Host-side SDK proposal for opt-in, scoped API key configuration.

- 协议和 SDK 处于设计阶段。纯本地运行不创建控制监听；AI 适配器不负责路由、代理或故障转移。[端点及模型](https://github.com/lalanbv/KeyFabric/blob/main/Docs/16-provider-catalog.md)
- 可选 Rust 宿主模块拟原生兼容 CC Switch 的直连、路由、聚合，以及 magpie 的路由和路由组。真实发送方按所选绑定逐次准入；入口与网关成员分开，调度和转发仍由数据面执行。[路由兼容合同](https://github.com/lalanbv/KeyFabric/blob/main/Docs/11-routing.md)
- 已有宿主可保留原设置、存储和客户端，也可显式采用指定原有条目。原生应用按真实请求边界热更新。[既有应用接入](https://github.com/lalanbv/KeyFabric/blob/main/Docs/14-existing-app-integration.md)
- Slot 策略可原位切换：私有可按开关定向授权、查询和管理，不自动发现或外部取钥；公有 `GetKey` 需独立授权与当次批准。多个控制方各用 grant、序号与结果。外部活动 Key 不落盘、不随重启恢复。[访问策略](https://github.com/lalanbv/KeyFabric/blob/main/Docs/15-visibility-getkey-sharing-hotreload.md) · [Rust SDK](https://github.com/lalanbv/KeyFabric/blob/main/Docs/12-rust-sdk.md) · [恢复合同](https://github.com/lalanbv/KeyFabric/blob/main/Docs/18-implementation-review.md#持久化与恢复)
- 急停立即阻断该 slot 的新准入。保存的 Nexus Key 可在下次启动应用，无需重输。自动恢复须有宿主批准和完整退场证据。[恢复合同](https://github.com/lalanbv/KeyFabric/blob/main/Docs/18-implementation-review.md#可选的本地自动恢复)
- 本仓库发布主库中的对应 subtree。请在主库提交问题和变更。[KeyFabric 源目录](https://github.com/lalanbv/KeyFabric/tree/main/KeyNexus)
