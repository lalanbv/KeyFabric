# KeyScout

KeyScout 是 KeyFabric 规划的原生 Rust「插头」SDK。它发现显式登记的 KeyNexus 实例，为指定 `(instanceId, epoch, profileId, slotId)` 和获批 grant 建立独立 `TargetSession`，按授权查询状态、接管、轮换或释放租约。一个 KeyScout 可管理多个目标，多个管理应用也可各自集成 KeyScout 并管理同一 slot；每个会话的身份、权限、操作序号与秘密缓冲区独立。

> Controller-side SDK proposal for discovering opt-in KeyNexus instances and making authorized credential changes.

- 协议和 SDK 处于设计阶段。CC Switch 和 magpie 尚未集成 KeyScout，目前无法发现或完整接管 KeyNexus 目标。[接入等级与验收要求](https://github.com/lalanbv/KeyFabric/blob/main/Docs/06-integration.md)
- KeyScout 使用无密钥状态反馈；同一 slot 以共享版本识别写冲突，不自动覆盖其他控制方。不发现私有本地条目，也不读取或修改宿主当前选择的 Key 和模型。[多控制方接管](https://github.com/lalanbv/KeyFabric/blob/main/Docs/10-multi-control.md) · [原生 AI 接入](https://github.com/lalanbv/KeyFabric/blob/main/Docs/13-native-ai-onboarding.md)
- 同一产品可用 KeyNexus 开放自身受管入口，再用 KeyScout 管理其他应用。两个角色独立配对、授权和关闭，不共享或自动转发密钥。[双角色设计](https://github.com/lalanbv/KeyFabric/blob/main/Docs/14-existing-app-integration.md#5-同一个产品可同时做宿主和控制器)
- 本仓库发布主库中的对应 subtree。请在主库提交问题和变更。[KeyFabric 源目录](https://github.com/lalanbv/KeyFabric/tree/main/KeyScout)
