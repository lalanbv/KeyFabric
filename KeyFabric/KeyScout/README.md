# KeyScout

KeyScout 是 KeyFabric 规划的原生 Rust「插头」SDK。它发现显式登记的 KeyNexus 实例，为指定 `(instanceId, epoch, profileId, slotId)` 和获批 grant 建立独立 `TargetSession`。一个 KeyScout 可为同一应用提议多条配置，宿主逐条确认实际端点；其后 Scout 按独立权限设 Key、编辑自己的模型，也可管理多个应用。多个管理应用可各自装载 KeyScout 管理同一 slot，会话身份、权限、序号和秘密缓冲区隔离。[多配置设计](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/17-multi-config-catalog.md)

> Controller-side SDK proposal for discovering opt-in KeyNexus instances and making authorized credential changes.

从控制器 API、独立会话和退出顺序开始。 [KeyScout 文档](Docs/README.md)

- 协议和 SDK 处于设计阶段。工作区目前只有 `keyscout-types`（带校验的 ID、标签、版本与请求取值）和 `keyscout-core` 的 `keyfabric/0` 请求编码（`credential-requests-4`）、按待答请求核对的应答解码（`credential-responses-4`），不含 I/O 的 `TargetSession`（序号、唯一待决写、按 `write-recovery-2` 的未知写恢复、快照，以及可取消的 `GetKey` 交付），按 `pairing-materials-1` 的配对材料读写与导入核对，以及 `keyscout-transport` 的登记扫描、端点打开、对端同用户核验（Windows 与 Linux）、按批准中的证书固定值建立的 TLS 1.3 连接，以及单次收发帧；已在测试中经真实端点与另一进程里的 KeyNexus 控制运行期通信，尚未完成平台验收。`keyscout-ffi` 以 C ABI 提供发现、配对、凭证写入、恢复、取钥与设置方法，ABI 未冻结。CC Switch 和 magpie 尚未集成 KeyScout，目前无法发现或完整接管 KeyNexus 目标。[接入等级与验收要求](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/06-integration.md)
- 路由、聚合和路由组中的 API Key 仍按实际受众逐 slot 授权。管理网关入口不等于管理上游成员；v0 不把组当授权，也不经 Scout 执行路由策略。[路由兼容合同](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/KeyNexus/Docs/11-routing.md)
- 草案支持获准的私有定向接入，不自动发现私有 slot。公有 `GetKey` 需独立授权与当次批准，普通状态和回执无秘密。可获准预览、共用、复用或复制设置，仅编辑本方对象；不替宿主选择或选路。结果丢失按原序号查询，不跨运行期重放。[访问与共享](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/15-visibility-getkey-sharing-hotreload.md) · [多控制方接管](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/10-multi-control.md)
- 查看操作取消或会话关闭后，未交付的 `GetKey` 结果须清理且不重试。关闭 Scout 会话不会撤销宿主的 grant 或 lease。[取钥、撤权与关停边界](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/20-release-readiness.md)
- 同一产品可用 KeyNexus 开放自身受管入口，再用 KeyScout 管理其他应用。两个角色独立配对、授权和关闭，不共享或自动转发密钥。[双角色设计](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/14-existing-app-integration.md#5-同一个产品可同时做宿主和控制器)
- 本仓库发布主库中的对应 subtree。请在主库提交问题和变更。[KeyFabric 源目录](https://github.com/lalanbv/KeyFabric/tree/main/KeyFabric/KeyScout)
