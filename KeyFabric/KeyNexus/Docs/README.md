# KeyNexus 开发文档

KeyNexus 负责宿主侧本地配置、授权受理和逐请求准入。Rust SDK 处于设计阶段，I0 运行时夹具可独立复跑。

| 文档 | 内容 |
|---|---|
| [Rust 应用 API](rust-sdk.md) | 宿主句柄、准入缓冲、宿主插件及可选控制运行期。 |
| [原生 AI 接入](13-native-ai-onboarding.md) | 本地设置、选择配置和模型以及首次发送流程。 |
| [Base URL、协议测试与模型目录](16-provider-catalog.md) | 认证绑定、可信连接、操作证据及模型分页。 |
| [原生路由兼容](11-routing.md) | 路由投影、绑定叶子和实际发送边界。 |
| [对话固定与热路由](21-conversation-continuity.md) | 模型固定、回合变更及上下文迁移。 |
| [I0 运行时验收](i0-runtime-checks.md) | 时钟、HTTPS 交接、代际、容量和排空的复跑命令，以及性能基线方法。 |
| [I1 本地切片复跑](i1-local-checks.md) | KF-08 本地状态核与 KF-09 参考宿主本地回环 HTTPS 切片的独立复跑说明。 |
| [I2 控制受理复跑](i2-control-checks.md) | KF-10 Nexus 控制受理、多 grant、CAS、回执恢复、逐行建档与专用 GetKey 双栅栏的独立复跑说明。 |
| [I3 既有路径与真实发送复跑](i3-existing-and-send-checks.md) | KF-13 Existing/本地/受管/NoAuth 并存、作用域排空切换、禁止静默回退与回环 HTTPS 验收说明。 |
| [I3 目录提交与探测门禁复跑](i3-catalog-and-probes-checks.md) | KF-14 宿主目录两阶段提交、分页代际、隔离键、并发/缓存预算与无钥/计费探测边界验收说明。 |
| [I3 供应商方言适配复跑](i3-provider-dialect-checks.md) | KF-14 可选 `keynexus-ai` 的 OpenAI、Anthropic 与 Gemini 原生候选实现、结果含义、回环假上游用例与未验证范围。 |
| [I3 设置所有权与目录复跑](i3-setting-ownership-checks.md) | KF-15 设置所有权、对象 ACL、安全复制、分页游标、共用回执池与 `use` 准入验收说明。 |
| [I4 可控回合与连续性复跑](i4-controlled-turns-checks.md) | KF-16 固定叶子、显式跟随、换钥/取消回合栅栏与 G19 迁移边界验收说明。 |
| [I5 本地保存与条件恢复复跑](i5-local-persistence-checks.md) | KF-19 可选本地保存、显式应用、耐久停用/删除、外写互斥与 G13 故障注入验收说明。 |
| [KF-19 本地持久化后端威胁模型与设计审查](22-local-persistence-threat-model.md) | 生产后端选择前的安全边界、故障语义、候选平台及逐后端 G13 验收门槛。 |
| [I5 路由投影安装与准入复跑](i5-routing-projection-checks.md) | KF-17 宿主路由草稿审批、单次安装票据、逆序意图栅栏、预索引投影与零分配路由准入验收说明。 |
| [I5 CC Switch 名字映射复跑](i5-cc-switch-route-map-checks.md) | KF-17 把 CC Switch 的聚合名字、默认项与故障转移队列转成路由草稿的候选映射、拒绝条件与未验证范围。 |
| [I6 宿主插件与 FFI 回调边界复跑](i6-plugin-and-ffi-boundary-checks.md) | 宿主最小权限插件接口、`RequestAdmitter` 与 FFI 回调注销排空守卫（G16）验收说明。 |
| [I6 宿主 C ABI 复跑](i6-host-c-abi-checks.md) | KF-18 `keynexus-ffi` 的范围、受管请求用法、状态含义、复跑命令与未验证范围。 |
| [I7 过载调度、哨兵审计与生产性能核对](i7-release-and-perf-checks.md) | G18 公平过载调度、G4 秘密哨兵审计、G16/G17 多线程屏障交错与 KF-20 生产级 Release 零分配/分轮时延实测说明。 |
| [I7 插件独立契约、control 特性、线协议桥接与水位核对](i7-wire-plugin-and-feature-checks.md) | 独立版本化 `keynexus-plugin-api`、默认本地/可选 `control` 构建特性、零依赖 `keyfabric/0` 宿主线协议派发与逐池峰值水位说明。 |
| [I7 宿主端点、对端身份与控制 TLS](i7-host-transport-checks.md) | 运行目录、登记文件、监听、同用户核验、TLS 1.3 与客户端证书核对，以及未验证范围。 |
| [I7 宿主审计、出站边界、两阶段投影与条件票据核对](i7-audit-egress-projection-checks.md) | `GetKey` 审计脱敏与持久化门禁、出站 IP/代理/NoAuth 校验、两阶段设置投影与 RT-04 退役池、迁移时限与单次条件回合票据说明。 |
| [I7 混合来源耐久恢复、路由回执与槽位影响摘要核对](i7-source-intent-and-route-lifecycle-checks.md) | 混合来源两阶段耐久切换与备份/崩溃启动恢复、权威路由安装回执与阻断态、`NoAuth` 回环 HTTP 与槽位影响摘要说明。 |
| [I7 订阅耗尽观测、策略影响预览与线协议应答核对](i7-subscription-policy-impact-and-wire-response-checks.md) | 订阅游标 `u64::MAX` 耗尽代际终止、首次准入观测唤醒、策略变更前 grant 能力影响预览与冻结应答 schema 核对说明。 |
| [I7 并发锁序、64+64 隔离、控制协议与持久化/路由/回合加固核对](i7-concurrency-protocol-and-runtime-hardening-checks.md) | 撤权 AB-BA 死锁修复、64+64 登记池隔离、零提前烧号、本地 4096 B 查看、耐久切换与投影/路由/回合/插件准入边界加固说明。 |

接入两侧的通用设计和互操作要求见 [KeyFabric 文档](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/README.md)。
