# KeyNexus SDK 独立核对

本目录由 B 维护，测试只调用 KeyNexus SDK 的公开 API，预期取自公开标准、独立参照实现或 KeyNexus 设计文档的明文规定。不读取 SDK 内部状态，也不用 SDK 的输出反推预期。本 crate 自成工作区，不改动 SDK 工作区的清单与锁文件。参照实现只作为开发依赖引入，不进入 SDK 的依赖树。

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
| `route_graph_limits` | `keynexus_host::compile_route_projection` | [11 号路由文档](../../Docs/11-routing.md) |
| `route_fake_data_plane` | 路由审批与安装、`prepare_route_attempt`、`admit_route_attempt_into`；直接选择 `confirm_selection`、`prepare_selected_dispatch`、`admit_prepared_auth_into` | 11 号路由文档 §5“开工与验收” |
| `route_admission_boundaries` | `LocalNexusRuntime` 的路由审批、安装、`prepare_route_attempt`、`admit_route_attempt_into`；`LocalSlotAdmin::block_and_disarm` | 同上 |

`crypto_reference` 的预期来源：

- `sha256`：FIPS 180-4 示例（空串、`abc`、56 字节、112 字节）与一百万个 `a`。另与 RustCrypto `sha2` 逐长度对照，覆盖 0–1024 字节的每个长度和 64 KiB 附近，含各填充与分组边界。
- `hmac_sha256`：RFC 4231 第 4 节全部七个用例，其中用例 5 只比较公布的 128 位。另与 RustCrypto `hmac` 对照，密钥 0–200 字节，各配 13 种数据长度。测试还核对：密钥长于 64 字节时，结果等于以其摘要作密钥；恰为 64 字节时直接使用该密钥。
- `constant_time_eq_32`：相等时为真；任一字节任一位不同，两种参数顺序都为假。

未覆盖：

- 512 MiB 以上输入的长度字段；
- 实际执行时间是否与数据无关（本测试只核对结果）；
- 状态清零。

`route_graph_limits` 的预期来源是 11 号路由文档的“初版候选限额”“验证和发布”与 `RouteAlias` 三处。被测入口是公开的纯函数，对一份草稿做结构校验并编译投影，不需要运行中的宿主。

- **限额：** 每项都在限额处测“须接受”，在超出 1 处测“须拒绝”。文档只写“超限拒绝……不截断后运行”，没有规定错误种类，所以拒绝只断言失败。

  | 项目 | 限额 |
  |---|---|
  | 每份草稿的组数 | 128 |
  | 单组直接成员 | 64 |
  | 嵌套深度 | 8 |
  | 每组展开的不同叶子 | 256 |
  | 总边数 | 1024 |

- **深度与展开顺序：** 嵌套链按两种编号各测一次，外层先展开与内层先展开的判定须相同。
- **不同叶子：** 按去重计数。共 320 个成员引用、去重后恰为 256 个叶子时，须接受。
- **结构错误：** 嵌套环、组包含自身、重复成员、引用不存在的组、别名指向不存在的组，都须拒绝。
- **别名：** 同一别名指向两个目标须拒绝；大小写不同的别名视为不同名字（文档：不按大小写猜目标）。
- **字节预算：** 文档有预算但未给数值，只核对 `usize::MAX` 的投影估计被拒绝。
- **摘要：** 同一草稿两次编译的摘要相同，改动一个成员则摘要改变。

未覆盖：

- 跨多条路由汇总的每 profile 组数；
- 每 profile 的路由条数。SDK 设为 64，11 号文档未写这项限额；
- 投影字节预算的具体数值；
- 安装与准入的其余规则（意图代际、票据重放与过期、纯偏好更新）：由 SDK 自带的 `routing_projection` 覆盖，本目录不重复。

`route_admission_boundaries` 起一个真实宿主，含三条设置和三把合成 key。它安装路由后逐次请求叶子，放行时核对交出的正是该叶子的 key，拒绝时核对没有留下 key。文档没有规定拒绝的错误种类，所以只断言“准备或准入失败”。

- **别名精确匹配：** 已发布 `fast-a`、`Fast-B` 时，各自只放行自己的叶子。`Fast-A`、`FAST-A`、`fast-b`、`FAST-B` 都不是已发布别名，没有默认项时一律拒绝（文档：不按大小写猜目标）。
- **大小写变体与显式默认：** 有显式默认时，`Fast-A` 也不能放行 `fast-a` 的叶子（文档：显式默认不用于修补具体别名）。
- **组别名：** 只放行组成员，不在组内的叶子须拒绝。
- **组内急停：** 只在 slot 上急停组成员 A、不重新发布路由时，经组别名访问 A 须被拒，同组的 B 继续放行（文档：slot 急停独立于路由发布）。

`route_fake_data_plane` 是 KF-17 的假数据面，按 11 号文档 §5 的验收要求编写：
- **mock 发送端：** 只走 KeyNexus 的公开入口，依次准备尝试、核验连接、准入取 key，再把这次“请求”交给按目标地址区分的假上游。组的成员由发送端按外部顺序策略选定，KeyNexus 只复核所选叶子。
- **假上游：** 记录每次收到的 `(routeRev, settingId, bindingId, operation, credentialRev, providerModelId)`、实际目标地址和交出的 key，并逐项对照预期。这些版本号只作测试侧的关联证据，不发给任何供应商。

| 场景 | 核对 |
|---|---|
| 同产品两条连接 A、B 都有 `fast`；聚合别名 `fast-a`、`fast-b` 分别指向 A 与 B | 各绑一项；`fast-a` 不能放行 B；上游收到的模型名是 `fast` 而不是别名 |
| 显式组 `pool` = {A, B}，嵌套组 `outer` = {pool, C} | 组内任一成员可放行，组外不放行；每个上游只收到自己那把 key |
| 轮换 A 的 key | A 的下一次请求带新 key 与新凭证代际；B 经别名、经组、经直接选择的投递完全不变 |
| 删除 A 的别名并重新安装 | `fast-a` 不再放行；`fast-b` 只多了新的 `routeRev`，另一条路由与直接选择不受影响 |
| 在途请求 | 已准入的一次带走当时的 key，轮换后下一次才拿新 key |
| 源版本变化 | `routeRev` 前进，快照显示新版本，之后的投递证据带新代际 |

以上场景的映射直接写成路由草稿。`cc_switch` 子模块改用 `keynexus-host::route_compat::cc_switch` 生成草稿，并按公开源码另写一个假 CC Switch 来选路，逐个对照放行结果，见 [CC Switch 名字映射](../../Docs/i5-cc-switch-route-map-checks.md)。两者都不解析真实产品的配置文件。magpie 尚无映射。
