# I5 · KF-17 CC Switch 名字映射复跑说明（G14 / G15 候选）

本页记录 `keynexus-host::route_compat::cc_switch` 的范围、规则与复跑命令。它把 CC Switch 已经解析好的名字转成 `RouteDraft`，再走 [宿主的审批、安装与准入](i5-routing-projection-checks.md)。

**这是候选实现，只用假数据面和合成 Key 核对过。没有接入 CC Switch，也没有运行过它的任何版本，不表示已支持。**

## 边界

- 输入由 CC Switch 进程内的适配器提供：客户端可能发出的每个名字，以及 CC Switch 对它的解析结果。映射不读文件、数据库或网络，不接触 Key，不选路，也不批准任何内容。
- 供应商卡片用稳定 ID 加上游模型名，精确对应宿主已批准的叶子。两张卡片的模型同名，仍是两个目标。不靠拆分名字来猜供应商。
- 草稿声明 `RouteEgress`，所以适配器必须在真正向供应商发送的进程内，并逐次准入。仅在界面或配置层接入时不能使用。

## 规则

| CC Switch 的状态 | 草稿 |
|---|---|
| 聚合模式中的一个名字 | 一个精确别名，指向一个叶子 |
| 路由模式，未开故障转移 | 每个名字指向当前供应商 |
| 路由模式，已开故障转移 | 每个名字对应一个 `Order` 组，成员按队列顺序。次序只作记录，不由 KeyNexus 执行 |
| 只改队列次序 | 标为纯偏好更新，旧投影继续服务到新投影安装。宿主会再次核对 |
| 换默认供应商、增删成员或名字 | 结构更新，须重新批准，期间受影响的路由关闭 |
| 官方登录等不受管的名字 | 不发布，单独列出，供界面提示。经受管路由请求时会被拒绝 |

以下情形写入 `uninterpreted_semantics`，宿主因此拒绝整份草稿：

| 代码 | 情形 |
|---|---|
| `unverified-version` | 不是核对过命名规则的版本。目前只有 4.0.47 和 4.0.63 |
| `duplicate-wire-name` | 同一精确名字声明多次，包括受管与不受管项重名。两种次序均拒绝整份草稿 |
| `no-approved-leaf` | 卡片与模型没有对应的已批准叶子 |
| `malformed-reserved-name` | 带保留前缀，但缺少 key 或模型 |
| `reserved-name-outside-aggregation` | 路由模式中出现保留名字，CC Switch 自己也会拒绝 |
| `queue-in-aggregation` | 聚合模式中出现故障转移队列 |

**与 CC Switch 的一处差别：** 它把任何不带保留前缀的名字都交给默认供应商。这里不发布这种开放规则，只接受列出的名字，因为宿主的显式默认会接住所有未登记的名字，包括已撤下的保留名字。名单外的名字一律拒绝。Claude Code 的同一模型可能带或不带 `[1m]`，两种写法须分别列出。

## 依据

命名规则取自公开源码 `src-tauri/src/mode/stack.rs`（[v4.0.47](https://github.com/farion1231/cc-switch/blob/95d4ce7bfdd1814b239ec8961d6dd29cc69e4945/src-tauri/src/mode/stack.rs)、[v4.0.63](https://github.com/farion1231/cc-switch/blob/8bd49eb5993e3e291353d111dc171e35b515ff4c/src-tauri/src/mode/stack.rs)）。两版的名字编解码与成员规则中，Claude Code 和 Codex 部分相同，中间版本没有核对。故障转移取自 [v4.0.63 手册](https://github.com/farion1231/cc-switch/blob/8bd49eb5993e3e291353d111dc171e35b515ff4c/docs/user-manual/en/4-proxy/4.3-failover.md)。

## 复跑

```bash
# 在 KeyFabric/KeyNexus 目录执行（支持独立克隆）
cargo test -p keynexus-host --locked --lib route_compat
cargo test --locked --manifest-path Tests/sdk-check/Cargo.toml --test route_fake_data_plane
```

第二条中的 `cc_switch` 用例按上述源码另写了一个假 CC Switch，由它产生名单并选路，再经真实宿主逐个核对名字与叶子：KeyNexus 放行的必须正是它选中的那家，名单内的名字必须放行。场景包括撤下成员、换默认、退出聚合、队列改序与缩减。

## 未验证范围

- 真实 CC Switch 的任何制品、客户端加载与重启，以及它的实际发送、重试和熔断。
- Claude Desktop、Antigravity、Gemini CLI 和 Grok Build，它们的命名方式不同，未映射。
- 固定回合与故障转移交错、重复发送，以及经不透明网关的入口。
