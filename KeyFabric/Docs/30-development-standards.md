# 30 · 开发规范与 SDK 边界

KeyFabric 统一维护两个 SDK 及其公共契约。本规范约定代码归属、依赖和提交前验证。接口行为以对应版本的协议、安全和专项规范为准，领工与评审按团队协作规则执行。 [规范的适用范围](23-integrated-baseline.md#21-跨文档权威顺序) · [协作规则](25-team-collaboration.md)

## 目录与写入范围

以下路径从仓库根目录起算。

| 路径 | 写入内容 |
|---|---|
| `KeyFabric/Docs/` | 总体架构、公共协议说明、安全规范、跨 SDK 验收和交付计划。 |
| `KeyFabric/Contracts/` | 公共 schema、规范编码输入和固定合成向量。每个公共契约版本在这里维护一份机器可读来源。 |
| `KeyFabric/Tests/`、`KeyFabric/Tools/` | 双侧契约验证、联调夹具和整仓工具。实际跨 SDK 复用的实现由 `KeyFabric/` 维护。 |
| `KeyFabric/KeyNexus/` | 宿主侧实现及专属测试，宿主 API 和接入文档放在 `KeyFabric/KeyNexus/Docs/`。 |
| `KeyFabric/KeyScout/` | 控制器侧实现及专属测试，控制器 API 和接入文档放在 `KeyFabric/KeyScout/Docs/`。 |

开工时记录基线 SHA、准确写入路径、依赖和验收场景。共享 schema、清单、锁文件或 ABI 同时被多个工作项触及时，指定一位负责人整合，上游契约和依赖方按约定顺序合并。 [接口冻结与并行写入](25-team-collaboration.md#接口冻结与并行写入)

## SDK 职责与依赖

| 归属 | 权威范围 |
|---|---|
| KeyFabric | 定义双方共用的 wire、跨 SDK 类型、错误与版本语义，维护同源的互操作证据。 |
| KeyNexus | 持有宿主 slot、运行中的凭证、授权和租约状态。在宿主侧决定申请是否受理，按当前状态和经过验证的连接为实际发送准入。自身的本地模式可独立运行。 |
| KeyScout | 管理发现、定向配对、`TargetSession`、本地会话缓存和未决操作。对目标发起获准操作，按已关联的宿主应答更新会话状态。宿主授予的权限和当前凭证状态由 KeyNexus 决定。 |

- 两个 SDK 通过版本化公开协议互操作，彼此不构成构建依赖。各自的构建和专属测试须能在单独的镜像 checkout 中运行。路径依赖限于本 SDK 子树，共享构建输入使用固定版本制品。需要两侧一起运行的用例放在 `KeyFabric/Tests/`。 [Rust 依赖分层](12-rust-sdk.md#依赖分层) · [镜像范围](08-mirrors.md)
- Rust 的 `types` 放无 I/O 的值类型，`core` 管状态转换与权限判定。OS、IPC、TLS 和 HTTP 等 I/O 由上层适配器承担。公共代码可复用协议定义，独立验收解码器各自实现并对照同一组固定预期。 [公共契约复跑](i0-contract-checks.md)
- 以 `GetSlot` 为例，快照字段与固定向量归 KeyFabric，宿主权限判定与快照生成归 KeyNexus，目标关联和会话视图归 KeyScout。 [槽位快照契约](Contracts/0/slot-snapshot.md)

## 实现与接口变更

- 沿用所在模块的类型、命名和错误约定。公开接口写清输入范围、失败结果、所有权和取消或清理责任。对外部输入先校验，再进入状态变更。触及并发、重试或容量的改动按契约检查提交顺序、保留结果与失败后的状态。 [运行时契约](27-runtime-lifecycle-contract.md)
- 入口与数据范围按当前权限和目标代际校验。普通快照、回执以及可公开的日志和测试证据只含非秘密数据。验证使用合成凭证。明文查看、请求准入和专用缓冲清理遵循各自的安全契约。 [安全不变量](05-security.md#安全不变量)
- 公共接口变更要说明影响的调用者与版本，按影响同步更新文字规范、schema 和固定向量，分别核对 wire、Rust API 与 C ABI 兼容性。行为已经冻结时按既有 RFC 流程先评审契约。对外支持范围以当前源版本的验收证据为准。 [接口变更约定](25-team-collaboration.md#接口冻结与并行写入) · [验收门禁](07-validation.md)

## 提交前验证

检查 `git diff --check` 和 `git diff --cached --check`，再按实际修改范围叠加适用项。提交或 PR 记录验证所用的源版本、平台、工具链、命令和结果，并标明未运行项及原因。

| 变更范围 | 应核对的证据 |
|---|---|
| 文档与目录 | 检查受影响的相对路径、标题锚点和文档中的命令。组件文档的相对链接须在独立镜像中可用。 |
| Rust 代码或依赖 | 用 `--manifest-path` 指定受影响的清单，运行格式检查、Clippy（包含测试目标）及 `cargo test --locked`。改动默认配置或 feature 时复跑受影响的构建组合。 |
| 公共协议或向量 | 重跑受影响的正向、拒绝及回归用例。请求由 Rust、Python、C# 对照，应答由 Rust、Python 对照。预期随契约独立校对。 [命令](i0-contract-checks.md) |
| 宿主准入、时钟、代际或排空 | 从 KeyNexus 目录复跑对应的运行时夹具，涉及认证交接时复跑回环 HTTPS。 [命令](../KeyNexus/Docs/i0-runtime-checks.md) |
| 跨 SDK 行为或镜像路径 | 两侧取同一源 SHA。已有 SDK 构建入口时在各自子树独立构建，在主库复跑受影响的互操作用例。镜像路径变更先核对快进与发布后的文件树。 [镜像预检](08-mirrors.md#本地检查与发布) |

目前可直接复跑 I0 的公共契约与 KeyNexus 运行时验收。真实平台、生产 SDK 及阶段放行以对应实现和测试证据登记。 [I0 冻结产物](24-implementation-contract-audit.md#m0-冻结产物)

### Rust 依赖公告离线复核

改变锁文件或核查 RustSec 告警时，可用 [全仓锁文件审计](../Tools/audit_rust_locks.py) 复跑。先从 [RustSec 公告库](https://github.com/RustSec/advisory-db) 获取新鲜、干净的 Git 快照，审计期间不更新它。从主库根目录用 Python 3.11+ 和独立安装的 `cargo-audit`（验证版本 `0.22.2`）运行：

```sh
python3 -B KeyFabric/Tools/audit_rust_locks.py --db "$RUSTSEC_DB"
python3 -B KeyFabric/Tests/test_audit_rust_locks.py
```

`RUSTSEC_DB` 指向公告库根目录。报告记录当前 `HEAD`、公告库提交及其时间和审计器版本；仅扫描源提交中全部 `Cargo.lock`，不包含暂存或工作区修改。每份锁文件都使用直接从公告提交的 Git 树和对象重建的同一份隔离公告库，跳过工作区检出内容和转换规则；缺少支持的公告布局、对象缺失或非普通公告文件时失败。它不联网更新公告库，不检查 crates.io 撤回状态，不配置忽略项；任一锁文件审计非零、输入缺失或不是普通文件均不能判通过。锁文件命中公告后，按受影响版本、启用 feature 和实际入口复核可达性。该工具不是代码扫描、GitHub 告警开关或必需 CI 检查，也不替代运行测试。

审计工具的 Git 子进程不继承调用者的 `GIT_*` 设置；即使从 Git hook 调用，源仓库和公告库也分别按指定目录定位。

两侧 SDK、专属和公共测试的九份维护中锁文件是最低覆盖范围；源提交缺少其中任一份均失败，即使工作区中有同名文件。新增锁文件仍自动扫描；计划迁移、增设或退役受维护 workspace 时，与目录变更一并评审审计工具的必需路径清单。

Git 子进程禁用传输协议。部分克隆必须在运行前准备好所需的本地对象，不会在审计期间补拉；报告以 ASCII 转义显示非 ASCII 锁文件路径。
