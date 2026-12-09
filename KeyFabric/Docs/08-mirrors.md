# 08 · 主库与 Git 镜像操作手册

[KeyFabric](https://github.com/lalanbv/KeyFabric) 是唯一开发源。开发、评审、版本和修复先进 `KeyFabric/main`；两个独立仓库只发布对应的 Git subtree，不接收日常直提或镜像反向合并。两个 SDK 都位于 `KeyFabric/`，各以自己的目录作为镜像根。

| KeyFabric 子目录 | 本地 Git remote | 发布目的地 |
|---|---|---|
| `KeyFabric/KeyNexus/` | `nexus` | [lalanbv/KeyNexus](https://github.com/lalanbv/KeyNexus) `main` |
| `KeyFabric/KeyScout/` | `scout` | [lalanbv/KeyScout](https://github.com/lalanbv/KeyScout) `main` |

**一致性定义：** 对一次已完成验证的源提交，两个目标 `main` 的根 tree ID 分别等于源的 `KeyFabric/KeyNexus/` 和 `KeyFabric/KeyScout/` 目录 tree ID（路径字节、文件模式和内容）；镜像 commit ID 和主库 commit ID 不要求相同。跨 GitHub 仓库没有原子推送；条件满足时实现可检测、可重跑的最终一致性。私有分支、未提交文件、本地尚未推送的主库提交均不属于发布源。

镜像由有写入权限的维护者按需从本地发布。协调每次由一名维护者执行预检、推送和回读，以同一源提交核对两侧镜像。 [协作与检查隔离](25-team-collaboration.md#检查与发布隔离)

各 SDK 的 README、`Docs/` 和专属测试随对应子树发布。公共设计、协议数据和双侧验收保存在主库。未来发布 SDK 时，记录源 SHA、两侧 tree/commit、SDK/ABI/wire 版本及测试向量。构建所需的公共制品使用固定版本和摘要。两侧一致性通过后再按软件发行门禁发布配套制品。 [协作规则](25-team-collaboration.md#接口冻结与并行写入)

计划中的可选路由适配器同样从 KeyFabric 源版本验收，发布清单记录上游制品版本、适配器版本、支持的模式与发送表面及合成测试证据。不把第三方源码、配置文件或凭证作为 subtree 的同步内容；两个镜像的一致性也不证明外部产品已接入。[路由验收](07-validation.md#路由适配器验收向量)

## 本地检查与发布

要求 Git、`git subtree`、Bash（Windows 使用 Git Bash），以及 `origin` 指向 KeyFabric、两个镜像 remote 已配置。执行 `push` 的维护者使用已有的 Git 登录和两个镜像仓库的写入权限。若缺相应 mirror remote，可在 KeyFabric 配置一次：

```bash
git remote add nexus https://github.com/lalanbv/KeyNexus.git
git remote add scout https://github.com/lalanbv/KeyScout.git
```

从仓库根目录运行 `sync.sh`，入口调用 [KeyFabric 同步脚本](../Tools/sync.sh)。

```bash
bash sync.sh check
bash sync.sh plan
bash sync.sh push
```

`check` 比较远端 `origin/main` 与两个远端镜像的文件树。`plan` 用完整历史生成 subtree split 并预检两侧的快进路径，不写远端。`push` 在相同预检后做普通 fast-forward 推送并回读验证。首次建立的镜像需先从有审阅的正确 subtree 历史引导出 `main`，脚本不会创建缺失分支。`check` 和 `plan` 可能在本地抓取、创建 Git 对象。同 tree 也可能有分叉历史，发布前以 `plan` 为准。

目录迁移时，脚本从主线首次出现新 SDK 路径的提交定位原子树历史，将新树接到原镜像祖先之后。现有镜像可继续快进，迁移前的源版本仍按旧路径核对。

如果只核对设计改动，用 `git diff --check`、文档链接及代码块检查；不要以远端 `check` 的结果宣称未提交文档已同步。核对远端需要网络与读权限；只有维护者确认待发布的源提交和镜像状态后才运行 `push`。

核对软件发行候选时，先将 `CANDIDATE_SHA` 设为已推送且经审批的 KeyFabric 源提交，再用 `KEYFABRIC_EXPECTED_SOURCE="$CANDIDATE_SHA" bash sync.sh check` 绑定本次检查。若远端 `main` 与候选不符，命令失败；不能用仅核对最新 `main` 的成功记录放行其他提交。

## 故障处置

| 可见结果 | 处理 |
|---|---|
| 源分支移动或与预期源 SHA 不符 | 停止本次发布，核对 `origin/main` 后重新执行 `plan`。 |
| 一侧发布成功、另一侧拒绝或网络错误 | 先 `check` 确认漂移，修复权限/分支规则/可达性并重跑。成功一侧可跳过，失败一侧只做快进；不要强行回滚成功仓库。 |
| 镜像分叉，或镜像有需保留的修复 | 冻结发布，评审镜像独有提交；将正确修复作为 PR 进入源，并由维护者另行审阅合并历史/镜像引导方案。仅复制文件通常不能恢复祖先关系；不使用自动反向 `subtree pull` 或强推。 |
| Git 登录失效或凭证疑似泄漏 | 恢复维护者的 Git 登录并核对镜像写入权限。疑似泄漏时先撤销受影响的凭证并核查镜像变更记录。 |
| 源版本需回退 | 在 KeyFabric 使用审核过的前向 revert。两个镜像按新源快进并重新比对，不重写历史。 |
