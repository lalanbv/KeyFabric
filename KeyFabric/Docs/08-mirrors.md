# 08 · 主库与 Git 镜像操作手册

[KeyFabric](https://github.com/lalanbv/KeyFabric) 是唯一开发源。开发、评审、版本和修复先进 `KeyFabric/main`；两个独立仓库只发布对应的 Git subtree，不接收日常直提或镜像反向合并。两个 SDK 都位于 `KeyFabric/`，各以自己的目录作为镜像根。

| KeyFabric 子目录 | 本地 Git remote | 发布目的地 |
|---|---|---|
| `KeyFabric/KeyNexus/` | `nexus` | [lalanbv/KeyNexus](https://github.com/lalanbv/KeyNexus) `main` |
| `KeyFabric/KeyScout/` | `scout` | [lalanbv/KeyScout](https://github.com/lalanbv/KeyScout) `main` |

**一致性定义：** 对一次已完成验证的源提交，两个目标 `main` 的根 tree ID 分别等于源的 `KeyFabric/KeyNexus/` 和 `KeyFabric/KeyScout/` 目录 tree ID（路径字节、文件模式和内容）；镜像 commit ID 和主库 commit ID 不要求相同。跨 GitHub 仓库没有原子推送；条件满足时实现可检测、可重跑的最终一致性。私有分支、未提交文件、本地尚未推送的主库提交均不属于发布源。

**并发合并与执行者。** 此工作流不作为 PR 合并检查。当前 Actions [并发组](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/control-workflow-concurrency) 一个在运行、默认至多一个待运行；新的触发可替换待运行项。`cancel-in-progress: false` 不保证每个源提交都单独同步。以最近一次成功回读和当前源一致性为准。优先通过 `workflow_dispatch` 恢复；确需在本地推送时，授权维护者先暂停该工作流的自动触发并确认在途写入结束，结束后恢复触发并重新核对。Actions 并发组不锁住本地 `push`。[协作与检查隔离](25-team-collaboration.md#检查与发布隔离)

各 SDK 的 README、`Docs/` 和专属测试随对应子树发布。公共设计、协议数据和双侧验收保存在主库。未来发布 SDK 时，记录源 SHA、两侧 tree/commit、SDK/ABI/wire 版本及测试向量。构建所需的公共制品使用固定版本和摘要。两侧一致性通过后再按软件发行门禁发布配套制品。 [协作规则](25-team-collaboration.md#接口冻结与并行写入)

计划中的可选路由适配器同样从 KeyFabric 源版本验收，发布清单记录上游制品版本、适配器版本、支持的模式与发送表面及合成测试证据。不把第三方源码、配置文件或凭证作为 subtree 的同步内容；两个镜像的一致性也不证明外部产品已接入。[路由验收](07-validation.md#路由适配器验收向量)

## 本地检查与发布

要求 Git、`git subtree`、Bash（Windows 使用 Git Bash），以及 `origin` 指向 KeyFabric、两个镜像 remote 已配置。若缺相应 mirror remote，可在 KeyFabric 配置一次：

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

`check` 比较远端 `origin/main` 与两个远端镜像文件树；`plan` 用完整历史生成 subtree split 并对两镜像预检快进路径，不写远端；`push` 在相同预检后仅做普通 fast-forward 推送并回读验证。首次建立的镜像需先从有审阅的正确 subtree 历史引导出 `main`；脚本不擅自创建缺失分支。`check`/`plan` 可能在本地抓取、创建 Git 对象。`check` 文件一致不等于未来一定能快进（同 tree 也可能有分叉历史）；发布前以 `plan` 为准。正常由 CI 发布；手动 `push` 只供具授权的维护者恢复，避免与 CI 同时操作。

目录迁移时，脚本从主线首次出现新 SDK 路径的提交定位原子树历史，将新树接到原镜像祖先之后。现有镜像可继续快进，迁移前的源版本仍按旧路径核对。

如果只核对设计改动，用 `git diff --check`、文档链接及代码块检查；不要以远端 `check` 的结果宣称未提交文档已同步。核对远端需要网络与读权限；只有维护者确认待发布的源提交和镜像状态后才运行 `push`。

核对软件发行候选时，先将 `CANDIDATE_SHA` 设为已推送且经审批的 KeyFabric 源提交，再用 `KEYFABRIC_EXPECTED_SOURCE="$CANDIDATE_SHA" bash sync.sh check` 绑定本次检查。若远端 `main` 与候选不符，命令失败；不能用仅核对最新 `main` 的成功记录放行其他提交。

## 启用 GitHub Actions

1. 在 `lalanbv` 账号下创建专用 GitHub App。主页 URL 可填 KeyFabric 仓库地址，关闭 Webhook，选择 `Only on this account`，将仓库 `Contents` 设为 `Read and write`。安装时选 `Only select repositories`，仅选择 `KeyNexus` 和 `KeyScout`。镜像规则应允许此 App 正常快进，并继续禁止强推和删分支。 [注册 GitHub App](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/registering-a-github-app)
2. 在 App 设置中记录数字 `App ID`，并生成 `.pem` 私钥。在 KeyFabric 的 Actions 仓库变量中设置 `KEYFABRIC_MIRROR_APP_ID`，把完整 PEM（含首尾标记与换行）保存为仓库 secret `KEYFABRIC_MIRROR_APP_PRIVATE_KEY`。保护 KeyFabric `main` 和工作流变更，私钥备份放在批准的凭证管理系统。 [仓库变量](https://github.com/lalanbv/KeyFabric/settings/variables/actions) · [仓库密钥](https://github.com/lalanbv/KeyFabric/settings/secrets/actions)
3. 合并 [工作流](../../.github/workflows/publish-mirrors.yml) 到 `main` 后，主分支 push、手工运行和每日 `03:17 UTC`（北京时间 `11:17`，可能延迟）触发。工作流使用安装令牌、固定 action revision、串行发布和完整历史；只在 `lalanbv/KeyFabric` 的 `main` 发布，遇主库移动需重跑。当前公共源可直接读取；如转为私有，另配只读源凭证，不扩大镜像 App 安装范围。
4. 首次配置后，在 Actions 的 `Publish SDK mirrors` 页面选择 `Run workflow`，分支选 `main`。确认 `Publish and verify subtree mirrors` 步骤成功并在日志中回读两个镜像，或在仓库根目录用 `bash sync.sh check` 独立核对。订阅工作流失败通知或由维护者维护监控；不把定时执行视为 SLA。默认 App 只写仓库内容；若未来子目录内放置镜像 Actions 文件，先评审 GitHub 的额外写入权限，优先把 CI 留在 KeyFabric。

## 故障处置

| 可见结果 | 处理 |
|---|---|
| 运行摘要显示 `SDK mirrors were not published` | 根据摘要补齐仓库变量或密钥，再从 `main` 手动运行验证。缺配置时，推送和定时运行会跳过发布，手动运行会失败并列出缺项。 |
| 源分支移动 / checkout 与 `origin/main` 不符 | 停止本次发布，按最新主分支重跑；不能改用本地分支或较旧提交强推。 |
| 一侧发布成功、另一侧拒绝或网络错误 | 先 `check` 确认漂移，修复权限/分支规则/可达性并重跑。成功一侧可跳过，失败一侧只做快进；不要强行回滚成功仓库。 |
| 镜像分叉，或镜像有需保留的修复 | 冻结发布，评审镜像独有提交；将正确修复作为 PR 进入源，并由维护者另行审阅合并历史/镜像引导方案。仅复制文件通常不能恢复祖先关系；不使用自动反向 `subtree pull` 或强推。 |
| 凭证丢失或怀疑泄漏 | 撤销旧 GitHub App 私钥，检查 App 安装与分支权限、工作流日志，重新配发后按最新 main 重跑。 |
| 源版本需回退 | 在 KeyFabric 使用审核过的前向 revert。两个镜像按新源快进并重新比对，不重写历史。 |

源、镜像、令牌权限都成立时自动同步；在这些条件逐一配置和实测前，不应将工作流文件的存在理解为已启用。
