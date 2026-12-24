# 参与 KeyFabric 开发

只在 [KeyFabric](https://github.com/lalanbv/KeyFabric) 领工和提交 PR。两个 SDK 在 `KeyFabric/` 下开发，独立仓库只接收 [单向镜像发布](KeyFabric/Docs/08-mirrors.md)。仓库仍处于设计阶段，不把计划中的能力当作已实现。

开工前按规范确认写入路径、SDK 依赖方向与变更对应的验收方式。涉及接口两端的工作使用同一基线联调。 [开发规范与 SDK 边界](KeyFabric/Docs/30-development-standards.md)

1. 两人团队先核对 [A、B 写入责任](KeyFabric/Docs/29-two-person-development-plan.md#2-写入责任与交界)，再按 [工作项与验收](KeyFabric/Docs/29-two-person-development-plan.md#3-工作项与验收) 选择依赖已满足的条目。新增事项按 [工作项模板](.github/ISSUE_TEMPLATE/development-task.md) 登记范围。
2. 依据 [协作规则](KeyFabric/Docs/25-team-collaboration.md) 记录写入范围、基线、验收和代班人，从最新 `origin/main` 建短分支。涉及公共契约或敏感行为时先评审合同。
3. 用 [PR 模板](.github/pull_request_template.md) 关联工作项、门禁与验证证据。离线前按 [出行交接](KeyFabric/Docs/25-team-collaboration.md#出行请假与断网交接) 留可复现的检查点；不能跳过适用验证。
4. A、B 都有权并有责任在验证通过后合并本人或对方的 PR。按[合并执行单](KeyFabric/Docs/ai-review-runbook.md)核对最新组合、串行合入并跟进实际主线结果。无需额外项目批准票。

开发和验收默认使用合成数据。请不要在公开 Issue、PR 或制品中上传真实密钥、私有配置、请求正文、带用户数据的日志或安全事件细节；疑似漏洞或泄露请按[安全通报与维护](SECURITY.md)走私密渠道。
