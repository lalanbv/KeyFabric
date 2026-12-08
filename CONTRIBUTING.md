# 参与 KeyFabric 开发

只在 [KeyFabric](https://github.com/lalanbv/KeyFabric) 领工和提交 PR。两个 SDK 在 `KeyFabric/` 下开发，独立仓库只接收 [单向镜像发布](KeyFabric/Docs/08-mirrors.md)。仓库仍处于设计阶段，不把计划中的能力当作已实现。

按公共契约、宿主实现或控制器实现确定写入路径。涉及接口两端的工作同一基线联调，验收时分别记录公共契约和组件证据。 [目录与所有权](KeyFabric/Docs/25-team-collaboration.md#目录与所有权)

1. 两人团队先按 [两人开发与维护计划](KeyFabric/Docs/29-two-person-development-plan.md) 确认责任边界，再从 [开发顺序与排期](KeyFabric/Docs/26-delivery-schedule.md) 找可开工项并核对依赖。没有条目时，按 [工作项模板](.github/ISSUE_TEMPLATE/development-task.md) 建议范围，不先占用共享路径。
2. 依据 [协作规则](KeyFabric/Docs/25-team-collaboration.md) 记录写入范围、基线、验收和代班人，从最新 `origin/main` 建短分支。涉及公共契约或敏感行为时先评审合同。
3. 用 [PR 模板](.github/pull_request_template.md) 关联工作项、门禁与验证证据。离线前按 [出行交接](KeyFabric/Docs/25-team-collaboration.md#出行请假与断网交接) 留可复现的检查点；不为赶时间跳过审查。

开发和验收默认使用合成数据。请不要在公开 Issue、PR 或制品中上传真实密钥、私有配置、请求正文、带用户数据的日志或安全事件细节；疑似泄露请走团队批准的私密报告渠道。
