# KeyFabric

> **EN:** The monorepo for KeyNexus and KeyScout — expose a takeover-ready API Key entry point, and discover and take it over.
> **中文:** KeyNexus 与 KeyScout 的配套开发仓库——暴露可接管的 API Key 入口，并发现、接管它。

---

## 这是什么

KeyFabric 是 **KeyNexus** 和 **KeyScout** 两个 SDK 的统一开发与发布仓库（monorepo）。

两个 SDK 是一对配套工具，解决同一个问题：**让外部系统能够接管应用正在使用的 API Key，而无需修改应用代码。**

- **KeyNexus（枢纽 / 插座方）**：在应用中暴露一个标准化的、可被接管的 API Key 配置入口。
- **KeyScout（斥候 / 插头方）**：发现当前正在使用这些暴露入口的 SDK，定位目标并完成接管。

它们分别作为独立包发布，但在同一个仓库中开发、测试和版本管理。

## 一对 SDK 的分工

| SDK | 角色 | 核心能力 | 包名 |
|---|---|---|---|
| KeyNexus | 枢纽（插座） | 暴露可接管的 API Key 入口 | `key-nexus` |
| KeyScout | 斥候（插头） | 发现暴露入口并接管其密钥配置 | `key-scout` |

配对关系一句话：**KeyNexus 暴露可接管的 API Key 枢纽，KeyScout 发现并接管它。**

### KeyNexus 描述

**Short (EN):** Exposes a controllable API Key entry point for external takeover. The host side of the KeyNexus / KeyScout pair.

**一句话（中文）:** 暴露可接管的 API Key 配置入口，供 KeyScout 等外部组件发现并接管。

**完整描述:** KeyNexus 是一个可复用的 SDK，用于在应用中暴露一个标准化的 API Key 配置入口。外部系统可通过该入口注入或替换密钥，从而接管应用的凭证配置，无需修改应用代码。它是 KeyNexus / KeyScout 配对中的"枢纽"一侧。

### KeyScout 描述

**Short (EN):** Discovers SDKs exposing a takeover-ready API Key and makes external control effortless. The client side of the KeyNexus / KeyScout pair.

**一句话（中文）:** 探查当前正在使用暴露密钥的 SDK，让外部接管变得简单。

**完整描述:** KeyScout 是一个可复用的 SDK，用于发现当前正在使用"可接管 API Key 入口"的 SDK（如 KeyNexus），并定位其密钥配置位置。它让外部系统能够快速找到接管目标并完成凭证替换，适用于多实例、动态发现或运行时接管场景。它是 KeyNexus / KeyScout 配对中的"斥候"一侧。

## 工作流程

```
应用集成 KeyNexus  →  暴露可接管的 API Key 入口
         ↓
外部运行 KeyScout  →  发现入口 / 定位当前使用者
         ↓
KeyScout 接管       →  注入或替换 API Key
```

三个关键动作：**连接（Nexus）→ 发现（Scout）→ 接管（takeover）**。

## 仓库结构

```
key-fabric/
├── KeyNexus/         # KeyNexus SDK，独立发布为 key-nexus
├── KeyScout/         # KeyScout SDK，独立发布为 key-scout
├── README.md
└── sync.sh
```

两个子目录由 Git subtree 从各自的独立仓库引入，内容保持同步。

## 从已有仓库建立本仓库

```bash
mkdir key-fabric && cd key-fabric
git init

git remote add nexus  <KeyNexus 仓库地址>
git remote add scout  <KeyScout 仓库地址>

git subtree add --prefix=KeyNexus nexus main --squash
git subtree add --prefix=KeyScout scout main --squash
```

`--squash` 把旧仓库历史压缩成单个提交，避免本仓库历史被大量无关 commit 污染。分支名按实际改（`main` / `master`）。

## 日常同步

**重要：只选一个方向，不要两边同时改。** 双向修改会导致 subtree 冲突，处理成本远高于重建。

**方向 A — 旧仓库继续开发，本仓库只聚合（只拉不推）：**

```bash
git subtree pull --prefix=KeyNexus nexus main --squash
git subtree pull --prefix=KeyScout scout main --squash
```

**方向 B — 本仓库为主开发地，旧仓库只作发布出口（只推不拉）：**

```bash
git subtree push --prefix=KeyNexus nexus main
git subtree push --prefix=KeyScout scout main
```

推荐 **方向 B**：既然已将两者合并到同一文件夹开发，就让 KeyFabric 成为唯一权威源，旧仓库降级为发布出口，并写进各自 README 避免误提交。

## 建议的 API 命名

- KeyNexus：`exposeKey()` / `onTakeover()`
- KeyScout：`discover()` / `attach()` / `takeover()`

名字负责表达配对与发现，接管语义由方法名和本文档补全。

## License

（按你的项目实际情况填写，例如 MIT）
