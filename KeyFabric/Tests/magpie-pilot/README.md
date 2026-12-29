# magpie 控制器试点

把 KeyScout 控制器的最小接线放进固定提交的 [magpie](https://github.com/yetone/magpie) 源码一起编译，用合成配置与合成 Key 试一遍。属于 KF-18（[#346](https://github.com/lalanbv/KeyFabric/issues/346)）。

**这不表示 magpie 已接入或支持 KeyFabric。** 接线只存在于临时的源码副本中，没有提交给上游。

在仓库根目录执行，需要 Rust、gcc、git，以及 magpie 的 `go.mod` 所要求的 Go：

```bash
python -B KeyFabric/Tests/magpie-pilot/run.py
```

会下载 magpie 的源码及其 Go 依赖，全部放在临时目录，不改动本用户的 magpie。运行时 magpie 的所有目录都指向临时目录，代理指向不通的本机端口。宿主是[跨 SDK 对照](../interop/README.md)的子进程，会使用本用户的运行目录，不要与真实端点对照同时运行。CI 由单独的工作流 `magpie-pilot.yml` 运行。

| 平台 | 原样的 magpie | 试点程序 |
|---|---|---|
| Windows x64 | 不用 cgo，与发行的命令行版本相同 | 不用 cgo，按绝对路径装载动态库 |
| Linux x64 | 不用 cgo，与发行的命令行版本相同 | 用 cgo，由链接器装载动态库 |

固定提交为 `7bd28cd9a6fa1233b3228c48c83625528b6298b3`。试点程序的绑定取自 [go-scout](../go-scout/README.md)。

## 覆盖

1. 用原样的 magpie 命令行建立一个提供方和两把 Key。
2. 按指纹选定排在后面的一把。没有选择、指纹或提供方不存在时得不到 Key，也不改用第一把。
3. 与宿主配对后写入，经宿主批准取回，正是选定的那把。随后释放。
4. 再次写入后不释放就退出，宿主上的授权与 Key 不变：退出不等于撤销。
5. 重新配对后由宿主撤销，读取与写入都被拒绝，宿主的版本不变。
6. magpie 的源码没有改动，只多一个目录。试点前后，它的配置文件与命令行输出相同。magpie 自己每次运行都会改写的文件除外，运行时会列出。

## 未覆盖

- magpie 的界面、常驻进程与网关，以及用户在界面中选择目标、批准配对和看到状态的流程。
- magpie 的发送进程使用 KeyNexus。
- Linux 上不经 cgo 装载动态库，macOS，arm64，以及其他 magpie 版本。
- magpie 轮换、停用或删除 Key 之后的处理。试点只在写入时读取一次，不跟随其变化。
