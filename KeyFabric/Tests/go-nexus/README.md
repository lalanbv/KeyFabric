# Go 宿主对照

一个 Go 程序只按 [keynexus.h](../../KeyNexus/crates/keynexus-ffi/include/keynexus.h) 调用 `keynexus-ffi` 的动态库，以本地模式取得 Key，经 TLS 向本机的服务发送请求。属于 KF-18（[#345](https://github.com/lalanbv/KeyFabric/issues/345)），ABI 未冻结。控制器一侧见 [go-scout](../go-scout/README.md)。

在仓库根目录执行，需要 Rust、Go 1.22 以上与 gcc（Windows 为 MinGW-w64）：

```bash
python -B KeyFabric/Tests/go-nexus/run.py
```

`run.py` 构建两个 SDK 的动态库，复制到临时目录，再检查、构建并运行 Go 程序。服务由同一程序提供，只监听 `127.0.0.1`，证书与 Key 都是临时或合成的，不访问外部网络。

同一个程序有两种构建，步骤相同：

| 构建 | 平台 | 说明 |
|---|---|---|
| `CGO_ENABLED=1` | Windows x64、Linux x64 | 编译器按头文件核对类型与函数。 |
| `CGO_ENABLED=0` | Windows x64 | 自行声明布局，按绝对路径装载动态库。 |

## 覆盖

1. 准备、连接、准入、发送、读完应答、完成。连接证据取自已建立的 TLS 连接。服务收到的正是自设的 Key。
2. 出网策略不允许本机地址，或连到证书同样有效的另一个名称，都得不到 Key，也不发送请求。
3. 换 Key 前准备的尝试得到冲突，新的尝试使用新 Key。
4. 在另一个 goroutine 取消，或急停之后，旧尝试得不到 Key。
5. 应答未读完时停止得到 `KF_BUSY`，不再受理新的尝试。读完并完成后，等待中的停止返回成功。
6. 管理句柄未释放时销毁得到 `KF_BUSY`，之后按次序释放、销毁，句柄为空。
7. 同一进程另外装载 `keyscout-ffi`，按库句柄取函数。两个库同名的 `kf_reveal_buffer_clear` 各自可用，控制器运行期单独停止、销毁后宿主照常发送。Linux 上的 C 代码同时包含两个头文件。

最后核对服务一共只收到三个请求，依次是第 1、3、5 项。

## 未覆盖

- Go 的 `net/http` 客户端、连接复用、HTTP/2、代理与重定向。这里直接在一条 TLS 连接上写出请求。
- Go 运行时、TLS 库与服务一侧的 Key 副本。
- 两个 SDK 在同一进程内互相配对，由[跨 SDK 对照](../interop/README.md)核对，那里的调用方是 Rust。
- Linux 上不经 cgo 的装载、静态库与卸载动态库。
- 任何真实产品的接入。
