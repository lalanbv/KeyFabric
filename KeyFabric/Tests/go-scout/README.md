# Go 控制器对照

一个 Go 程序只按 [keyscout.h](../../KeyScout/crates/keyscout-ffi/include/keyscout.h) 调用 `keyscout-ffi` 的动态库，管理另一进程里的 KeyNexus 宿主。属于 KF-18（[#333](https://github.com/lalanbv/KeyFabric/issues/333)），ABI 未冻结。

在仓库根目录执行，需要 Rust、Go 1.22 以上与 gcc（Windows 为 MinGW-w64）：

```bash
python -B KeyFabric/Tests/go-scout/run.py
```

`run.py` 构建动态库与宿主，把动态库单独复制到临时目录，再检查并构建 Go 程序。宿主是 [跨 SDK 对照](../interop/README.md) 的 `host_process` 子进程，经真实的命名管道或 Unix socket 通信。会使用本用户的运行目录，不要与真实端点对照同时运行。

## 覆盖

1. 读入定向材料，提议、批准、导入，释放配对。
2. 宿主执行了写入但扣住应答。等待期间，另一个 goroutine 的查询与释放得到 `KF_BUSY`。断开后结果未知，恢复取回原结果，写入只生效一次。
3. 过时的版本得到冲突。
4. 取钥一次批准交付一次，取消过的批准不交付，用后缓冲清空。
5. 释放 lease。宿主撤销授权后读取失败。
6. 未停止或会话未释放时销毁得到 `KF_BUSY`，之后按次序停止、释放、销毁，句柄为空。

## 未覆盖

- 发现、换钥、续期、绑定说明与设置方法，由跨 SDK 对照中的 C ABI 场景核对，但那里的调用方是 Rust。
- 静态库、卸载动态库、不经 cgo 的加载方式。
- magpie 本身的接入。
