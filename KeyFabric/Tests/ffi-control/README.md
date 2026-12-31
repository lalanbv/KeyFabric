# 宿主对外管理的 C 接口对照

一个 Python 程序经 ctypes 把 `keynexus-ffi`（开启 `control`）与 `keyscout-ffi` 的动态库装入同一进程，只按 [keynexus.h](../../KeyNexus/crates/keynexus-ffi/include/keynexus.h)、[keynexus_control.h](../../KeyNexus/crates/keynexus-ffi/include/keynexus_control.h) 与 [keyscout.h](../../KeyScout/crates/keyscout-ffi/include/keyscout.h) 调用。属于 KF-18（[#345](https://github.com/lalanbv/KeyFabric/issues/345)），ABI 未冻结。

在仓库根目录执行，需要 Rust 1.88 与 Python 3.11，Linux 上另需 `nm`：

```bash
python -B KeyFabric/Tests/ffi-control/run.py
```

动态库放在临时目录，运行后删除。Linux 使用私有的 `XDG_RUNTIME_DIR`。Windows 会在本用户的运行目录中短暂登记一个合成宿主，结束时撤下。只用合成 Key，不访问网络。

## 覆盖

**导出。** 逐个构建并读取动态符号，与头文件声明的函数逐一比较。

| 构建 | 导出 |
|---|---|
| 默认 | `keynexus.h` 的 25 个 |
| 只有 `keynexus-host` 与 `keynexus-transport` 开启 `control` | 同上 |
| `keynexus-ffi` 开启 `control` | 另有 `keynexus_control.h` 的 33 个 |

前两种还各完成一次本地请求，并确认查不到管理函数。脚本中手写的结构与三个头文件断言的大小和偏移一致。

**两个动态库之间。**

1. 私有 slot 不登记，批准配对被拒。开放发现后控制器能找到，收回后立即找不到。
2. 定向材料、提议、批准与绑定说明都经调用方缓冲交换，两侧看到同一授权。
3. 外部写入须单独开启。借来的 Key 随即用于本地请求，正在等待变更的宿主线程被唤醒。
4. 取钥每次单独批准，只交付一次，并留下对应该授权的记录。
5. 128 条取钥记录无人取走时，下一次取钥得到 `KF_BUSY`，批准仍有效。取走后同一批准可以使用。
6. 撤销后，已有连接上的请求被拒，尚未连接的身份不能完成握手，另一控制器不受影响。
7. 控制器仍连着时停止，先得到 `KF_BUSY`，此时不可释放。再次等待后成功，端点随即关闭。本地请求照常。
8. 重开是新的实例。旧提议不获批准，旧会话不可用。
9. 只有带归属标识的授权能起草设置。草稿在宿主批准之前不能选用。批准后由用户改选才生效，依赖授权的批准随授权结束，独立批准不受影响。
10. 控制器为尚不存在的 slot 提议，宿主一次建立多条设置，重复使用提议的一行单独失败。告知的 slot 与批准不符时不能导入。每条设置各用自己的 Key，由用户改选后生效。
11. 停止宿主时控制期一并结束，控制句柄释放之后才能销毁宿主。释放之后不再调用时钟。

## 未覆盖

- 时钟的真实误差。脚本使用进程内的单调时钟，只在不休眠的测试中成立，不能照搬到产品。
- 两侧分属不同进程、不同用户。跨进程由[跨 SDK 对照](../interop/README.md)核对，那里的宿主经 Rust 接口运行。
- 静态库、卸载动态库、Windows x64 与 Linux x64 以外的平台。
- 任何真实产品的接入。
