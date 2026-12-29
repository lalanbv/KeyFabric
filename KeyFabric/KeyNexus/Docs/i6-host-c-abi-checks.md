# I6 · 宿主 C ABI 复跑说明（KF-18 / G16）

`keynexus-ffi` 把本地宿主包装成 C 函数，生成动态库与静态库，由 B 维护。头文件 [keynexus.h](../crates/keynexus-ffi/include/keynexus.h) 手写，是调用方的依据，每个函数的状态与释放规则都写在其中。对应 [#345](https://github.com/lalanbv/KeyFabric/issues/345) 与 [12 号文档的 C ABI 合同](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/12-rust-sdk.md#4-c-abi-与动态库)。

**ABI 未冻结**，任何构建都可能改变，先比较 `kf_nexus_abi_version()`。本页的检查只用合成数据，不访问外部网络，也不代表任何产品已接入。

## 用法

```c
kf_nexus_builder_create(&application_id, &builder);
kf_nexus_builder_add_profile(builder, &profile, &label);
kf_nexus_builder_add_setting(builder, &profile, &setting, models, count, &setting_id, &slot_id, model_ids);
kf_nexus_start(builder, &nexus);
kf_nexus_builder_release(&builder);

kf_local_admin_open(nexus, &slot_id, &admin);                      /* 只交可信设置页 */
kf_local_set_key(admin, 0, key, &rev);
kf_nexus_select(nexus, &profile, 0, &setting_id, &model_ids[0], KF_OP_OPENAI_RESPONSES, &selection_rev);

kf_attempt_prepare(nexus, &profile, &attempt);                     /* 每次请求一个，先于拨号 */
kf_attempt_base_url(attempt, url, sizeof url, &len);
/* 连接该地址并验证证书，按实际连接填写 connection */
if (kf_attempt_admit_auth(attempt, &connection, &policy, &auth, &admission) == KF_OK)
    send_request(auth.ptr, auth.len);                              /* 只能用于这条连接 */
kf_auth_buffer_clear(&auth);
/* 读完或放弃应答 */
kf_attempt_finish(&attempt);

kf_nexus_stop(nexus, 10000);                                       /* KF_BUSY：仍有未完成的请求 */
kf_local_admin_release(&admin);
kf_nexus_destroy(&nexus);
```

## 范围

| 已提供 | 未提供 |
|---|---|
| 登记配置、设置与模型，启动、停止与销毁 | 对外管理、配对与授权 |
| 用户选择的写入与读取 | 路由、对话回合 |
| 自设、清除、查看 Key，紧急阻断，无密钥快照 | 目录、探测、持久化 |
| 一次受管请求的准备、准入、取消与完成 | 插件回调、变更通知、审计读取 |

- **只有尝试句柄能为请求取得 Key。** 不提供按 slot 取认证的函数，也不提供不带出网策略的入口。
- **证据由调用方如实填写。** 宿主比对地址、证书名、代理、重定向和连接池版本，但无法得知所填是否属实。
- **停止等待全部尝试。** 未调用 `kf_attempt_finish` 的尝试会使停止一直返回 `KF_BUSY`。
- **panic 不越过边界。** 之后该运行期不再受理新请求与写入，仍可阻断、完成、释放、停止和销毁。

## 与宿主错误的对应

宿主一侧目前没有专有状态码。同一状态可能对应几种宿主错误，常见的如下。

| 状态 | 宿主一侧的情形 |
|---|---|
| `KF_CONFLICT` | `rev` 或选择已变化，尝试已取过 Key，或标识重复 |
| `KF_NOT_FOUND` | 没有该配置、设置或 slot，尚未选择，或 slot 没有 Key |
| `KF_FORBIDDEN` | 模型已停用，或所选操作不在批准范围内 |
| `KF_NOT_VERIFIED` | 实际连接与批准的地址或出网策略不符 |
| `KF_LIMIT_EXCEEDED` | 未完成的尝试等固定容量已用完 |

## 复跑

```bash
# 在 KeyFabric/KeyNexus 目录执行（支持独立克隆），Rust 1.85+
cargo test --locked -p keynexus-ffi
```

| 测试 | 核对 |
|---|---|
| `header` | 头文件的常量、布局、函数名与参数个数同 Rust 一致。参数类型不在比对范围内 |
| `boundary` | 空指针与未对齐指针、结构大小与版本、配置校验、自设与查看、缓冲清零 |
| `requests` | 连接证据与策略的逐项拒绝，换 Key、改选、阻断、取消后旧尝试取不到 Key，停止时的排空，两组多线程竞争 |
| 单元测试 | panic 之后的状态，有在途调用或存活子句柄时不可销毁 |

两个 SDK 头文件的公共声明是否逐字相同、能否并用，在主库的[头文件并用测试](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Tests/contract/tests/ffi_headers.rs)中核对，需要 `gcc`。

主库另有一个 Go 程序经动态库向本机 HTTPS 服务发送，并在同一进程装载两个 SDK 的动态库，CI 在 Windows x64 与 Linux x64 上运行。[Go 宿主对照](https://github.com/lalanbv/KeyFabric/tree/main/KeyFabric/Tests/go-nexus)

## 未验证

- C、C++ 与 Go 以外的语言，以及从 C 或 C++ 程序实际发送。
- 静态库、卸载动态库，以及 Windows x64 与 Linux x64 以外的平台。
- 调用方、HTTP 库与托管运行时中的 Key 副本。C ABI 一侧不声明零分配。
