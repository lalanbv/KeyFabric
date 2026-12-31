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
| 登记配置、设置与模型，启动、停止与销毁 | 关闭 slot，把设置共享给其他控制器 |
| 用户选择的写入与读取 | 路由、对话回合 |
| 自设、清除、查看 Key，紧急阻断，无密钥快照 | 目录、探测、持久化 |
| 一次受管请求的准备、准入、取消与完成 | 插件回调、由宿主等待的自有审计存储 |
| 对外管理：端点、配对、授权与撤销，批量接入、批准控制器起草的设置、变更通知与审计读取，须开启 `control` | 可直接使用的控制时钟 |

- **只有尝试句柄能为请求取得 Key。** 不提供按 slot 取认证的函数，也不提供不带出网策略的入口。
- **证据由调用方如实填写。** 宿主比对地址、证书名、代理、重定向和连接池版本，但无法得知所填是否属实。
- **停止等待全部尝试。** 未调用 `kf_attempt_finish` 的尝试会使停止一直返回 `KF_BUSY`。
- **panic 不越过边界。** 之后该运行期不再受理新请求与写入，仍可阻断、完成、释放、停止和销毁。

## 对外管理

只有 `keynexus-ffi` 自身开启 `control` 才导出这些函数，需要 Rust 1.88，限 Windows x64 与 Linux x64。声明在单独的头文件 [keynexus_control.h](../crates/keynexus-ffi/include/keynexus_control.h) 中，默认构建的 25 个导出不变。

```c
kf_control_options_t options = { sizeof options, KF_STRUCT_VERSION, my_clock, my_context };
kf_local_set_access(admin, rev, KF_ACCESS_PAIR | KF_ACCESS_INSPECT, &rev);
kf_control_open(nexus, &options, &control);                        /* 新的实例与代际 */

/* 若干线程各自循环，每个已连接的控制器占用一个 */
do {
    status = kf_control_serve(control, 1000, NULL);
    if (status == KF_UNAVAILABLE)
        wait_a_moment();
} while (status != KF_STOPPED && status != KF_CLOCK_UNAVAILABLE);

/* 可信页面 */
kf_control_target(control, buffer, sizeof buffer, &len);           /* 交给控制器 */
kf_confirmation_open(control, &profile, &slot_id, offer, &request, &confirmation);
kf_confirmation_info(confirmation, &shown);                        /* 展示目标、对端与权限 */
if (user_agrees())
    kf_confirmation_approve(confirmation, &grant_id, &rev);
kf_confirmation_material(confirmation, KF_MATERIAL_APPROVAL, buffer, sizeof buffer, &len);
kf_confirmation_release(&confirmation);                            /* 未批准的随之取消 */

kf_control_stop(control, 10000);                                   /* KF_BUSY：再次等待 */
kf_control_release(&control);
```

- **时钟由宿主提供，库不附带。** 它必须计入休眠，并给出真实时间所在的区间。目前没有任何平台时钟通过验收，无法给出误差界时不要开启对外管理。时钟是唯一的回调，在库持有锁时调用，不得回调本库。
- **库不另起线程。** 监听与连接都在调用 `kf_control_serve` 的线程上运行，同时能接待的控制器数等于线程数。
- **导入不产生授权。** 批准时宿主重新核对代际、slot 的 `rev`、权限与 60 秒时限，任一不符都要重新取得提议。
- **停止只影响对外管理。** 授权、租约、待确认与已批准的取钥全部结束，自设的 Key 与本地请求保留。`kf_nexus_stop` 会先做同样的事。
- **登记随策略变化。** 有 slot 可发现时才发布。发布失败不撤销策略变更，`published` 会反映出来，下一次 `kf_control_serve` 重试。

### 起草的设置

```c
kf_nexus_list_settings(nexus, &profile, settings, 64, &count);     /* use_kind 为 KF_USE_NONE 的是草稿 */
kf_nexus_list_setting_models(nexus, &profile, &setting_id, models, 64, &count);
if (user_agrees())                                                 /* endpoint 与登记该 slot 时相同 */
    kf_nexus_approve_use(nexus, &profile, &setting_id, &slot_id, &endpoint, NULL, &dispatch_rev);
kf_nexus_select(nexus, &profile, selection_rev, &setting_id, &model_id, operation, &selection_rev);
```

- **批准的是设置，不是当时的内容。** 起草的控制器之后仍可改名和增删模型，但不能超出该地址允许的操作。
- **草稿只能使用它所在 slot 的 Key。** 传入授权标识时，使用权随该授权结束。传入 `NULL` 时独立于任何授权。
- **批准不改变用户的选择。** 撤销或删除之后，已准备的请求也取不到 Key，所选设置不会被换成其他设置。

### 批量接入

```c
kf_offer_read(offer, &shown);                                      /* 逐份展示对端指纹 */
if (user_agrees())                                                 /* 调用之后没有再次确认 */
    status = kf_onboarding_run(control, rows, row_count, &onboarding);
for (row = 0; row < row_count; row++) {
    kf_onboarding_result(onboarding, row, &result);                /* result.status 是本行的结果 */
    kf_onboarding_material(onboarding, row, KF_MATERIAL_BINDING, buffer, sizeof buffer, &len);
}
kf_onboarding_release(&onboarding);
```

- **每行各自成立或失败。** 成功的行得到新设置、没有 Key 的新 slot 与授权。失败的行不留下任何东西，也不影响其他行。
- **宿主自己填错时整批不执行**，返回 `KF_INVALID_ARGUMENT`。控制器的提议有误只影响该行。
- **每批至多 8 行，归属标识须相同。** 一个运行期总共只能建立 64 个 slot，用过的不归还。
- `keyscout-ffi` 与 Rust 的 KeyScout 目前只能对已知的 slot 发起配对，还不能导入批量接入的结果。

### 变更与记录

```c
kf_subscription_open(nexus, &subscription);                        /* 先订阅，再读取要显示的内容 */
do {
    show(admin);                                                   /* kf_local_slot_snapshot 等 */
    while ((status = kf_subscription_wait(subscription, 1000, &seq)) == KF_TIMED_OUT)
        ;
} while (status == KF_OK);
kf_subscription_release(&subscription);                            /* KF_EXPIRED：重新订阅并重读 */

kf_control_drain_key_reads(control, reads, KF_MAX_KEY_READS, &count);
kf_nexus_drain_audit(nexus, events, KF_MAX_AUDIT_EVENTS, &count, &lost);
```

- **通知只说有变化，不说是什么。** 多次变更可能合为一次。授权与租约自然到期不会通知，按剩余时间处理。
- **允许外部取钥的宿主必须定期取走取钥记录。** 一个控制期内积满 128 条后，控制器取钥一律得到 `KF_BUSY`，取走之后恢复，原批准不受影响。
- **审计事件积满 256 条后覆盖最旧的**，`lost` 给出累计丢失数。每条只交付一次，不带时间，也不含控制器的写入。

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
# 对外管理，Rust 1.88+
cargo test --locked -p keynexus-ffi --features control
```

| 测试 | 核对 |
|---|---|
| `header` | 头文件的常量、布局、函数名与参数个数同 Rust 一致。参数类型不在比对范围内 |
| `boundary` | 空指针与未对齐指针、结构大小与版本、配置校验、自设与查看、缓冲清零 |
| `requests` | 连接证据与策略的逐项拒绝，换 Key、改选、阻断、取消后旧尝试取不到 Key，停止时的排空，两组多线程竞争 |
| `control` | 启停与重开、阻塞中的监听被唤醒、确认的时限与代际、撤销、时钟失效与回调内停止、参数校验，变更通知与审计事件的顺序、合并、上限和停止之后的行为，使用权的批准、撤销与删除，批量接入的逐行结果。没有控制器接入 |
| 单元测试 | panic 之后的状态，有在途调用或存活子句柄时不可销毁 |

两个 SDK 头文件的公共声明是否逐字相同、能否并用，在主库的[头文件并用测试](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Tests/contract/tests/ffi_headers.rs)中核对，需要 `gcc`。

主库另有一个 Go 程序经动态库向本机 HTTPS 服务发送，并在同一进程装载两个 SDK 的动态库，CI 在 Windows x64 与 Linux x64 上运行。[Go 宿主对照](https://github.com/lalanbv/KeyFabric/tree/main/KeyFabric/Tests/go-nexus)

三种构建的导出，以及经两个动态库完成的配对、写入、取钥、撤销、取走记录、批准起草的设置、停止与重开，由主库的 Python 程序核对，同样在两个平台的 CI 上运行。[对外管理对照](https://github.com/lalanbv/KeyFabric/tree/main/KeyFabric/Tests/ffi-control)

## 未验证

- C、C++、Go 与 Python 以外的语言，以及从 C 或 C++ 程序实际发送。
- 控制时钟的平台实现，以及休眠、休眠到磁盘和虚拟机暂停期间的对外管理。
- 静态库、卸载动态库，以及 Windows x64 与 Linux x64 以外的平台。
- 调用方、HTTP 库与托管运行时中的 Key 副本。C ABI 一侧不声明零分配。
