# I3 · KF-13 真实发送与既有路径复跑说明

本页说明 A 线 `KF-13`（`Existing` 原有路径、独立本地 `Baseline`、受管 `Leased` 与 `NoAuth` 并存、按 profile 排空的显式来源切换、重试/重连版本栅栏、可选采用原有条目与非秘密来源意图重启恢复）的复跑命令与覆盖边界。

## 覆盖范围

| 能力 | 关键不变量 |
|---|---|
| 三类来源并存 | `SelectedSource::{Existing, Nexus, NoAuth}` 与 `LocalNexusRuntime::begin_dispatch` 每次只走单一来源；开启控制与受管建档不改写既有选择，不读取原有密钥库。 |
| 分步切换 | `begin_source_switch` 暂停当前配置的新派发。`complete_source_switch` 排空旧派发后才推进 `selection_rev`，超时保留 `PendingSwitch`，可用原句柄继续排空。其他配置不受影响。 |
| [耐久切换与恢复](i7-source-intent-and-route-lifecycle-checks.md#来源切换与恢复判定) | `switch_source_durably` 在终态写入确认、受管目标复核通过后才开放派发。待办已提交后排空超时，该配置等待确认，排空后按当前版本明确重试。 |
| 禁止静默回退 | 受管槽到期、撤权、停机、切换结果未知（`mark_source_switch_unknown`）或宿主重启恢复到 `Nexus`/`PendingSwitch`/损坏意图时，一律保持阻断等待用户确认，绝不静默退回 `Existing`。 |
| 重试与错目的地栅栏 | `reprepare_retry` 与 `admit_prepared_auth_with_rev_into` 复核原 `selection_rev`、`dispatch_rev`、绑定与 `credential_rev`，密钥轮换或目的地不符时拒绝且零发送。 |
| 交接前取消 | 在已完成 TLS 握手、受管凭证已准入后取消。夹具确认仍持有控制登记，只交换 TLS 关闭通知，不写 HTTP；双方确认关闭并清理后才归还控制登记。随后新的独立请求在假上游恰好收件一次。 |
| 可选采用原有条目 | `adopt_existing_entry` 先排空原派发再原子发布新设置与槽位；排空超时或提交前失败则完整恢复原有 `Existing` 状态。 |

## 复跑命令

在主库的 `KeyFabric/KeyNexus/` 或独立 KeyNexus 镜像根目录执行：

```bash
cargo fmt --all --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-features --test existing_and_managed_e2e
cargo test --locked --all-features
```

## 当前边界与待补项

- 本切片通过本机回环 TLS 1.3 假 HTTPS 上游验证 `Existing` / `Nexus` / `NoAuth` 的真实认证头、模型与切换排空，使用合成 Key，不覆盖具体第三方产品旧客户端二进制或真实上游方言（方言与目录归 B 线 `KF-14`）。
- 正常交接在写回及夹具请求副本清理后归还控制登记，宿主登记由原尝试保留到响应或取消清理结束。夹具不证明真实适配器的取消、单次请求总截止或 TLS 库内部缓冲擦除。
- 相关规范见 [已有 API Key 应用渐进接入](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/14-existing-app-integration.md) 与 [两人开发计划](https://github.com/lalanbv/KeyFabric/blob/main/KeyFabric/Docs/29-two-person-development-plan.md)。
