/// <summary>按公共候选合同从调用方检查控制时钟、权限、配对与资源归还。仅编译，不链接。</summary>
/// <remarks>期望类型由调用方独立给出，不能从被检查的声明或导出列表生成。</remarks>
#include "../KeyNexus/crates/keynexus-ffi/include/keynexus_control.h"
#include "../KeyScout/crates/keyscout-ffi/include/keyscout.h"

#ifdef __cplusplus
#include <type_traits>
#define REQUIRE_TYPE(expr, type) static_assert(std::is_same_v<decltype(expr), type>, #expr)
#else
#define REQUIRE_TYPE(expr, type) \
    _Static_assert(_Generic((expr), type: 1, default: 0), #expr)
#endif

// 取成员地址保留限定符。两种检查都在不求值的上下文中，不实际解引用空指针。
#define FIELD(record, member, type) REQUIRE_TYPE(&((record *)0)->member, type *)
#define STATUS_FN(name, ...) REQUIRE_TYPE(&name, kf_status_t (*)(__VA_ARGS__))

// 时钟上下文原样借用。两个区间端点都是调用方写回的无符号毫秒数，不能缩窄或改只读。
typedef kf_status_t (*sample_fn)(void *, uint64_t *, uint64_t *);
REQUIRE_TYPE((kf_clock_sample_t)0, sample_fn);
FIELD(kf_control_options_t, clock_sample, sample_fn);
FIELD(kf_control_options_t, clock_context, void *);
FIELD(kf_control_info_t, clock_failed, uint8_t);
FIELD(kf_confirmation_info_t, deadline_ms, uint64_t);
FIELD(kf_grant_request_t, ttl_ms, uint64_t);
FIELD(kf_grant_t, remaining_ms, uint64_t);
FIELD(kf_key_read_t, recorded_at_ms, uint64_t);

// 开始与释放交接所有权，停止与等待只借用句柄。连接结束状态另由 out_end 输出。
STATUS_FN(kf_control_open, kf_nexus_t *, const kf_control_options_t *, kf_control_t **);
STATUS_FN(kf_control_serve, kf_control_t *, uint32_t, kf_status_t *);
STATUS_FN(kf_control_stop, kf_control_t *, uint32_t);
STATUS_FN(kf_control_release, kf_control_t **);
STATUS_FN(kf_control_info, kf_control_t *, kf_control_info_t *);
STATUS_FN(kf_control_target, kf_control_t *, uint8_t *, size_t, size_t *);

// 读取提议与批准分开。材料写入有界缓冲，交付长度和槽版本均由宿主输出。
STATUS_FN(kf_confirmation_open, kf_control_t *, const kf_text64_t *, const kf_id16_t *,
          kf_bytes_view_t, const kf_grant_request_t *, kf_confirmation_t **);
STATUS_FN(kf_confirmation_info, kf_confirmation_t *, kf_confirmation_info_t *);
STATUS_FN(kf_confirmation_approve, kf_confirmation_t *, kf_id16_t *, uint64_t *);
STATUS_FN(kf_confirmation_material, kf_confirmation_t *, uint32_t, uint8_t *, size_t, size_t *);
STATUS_FN(kf_confirmation_release, kf_confirmation_t **);

// 批量接入先有提议后有槽。每行借用设置、模型与权限，新目标由可信渠道另行交付。
FIELD(kf_onboarding_row_t, new_setting, const kf_local_setting_t *);
FIELD(kf_onboarding_row_t, models, const kf_model_spec_t *);
FIELD(kf_onboarding_row_t, model_count, size_t);
FIELD(kf_onboarding_row_t, request, const kf_grant_request_t *);
FIELD(kf_onboarding_row_t, offer, kf_bytes_view_t);
STATUS_FN(kf_offer_read, kf_bytes_view_t, kf_offer_info_t *);
STATUS_FN(kf_onboarding_run, kf_control_t *, const kf_onboarding_row_t *, size_t, kf_onboarding_t **);
STATUS_FN(kf_onboarding_result, kf_onboarding_t *, size_t, kf_onboarding_result_t *);
STATUS_FN(kf_onboarding_material, kf_onboarding_t *, size_t, uint32_t, uint8_t *, size_t, size_t *);
STATUS_FN(kf_onboarding_release, kf_onboarding_t **);
STATUS_FN(kf_pairing_begin_new_slot, kf_scout_t *, const kf_id16_t *, const kf_id16_t *,
          kf_pairing_t **);
STATUS_FN(kf_pairing_complete_new_slot, kf_pairing_t *, const kf_trusted_target_t *,
          kf_bytes_view_t, const kf_bytes_view_t *, kf_target_session_t **);

// 复核实际端点，区分只读目标和派发版本输出。批准设置不等于批准读 Key。
STATUS_FN(kf_nexus_list_settings, kf_nexus_t *, const kf_text64_t *, kf_setting_t *,
          size_t, size_t *);
STATUS_FN(kf_nexus_list_setting_models, kf_nexus_t *, const kf_text64_t *, const kf_id16_t *,
          kf_setting_model_t *, size_t, size_t *);
STATUS_FN(kf_nexus_approve_use, kf_nexus_t *, const kf_text64_t *, const kf_id16_t *,
          const kf_id16_t *, const kf_local_setting_t *, const kf_id16_t *, uint64_t *);
STATUS_FN(kf_nexus_revoke_use, kf_nexus_t *, const kf_text64_t *, const kf_id16_t *);
STATUS_FN(kf_nexus_delete_setting, kf_nexus_t *, const kf_text64_t *, const kf_id16_t *);
STATUS_FN(kf_control_approve_key_read, kf_control_t *, const kf_text64_t *, const kf_id16_t *,
          const kf_id16_t *, uint64_t, uint64_t, kf_id16_t *);
STATUS_FN(kf_control_cancel_key_read, kf_control_t *, const kf_text64_t *, const kf_id16_t *,
          const kf_id16_t *, const kf_id16_t *, uint8_t *);
STATUS_FN(kf_local_set_access, kf_local_admin_t *, uint64_t, uint32_t, uint64_t *);
STATUS_FN(kf_local_allow_external, kf_local_admin_t *, uint64_t, uint64_t *);
STATUS_FN(kf_local_pause_external, kf_local_admin_t *, uint64_t, uint64_t *);
STATUS_FN(kf_local_list_grants, kf_local_admin_t *, kf_grant_t *, size_t, size_t *);
STATUS_FN(kf_local_remove_grant, kf_local_admin_t *, const kf_id16_t *, uint64_t *);

// 订阅只传递水位。宿主审计与本代取钥记录分别从各自的句柄取走。
STATUS_FN(kf_subscription_open, kf_nexus_t *, kf_subscription_t **);
STATUS_FN(kf_subscription_wait, kf_subscription_t *, uint32_t, uint64_t *);
STATUS_FN(kf_subscription_release, kf_subscription_t **);
STATUS_FN(kf_nexus_drain_audit, kf_nexus_t *, kf_audit_event_t *, size_t, size_t *, uint64_t *);
STATUS_FN(kf_control_drain_key_reads, kf_control_t *, kf_key_read_t *, size_t, size_t *);
