/// <summary>按 12-rust-sdk.md 的公共 C 契约核对实际头文件，独立于 Rust 导出表与 Go 包装。</summary>
/// <remarks>只编译声明，不链接动态库。只核对已登记的共用编号，不预先分配后续专有状态。</remarks>
#include "../KeyScout/crates/keyscout-ffi/include/keyscout.h"

// 同宽的有符号整数或丢失 const 的指针也会改变接口含义，不能只比较 sizeof。
#define REQUIRE_TYPE(expr, expected) \
    _Static_assert(_Generic((expr), expected: 1, default: 0), #expr " must match " #expected)

REQUIRE_TYPE((kf_status_t)0, uint32_t);
_Static_assert(KF_OK == 0, "KF_OK");
_Static_assert(KF_INVALID_ARGUMENT == 1, "KF_INVALID_ARGUMENT");
_Static_assert(KF_FORBIDDEN == 2, "KF_FORBIDDEN");
_Static_assert(KF_CONFLICT == 3, "KF_CONFLICT");
_Static_assert(KF_BUSY == 4, "KF_BUSY");
_Static_assert(KF_UNKNOWN_RESULT == 5, "KF_UNKNOWN_RESULT");
_Static_assert(KF_UNAVAILABLE == 6, "KF_UNAVAILABLE");
_Static_assert(KF_BUFFER_TOO_SMALL == 7, "KF_BUFFER_TOO_SMALL");
_Static_assert(KF_LIMIT_EXCEEDED == 8, "KF_LIMIT_EXCEEDED");
_Static_assert(KF_STOPPED == 9, "KF_STOPPED");
_Static_assert(KF_CANCELLED == 10, "KF_CANCELLED");
_Static_assert(KF_EXPIRED == 11, "KF_EXPIRED");
_Static_assert(KF_NOT_VERIFIED == 12, "KF_NOT_VERIFIED");
_Static_assert(KF_NOT_FOUND == 13, "KF_NOT_FOUND");
_Static_assert(KF_TIMED_OUT == 14, "KF_TIMED_OUT");
_Static_assert(KF_WRITE_BLOCKED == 15, "KF_WRITE_BLOCKED");
_Static_assert(KF_CLOCK_UNAVAILABLE == 16, "KF_CLOCK_UNAVAILABLE");

// 用调用方可见的字段顺序建立独立参照，不从头文件中的布局断言生成期望值。
struct input_view {
    const uint8_t *ptr;
    size_t len;
};
struct output_buffer {
    uint8_t *ptr;
    size_t capacity;
    size_t len;
};

#define REQUIRE_LAYOUT(actual, expected) \
    _Static_assert(sizeof(actual) == sizeof(expected), #actual " size"); \
    _Static_assert(_Alignof(actual) == _Alignof(expected), #actual " alignment")
#define REQUIRE_FIELD(actual, expected, field) \
    _Static_assert(offsetof(actual, field) == offsetof(expected, field), #actual "." #field)

REQUIRE_LAYOUT(kf_bytes_view_t, struct input_view);
REQUIRE_FIELD(kf_bytes_view_t, struct input_view, ptr);
REQUIRE_FIELD(kf_bytes_view_t, struct input_view, len);
REQUIRE_TYPE(((kf_bytes_view_t){0}).ptr, const uint8_t *);
REQUIRE_TYPE(((kf_bytes_view_t){0}).len, size_t);

REQUIRE_LAYOUT(kf_reveal_buffer_t, struct output_buffer);
REQUIRE_FIELD(kf_reveal_buffer_t, struct output_buffer, ptr);
REQUIRE_FIELD(kf_reveal_buffer_t, struct output_buffer, capacity);
REQUIRE_FIELD(kf_reveal_buffer_t, struct output_buffer, len);
REQUIRE_TYPE(((kf_reveal_buffer_t){0}).ptr, uint8_t *);
REQUIRE_TYPE(((kf_reveal_buffer_t){0}).capacity, size_t);
REQUIRE_TYPE(((kf_reveal_buffer_t){0}).len, size_t);

// 配置标识使用单字节长度和固定的 64 字节正文。仅核对总长无法发现长度类型的符号变化。
_Static_assert(sizeof(kf_text64_t) == 65, "kf_text64_t size");
_Static_assert(_Alignof(kf_text64_t) == 1, "kf_text64_t alignment");
_Static_assert(offsetof(kf_text64_t, len) == 0, "kf_text64_t.len");
_Static_assert(offsetof(kf_text64_t, bytes) == 1, "kf_text64_t.bytes");
REQUIRE_TYPE(((kf_text64_t){0}).len, uint8_t);
REQUIRE_TYPE(&((kf_text64_t){0}).bytes, uint8_t (*)[64]);

// 两个列表用输出容量约束页长。输入游标只读，输出游标可写，不另传页长。
_Static_assert(KF_MAX_PAGE_ITEMS == 16, "KF_MAX_PAGE_ITEMS");
REQUIRE_TYPE(&kf_scout_list_settings,
             kf_status_t (*)(kf_target_session_t *, const kf_text256_t *, kf_setting_view_t *,
                             size_t, size_t *, kf_text256_t *));
REQUIRE_TYPE(&kf_scout_list_setting_models,
             kf_status_t (*)(kf_target_session_t *, const kf_id16_t *, const kf_text256_t *,
                             kf_model_view_t *, size_t, size_t *, kf_text256_t *));

// 取函数地址做完整类型比较，参数个数相同也必须区分只读借用、可写输出和所有者地址。
REQUIRE_TYPE(&kf_scout_get_key_into,
             kf_status_t (*)(kf_target_session_t *, const kf_key_read_approval_t *,
                             kf_reveal_buffer_t *));
REQUIRE_TYPE(&kf_reveal_buffer_clear, void (*)(kf_reveal_buffer_t *));
REQUIRE_TYPE(&kf_key_read_approval_release, kf_status_t (*)(kf_key_read_approval_t **));
REQUIRE_TYPE(&kf_target_session_release, kf_status_t (*)(kf_target_session_t **));
REQUIRE_TYPE(&kf_scout_stop, kf_status_t (*)(kf_scout_t *, uint32_t));
REQUIRE_TYPE(&kf_scout_destroy, kf_status_t (*)(kf_scout_t **));
