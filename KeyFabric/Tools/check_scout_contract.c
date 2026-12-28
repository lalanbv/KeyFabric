/// <summary>按 12-rust-sdk.md 的公共 C 契约核对实际头文件，独立于 Rust 导出表与 Go 包装。</summary>
/// <remarks>只编译声明，不链接动态库。未冻结的控制器专属状态码不在这里定号。</remarks>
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

// 取函数地址做完整类型比较，参数个数相同也必须区分只读借用、可写输出和所有者地址。
REQUIRE_TYPE(&kf_scout_get_key_into,
             kf_status_t (*)(kf_target_session_t *, const kf_key_read_approval_t *,
                             kf_reveal_buffer_t *));
REQUIRE_TYPE(&kf_reveal_buffer_clear, void (*)(kf_reveal_buffer_t *));
REQUIRE_TYPE(&kf_key_read_approval_release, kf_status_t (*)(kf_key_read_approval_t **));
REQUIRE_TYPE(&kf_target_session_release, kf_status_t (*)(kf_target_session_t **));
REQUIRE_TYPE(&kf_scout_stop, kf_status_t (*)(kf_scout_t *, uint32_t));
REQUIRE_TYPE(&kf_scout_destroy, kf_status_t (*)(kf_scout_t **));
