/*
 * KeyNexus C ABI. NOT FROZEN: any build may change it. Compare kf_nexus_abi_version() with
 * KF_NEXUS_ABI_VERSION before calling anything else.
 *
 * Checked on Windows x64 and Linux x64. Only 64-bit targets are supported.
 *
 * Covered: a local host with settings and models, the user's selection, local administration of
 * a slot, and managed requests. External management is in keynexus_control.h and only in
 * libraries built for it. Not covered: routes, conversations, catalogs, probes, persistence and
 * plugins.
 *
 * Pointers. The library checks for null and alignment, nothing more. The caller guarantees that
 * memory is valid, that outputs do not overlap other arguments, and that handles are alive.
 * Inputs are borrowed until the call returns. The library never returns memory to be freed.
 *
 * Handles. Opaque; never use one that has been released. A handle output is set to NULL first,
 * so never pass one that still holds a handle. kf_nexus_destroy, kf_attempt_finish and the
 * *_release functions take the address of the handle and set it to NULL. An address that holds
 * NULL already is fine. They return KF_BUSY and change nothing while a call on the handle is
 * running, and kf_nexus_destroy also while the runtime is not stopped or a kf_local_admin_t or
 * kf_attempt_t is left. This finds mistakes; it does not make it safe to start a call on a
 * handle while it is being released.
 *
 * Threads. Any thread may call, also at the same time. Calls block the calling thread; there
 * are no callbacks and no background threads. kf_attempt_cancel, kf_local_block_and_disarm and
 * kf_nexus_stop are meant to be called while other calls are running.
 *
 * Structures that start with `size` and `version`: the caller sets `size` to sizeof the
 * structure and `version` to KF_STRUCT_VERSION before every call, also for outputs. `reserved`
 * members of inputs must be 0, and flags 0 or 1.
 *
 * Outputs, including the whole capacity of a buffer, are zeroed before the call does its work. A
 * buffer that is too small stays zeroed.
 *
 * Keys. The library wipes its own copies. It cannot reach those of the caller, its HTTP and TLS
 * libraries or a managed runtime.
 *
 * Panics do not cross the boundary. The call returns KF_UNAVAILABLE and the runtime starts to
 * stop: it takes no new requests or writes. Block, finish, release, stop and destroy still work.
 * A library built with panic=abort ends the process instead.
 *
 * Together with KeyScout. Both headers may be included, in any order. Load both libraries
 * dynamically and look every function up through the handle of its own library, because both
 * export kf_reveal_buffer_clear. Linking both statically into one program is not supported.
 *
 * Unloading. Only after kf_nexus_destroy has returned KF_OK for every runtime, and never from a
 * loader callback or finalizer. Keeping the library loaded is safer.
 *
 * Text is UTF-8 without a terminator.
 */
#ifndef KEYNEXUS_H
#define KEYNEXUS_H

#include <stddef.h>
#include <stdint.h>

/* ---- Shared by keynexus.h and keyscout.h, word for word. Either header works alone. ---- */
#ifndef KF_COMMON_0
#define KF_COMMON_0

#ifdef __cplusplus
#define KF_STATIC_ASSERT(condition, text) static_assert(condition, text)
#else
#define KF_STATIC_ASSERT(condition, text) _Static_assert(condition, text)
#endif

#define KF_STRUCT_VERSION 1u

typedef uint32_t kf_status_t;

/* Status. 17 to 31 are kept for both SDKs, 32 and up for the host. Treat unknown ones as errors.
 * What a status means for one function is said there. */
enum {
    KF_OK = 0,
    KF_INVALID_ARGUMENT = 1,
    KF_FORBIDDEN = 2,         /* not granted, or the material belongs to something else */
    KF_CONFLICT = 3,          /* a precondition failed */
    KF_BUSY = 4,              /* try again later */
    KF_UNKNOWN_RESULT = 5,    /* a write may have been carried out */
    KF_UNAVAILABLE = 6,
    KF_BUFFER_TOO_SMALL = 7,
    KF_LIMIT_EXCEEDED = 8,
    KF_STOPPED = 9,           /* the runtime is stopping or stopped, or the session is closed */
    KF_CANCELLED = 10,
    KF_EXPIRED = 11,
    KF_NOT_VERIFIED = 12,     /* the peer, the connection or a reply could not be verified */
    KF_NOT_FOUND = 13,
    KF_TIMED_OUT = 14,
    KF_WRITE_BLOCKED = 15,    /* the state of the session does not allow a write */
    KF_CLOCK_UNAVAILABLE = 16
};

/* State of a slot. */
enum { KF_SLOT_BLOCKED = 1, KF_SLOT_BASELINE = 2, KF_SLOT_LEASED = 3 };

/* Operations of a model, as bits. */
enum {
    KF_OP_OPENAI_RESPONSES = 1,
    KF_OP_OPENAI_CHAT_COMPLETIONS = 2,
    KF_OP_ANTHROPIC_MESSAGES = 4,
    KF_OP_GEMINI_GENERATE_CONTENT = 8,
    KF_OP_GEMINI_EMBED_CONTENT = 16
};

enum { KF_MAX_KEY_BYTES = 4096 };

/* Borrowed input. `ptr` may be NULL if `len` is 0. */
typedef struct {
    const uint8_t *ptr;
    size_t len;
} kf_bytes_view_t;

/* Where a key is delivered to be looked at. The caller owns the memory and clears it after use. */
typedef struct {
    uint8_t *ptr;
    size_t capacity;
    size_t len;
} kf_reveal_buffer_t;

typedef struct {
    uint8_t bytes[16];
} kf_id16_t;

typedef struct {
    uint8_t len;
    uint8_t bytes[64];
} kf_text64_t;

/* `len` is 0 if there is no text. */
typedef struct {
    uint16_t len;
    uint8_t bytes[256];
} kf_text256_t;

KF_STATIC_ASSERT(sizeof(kf_bytes_view_t) == 16, "layout");
KF_STATIC_ASSERT(offsetof(kf_bytes_view_t, len) == 8, "layout");
KF_STATIC_ASSERT(sizeof(kf_reveal_buffer_t) == 24, "layout");
KF_STATIC_ASSERT(offsetof(kf_reveal_buffer_t, capacity) == 8, "layout");
KF_STATIC_ASSERT(offsetof(kf_reveal_buffer_t, len) == 16, "layout");
KF_STATIC_ASSERT(sizeof(kf_id16_t) == 16, "layout");
KF_STATIC_ASSERT(offsetof(kf_id16_t, bytes) == 0, "layout");
KF_STATIC_ASSERT(sizeof(kf_text64_t) == 65, "layout");
KF_STATIC_ASSERT(offsetof(kf_text64_t, bytes) == 1, "layout");
KF_STATIC_ASSERT(sizeof(kf_text256_t) == 258, "layout");
KF_STATIC_ASSERT(offsetof(kf_text256_t, bytes) == 2, "layout");

#endif /* KF_COMMON_0 */
/* ---- End of the shared part. ---- */

#ifdef __cplusplus
extern "C" {
#endif

#define KF_NEXUS_ABI_VERSION 0u

/* State of a slot that can never be used again. */
enum { KF_SLOT_CLOSED = 4 };

/* Who ends the TLS connection to the provider. */
enum {
    KF_TLS_DIRECT = 1,
    KF_TLS_PROXY_TUNNEL = 2,        /* a proxy forwards the connection */
    KF_TLS_APPROVED_TERMINATION = 3 /* an approved proxy ends it */
};

enum { KF_MAX_URL_BYTES = 2048 };

typedef struct kf_nexus_builder kf_nexus_builder_t;
typedef struct kf_nexus kf_nexus_t;
typedef struct kf_local_admin kf_local_admin_t;
typedef struct kf_attempt kf_attempt_t;

/* A provider endpoint with its own slot. The slot starts without a key and is private: nothing
 * outside this process can find or change it. */
typedef struct {
    uint32_t size;
    uint32_t version;
    uint32_t operations; /* KF_OP_*, at least one */
    uint32_t reserved;
    kf_id16_t binding_id; /* chosen by the host for this approved endpoint */
    kf_bytes_view_t base_url; /* https only, at most KF_MAX_URL_BYTES */
    kf_text64_t provider_id;  /* like endpoint_id: ASCII letters, digits, '.', '_', '-' */
    kf_text64_t endpoint_id;
    kf_text64_t label;
    uint8_t reserved_tail[5];
} kf_local_setting_t;

typedef struct {
    uint32_t operations; /* KF_OP_*, at least one and only those of the setting */
    uint8_t enabled;
    uint8_t reserved;
    kf_text256_t provider_model_id;
    kf_text64_t label;
    uint8_t reserved_tail[3];
} kf_model_spec_t;

typedef struct {
    uint32_t size;
    uint32_t version;
    uint64_t selection_rev;
    uint32_t operation; /* one of KF_OP_*; like the identifiers only if has_selection */
    uint8_t has_selection;
    uint8_t reserved[3];
    kf_id16_t setting_id;
    kf_id16_t model_entry_id;
} kf_selection_t;

/* Holds nothing secret. */
typedef struct {
    uint32_t size;
    uint32_t version;
    uint64_t rev;
    uint64_t policy_rev;
    uint64_t credential_rev;               /* 0: none */
    uint64_t last_admitted_credential_rev; /* 0: none */
    uint64_t change_seq;
    uint32_t state; /* KF_SLOT_* */
    uint8_t external_writes_allowed;
    uint8_t reserved[3];
    kf_id16_t slot_id;
    kf_id16_t binding_id;
    kf_text64_t profile_id;
    kf_text64_t provider_id;
    kf_text64_t endpoint_id;
    uint8_t reserved_tail[5];
} kf_local_slot_t;

/* What an attempt was prepared for. */
typedef struct {
    uint32_t size;
    uint32_t version;
    uint64_t credential_rev; /* 0: none */
    uint64_t selection_rev;
    uint64_t dispatch_rev;
    uint32_t operation; /* one of KF_OP_* */
    uint32_t reserved;
    kf_id16_t attempt_id;
    kf_id16_t setting_id;
    kf_id16_t model_entry_id;
    kf_id16_t slot_id;
    kf_id16_t binding_id;
    kf_text256_t provider_model_id;
    uint8_t reserved_tail[6];
} kf_attempt_info_t;

/* What the transport saw on the connection that will carry the request. The host compares it but
 * cannot check that it is true: fill it in from the connection itself, never from the
 * configuration. */
typedef struct kf_connection_evidence {
    uint32_t size;
    uint32_t version;
    uint32_t tls_boundary;      /* KF_TLS_* */
    uint8_t tls_chain_verified; /* the certificate chain and the name were verified */
    uint8_t followed_redirect;
    uint8_t reused_from_pool;
    uint8_t peer_ip_len; /* 4 or 16 */
    uint8_t peer_ip[16]; /* in network order; the rest of an IPv4 address is 0 */
    uint64_t pool_policy_epoch; /* the policy this connection was opened under */
    uint64_t current_policy_epoch;
    kf_bytes_view_t dialed_base_url;
    kf_bytes_view_t tls_server_name;
    kf_bytes_view_t proxy_authority; /* host:port; empty without a proxy */
} kf_connection_evidence_t;

/* Which connections the host accepts. Public addresses always are; each flag adds a kind. */
typedef struct kf_egress_policy {
    uint32_t size;
    uint32_t version;
    uint32_t tls_boundary; /* KF_TLS_* */
    uint8_t allow_loopback;
    uint8_t allow_private_network;
    uint8_t allow_link_local;
    uint8_t allow_cgnat;
    kf_bytes_view_t approved_proxy_authority; /* empty if and only if KF_TLS_DIRECT */
} kf_egress_policy_t;

/* Where a key is delivered for one request. The caller owns the memory and clears it as soon as
 * the request has been handed over, and after every error or cancellation of its own. */
typedef struct {
    uint8_t *ptr;
    size_t capacity;
    size_t len;
} kf_auth_buffer_t;

typedef struct {
    uint64_t credential_rev;
} kf_admission_t;

KF_STATIC_ASSERT(sizeof(kf_auth_buffer_t) == 24, "layout");
KF_STATIC_ASSERT(offsetof(kf_auth_buffer_t, capacity) == 8, "layout");
KF_STATIC_ASSERT(offsetof(kf_auth_buffer_t, len) == 16, "layout");
KF_STATIC_ASSERT(sizeof(kf_local_setting_t) == 248, "layout");
KF_STATIC_ASSERT(offsetof(kf_local_setting_t, operations) == 8, "layout");
KF_STATIC_ASSERT(offsetof(kf_local_setting_t, binding_id) == 16, "layout");
KF_STATIC_ASSERT(offsetof(kf_local_setting_t, base_url) == 32, "layout");
KF_STATIC_ASSERT(offsetof(kf_local_setting_t, provider_id) == 48, "layout");
KF_STATIC_ASSERT(offsetof(kf_local_setting_t, label) == 178, "layout");
KF_STATIC_ASSERT(sizeof(kf_model_spec_t) == 332, "layout");
KF_STATIC_ASSERT(offsetof(kf_model_spec_t, enabled) == 4, "layout");
KF_STATIC_ASSERT(offsetof(kf_model_spec_t, provider_model_id) == 6, "layout");
KF_STATIC_ASSERT(offsetof(kf_model_spec_t, label) == 264, "layout");
KF_STATIC_ASSERT(sizeof(kf_selection_t) == 56, "layout");
KF_STATIC_ASSERT(offsetof(kf_selection_t, selection_rev) == 8, "layout");
KF_STATIC_ASSERT(offsetof(kf_selection_t, operation) == 16, "layout");
KF_STATIC_ASSERT(offsetof(kf_selection_t, has_selection) == 20, "layout");
KF_STATIC_ASSERT(offsetof(kf_selection_t, model_entry_id) == 40, "layout");
KF_STATIC_ASSERT(sizeof(kf_local_slot_t) == 288, "layout");
KF_STATIC_ASSERT(offsetof(kf_local_slot_t, rev) == 8, "layout");
KF_STATIC_ASSERT(offsetof(kf_local_slot_t, change_seq) == 40, "layout");
KF_STATIC_ASSERT(offsetof(kf_local_slot_t, state) == 48, "layout");
KF_STATIC_ASSERT(offsetof(kf_local_slot_t, external_writes_allowed) == 52, "layout");
KF_STATIC_ASSERT(offsetof(kf_local_slot_t, slot_id) == 56, "layout");
KF_STATIC_ASSERT(offsetof(kf_local_slot_t, profile_id) == 88, "layout");
KF_STATIC_ASSERT(offsetof(kf_local_slot_t, endpoint_id) == 218, "layout");
KF_STATIC_ASSERT(sizeof(kf_attempt_info_t) == 384, "layout");
KF_STATIC_ASSERT(offsetof(kf_attempt_info_t, credential_rev) == 8, "layout");
KF_STATIC_ASSERT(offsetof(kf_attempt_info_t, dispatch_rev) == 24, "layout");
KF_STATIC_ASSERT(offsetof(kf_attempt_info_t, operation) == 32, "layout");
KF_STATIC_ASSERT(offsetof(kf_attempt_info_t, attempt_id) == 40, "layout");
KF_STATIC_ASSERT(offsetof(kf_attempt_info_t, binding_id) == 104, "layout");
KF_STATIC_ASSERT(offsetof(kf_attempt_info_t, provider_model_id) == 120, "layout");
KF_STATIC_ASSERT(sizeof(kf_connection_evidence_t) == 96, "layout");
KF_STATIC_ASSERT(offsetof(kf_connection_evidence_t, tls_boundary) == 8, "layout");
KF_STATIC_ASSERT(offsetof(kf_connection_evidence_t, tls_chain_verified) == 12, "layout");
KF_STATIC_ASSERT(offsetof(kf_connection_evidence_t, peer_ip_len) == 15, "layout");
KF_STATIC_ASSERT(offsetof(kf_connection_evidence_t, peer_ip) == 16, "layout");
KF_STATIC_ASSERT(offsetof(kf_connection_evidence_t, pool_policy_epoch) == 32, "layout");
KF_STATIC_ASSERT(offsetof(kf_connection_evidence_t, dialed_base_url) == 48, "layout");
KF_STATIC_ASSERT(offsetof(kf_connection_evidence_t, proxy_authority) == 80, "layout");
KF_STATIC_ASSERT(sizeof(kf_egress_policy_t) == 32, "layout");
KF_STATIC_ASSERT(offsetof(kf_egress_policy_t, tls_boundary) == 8, "layout");
KF_STATIC_ASSERT(offsetof(kf_egress_policy_t, allow_loopback) == 12, "layout");
KF_STATIC_ASSERT(offsetof(kf_egress_policy_t, allow_cgnat) == 15, "layout");
KF_STATIC_ASSERT(offsetof(kf_egress_policy_t, approved_proxy_authority) == 16, "layout");
KF_STATIC_ASSERT(sizeof(kf_admission_t) == 8, "layout");
KF_STATIC_ASSERT(offsetof(kf_admission_t, credential_rev) == 0, "layout");

uint32_t kf_nexus_abi_version(void);

/* ---- Configuration ---- */

/* `application_id`: 1 to 64 ASCII letters, digits, '.', '_' or '-', like every profile_id.
 * Labels are 1 to 64 bytes without control characters. */
kf_status_t kf_nexus_builder_create(const kf_text64_t *application_id,
                                    kf_nexus_builder_t **out_builder);

/* KF_CONFLICT: there is such a profile, or the builder has been started. */
kf_status_t kf_nexus_builder_add_profile(kf_nexus_builder_t *builder,
                                         const kf_text64_t *profile_id, const kf_text64_t *label);

/* Adds a setting with `model_count` models, which may be 0. `out_model_entry_ids` has room for as
 * many identifiers, in the order of `models`. The identifiers are new in every process. */
kf_status_t kf_nexus_builder_add_setting(kf_nexus_builder_t *builder,
                                         const kf_text64_t *profile_id,
                                         const kf_local_setting_t *new_setting,
                                         const kf_model_spec_t *models, size_t model_count,
                                         kf_id16_t *out_setting_id, kf_id16_t *out_slot_id,
                                         kf_id16_t *out_model_entry_ids);

/* Uses the content of the builder up, also if it fails. Release the builder in any case. */
kf_status_t kf_nexus_start(kf_nexus_builder_t *builder, kf_nexus_t **out_nexus);

kf_status_t kf_nexus_builder_release(kf_nexus_builder_t **owner);

/* ---- Runtime ---- */

/* Refuses new requests and writes, waits until every attempt is finished, and wipes the keys.
 * KF_BUSY: not finished in time; the runtime keeps stopping, call again. */
kf_status_t kf_nexus_stop(kf_nexus_t *nexus, uint32_t timeout_ms);

kf_status_t kf_nexus_destroy(kf_nexus_t **owner);

/* The user's choice of a setting, a model and one operation. selection_rev starts at 0. A setting
 * without a key and a disabled model can be selected, but not used.
 * KF_CONFLICT: the selection has changed since `expected_selection_rev`. */
kf_status_t kf_nexus_select(kf_nexus_t *nexus, const kf_text64_t *profile_id,
                            uint64_t expected_selection_rev, const kf_id16_t *setting_id,
                            const kf_id16_t *model_entry_id, uint32_t operation_bit,
                            uint64_t *out_selection_rev);
kf_status_t kf_nexus_selection(kf_nexus_t *nexus, const kf_text64_t *profile_id,
                               kf_selection_t *out_selection);

/* ---- Local administration of a slot ---- */

/* For trusted pages of the host only. Give request code an attempt, never this handle. */
kf_status_t kf_local_admin_open(kf_nexus_t *nexus, const kf_id16_t *slot_id,
                                kf_local_admin_t **out_admin);

kf_status_t kf_local_admin_release(kf_local_admin_t **owner);

kf_status_t kf_local_slot_snapshot(kf_local_admin_t *admin, kf_local_slot_t *out_slot);

/* The key is 1 to KF_MAX_KEY_BYTES bytes of visible ASCII. KF_CONFLICT: `if_rev` is not the rev of
 * the slot. Attempts prepared before a change get no key any more. */
kf_status_t kf_local_set_key(kf_local_admin_t *admin, uint64_t if_rev, kf_bytes_view_t key,
                             uint64_t *out_rev);
kf_status_t kf_local_clear_key(kf_local_admin_t *admin, uint64_t if_rev, uint64_t *out_rev);

/* Emergency stop of the slot: needs no rev, waits for no attempt and works while the runtime is
 * stopping; KF_STOPPED once it has stopped, when no key is left. `out_rev` may be NULL. It cannot
 * call back a key that was already delivered. */
kf_status_t kf_local_block_and_disarm(kf_local_admin_t *admin, uint64_t *out_rev);

/* One look at the key. Clears the whole buffer first, and leaves it empty after any error. The
 * capacity must be at least KF_MAX_KEY_BYTES whatever the key; otherwise KF_BUFFER_TOO_SMALL.
 * KF_CONFLICT: the key is another one by now. KF_NOT_FOUND: there is none. */
kf_status_t kf_local_get_key_into(kf_local_admin_t *admin, uint64_t expected_credential_rev,
                                  kf_reveal_buffer_t *buffer);

/* Wipes `capacity` bytes and sets `len` to 0. */
void kf_reveal_buffer_clear(kf_reveal_buffer_t *buffer);

/* ---- One managed request ----
 *
 * prepare, connect, admit, hand the request over, clear the buffer, read the whole response,
 * finish. A retry, a reconnect or a redirect needs a new attempt. */

/* Registers one request for the current selection, before anything is dialed. KF_NOT_FOUND: no
 * such profile, or nothing is selected. KF_LIMIT_EXCEEDED: too many attempts are unfinished. */
kf_status_t kf_attempt_prepare(kf_nexus_t *nexus, const kf_text64_t *profile_id,
                               kf_attempt_t **out_attempt);

kf_status_t kf_attempt_info(kf_attempt_t *attempt, kf_attempt_info_t *out_info);

/* Where to connect: the approved base URL in canonical form. *out_len is the needed capacity, also
 * with KF_BUFFER_TOO_SMALL; KF_MAX_URL_BYTES always suffices. */
kf_status_t kf_attempt_base_url(kf_attempt_t *attempt, uint8_t *buffer, size_t capacity,
                                size_t *out_len);

/* Verifies the connection, decides for the last time and delivers the key, at most once for each
 * attempt. Clears the whole buffer first, and leaves it empty after any error. The capacity must
 * be at least KF_MAX_KEY_BYTES whatever the key; otherwise KF_BUFFER_TOO_SMALL.
 *   KF_OK            use the key for this request, on this connection
 *   KF_NOT_VERIFIED  the connection does not match the approved endpoint or the policy
 *   KF_CONFLICT      the key or the selection has changed, or the attempt has had its key
 *   KF_NOT_FOUND     the slot has no key, or was blocked
 *   KF_CANCELLED     kf_attempt_cancel came first
 *   KF_FORBIDDEN     the setting, the model or the slot may not be used any more
 *   KF_STOPPED       the runtime is stopping
 * KF_OK does not say that anything was sent or received. */
kf_status_t kf_attempt_admit_auth(kf_attempt_t *attempt,
                                  const kf_connection_evidence_t *connection,
                                  const kf_egress_policy_t *policy, kf_auth_buffer_t *buffer,
                                  kf_admission_t *out_admission);

/* From any thread. Only stops a key that has not been delivered yet.
 * Finish the attempt as usual. */
kf_status_t kf_attempt_cancel(kf_attempt_t *attempt);

/* After the buffer has been cleared and the response or stream has ended, also after an error. The
 * runtime cannot stop before. */
kf_status_t kf_attempt_finish(kf_attempt_t **owner);

/* Wipes `capacity` bytes and sets `len` to 0. */
void kf_auth_buffer_clear(kf_auth_buffer_t *buffer);

#ifdef __cplusplus
}
#endif

#endif /* KEYNEXUS_H */
