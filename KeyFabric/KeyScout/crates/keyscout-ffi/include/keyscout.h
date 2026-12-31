/*
 * KeyScout C ABI. NOT FROZEN: any build may change it. Compare kf_scout_abi_version() with
 * KF_SCOUT_ABI_VERSION before calling anything else.
 *
 * Supported: Windows x64 and Linux x64.
 *
 * Pointers. The library checks for null and alignment, nothing more. The caller guarantees that
 * memory is valid, that outputs do not overlap other arguments, and that handles are alive.
 * Inputs are borrowed until the call returns. The library never returns memory to be freed.
 *
 * Handles. Opaque; never use one that has been released. A handle output is set to NULL first,
 * so never pass one that still holds a handle. kf_scout_destroy and the
 * *_release functions take the address of the handle and set it to NULL. An address that holds
 * NULL already is fine. They return KF_BUSY and change nothing while a call on the handle is
 * running, and kf_scout_destroy also while the runtime is not stopped or a pairing or session
 * has not been released. This finds mistakes; it does not make it safe to start a call on a
 * handle while it is being released.
 *
 * Threads. Any thread may call, also at the same time. Calls block the calling thread; there
 * are no callbacks and no background threads. Only kf_scout_run_batch starts threads, and they
 * have ended when it returns. One session runs one call at a time, and a second one returns
 * KF_BUSY. kf_key_read_approval_cancel, kf_batch_cancel, kf_target_session_close and
 * kf_scout_stop are meant to be called while another call is running.
 *
 * Structures that start with `size` and `version`: the caller sets `size` to sizeof the
 * structure and `version` to KF_STRUCT_VERSION before every call, also for outputs.
 *
 * Outputs, including the whole capacity of a buffer, are zeroed before the call does its work. A
 * buffer that is too small stays zeroed.
 *
 * Panics do not cross the boundary. The call returns KF_UNAVAILABLE, or KF_UNKNOWN_RESULT where
 * a write may have been sent, and the runtime takes no new calls. Stop, release and destroy
 * still work. A library built with panic=abort ends the process instead.
 *
 * Unloading. Only after kf_scout_destroy has returned KF_OK for every runtime, and never from a
 * loader callback or finalizer. Keeping the library loaded is safer.
 *
 * Text is UTF-8 without a terminator. Text from a host is untrusted: show it as plain text.
 */
#ifndef KEYSCOUT_H
#define KEYSCOUT_H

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

#define KF_SCOUT_ABI_VERSION 0u

/* Capabilities, as bits. */
enum {
    KF_CAP_INSPECT = 1,
    KF_CAP_WRITE = 2,
    KF_CAP_RENEW = 4,
    KF_CAP_GET_KEY = 8,
    KF_CAP_PREVIEW_CONFIG = 16,
    KF_CAP_EDIT_OWN_SETTINGS = 32
};

/* kf_slot_snapshot_t.lease */
enum { KF_LEASE_NONE = 0, KF_LEASE_OWN = 1, KF_LEASE_OTHER = 2 };

/* kf_slot_snapshot_t.present, as bits. */
enum {
    KF_HAS_DISPLAY_NAME = 1,
    KF_HAS_APPLICATION_VERSION = 2,
    KF_HAS_SDK_VERSION = 4,
    KF_HAS_SLOT_LABEL = 8
};

/* kf_scout_acquire mode. Replacing another lease needs the user's consent. */
enum { KF_ACQUIRE_UNLEASED = 1, KF_ACQUIRE_REPLACE = 2 };

/* kf_write_report_t.kind */
enum {
    KF_WRITE_NOT_SENT = 0,
    KF_WRITE_SETTLED = 1,         /* the host decided; see outcome */
    KF_WRITE_REFUSED = 2,         /* not accepted; see host_error */
    KF_WRITE_UNKNOWN = 3,         /* no verified reply */
    KF_WRITE_OUTCOME_EXPIRED = 4  /* recovery only: accepted once, the result is gone */
};

/* kf_write_report_t.outcome */
enum {
    KF_OUTCOME_NONE = 0,
    KF_OUTCOME_CONFLICT = 1,
    KF_OUTCOME_ACQUIRED = 2,        /* rev, lease_id */
    KF_OUTCOME_REVISED = 3,         /* rev */
    KF_OUTCOME_SETTING_CREATED = 4, /* setting_id */
    KF_OUTCOME_SETTING_UPDATED = 5  /* rev of the setting, setting_id, model_entry_id */
};

/* kf_session_state_t.state */
enum {
    KF_STATE_READY = 1,          /* seq is the next one */
    KF_STATE_IN_FLIGHT = 2,
    KF_STATE_UNKNOWN = 3,        /* kf_scout_recover */
    KF_STATE_REFRESH_NEEDED = 4, /* kf_scout_get_slot */
    KF_STATE_CONFIRM_NEEDED = 5, /* ask the user, then kf_scout_confirm_new_intent */
    KF_STATE_MISMATCH = 6,       /* the trusted host must check the grant; see host_error */
    KF_STATE_EXHAUSTED = 7
};

/* host_error: what the host answered. */
enum {
    KF_HOST_ERROR_NONE = 0,
    KF_HOST_BAD_REQUEST = 1,
    KF_HOST_FORBIDDEN = 2,
    KF_HOST_BUSY = 3,
    KF_HOST_LIMIT_EXCEEDED = 4,
    KF_HOST_UNAVAILABLE = 5,
    KF_HOST_SEQ_GAP = 6,
    KF_HOST_SEQ_REUSE = 7,
    KF_HOST_OUTCOME_EXPIRED = 8,
    KF_HOST_CURSOR_STALE = 9,
    KF_HOST_CONFLICT = 10
};

/* kf_target_session_binding_text field */
enum {
    KF_BINDING_AUDIENCE = 1,
    KF_BINDING_BASE_URL = 2,
    KF_BINDING_DIALECT = 3,
    KF_BINDING_API_VERSION = 4,
    KF_BINDING_AUTH_SCHEME = 5,
    KF_BINDING_SCOPE = 6,
    KF_BINDING_TLS_BOUNDARY = 7
};

/* kf_batch_item_t.write: the function that does the same for one session. Behind it, the members
 * it uses besides session and if_rev. The others are not looked at. */
enum {
    KF_BATCH_ACQUIRE = 1,            /* mode, ttl_ms, key */
    KF_BATCH_ROTATE = 2,             /* lease_id, key */
    KF_BATCH_RENEW = 3,              /* lease_id, ttl_ms */
    KF_BATCH_RELEASE_LEASE = 4,      /* lease_id */
    KF_BATCH_CREATE_SETTING = 5,     /* new_label */
    KF_BATCH_COPY_SETTING = 6,       /* setting_id, if_setting_rev, new_label */
    KF_BATCH_RENAME_SETTING = 7,     /* setting_id, if_setting_rev, new_label */
    KF_BATCH_ADD_MODEL = 8,          /* setting_id, if_setting_rev, provider_model_id, new_label,
                                        operation_bits */
    KF_BATCH_RENAME_MODEL = 9,       /* setting_id, if_setting_rev, model_entry_id, new_label */
    KF_BATCH_SET_MODEL_ENABLED = 10, /* setting_id, if_setting_rev, model_entry_id, enabled */
    KF_BATCH_REMOVE_MODEL = 11       /* setting_id, if_setting_rev, model_entry_id */
};

/* kf_setting_view_t.owner */
enum { KF_OWNER_SELF = 1, KF_OWNER_SHARED = 2 };

/* kf_setting_view_t.credential_relation. TARGET: the setting uses the credential of this slot. */
enum { KF_CREDENTIAL_NONE = 0, KF_CREDENTIAL_TARGET = 1 };

/* kf_model_view_t.catalog_evidence. It grants nothing. */
enum { KF_CATALOG_UNVERIFIED = 0, KF_CATALOG_PUBLIC = 1, KF_CATALOG_AUTHENTICATED = 2 };

enum {
    KF_MAX_PAGE_ITEMS = 16,
    KF_MAX_CANDIDATES = 256,
    KF_MAX_BATCH_ITEMS = 32,
    KF_MAX_BATCH_WIDTH = 4,
    KF_MAX_MATERIAL_BYTES = 8192 /* room for any offer or binding text */
};

typedef struct kf_scout kf_scout_t;
typedef struct kf_pairing kf_pairing_t;
typedef struct kf_target_session kf_target_session_t;
typedef struct kf_key_read_approval kf_key_read_approval_t;
typedef struct kf_batch kf_batch_t;

/* The slot the user picked through the trusted host channel. */
typedef struct {
    kf_id16_t instance_id;
    kf_id16_t epoch;
    kf_id16_t slot_id;
    kf_text64_t profile_id;
} kf_trusted_target_t;

/* A registry entry. It may be stale or forged and grants nothing. */
typedef struct {
    kf_id16_t instance_id;
    kf_id16_t epoch;
    kf_text64_t label;
    uint8_t has_label;
} kf_candidate_t;

typedef struct {
    uint32_t size;
    uint32_t version;
    uint32_t pending_offers;      /* 1 to 32 */
    uint32_t sessions;            /* 1 to 128 */
    uint32_t offer_ttl_ms;        /* 1 to 3600000 */
    uint32_t exchange_timeout_ms; /* 1 to 10000 */
} kf_scout_limits_t;

typedef struct {
    uint32_t size;
    uint32_t version;
    uint32_t capabilities; /* granted by the approval */
    uint8_t has_binding;
    uint8_t has_setting;
    uint8_t reserved[2];
    kf_id16_t instance_id;
    kf_id16_t epoch;
    kf_id16_t slot_id;
    kf_id16_t grant_id;
    kf_id16_t binding_id; /* if has_binding */
    kf_id16_t setting_id; /* if has_setting */
    kf_text64_t profile_id;
    uint8_t reserved_tail[3];
} kf_session_info_t;

typedef struct {
    uint32_t size;
    uint32_t version;
    uint64_t rev;
    uint64_t policy_rev;
    uint64_t credential_rev;               /* 0: none */
    uint64_t last_admitted_credential_rev; /* 0: none */
    uint32_t state; /* KF_SLOT_* */
    uint32_t capabilities;
    uint32_t lease;
    uint32_t lease_remaining_ms;
    uint32_t present;
    uint8_t external_writes_allowed;
    uint8_t reserved[3];
    kf_id16_t lease_id; /* if lease is KF_LEASE_OWN */
    kf_id16_t instance_id;
    kf_id16_t epoch;
    kf_id16_t slot_id;
    kf_text64_t profile_id;
    kf_text64_t application_id;
    kf_text64_t provider_id;
    kf_text64_t endpoint_id;
    kf_text64_t display_name;        /* the last four: see present */
    kf_text64_t application_version;
    kf_text64_t sdk_version;
    kf_text64_t slot_label;
} kf_slot_snapshot_t;

typedef struct {
    uint32_t size;
    uint32_t version;
    uint32_t kind;
    uint32_t outcome;
    uint32_t host_error;
    uint32_t reserved;
    uint64_t seq;
    uint64_t rev;
    kf_id16_t lease_id;
    kf_id16_t setting_id;
    kf_id16_t model_entry_id;
} kf_write_report_t;

typedef struct {
    uint32_t size;
    uint32_t version;
    uint64_t seq;
    uint32_t state;
    uint32_t host_error;
    uint8_t has_recovery;   /* a write is unknown; the next three describe its recovery */
    uint8_t window_open;
    uint8_t queries_left;
    uint8_t input_retained;
    uint8_t reserved[4];
} kf_session_state_t;

/* A setting this controller may see. */
typedef struct {
    uint64_t setting_rev;
    kf_id16_t setting_id;
    kf_id16_t binding_id; /* if has_binding, like provider_id and endpoint_id */
    uint32_t owner;
    uint32_t credential_relation;
    uint8_t has_binding;
    kf_text64_t label;
    kf_text64_t provider_id;
    kf_text64_t endpoint_id;
    uint8_t reserved[4];
} kf_setting_view_t;

typedef struct {
    kf_id16_t model_entry_id;
    uint32_t operations;
    uint32_t catalog_evidence;
    uint8_t enabled;
    uint8_t reserved;
    kf_text256_t provider_model_id;
    kf_text64_t label;
    uint8_t reserved_tail[3];
} kf_model_view_t;

/* One write of a batch. */
typedef struct {
    kf_target_session_t *session;
    uint64_t if_rev;
    uint64_t if_setting_rev;
    uint32_t write; /* KF_BATCH_* */
    uint32_t mode;
    uint32_t ttl_ms;
    uint32_t operation_bits;
    kf_bytes_view_t key;
    kf_bytes_view_t provider_model_id;
    kf_bytes_view_t new_label;
    kf_id16_t lease_id;
    kf_id16_t setting_id;
    kf_id16_t model_entry_id;
    uint8_t enabled;
    uint8_t reserved[7];
} kf_batch_item_t;

/* `status` is what the function for one session would have returned. The library fills in `size`
 * and `version` of the report. */
typedef struct {
    kf_status_t status;
    uint32_t reserved;
    kf_write_report_t report;
} kf_batch_result_t;

KF_STATIC_ASSERT(sizeof(kf_trusted_target_t) == 113, "layout");
KF_STATIC_ASSERT(offsetof(kf_trusted_target_t, slot_id) == 32, "layout");
KF_STATIC_ASSERT(offsetof(kf_trusted_target_t, profile_id) == 48, "layout");
KF_STATIC_ASSERT(sizeof(kf_candidate_t) == 98, "layout");
KF_STATIC_ASSERT(offsetof(kf_candidate_t, label) == 32, "layout");
KF_STATIC_ASSERT(offsetof(kf_candidate_t, has_label) == 97, "layout");
KF_STATIC_ASSERT(sizeof(kf_scout_limits_t) == 24, "layout");
KF_STATIC_ASSERT(offsetof(kf_scout_limits_t, exchange_timeout_ms) == 20, "layout");
KF_STATIC_ASSERT(sizeof(kf_session_info_t) == 180, "layout");
KF_STATIC_ASSERT(offsetof(kf_session_info_t, capabilities) == 8, "layout");
KF_STATIC_ASSERT(offsetof(kf_session_info_t, has_binding) == 12, "layout");
KF_STATIC_ASSERT(offsetof(kf_session_info_t, instance_id) == 16, "layout");
KF_STATIC_ASSERT(offsetof(kf_session_info_t, profile_id) == 112, "layout");
KF_STATIC_ASSERT(sizeof(kf_slot_snapshot_t) == 648, "layout");
KF_STATIC_ASSERT(offsetof(kf_slot_snapshot_t, rev) == 8, "layout");
KF_STATIC_ASSERT(offsetof(kf_slot_snapshot_t, state) == 40, "layout");
KF_STATIC_ASSERT(offsetof(kf_slot_snapshot_t, present) == 56, "layout");
KF_STATIC_ASSERT(offsetof(kf_slot_snapshot_t, lease_id) == 64, "layout");
KF_STATIC_ASSERT(offsetof(kf_slot_snapshot_t, profile_id) == 128, "layout");
KF_STATIC_ASSERT(offsetof(kf_slot_snapshot_t, slot_label) == 583, "layout");
KF_STATIC_ASSERT(sizeof(kf_write_report_t) == 88, "layout");
KF_STATIC_ASSERT(offsetof(kf_write_report_t, kind) == 8, "layout");
KF_STATIC_ASSERT(offsetof(kf_write_report_t, seq) == 24, "layout");
KF_STATIC_ASSERT(offsetof(kf_write_report_t, rev) == 32, "layout");
KF_STATIC_ASSERT(offsetof(kf_write_report_t, lease_id) == 40, "layout");
KF_STATIC_ASSERT(offsetof(kf_write_report_t, model_entry_id) == 72, "layout");
KF_STATIC_ASSERT(sizeof(kf_session_state_t) == 32, "layout");
KF_STATIC_ASSERT(offsetof(kf_session_state_t, seq) == 8, "layout");
KF_STATIC_ASSERT(offsetof(kf_session_state_t, state) == 16, "layout");
KF_STATIC_ASSERT(offsetof(kf_session_state_t, has_recovery) == 24, "layout");
KF_STATIC_ASSERT(offsetof(kf_session_state_t, input_retained) == 27, "layout");
KF_STATIC_ASSERT(sizeof(kf_setting_view_t) == 248, "layout");
KF_STATIC_ASSERT(offsetof(kf_setting_view_t, setting_id) == 8, "layout");
KF_STATIC_ASSERT(offsetof(kf_setting_view_t, owner) == 40, "layout");
KF_STATIC_ASSERT(offsetof(kf_setting_view_t, has_binding) == 48, "layout");
KF_STATIC_ASSERT(offsetof(kf_setting_view_t, label) == 49, "layout");
KF_STATIC_ASSERT(offsetof(kf_setting_view_t, endpoint_id) == 179, "layout");
KF_STATIC_ASSERT(sizeof(kf_model_view_t) == 352, "layout");
KF_STATIC_ASSERT(offsetof(kf_model_view_t, operations) == 16, "layout");
KF_STATIC_ASSERT(offsetof(kf_model_view_t, enabled) == 24, "layout");
KF_STATIC_ASSERT(offsetof(kf_model_view_t, provider_model_id) == 26, "layout");
KF_STATIC_ASSERT(offsetof(kf_model_view_t, label) == 284, "layout");
KF_STATIC_ASSERT(sizeof(kf_batch_item_t) == 144, "layout");
KF_STATIC_ASSERT(offsetof(kf_batch_item_t, if_rev) == 8, "layout");
KF_STATIC_ASSERT(offsetof(kf_batch_item_t, if_setting_rev) == 16, "layout");
KF_STATIC_ASSERT(offsetof(kf_batch_item_t, write) == 24, "layout");
KF_STATIC_ASSERT(offsetof(kf_batch_item_t, operation_bits) == 36, "layout");
KF_STATIC_ASSERT(offsetof(kf_batch_item_t, key) == 40, "layout");
KF_STATIC_ASSERT(offsetof(kf_batch_item_t, new_label) == 72, "layout");
KF_STATIC_ASSERT(offsetof(kf_batch_item_t, lease_id) == 88, "layout");
KF_STATIC_ASSERT(offsetof(kf_batch_item_t, model_entry_id) == 120, "layout");
KF_STATIC_ASSERT(offsetof(kf_batch_item_t, enabled) == 136, "layout");
KF_STATIC_ASSERT(sizeof(kf_batch_result_t) == 96, "layout");
KF_STATIC_ASSERT(offsetof(kf_batch_result_t, report) == 8, "layout");

uint32_t kf_scout_abi_version(void);

/* ---- Runtime ---- */

/* `limits` may be NULL for the defaults: 32 offers, 128 sessions, 10 minutes, 5 seconds. */
kf_status_t kf_scout_create(const kf_scout_limits_t *limits, kf_scout_t **out_scout);

/* Lists registered instances. With KF_BUFFER_TOO_SMALL nothing is listed and *out_count is the
 * needed capacity; KF_MAX_CANDIDATES always suffices. *out_partial is 1 if the scan stopped at
 * its limit. */
kf_status_t kf_scout_discover(kf_scout_t *scout, kf_candidate_t *items, size_t capacity,
                              size_t *out_count, uint8_t *out_partial);

/* Drops expired offers, retained keys whose recovery window has closed, and idle connections.
 * Nothing does this in the background: call it every few seconds. */
kf_status_t kf_scout_tidy(kf_scout_t *scout);

/* Refuses new calls, waits for running ones and closes every session. KF_BUSY: not finished in
 * time; the runtime keeps stopping, call again. Revokes and releases nothing on any host. */
kf_status_t kf_scout_stop(kf_scout_t *scout, uint32_t timeout_ms);

kf_status_t kf_scout_destroy(kf_scout_t **owner);

/* ---- Pairing ---- */

/* Reads the DirectedTarget material that the trusted host handed over. */
kf_status_t kf_directed_target_decode(kf_bytes_view_t locator, kf_id16_t *out_instance_id,
                                      kf_id16_t *out_epoch);

/* KF_BUSY: an offer to this slot is still waiting. */
kf_status_t kf_pairing_begin(kf_scout_t *scout, const kf_trusted_target_t *target,
                             kf_pairing_t **out_pairing);

/* For a slot that the host makes only when it approves. `instance_id` and `epoch` come from
 * kf_directed_target_decode. Several such offers may wait. Go on with
 * kf_pairing_complete_new_slot. */
kf_status_t kf_pairing_begin_new_slot(kf_scout_t *scout, const kf_id16_t *instance_id,
                                      const kf_id16_t *epoch, kf_pairing_t **out_pairing);

/* Writes the PairingOffer for the trusted host. It holds nothing secret. *out_len is the needed
 * capacity, also with KF_BUFFER_TOO_SMALL. KF_EXPIRED: begin a new pairing. */
kf_status_t kf_pairing_offer(kf_pairing_t *pairing, uint8_t *buffer, size_t capacity,
                             size_t *out_len);

/* Imports the approval and, unless NULL, the binding confirmation from the trusted channel.
 * After KF_INVALID_ARGUMENT or KF_FORBIDDEN the offer keeps waiting. Release the pairing in
 * any case. No connection is opened yet. */
kf_status_t kf_pairing_complete(kf_pairing_t *pairing, kf_bytes_view_t approval,
                                const kf_bytes_view_t *binding,
                                kf_target_session_t **out_session);

/* The same for an offer from kf_pairing_begin_new_slot. `target` names the slot that the host has
 * made. It has to come from the trusted channel next to the material, not out of the approval: the
 * two are compared. KF_FORBIDDEN also when the pairing was begun with the other function. */
kf_status_t kf_pairing_complete_new_slot(kf_pairing_t *pairing, const kf_trusted_target_t *target,
                                         kf_bytes_view_t approval, const kf_bytes_view_t *binding,
                                         kf_target_session_t **out_session);

/* Gives an unused offer up. */
kf_status_t kf_pairing_release(kf_pairing_t **owner);

/* ---- Session ---- */

kf_status_t kf_target_session_info(kf_target_session_t *session, kf_session_info_t *out_info);

/* Where the host uses the key, one text per field. Lengths as in kf_pairing_offer. KF_NOT_FOUND:
 * the confirmation does not say. */
kf_status_t kf_target_session_binding_text(kf_target_session_t *session, uint32_t field,
                                           uint8_t *buffer, size_t capacity, size_t *out_len);

/* Connects if needed. KF_NOT_FOUND: no such host. */
kf_status_t kf_scout_get_slot(kf_target_session_t *session, kf_slot_snapshot_t *out_snapshot);

/* Writes. Each is sent at most once by itself.
 *   KF_OK              carried out
 *   KF_CONFLICT        accepted, but the precondition failed
 *   KF_UNKNOWN_RESULT  perhaps carried out; new writes stay blocked until recovery settles it
 *   anything else      not carried out; report.kind tells a refusal of the host
 *                      (KF_WRITE_REFUSED) from a write that was never sent (KF_WRITE_NOT_SENT)
 * The key is 1 to 4096 bytes of visible ASCII. The session keeps a copy for as long as an
 * identical resend may still be allowed, at most ten seconds; see kf_scout_tidy. */
kf_status_t kf_scout_acquire(kf_target_session_t *session, uint64_t if_rev, uint32_t mode,
                             uint32_t ttl_ms, kf_bytes_view_t key,
                             kf_write_report_t *out_report);
kf_status_t kf_scout_rotate(kf_target_session_t *session, uint64_t if_rev,
                            const kf_id16_t *lease_id, kf_bytes_view_t key,
                            kf_write_report_t *out_report);
kf_status_t kf_scout_renew(kf_target_session_t *session, uint64_t if_rev,
                           const kf_id16_t *lease_id, uint32_t ttl_ms,
                           kf_write_report_t *out_report);
kf_status_t kf_scout_release_lease(kf_target_session_t *session, uint64_t if_rev,
                                   const kf_id16_t *lease_id, kf_write_report_t *out_report);

/* Makes one attempt to settle an unknown write. If the host has not seen it and `still_wanted`
 * is 1, the original input is sent once more; with 0 that input is wiped. KF_OK and KF_CONFLICT
 * settle it. KF_UNKNOWN_RESULT: still unknown. KF_EXPIRED with KF_WRITE_OUTCOME_EXPIRED: read
 * the slot, then kf_scout_confirm_new_intent; with KF_WRITE_NOT_SENT: no attempt is left, the
 * trusted host must check. KF_NOT_FOUND: no write is unknown. */
kf_status_t kf_scout_recover(kf_target_session_t *session, uint8_t still_wanted,
                             kf_write_report_t *out_report);

/* Works after a stop as well. */
kf_status_t kf_target_session_state(kf_target_session_t *session, kf_session_state_t *out_state);

/* After KF_STATE_CONFIRM_NEEDED, once the user has confirmed. *out_confirmed is 0 in any other
 * state. */
kf_status_t kf_scout_confirm_new_intent(kf_target_session_t *session, uint8_t *out_confirmed);

/* Does not wait. A running read ends soon, a write that was sent still gets its reply. The grant
 * and its lease stay as they are on the host. */
kf_status_t kf_target_session_close(kf_target_session_t *session);

kf_status_t kf_target_session_release(kf_target_session_t **owner);

/* ---- Settings ---- */

/* One page. The page has at most `capacity` items, and never more than KF_MAX_PAGE_ITEMS;
 * `capacity` must not be 0. Pass NULL or an empty cursor for the first page. *out_next_cursor is
 * empty after the last page. It may be the same object as `cursor`, but is empty after an error,
 * so keep a copy to try the same page again. KF_EXPIRED: the list has changed or the cursor is
 * too old, start again. */
kf_status_t kf_scout_list_settings(kf_target_session_t *session, const kf_text256_t *cursor,
                                   kf_setting_view_t *items, size_t capacity, size_t *out_count,
                                   kf_text256_t *out_next_cursor);
kf_status_t kf_scout_list_setting_models(kf_target_session_t *session,
                                         const kf_id16_t *setting_id, const kf_text256_t *cursor,
                                         kf_model_view_t *items, size_t capacity,
                                         size_t *out_count, kf_text256_t *out_next_cursor);

/* KF_FORBIDDEN also if there is no such setting. */
kf_status_t kf_scout_preview_config(kf_target_session_t *session, const kf_id16_t *setting_id,
                                    kf_setting_view_t *out_setting);

/* Writes like those above: same sequence, same report, same recovery. `if_rev` is the slot's rev,
 * which these writes do not change, and `if_setting_rev` the setting's. Labels are 1 to 64
 * bytes, model ids 1 to 256 bytes, both without control characters.
 *
 * Creating and copying make a draft of this controller at setting_rev 0. The trusted host must
 * approve it before it is used. */
kf_status_t kf_scout_create_setting(kf_target_session_t *session, uint64_t if_rev,
                                    kf_bytes_view_t new_label, kf_write_report_t *out_report);
kf_status_t kf_scout_copy_setting(kf_target_session_t *session, uint64_t if_rev,
                                  const kf_id16_t *setting_id, uint64_t if_setting_rev,
                                  kf_bytes_view_t new_label, kf_write_report_t *out_report);

/* Changes to a setting of this controller. */
kf_status_t kf_scout_rename_setting(kf_target_session_t *session, uint64_t if_rev,
                                    const kf_id16_t *setting_id, uint64_t if_setting_rev,
                                    kf_bytes_view_t new_label, kf_write_report_t *out_report);
kf_status_t kf_scout_add_model(kf_target_session_t *session, uint64_t if_rev,
                               const kf_id16_t *setting_id, uint64_t if_setting_rev,
                               kf_bytes_view_t provider_model_id, kf_bytes_view_t new_label,
                               uint32_t operation_bits, kf_write_report_t *out_report);
kf_status_t kf_scout_rename_model(kf_target_session_t *session, uint64_t if_rev,
                                  const kf_id16_t *setting_id, uint64_t if_setting_rev,
                                  const kf_id16_t *model_entry_id, kf_bytes_view_t new_label,
                                  kf_write_report_t *out_report);
kf_status_t kf_scout_set_model_enabled(kf_target_session_t *session, uint64_t if_rev,
                                       const kf_id16_t *setting_id, uint64_t if_setting_rev,
                                       const kf_id16_t *model_entry_id, uint8_t enabled,
                                       kf_write_report_t *out_report);
kf_status_t kf_scout_remove_model(kf_target_session_t *session, uint64_t if_rev,
                                  const kf_id16_t *setting_id, uint64_t if_setting_rev,
                                  const kf_id16_t *model_entry_id,
                                  kf_write_report_t *out_report);

/* ---- Batches ---- */

/* Carries out `count` writes, 1 to KF_MAX_BATCH_ITEMS, up to `width` of them at a time, 1 to
 * KF_MAX_BATCH_WIDTH. Each is a write of its own on its own session: they start in order, do not
 * wait for or undo each other, and none is repeated. A slot may appear only once, even with two
 * grants, because its writes share one rev. The sessions must belong to `scout`.
 *
 * `results` has `count` elements, in the order of `items`.
 *   KF_OK                every item has its result: look at each status. KF_CANCELLED or
 *                        KF_STOPPED with KF_WRITE_NOT_SENT: the batch was cancelled, or the
 *                        runtime stopped or the session closed, before it started.
 *                        KF_UNKNOWN_RESULT: kf_scout_recover on its session.
 *   KF_INVALID_ARGUMENT  nothing was sent, not even the items that are fine
 *
 * `batch` may be NULL if nobody needs to cancel. Until the call returns, releasing it or any of
 * the sessions returns KF_BUSY. */
kf_status_t kf_scout_run_batch(kf_scout_t *scout, const kf_batch_t *batch,
                               const kf_batch_item_t *items, size_t count, uint32_t width,
                               kf_batch_result_t *results);

/* For one batch, because a cancelled one stays cancelled. Belongs to no runtime. */
kf_status_t kf_batch_create(kf_batch_t **out_batch);

/* From any thread, also before the batch runs. Items that have not started stay unsent. Those
 * that have run on, and are neither taken back nor cut short. */
kf_status_t kf_batch_cancel(const kf_batch_t *batch);

kf_status_t kf_batch_release(kf_batch_t **owner);

/* ---- One look at the key ---- */

/* The host's one-time approval, for one call of kf_scout_get_key_into. If the host answers
 * KF_BUSY or KF_LIMIT_EXCEEDED its approval is not used up: create another handle with the same
 * values. `timeout_ms` is at least 1 and counts as at most 30000. */
kf_status_t kf_key_read_approval_create(const kf_id16_t *read_id, uint64_t expected_credential_rev,
                                        uint32_t timeout_ms,
                                        kf_key_read_approval_t **out_approval);

/* From any thread, for example when the page closes. *out_cancelled is 1 if the key will not be
 * delivered, and 0 if the call had already ended; if it delivered, clear the buffer. A running
 * call is not interrupted: it returns with the reply, a lost connection or its time limit, and
 * its status is then KF_CANCELLED, KF_UNAVAILABLE or KF_TIMED_OUT. */
kf_status_t kf_key_read_approval_cancel(const kf_key_read_approval_t *approval,
                                        uint8_t *out_cancelled);

kf_status_t kf_key_read_approval_release(kf_key_read_approval_t **owner);

/* Clears the whole buffer first, and leaves it empty after any error. The capacity must be at
 * least KF_MAX_KEY_BYTES whatever the key; otherwise KF_BUFFER_TOO_SMALL, and nothing is sent.
 * There is no retry. */
kf_status_t kf_scout_get_key_into(kf_target_session_t *session,
                                  const kf_key_read_approval_t *approval,
                                  kf_reveal_buffer_t *buffer);

/* Wipes `capacity` bytes and sets `len` to 0. */
void kf_reveal_buffer_clear(kf_reveal_buffer_t *buffer);

#ifdef __cplusplus
}
#endif

#endif /* KEYSCOUT_H */
