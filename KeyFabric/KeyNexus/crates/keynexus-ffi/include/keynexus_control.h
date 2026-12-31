/*
 * KeyNexus C ABI, external management. NOT FROZEN, like keynexus.h, whose rules apply here too.
 *
 * Only libraries built with the feature `control` of keynexus-ffi (Rust 1.88, Windows x64 or
 * Linux x64) export these functions. In any other build they are missing: with a library loaded
 * at run time, a failed lookup of kf_control_open says so.
 *
 * What it does. Other programs of the same user that hold a KeyScout may manage a slot here, once
 * the user has approved it on a trusted page of this host. Nothing is shared until then: every
 * slot starts private. Requests that use a key go on as before, and need none of this.
 *
 *   kf_local_set_access         what may be shared at all, for each slot
 *   kf_control_open             a new epoch with its own endpoint
 *   kf_control_serve            in a loop, on a few threads of the host
 *   kf_control_target           to the controller, over the trusted channel
 *   kf_confirmation_open        with the offer that came back; show it to the user
 *   kf_confirmation_approve     only after the user has agreed
 *   kf_confirmation_material    to the controller, over the trusted channel
 *   kf_local_allow_external     only if controllers may write keys
 *   kf_control_stop, kf_control_release
 *
 * THE CLOCK. Approvals, grants and leases end by it, so it must also count the time the computer
 * sleeps. The library has none of its own and does not verify yours: no clock of a platform has
 * been accepted for this yet. If you cannot bound its error, also across sleep, hibernation and
 * virtual machine pauses, do not open external management.
 *
 * Threads. There are still no background threads. The clock is the only callback. It is called on
 * threads that are inside a function of this library, also at the same time and while the library
 * holds locks: it must return at once, must not call this library, and must not unwind or throw.
 *
 * If you let controllers read keys, call kf_control_drain_key_reads regularly: while
 * KF_MAX_KEY_READS records wait to be taken, every further read gets KF_BUSY.
 *
 * Not covered: showing a setting to other controllers than its own, closing a slot, an audit store
 * of your own that the host waits for.
 */
#ifndef KEYNEXUS_CONTROL_H
#define KEYNEXUS_CONTROL_H

#include "keynexus.h"

#ifdef __cplusplus
extern "C" {
#endif

/* kf_control_info_t.state */
enum {
    KF_CONTROL_SERVING = 1,
    KF_CONTROL_DRAINING = 2, /* no new work; kf_control_stop finishes it */
    KF_CONTROL_STOPPED = 3
};

/* What a grant allows, as bits. WRITE, PREVIEW_CONFIG: with INSPECT. RENEW: with WRITE.
 * EDIT_OWN_SETTINGS: with PREVIEW_CONFIG. The numbers are those of KF_CAP_* in keyscout.h. */
enum {
    KF_GRANT_INSPECT = 1,
    KF_GRANT_WRITE = 2,
    KF_GRANT_RENEW = 4,
    KF_GRANT_GET_KEY = 8, /* each single read still needs kf_control_approve_key_read */
    KF_GRANT_PREVIEW_CONFIG = 16,
    KF_GRANT_EDIT_OWN_SETTINGS = 32
};

/* What a slot may share, as bits. 0 is private. DISCOVER, GET_KEY: with PUBLIC. WRITE_KEY,
 * PREVIEW_CONFIG: with INSPECT. WRITE_CONFIG: with PREVIEW_CONFIG. */
enum {
    KF_ACCESS_PUBLIC = 1,
    KF_ACCESS_DISCOVER = 2, /* this instance is listed for programs of the same user */
    KF_ACCESS_PAIR = 4,
    KF_ACCESS_INSPECT = 8,
    KF_ACCESS_WRITE_KEY = 16, /* also needs kf_local_allow_external */
    KF_ACCESS_GET_KEY = 32,
    KF_ACCESS_PREVIEW_CONFIG = 64,
    KF_ACCESS_WRITE_CONFIG = 128
};

/* How the host sends the key to the provider. */
enum { KF_AUTH_BEARER = 1, KF_AUTH_X_API_KEY = 2, KF_AUTH_X_GOOG_API_KEY = 3 };

/* kf_confirmation_material kind */
enum { KF_MATERIAL_APPROVAL = 1, KF_MATERIAL_BINDING = 2 };

enum {
    KF_CONTROL_MAX_MATERIAL_BYTES = 8192, /* room for any material */
    KF_MAX_SLOT_GRANTS = 8
};

/* kf_audit_event_t.action. This interface has no function yet that leads to 4 or to 11 to 14. */
enum {
    KF_AUDIT_SET_KEY = 1,
    KF_AUDIT_CLEAR_KEY = 2,
    KF_AUDIT_BLOCK_AND_DISARM = 3,
    KF_AUDIT_CLOSE_SLOT = 4,
    KF_AUDIT_SET_ACCESS = 5,
    KF_AUDIT_ALLOW_EXTERNAL = 6,
    KF_AUDIT_PAUSE_EXTERNAL = 7,
    KF_AUDIT_APPROVE_GRANT = 8,
    KF_AUDIT_REMOVE_GRANT = 9,
    KF_AUDIT_KEY_READ = 10, /* a controller was allowed to read the key */
    KF_AUDIT_SOURCE_SWITCH = 11,
    KF_AUDIT_SETTING_PUBLISHED = 12,
    KF_AUDIT_ROUTE_PUBLISHED = 13,
    KF_AUDIT_TURN_ADMITTED = 14
};

enum {
    KF_MAX_AUDIT_EVENTS = 256, /* kept until they are taken; then the oldest is lost */
    KF_MAX_KEY_READS = 128     /* kept until they are taken; until then no further read */
};

typedef struct kf_control kf_control_t;
typedef struct kf_confirmation kf_confirmation_t;
typedef struct kf_subscription kf_subscription_t;
typedef struct kf_onboarding kf_onboarding_t;

/* kf_setting_t.use_kind */
enum {
    KF_USE_NONE = 0,  /* no request may use it: a draft, or revoked */
    KF_USE_LOCAL = 1, /* until it is revoked */
    KF_USE_GRANT = 2  /* until it is revoked or grant_id has ended, which is not shown here */
};

enum { KF_MAX_ONBOARDING_ROWS = 8 };

/* Writes the milliseconds since any fixed point as an interval that contains the true value, with
 * *earliest <= *latest, and returns KF_OK. Any other status, or an interval that is none, ends the
 * epoch for good: KF_CLOCK_UNAVAILABLE. See THE CLOCK above. */
typedef kf_status_t (*kf_clock_sample_t)(void *context, uint64_t *earliest, uint64_t *latest);

typedef struct {
    uint32_t size;
    uint32_t version;
    kf_clock_sample_t clock_sample;
    void *clock_context; /* passed on as it is; valid until kf_control_release returns KF_OK */
    kf_text64_t label;   /* the name of this host in the list of instances; may be empty */
    uint8_t reserved_tail[7];
} kf_control_options_t;

typedef struct {
    uint32_t size;
    uint32_t version;
    uint32_t state;       /* KF_CONTROL_* */
    uint32_t connections; /* open now */
    uint8_t clock_failed; /* stop, release and open again, with a clock that works */
    uint8_t published;    /* this instance is listed */
    uint8_t reserved[6];
    kf_id16_t instance_id;
    kf_id16_t epoch;
} kf_control_info_t;

/* What the user is asked to grant. */
typedef struct {
    uint32_t size;
    uint32_t version;
    uint32_t capabilities; /* KF_GRANT_*; the access of the slot must allow them */
    uint8_t has_owner;     /* owner_id is set; otherwise it must be 0 */
    uint8_t has_binding;   /* the last six members are set; otherwise they must be 0 or empty */
    uint8_t reserved[2];
    uint64_t ttl_ms; /* 1000 to 3600000 */
    kf_id16_t owner_id; /* chosen by the host for this controller; needed to own settings */
    uint32_t auth_scheme;     /* KF_AUTH_*. From here on: where the key is used, for the user of */
    uint32_t tls_boundary;    /* the controller. Needed for KF_GRANT_WRITE and KF_GRANT_GET_KEY. */
    kf_bytes_view_t audience; /* 1 to 128 bytes */
    kf_bytes_view_t scope;    /* empty, or 1 to 128 bytes */
    kf_text64_t dialect;      /* like provider_id */
    kf_text64_t api_version;  /* may be empty */
    uint8_t reserved_tail[6];
} kf_grant_request_t;

/* What the trusted page shows before the user decides. */
typedef struct {
    uint32_t size;
    uint32_t version;
    uint64_t ttl_ms;
    uint64_t observed_rev; /* of the slot; any change since then fails the approval */
    uint64_t deadline_ms;  /* by the clock of kf_control_options_t; 60 seconds after the opening */
    uint32_t capabilities; /* KF_GRANT_* */
    uint8_t approved;
    uint8_t reserved[3];
    kf_id16_t instance_id;
    kf_id16_t epoch;
    kf_id16_t slot_id;
    kf_id16_t offer_id;
    uint8_t client_leaf_sha256[32]; /* the certificate of the controller */
    kf_text64_t profile_id;
    uint8_t reserved_tail[7];
} kf_confirmation_info_t;

typedef struct {
    uint64_t remaining_ms;
    uint32_t capabilities; /* KF_GRANT_* */
    uint8_t holds_lease;
    uint8_t pending_key_read;
    uint8_t reserved[2];
    kf_id16_t grant_id;
    uint8_t client_leaf_sha256[32];
} kf_grant_t;

/* Something that happened, without its time and without anything secret. */
typedef struct {
    uint64_t rev;            /* after it; 0: none */
    uint64_t credential_rev; /* 0: none */
    uint64_t elapsed_us;     /* how long it took */
    uint32_t action;         /* KF_AUDIT_* */
    kf_status_t outcome;
    uint8_t has_instance; /* like the next two: the identifier is set */
    uint8_t has_slot;
    uint8_t has_grant; /* a controller did it, with this grant; otherwise this host */
    uint8_t reserved[5];
    kf_id16_t instance_id;
    kf_id16_t slot_id;
    kf_id16_t grant_id;
} kf_audit_event_t;

/* The host let a controller read the key. Whether it arrived is not known here. */
typedef struct {
    uint64_t recorded_at_ms; /* by the clock of kf_control_options_t */
    uint64_t policy_rev;
    uint64_t credential_rev;
    kf_id16_t slot_id;
    kf_id16_t grant_id;
    uint8_t client_leaf_sha256[32]; /* the certificate of the controller */
    kf_text64_t profile_id;
    uint8_t reserved_tail[7];
} kf_key_read_t;

typedef struct {
    uint64_t setting_rev;
    uint64_t dispatch_rev; /* grows with every change that matters to a request */
    uint32_t operations;   /* KF_OP_* of its endpoint; 0: never approved */
    uint32_t use_kind;     /* KF_USE_* */
    uint32_t model_count;
    uint8_t has_owner; /* a controller has drafted it: owner_id of its kf_grant_request_t */
    uint8_t has_slot;  /* slot_id and binding_id are set, also after the use was revoked */
    uint8_t disabled;
    uint8_t reserved;
    kf_id16_t setting_id;
    kf_id16_t scope_slot_id; /* where it was made. A draft can only use the key of this slot */
    kf_id16_t slot_id;
    kf_id16_t binding_id;
    kf_id16_t owner_id;
    kf_id16_t grant_id; /* only with KF_USE_GRANT */
    kf_text64_t label;  /* chosen by the controller if has_owner; do not take it for a proof */
    uint8_t reserved_tail[7];
} kf_setting_t;

typedef struct {
    uint32_t operations; /* KF_OP_* */
    uint8_t enabled;
    uint8_t reserved[3];
    kf_id16_t model_entry_id;
    kf_text256_t provider_model_id;
    kf_text64_t label;
    uint8_t reserved_tail;
} kf_setting_model_t;

/* What a PairingOffer says about the controller. */
typedef struct {
    uint32_t size;
    uint32_t version;
    kf_id16_t instance_id;
    kf_id16_t epoch;
    kf_id16_t offer_id;
    uint8_t client_leaf_sha256[32]; /* the certificate of the controller */
} kf_offer_info_t;

/* One new setting with a slot of its own, for one offer. */
typedef struct {
    const kf_local_setting_t *new_setting;
    const kf_model_spec_t *models;
    size_t model_count; /* may be 0: the controller can add models later */
    const kf_grant_request_t *request;
    kf_bytes_view_t offer;
    uint32_t access; /* KF_ACCESS_*, with KF_ACCESS_PAIR and what `request` needs */
    kf_text64_t profile_id;
    uint8_t reserved_tail[3];
} kf_onboarding_row_t;

typedef struct {
    uint32_t size;
    uint32_t version;
    kf_status_t status; /* the rest is only set with KF_OK */
    uint32_t reserved;
    uint64_t rev; /* of the new slot */
    kf_id16_t setting_id;
    kf_id16_t slot_id;
    kf_id16_t grant_id;
} kf_onboarding_result_t;

KF_STATIC_ASSERT(sizeof(kf_control_options_t) == 96, "layout");
KF_STATIC_ASSERT(offsetof(kf_control_options_t, clock_sample) == 8, "layout");
KF_STATIC_ASSERT(offsetof(kf_control_options_t, clock_context) == 16, "layout");
KF_STATIC_ASSERT(offsetof(kf_control_options_t, label) == 24, "layout");
KF_STATIC_ASSERT(sizeof(kf_control_info_t) == 56, "layout");
KF_STATIC_ASSERT(offsetof(kf_control_info_t, state) == 8, "layout");
KF_STATIC_ASSERT(offsetof(kf_control_info_t, connections) == 12, "layout");
KF_STATIC_ASSERT(offsetof(kf_control_info_t, clock_failed) == 16, "layout");
KF_STATIC_ASSERT(offsetof(kf_control_info_t, published) == 17, "layout");
KF_STATIC_ASSERT(offsetof(kf_control_info_t, instance_id) == 24, "layout");
KF_STATIC_ASSERT(offsetof(kf_control_info_t, epoch) == 40, "layout");
KF_STATIC_ASSERT(sizeof(kf_grant_request_t) == 216, "layout");
KF_STATIC_ASSERT(offsetof(kf_grant_request_t, capabilities) == 8, "layout");
KF_STATIC_ASSERT(offsetof(kf_grant_request_t, has_owner) == 12, "layout");
KF_STATIC_ASSERT(offsetof(kf_grant_request_t, has_binding) == 13, "layout");
KF_STATIC_ASSERT(offsetof(kf_grant_request_t, ttl_ms) == 16, "layout");
KF_STATIC_ASSERT(offsetof(kf_grant_request_t, owner_id) == 24, "layout");
KF_STATIC_ASSERT(offsetof(kf_grant_request_t, auth_scheme) == 40, "layout");
KF_STATIC_ASSERT(offsetof(kf_grant_request_t, tls_boundary) == 44, "layout");
KF_STATIC_ASSERT(offsetof(kf_grant_request_t, audience) == 48, "layout");
KF_STATIC_ASSERT(offsetof(kf_grant_request_t, scope) == 64, "layout");
KF_STATIC_ASSERT(offsetof(kf_grant_request_t, dialect) == 80, "layout");
KF_STATIC_ASSERT(offsetof(kf_grant_request_t, api_version) == 145, "layout");
KF_STATIC_ASSERT(sizeof(kf_confirmation_info_t) == 208, "layout");
KF_STATIC_ASSERT(offsetof(kf_confirmation_info_t, ttl_ms) == 8, "layout");
KF_STATIC_ASSERT(offsetof(kf_confirmation_info_t, observed_rev) == 16, "layout");
KF_STATIC_ASSERT(offsetof(kf_confirmation_info_t, deadline_ms) == 24, "layout");
KF_STATIC_ASSERT(offsetof(kf_confirmation_info_t, capabilities) == 32, "layout");
KF_STATIC_ASSERT(offsetof(kf_confirmation_info_t, approved) == 36, "layout");
KF_STATIC_ASSERT(offsetof(kf_confirmation_info_t, instance_id) == 40, "layout");
KF_STATIC_ASSERT(offsetof(kf_confirmation_info_t, epoch) == 56, "layout");
KF_STATIC_ASSERT(offsetof(kf_confirmation_info_t, slot_id) == 72, "layout");
KF_STATIC_ASSERT(offsetof(kf_confirmation_info_t, offer_id) == 88, "layout");
KF_STATIC_ASSERT(offsetof(kf_confirmation_info_t, client_leaf_sha256) == 104, "layout");
KF_STATIC_ASSERT(offsetof(kf_confirmation_info_t, profile_id) == 136, "layout");
KF_STATIC_ASSERT(sizeof(kf_grant_t) == 64, "layout");
KF_STATIC_ASSERT(offsetof(kf_grant_t, capabilities) == 8, "layout");
KF_STATIC_ASSERT(offsetof(kf_grant_t, holds_lease) == 12, "layout");
KF_STATIC_ASSERT(offsetof(kf_grant_t, pending_key_read) == 13, "layout");
KF_STATIC_ASSERT(offsetof(kf_grant_t, grant_id) == 16, "layout");
KF_STATIC_ASSERT(offsetof(kf_grant_t, client_leaf_sha256) == 32, "layout");
KF_STATIC_ASSERT(sizeof(kf_audit_event_t) == 88, "layout");
KF_STATIC_ASSERT(offsetof(kf_audit_event_t, credential_rev) == 8, "layout");
KF_STATIC_ASSERT(offsetof(kf_audit_event_t, elapsed_us) == 16, "layout");
KF_STATIC_ASSERT(offsetof(kf_audit_event_t, action) == 24, "layout");
KF_STATIC_ASSERT(offsetof(kf_audit_event_t, outcome) == 28, "layout");
KF_STATIC_ASSERT(offsetof(kf_audit_event_t, has_instance) == 32, "layout");
KF_STATIC_ASSERT(offsetof(kf_audit_event_t, has_slot) == 33, "layout");
KF_STATIC_ASSERT(offsetof(kf_audit_event_t, has_grant) == 34, "layout");
KF_STATIC_ASSERT(offsetof(kf_audit_event_t, instance_id) == 40, "layout");
KF_STATIC_ASSERT(offsetof(kf_audit_event_t, slot_id) == 56, "layout");
KF_STATIC_ASSERT(offsetof(kf_audit_event_t, grant_id) == 72, "layout");
KF_STATIC_ASSERT(sizeof(kf_key_read_t) == 160, "layout");
KF_STATIC_ASSERT(offsetof(kf_key_read_t, policy_rev) == 8, "layout");
KF_STATIC_ASSERT(offsetof(kf_key_read_t, credential_rev) == 16, "layout");
KF_STATIC_ASSERT(offsetof(kf_key_read_t, slot_id) == 24, "layout");
KF_STATIC_ASSERT(offsetof(kf_key_read_t, grant_id) == 40, "layout");
KF_STATIC_ASSERT(offsetof(kf_key_read_t, client_leaf_sha256) == 56, "layout");
KF_STATIC_ASSERT(offsetof(kf_key_read_t, profile_id) == 88, "layout");
KF_STATIC_ASSERT(sizeof(kf_setting_t) == 200, "layout");
KF_STATIC_ASSERT(offsetof(kf_setting_t, dispatch_rev) == 8, "layout");
KF_STATIC_ASSERT(offsetof(kf_setting_t, operations) == 16, "layout");
KF_STATIC_ASSERT(offsetof(kf_setting_t, use_kind) == 20, "layout");
KF_STATIC_ASSERT(offsetof(kf_setting_t, model_count) == 24, "layout");
KF_STATIC_ASSERT(offsetof(kf_setting_t, has_owner) == 28, "layout");
KF_STATIC_ASSERT(offsetof(kf_setting_t, has_slot) == 29, "layout");
KF_STATIC_ASSERT(offsetof(kf_setting_t, disabled) == 30, "layout");
KF_STATIC_ASSERT(offsetof(kf_setting_t, setting_id) == 32, "layout");
KF_STATIC_ASSERT(offsetof(kf_setting_t, scope_slot_id) == 48, "layout");
KF_STATIC_ASSERT(offsetof(kf_setting_t, slot_id) == 64, "layout");
KF_STATIC_ASSERT(offsetof(kf_setting_t, binding_id) == 80, "layout");
KF_STATIC_ASSERT(offsetof(kf_setting_t, owner_id) == 96, "layout");
KF_STATIC_ASSERT(offsetof(kf_setting_t, grant_id) == 112, "layout");
KF_STATIC_ASSERT(offsetof(kf_setting_t, label) == 128, "layout");
KF_STATIC_ASSERT(sizeof(kf_setting_model_t) == 348, "layout");
KF_STATIC_ASSERT(offsetof(kf_setting_model_t, enabled) == 4, "layout");
KF_STATIC_ASSERT(offsetof(kf_setting_model_t, model_entry_id) == 8, "layout");
KF_STATIC_ASSERT(offsetof(kf_setting_model_t, provider_model_id) == 24, "layout");
KF_STATIC_ASSERT(offsetof(kf_setting_model_t, label) == 282, "layout");
KF_STATIC_ASSERT(sizeof(kf_offer_info_t) == 88, "layout");
KF_STATIC_ASSERT(offsetof(kf_offer_info_t, instance_id) == 8, "layout");
KF_STATIC_ASSERT(offsetof(kf_offer_info_t, epoch) == 24, "layout");
KF_STATIC_ASSERT(offsetof(kf_offer_info_t, offer_id) == 40, "layout");
KF_STATIC_ASSERT(offsetof(kf_offer_info_t, client_leaf_sha256) == 56, "layout");
KF_STATIC_ASSERT(sizeof(kf_onboarding_row_t) == 120, "layout");
KF_STATIC_ASSERT(offsetof(kf_onboarding_row_t, models) == 8, "layout");
KF_STATIC_ASSERT(offsetof(kf_onboarding_row_t, model_count) == 16, "layout");
KF_STATIC_ASSERT(offsetof(kf_onboarding_row_t, request) == 24, "layout");
KF_STATIC_ASSERT(offsetof(kf_onboarding_row_t, offer) == 32, "layout");
KF_STATIC_ASSERT(offsetof(kf_onboarding_row_t, access) == 48, "layout");
KF_STATIC_ASSERT(offsetof(kf_onboarding_row_t, profile_id) == 52, "layout");
KF_STATIC_ASSERT(sizeof(kf_onboarding_result_t) == 72, "layout");
KF_STATIC_ASSERT(offsetof(kf_onboarding_result_t, status) == 8, "layout");
KF_STATIC_ASSERT(offsetof(kf_onboarding_result_t, rev) == 16, "layout");
KF_STATIC_ASSERT(offsetof(kf_onboarding_result_t, setting_id) == 24, "layout");
KF_STATIC_ASSERT(offsetof(kf_onboarding_result_t, slot_id) == 40, "layout");
KF_STATIC_ASSERT(offsetof(kf_onboarding_result_t, grant_id) == 56, "layout");

/* ---- Endpoint ---- */

/* Starts a control epoch with a new identity, opens its endpoint, and then lists the instance if
 * a slot may be discovered. After an error nothing of it is left and the clock is not called any
 * more. A runtime has one kf_control_t at a time.
 * KF_BUSY: there is one, or an earlier epoch is still ending. KF_NOT_VERIFIED: the directory of
 * the endpoints is not private to this user. KF_CLOCK_UNAVAILABLE: the clock failed at once. */
kf_status_t kf_control_open(kf_nexus_t *nexus, const kf_control_options_t *options,
                            kf_control_t **out_control);

/* Waits for one controller and serves it on this thread until it leaves. Each controller keeps
 * its thread for as long as it is connected, so call this in a loop on as many threads as there
 * may be controllers at the same time. A controller that finds no free thread waits, and gives up
 * in the end.
 *   KF_OK                 one was served; *out_end says how that ended
 *   KF_TIMED_OUT          nobody came within `timeout_ms`; call again
 *   KF_STOPPED            the epoch has ended; leave the loop
 *   KF_CLOCK_UNAVAILABLE  the same, because the clock failed
 *   KF_UNAVAILABLE        the endpoint failed; wait before calling again
 * `timeout_ms` does not limit how long a controller is served. *out_end is for a log only and may
 * be NULL. KF_OK: it left. KF_NOT_VERIFIED: it was not let in. */
kf_status_t kf_control_serve(kf_control_t *control, uint32_t timeout_ms, kf_status_t *out_end);

/* Refuses new work, takes the instance off the list, closes the endpoint, wakes every
 * kf_control_serve and waits until they have ended. Every grant, lease, open confirmation and
 * approved read of the epoch ends. A key that the user has set stays, and requests go on; one
 * that a controller has lent does not.
 * KF_BUSY: not finished in time, or called from the clock. It keeps stopping, call again.
 * kf_nexus_stop does the same first, within its own time. */
kf_status_t kf_control_stop(kf_control_t *control, uint32_t timeout_ms);

/* KF_BUSY until kf_control_stop or kf_nexus_stop has succeeded. Afterwards the clock is not called
 * any more. */
kf_status_t kf_control_release(kf_control_t **owner);

kf_status_t kf_control_info(kf_control_t *control, kf_control_info_t *out_info);

/* ---- Pairing ---- */

/* Writes the DirectedTarget material, with which a controller finds this instance even if it is
 * not listed. Holds nothing secret. *out_len is the needed capacity, also with
 * KF_BUFFER_TOO_SMALL; KF_CONTROL_MAX_MATERIAL_BYTES always suffices. */
kf_status_t kf_control_target(kf_control_t *control, uint8_t *buffer, size_t capacity,
                              size_t *out_len);

/* Reads the PairingOffer of a controller and opens a confirmation. It grants nothing. Show the
 * user kf_confirmation_info and what `request` says. KF_BUSY: the slot has an open confirmation;
 * release that first. KF_FORBIDDEN: the offer is for another instance or an earlier epoch.
 * Whether the slot allows the request is only decided by the approval. */
kf_status_t kf_confirmation_open(kf_control_t *control, const kf_text64_t *profile_id,
                                 const kf_id16_t *slot_id, kf_bytes_view_t offer,
                                 const kf_grant_request_t *request,
                                 kf_confirmation_t **out_confirmation);

kf_status_t kf_confirmation_info(kf_confirmation_t *confirmation,
                                 kf_confirmation_info_t *out_info);

/* Creates the grant, once, after the user has agreed. *out_rev is the new rev of the slot.
 *   KF_CONFLICT        it has been approved already
 *   KF_FORBIDDEN       the 60 seconds are over, the slot has changed in between, its access does
 *                      not allow the request, a needed binding is missing, or the offer or its
 *                      certificate was used before. Release this and ask for a new offer
 *   KF_LIMIT_EXCEEDED  remove a grant, then try again within the 60 seconds */
kf_status_t kf_confirmation_approve(kf_confirmation_t *confirmation, kf_id16_t *out_grant_id,
                                    uint64_t *out_rev);

/* Writes what the controller imports. Works until the release, also more than once. Lengths as in
 * kf_control_target. KF_NOT_FOUND: not approved, or a binding was not asked for. */
kf_status_t kf_confirmation_material(kf_confirmation_t *confirmation, uint32_t kind,
                                     uint8_t *buffer, size_t capacity, size_t *out_len);

/* Cancels a confirmation that was not approved. A grant stays: see kf_local_remove_grant. */
kf_status_t kf_confirmation_release(kf_confirmation_t **owner);

/* ---- Several settings at once ----
 *
 * For a controller that brings an offer for each setting it would like to have here. Every row
 * makes a setting, a blocked slot without a key and a grant, or nothing at all. The selection of
 * the user stays as it is. Show each row to the user, with kf_offer_read, before the call: there
 * is no confirmation in between. */

/* Reads an offer without judging it, for the page. KF_INVALID_ARGUMENT: it is none. */
kf_status_t kf_offer_read(kf_bytes_view_t offer, kf_offer_info_t *out_info);

/* Decides 1 to KF_MAX_ONBOARDING_ROWS rows, one after the other, within 60 seconds for all of
 * them. After any other status than KF_OK nothing was made.
 *   KF_OK                 each row has its own outcome, see kf_onboarding_result
 *   KF_INVALID_ARGUMENT   a mistake of this host in any row, or the owners in the requests differ
 *   KF_LIMIT_EXCEEDED     too many rows
 *   KF_BUSY               other calls have too many rows in work */
kf_status_t kf_onboarding_run(kf_control_t *control, const kf_onboarding_row_t *rows,
                              size_t row_count, kf_onboarding_t **out_onboarding);

/* `row` counts from 0. The function returns KF_OK also for a row that failed, and
 * out_result->status says why.
 *   KF_INVALID_ARGUMENT  the offer cannot be read, or the values do not fit together
 *   KF_FORBIDDEN         the offer is for another instance or was used before, the access does not
 *                        allow the request, a needed binding is missing, a model needs an
 *                        operation that the endpoint does not have, or the 60 seconds are over
 *   KF_NOT_FOUND         there is no such profile
 *   KF_LIMIT_EXCEEDED    no room for another slot or grant. A runtime makes at most 64 slots, and
 *                        none of them is ever given back */
kf_status_t kf_onboarding_result(kf_onboarding_t *onboarding, size_t row,
                                 kf_onboarding_result_t *out_result);

/* For the controller, like kf_confirmation_material. KF_NOT_FOUND: also if the row failed. */
kf_status_t kf_onboarding_material(kf_onboarding_t *onboarding, size_t row, uint32_t kind,
                                   uint8_t *buffer, size_t capacity, size_t *out_len);

/* What was made stays. */
kf_status_t kf_onboarding_release(kf_onboarding_t **owner);

/* ---- Settings ----
 *
 * A controller whose grant has KF_GRANT_EDIT_OWN_SETTINGS and an owner can draft settings with
 * models. No request uses a draft before the user has approved that here. The approval is for the
 * setting, not for what is in it now: its controller may go on changing the label and the models,
 * within the operations of the endpoint. Works without a kf_control_t too. */

/* Every setting of the profile, also those of the host. With KF_BUFFER_TOO_SMALL nothing is listed
 * and *out_count is the needed capacity, which may have grown by the next call. */
kf_status_t kf_nexus_list_settings(kf_nexus_t *nexus, const kf_text64_t *profile_id,
                                   kf_setting_t *items, size_t capacity, size_t *out_count);
kf_status_t kf_nexus_list_setting_models(kf_nexus_t *nexus, const kf_text64_t *profile_id,
                                         const kf_id16_t *setting_id, kf_setting_model_t *items,
                                         size_t capacity, size_t *out_count);

/* Lets requests use the setting with the key of a slot, once the user has agreed. It is not
 * selected by that: see kf_nexus_select. `endpoint` is what the user was shown and must be the
 * endpoint of the slot in every member; only its label is ignored. With `grant_id` the use ends
 * together with that grant of the slot; NULL makes it independent of any grant. Approving again
 * replaces the approval.
 *   KF_NOT_FOUND     there is no such setting or slot
 *   KF_FORBIDDEN     the slot is not the scope_slot_id of a draft, a model needs an operation that
 *                    the endpoint does not have, or the slot has no such grant
 *   KF_NOT_VERIFIED  this is not the endpoint of the slot
 *   KF_STOPPED       also with `grant_id` and no epoch */
kf_status_t kf_nexus_approve_use(kf_nexus_t *nexus, const kf_text64_t *profile_id,
                                 const kf_id16_t *setting_id, const kf_id16_t *slot_id,
                                 const kf_local_setting_t *endpoint, const kf_id16_t *grant_id,
                                 uint64_t *out_dispatch_rev);

/* From now on no request gets a key for this setting, also none that was prepared before. Other
 * settings with the same slot go on. */
kf_status_t kf_nexus_revoke_use(kf_nexus_t *nexus, const kf_text64_t *profile_id,
                                const kf_id16_t *setting_id);

/* The same, and the setting is gone. The slot stays, with its key and grants. A selection of this
 * setting stays too, but leads nowhere until the user selects another one. */
kf_status_t kf_nexus_delete_setting(kf_nexus_t *nexus, const kf_text64_t *profile_id,
                                    const kf_id16_t *setting_id);

/* ---- One look at the key ---- */

/* Lets the holder of a grant with KF_GRANT_GET_KEY read the key once, after the user has agreed.
 * Take both revs from the kf_local_slot_t that the user was shown. Hand *out_read_id and the
 * credential rev to the controller, which has 30 seconds. KF_CONFLICT: the access or the key has
 * changed. KF_BUSY: this grant has an approved read already. KF_NOT_FOUND: there is no key. */
kf_status_t kf_control_approve_key_read(kf_control_t *control, const kf_text64_t *profile_id,
                                        const kf_id16_t *slot_id, const kf_id16_t *grant_id,
                                        uint64_t expected_policy_rev,
                                        uint64_t expected_credential_rev, kf_id16_t *out_read_id);

/* *out_cancelled is 0 if there was nothing left to cancel. It does not call a key back. */
kf_status_t kf_control_cancel_key_read(kf_control_t *control, const kf_text64_t *profile_id,
                                       const kf_id16_t *slot_id, const kf_id16_t *grant_id,
                                       const kf_id16_t *read_id, uint8_t *out_cancelled);

/* ---- What a slot shares ----
 *
 * For trusted pages, like every kf_local_admin_t. Works without a kf_control_t too, except
 * kf_local_allow_external. */

/* `access`: KF_ACCESS_*. Taking something away ends at once what depended on it.
 * KF_CONFLICT: `if_rev` is not the rev of the slot. If the list of instances could not be updated
 * the new access still counts, and kf_control_serve tries again; see kf_control_info_t. */
kf_status_t kf_local_set_access(kf_local_admin_t *admin, uint64_t if_rev, uint32_t access,
                                uint64_t *out_rev);

/* Lets grants with KF_GRANT_WRITE change the key from now on, or no longer. Off in every new
 * epoch. */
kf_status_t kf_local_allow_external(kf_local_admin_t *admin, uint64_t if_rev, uint64_t *out_rev);
kf_status_t kf_local_pause_external(kf_local_admin_t *admin, uint64_t if_rev, uint64_t *out_rev);

/* Lists the live grants of the slot. With KF_BUFFER_TOO_SMALL nothing is listed and *out_count is
 * the needed capacity; KF_MAX_SLOT_GRANTS always suffices. */
kf_status_t kf_local_list_grants(kf_local_admin_t *admin, kf_grant_t *items, size_t capacity,
                                 size_t *out_count);

/* Revokes a grant at once, with its lease and approved read. Needs no rev and no clock. `out_rev`
 * may be NULL. KF_NOT_FOUND: there is no such grant any more. */
kf_status_t kf_local_remove_grant(kf_local_admin_t *admin, const kf_id16_t *grant_id,
                                  uint64_t *out_rev);

/* ---- Changes ----
 *
 * Controllers change things while nobody here is calling. A page that shows a slot opens a
 * subscription first, then reads what it shows, and reads it again after every KF_OK of
 * kf_subscription_wait. Works without a kf_control_t too. */

/* Reports changes from now on. KF_LIMIT_EXCEEDED: the runtime has 64 already. */
kf_status_t kf_subscription_open(kf_nexus_t *nexus, kf_subscription_t **out_subscription);

/* Waits until something of the runtime has changed since the last KF_OK, or since the opening. It
 * does not say what: several changes may be one, and some change nothing that you show. What only
 * runs out, such as a grant or a lease, is not reported; go by its remaining time.
 *   KF_OK         *out_seq is larger than before, and has no other meaning
 *   KF_TIMED_OUT  nothing within `timeout_ms`; call again
 *   KF_BUSY       another thread is waiting with this handle
 *   KF_EXPIRED    release this, open a new one and read everything again
 *   KF_STOPPED    the runtime is stopping, nothing follows */
kf_status_t kf_subscription_wait(kf_subscription_t *subscription, uint32_t timeout_ms,
                                 uint64_t *out_seq);

kf_status_t kf_subscription_release(kf_subscription_t **owner);

/* ---- What was recorded ----
 *
 * Both functions take the oldest records out, at most `capacity`, and hand each out once. If
 * *out_count is `capacity`, call again. They also work after a stop, until the handle is gone. A
 * record has no time of day: note when you took it. */

/* What this host did to its slots and grants, and every key read. Writes of controllers are not in
 * here. *out_lost, which may be NULL, is how many records of this runtime nobody will ever get:
 * those that did not fit any more, and rarely one of an emergency stop, which waits for nothing. */
kf_status_t kf_nexus_drain_audit(kf_nexus_t *nexus, kf_audit_event_t *items, size_t capacity,
                                 size_t *out_count, uint64_t *out_lost);

/* The key reads of this epoch in more detail. See KF_MAX_KEY_READS. */
kf_status_t kf_control_drain_key_reads(kf_control_t *control, kf_key_read_t *items,
                                       size_t capacity, size_t *out_count);

#ifdef __cplusplus
}
#endif

#endif /* KEYNEXUS_CONTROL_H */
