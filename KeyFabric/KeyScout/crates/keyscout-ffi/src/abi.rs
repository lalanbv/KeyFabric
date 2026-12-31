//! Values with a fixed layout, and the status codes. The numbers are repeated in the header.

#![allow(non_camel_case_types)]

use core::mem::{offset_of, size_of};

use crate::guard::kf_target_session_t;
use keyscout_core::{PairingError, SessionError};
use keyscout_transport::{ExchangeError, LocalError, OpenError, ScoutError};
use keyscout_types::{DisplayText, ErrorCode, Id16, ProfileId, SettingLabel, VersionLabel};

/// Raised by any change that an existing caller would notice.
pub const KF_SCOUT_ABI_VERSION: u32 = 0;
/// The only `version` of the structures that start with `size` and `version`.
pub const KF_STRUCT_VERSION: u32 = 1;

pub type kf_status_t = u32;

macro_rules! constants {
    ($($(#[$doc:meta])* $name:ident = $value:literal;)*) => {
        $($(#[$doc])* pub const $name: u32 = $value;)*
        /// Every constant with its value, for the comparison with the header.
        #[doc(hidden)]
        pub const CONSTANTS: &[(&str, u32)] = &[$((stringify!($name), $name)),*];
    };
}

constants! {
    KF_OK = 0;
    KF_INVALID_ARGUMENT = 1;
    KF_FORBIDDEN = 2;
    KF_CONFLICT = 3;
    KF_BUSY = 4;
    KF_UNKNOWN_RESULT = 5;
    KF_UNAVAILABLE = 6;
    KF_BUFFER_TOO_SMALL = 7;
    KF_LIMIT_EXCEEDED = 8;
    KF_STOPPED = 9;
    KF_CANCELLED = 10;
    KF_EXPIRED = 11;
    KF_NOT_VERIFIED = 12;
    KF_NOT_FOUND = 13;
    KF_TIMED_OUT = 14;
    KF_WRITE_BLOCKED = 15;
    KF_CLOCK_UNAVAILABLE = 16;

    KF_CAP_INSPECT = 1;
    KF_CAP_WRITE = 2;
    KF_CAP_RENEW = 4;
    KF_CAP_GET_KEY = 8;
    KF_CAP_PREVIEW_CONFIG = 16;
    KF_CAP_EDIT_OWN_SETTINGS = 32;

    KF_SLOT_BLOCKED = 1;
    KF_SLOT_BASELINE = 2;
    KF_SLOT_LEASED = 3;

    KF_LEASE_NONE = 0;
    KF_LEASE_OWN = 1;
    KF_LEASE_OTHER = 2;

    KF_HAS_DISPLAY_NAME = 1;
    KF_HAS_APPLICATION_VERSION = 2;
    KF_HAS_SDK_VERSION = 4;
    KF_HAS_SLOT_LABEL = 8;

    KF_ACQUIRE_UNLEASED = 1;
    KF_ACQUIRE_REPLACE = 2;

    KF_WRITE_NOT_SENT = 0;
    KF_WRITE_SETTLED = 1;
    KF_WRITE_REFUSED = 2;
    KF_WRITE_UNKNOWN = 3;
    KF_WRITE_OUTCOME_EXPIRED = 4;

    KF_OUTCOME_NONE = 0;
    KF_OUTCOME_CONFLICT = 1;
    KF_OUTCOME_ACQUIRED = 2;
    KF_OUTCOME_REVISED = 3;
    KF_OUTCOME_SETTING_CREATED = 4;
    KF_OUTCOME_SETTING_UPDATED = 5;

    KF_STATE_READY = 1;
    KF_STATE_IN_FLIGHT = 2;
    KF_STATE_UNKNOWN = 3;
    KF_STATE_REFRESH_NEEDED = 4;
    KF_STATE_CONFIRM_NEEDED = 5;
    KF_STATE_MISMATCH = 6;
    KF_STATE_EXHAUSTED = 7;

    KF_HOST_ERROR_NONE = 0;
    KF_HOST_BAD_REQUEST = 1;
    KF_HOST_FORBIDDEN = 2;
    KF_HOST_BUSY = 3;
    KF_HOST_LIMIT_EXCEEDED = 4;
    KF_HOST_UNAVAILABLE = 5;
    KF_HOST_SEQ_GAP = 6;
    KF_HOST_SEQ_REUSE = 7;
    KF_HOST_OUTCOME_EXPIRED = 8;
    KF_HOST_CURSOR_STALE = 9;
    KF_HOST_CONFLICT = 10;

    KF_BINDING_AUDIENCE = 1;
    KF_BINDING_BASE_URL = 2;
    KF_BINDING_DIALECT = 3;
    KF_BINDING_API_VERSION = 4;
    KF_BINDING_AUTH_SCHEME = 5;
    KF_BINDING_SCOPE = 6;
    KF_BINDING_TLS_BOUNDARY = 7;

    KF_BATCH_ACQUIRE = 1;
    KF_BATCH_ROTATE = 2;
    KF_BATCH_RENEW = 3;
    KF_BATCH_RELEASE_LEASE = 4;
    KF_BATCH_CREATE_SETTING = 5;
    KF_BATCH_COPY_SETTING = 6;
    KF_BATCH_RENAME_SETTING = 7;
    KF_BATCH_ADD_MODEL = 8;
    KF_BATCH_RENAME_MODEL = 9;
    KF_BATCH_SET_MODEL_ENABLED = 10;
    KF_BATCH_REMOVE_MODEL = 11;

    KF_OWNER_SELF = 1;
    KF_OWNER_SHARED = 2;

    KF_CREDENTIAL_NONE = 0;
    KF_CREDENTIAL_TARGET = 1;

    KF_OP_OPENAI_RESPONSES = 1;
    KF_OP_OPENAI_CHAT_COMPLETIONS = 2;
    KF_OP_ANTHROPIC_MESSAGES = 4;
    KF_OP_GEMINI_GENERATE_CONTENT = 8;
    KF_OP_GEMINI_EMBED_CONTENT = 16;

    KF_CATALOG_UNVERIFIED = 0;
    KF_CATALOG_PUBLIC = 1;
    KF_CATALOG_AUTHENTICATED = 2;

    KF_MAX_PAGE_ITEMS = 16;
    KF_MAX_CANDIDATES = 256;
    KF_MAX_MATERIAL_BYTES = 8192;
    KF_MAX_KEY_BYTES = 4096;
    KF_MAX_BATCH_ITEMS = 32;
    KF_MAX_BATCH_WIDTH = 4;
}

const _: () = {
    assert!(KF_MAX_CANDIDATES as usize == keyscout_transport::MAX_SCANNED_ENTRIES);
    assert!(KF_MAX_MATERIAL_BYTES as usize == keyscout_core::MAX_MATERIAL_BYTES);
    assert!(KF_MAX_KEY_BYTES as usize == keyscout_core::MAX_KEY_BYTES);
    assert!(KF_MAX_BATCH_ITEMS as usize == keyscout_transport::MAX_BATCH_ITEMS);
    assert!(KF_MAX_BATCH_WIDTH as usize == keyscout_transport::MAX_BATCH_WIDTH);
};

#[repr(C)]
#[derive(Clone, Copy)]
pub struct kf_bytes_view_t {
    pub ptr: *const u8,
    pub len: usize,
}

#[repr(C)]
pub struct kf_reveal_buffer_t {
    pub ptr: *mut u8,
    pub capacity: usize,
    pub len: usize,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct kf_id16_t {
    pub bytes: [u8; 16],
}

/// UTF-8 without a terminator.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct kf_text64_t {
    pub len: u8,
    pub bytes: [u8; 64],
}

/// Text of up to 256 bytes, without a terminator.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct kf_text256_t {
    pub len: u16,
    pub bytes: [u8; 256],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct kf_trusted_target_t {
    pub instance_id: kf_id16_t,
    pub epoch: kf_id16_t,
    pub slot_id: kf_id16_t,
    pub profile_id: kf_text64_t,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct kf_candidate_t {
    pub instance_id: kf_id16_t,
    pub epoch: kf_id16_t,
    pub label: kf_text64_t,
    pub has_label: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct kf_scout_limits_t {
    pub size: u32,
    pub version: u32,
    pub pending_offers: u32,
    pub sessions: u32,
    pub offer_ttl_ms: u32,
    pub exchange_timeout_ms: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct kf_session_info_t {
    pub size: u32,
    pub version: u32,
    pub capabilities: u32,
    pub has_binding: u8,
    pub has_setting: u8,
    pub reserved: [u8; 2],
    pub instance_id: kf_id16_t,
    pub epoch: kf_id16_t,
    pub slot_id: kf_id16_t,
    pub grant_id: kf_id16_t,
    pub binding_id: kf_id16_t,
    pub setting_id: kf_id16_t,
    pub profile_id: kf_text64_t,
    pub reserved_tail: [u8; 3],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct kf_slot_snapshot_t {
    pub size: u32,
    pub version: u32,
    pub rev: u64,
    pub policy_rev: u64,
    pub credential_rev: u64,
    pub last_admitted_credential_rev: u64,
    pub state: u32,
    pub capabilities: u32,
    pub lease: u32,
    pub lease_remaining_ms: u32,
    pub present: u32,
    pub external_writes_allowed: u8,
    pub reserved: [u8; 3],
    pub lease_id: kf_id16_t,
    pub instance_id: kf_id16_t,
    pub epoch: kf_id16_t,
    pub slot_id: kf_id16_t,
    pub profile_id: kf_text64_t,
    pub application_id: kf_text64_t,
    pub provider_id: kf_text64_t,
    pub endpoint_id: kf_text64_t,
    pub display_name: kf_text64_t,
    pub application_version: kf_text64_t,
    pub sdk_version: kf_text64_t,
    pub slot_label: kf_text64_t,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct kf_write_report_t {
    pub size: u32,
    pub version: u32,
    pub kind: u32,
    pub outcome: u32,
    pub host_error: u32,
    pub reserved: u32,
    pub seq: u64,
    pub rev: u64,
    pub lease_id: kf_id16_t,
    pub setting_id: kf_id16_t,
    pub model_entry_id: kf_id16_t,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct kf_session_state_t {
    pub size: u32,
    pub version: u32,
    pub seq: u64,
    pub state: u32,
    pub host_error: u32,
    pub has_recovery: u8,
    pub window_open: u8,
    pub queries_left: u8,
    pub input_retained: u8,
    pub reserved: [u8; 4],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct kf_setting_view_t {
    pub setting_rev: u64,
    pub setting_id: kf_id16_t,
    pub binding_id: kf_id16_t,
    pub owner: u32,
    pub credential_relation: u32,
    pub has_binding: u8,
    pub label: kf_text64_t,
    pub provider_id: kf_text64_t,
    pub endpoint_id: kf_text64_t,
    pub reserved: [u8; 4],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct kf_model_view_t {
    pub model_entry_id: kf_id16_t,
    pub operations: u32,
    pub catalog_evidence: u32,
    pub enabled: u8,
    pub reserved: u8,
    pub provider_model_id: kf_text256_t,
    pub label: kf_text64_t,
    pub reserved_tail: [u8; 3],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct kf_batch_item_t {
    pub session: *mut kf_target_session_t,
    pub if_rev: u64,
    pub if_setting_rev: u64,
    pub write: u32,
    pub mode: u32,
    pub ttl_ms: u32,
    pub operation_bits: u32,
    pub key: kf_bytes_view_t,
    pub provider_model_id: kf_bytes_view_t,
    pub new_label: kf_bytes_view_t,
    pub lease_id: kf_id16_t,
    pub setting_id: kf_id16_t,
    pub model_entry_id: kf_id16_t,
    pub enabled: u8,
    pub reserved: [u8; 7],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct kf_batch_result_t {
    pub status: kf_status_t,
    pub reserved: u32,
    pub report: kf_write_report_t,
}

macro_rules! layout {
    ($($name:ident = $size:literal { $($field:ident = $offset:literal),* })*) => {
        $(const _: () = {
            assert!(size_of::<$name>() == $size);
            $(assert!(offset_of!($name, $field) == $offset);)*
        };)*
        /// Structure sizes, for the comparison with the header.
        #[doc(hidden)]
        pub const SIZES: &[(&str, usize)] = &[$((stringify!($name), $size)),*];
        /// Checked member offsets, for the comparison with the header.
        #[doc(hidden)]
        pub const OFFSETS: &[(&str, &str, usize)] =
            &[$($((stringify!($name), stringify!($field), $offset)),*),*];
    };
}

// Every supported target is 64-bit. The header asserts the same numbers.
layout! {
    kf_bytes_view_t = 16 { len = 8 }
    kf_reveal_buffer_t = 24 { capacity = 8, len = 16 }
    kf_id16_t = 16 { bytes = 0 }
    kf_text64_t = 65 { bytes = 1 }
    kf_text256_t = 258 { bytes = 2 }
    kf_trusted_target_t = 113 { slot_id = 32, profile_id = 48 }
    kf_candidate_t = 98 { label = 32, has_label = 97 }
    kf_scout_limits_t = 24 { exchange_timeout_ms = 20 }
    kf_session_info_t = 180 { capabilities = 8, has_binding = 12, instance_id = 16, profile_id = 112 }
    kf_slot_snapshot_t = 648 { rev = 8, state = 40, present = 56, lease_id = 64, profile_id = 128, slot_label = 583 }
    kf_write_report_t = 88 { kind = 8, seq = 24, rev = 32, lease_id = 40, model_entry_id = 72 }
    kf_session_state_t = 32 { seq = 8, state = 16, has_recovery = 24, input_retained = 27 }
    kf_setting_view_t = 248 { setting_id = 8, owner = 40, has_binding = 48, label = 49, endpoint_id = 179 }
    kf_model_view_t = 352 { operations = 16, enabled = 24, provider_model_id = 26, label = 284 }
    kf_batch_item_t = 144 { if_rev = 8, if_setting_rev = 16, write = 24, operation_bits = 36, key = 40, new_label = 72, lease_id = 88, model_entry_id = 120, enabled = 136 }
    kf_batch_result_t = 96 { report = 8 }
}

/// A structure that starts with `size` and `version`, both set by the caller.
///
/// # Safety
/// The type is `repr(C)`, starts with `size: u32` and `version: u32`, and is valid for every
/// bit pattern.
pub(crate) unsafe trait Sized32: Copy {
    fn set_header(&mut self, size: u32);
}

macro_rules! sized32 {
    ($($name:ident),*) => {$(
        // SAFETY: integers and byte arrays only, with the header first.
        unsafe impl Sized32 for $name {
            fn set_header(&mut self, size: u32) {
                self.size = size;
                self.version = KF_STRUCT_VERSION;
            }
        }
        const _: () = assert!(offset_of!($name, size) == 0 && offset_of!($name, version) == 4);
    )*};
}

sized32!(
    kf_scout_limits_t,
    kf_session_info_t,
    kf_slot_snapshot_t,
    kf_write_report_t,
    kf_session_state_t
);

impl From<Id16> for kf_id16_t {
    fn from(id: Id16) -> Self {
        Self {
            bytes: *id.as_bytes(),
        }
    }
}

impl From<kf_id16_t> for Id16 {
    fn from(id: kf_id16_t) -> Self {
        Self::from_bytes(id.bytes)
    }
}

impl kf_text64_t {
    pub(crate) const EMPTY: Self = Self {
        len: 0,
        bytes: [0; 64],
    };

    /// Every text of the protocol that goes in here has at most 64 bytes.
    fn new(text: &str) -> Self {
        let mut out = Self::EMPTY;
        let len = text.len().min(64);
        out.bytes[..len].copy_from_slice(&text.as_bytes()[..len]);
        out.len = len as u8;
        out
    }

    pub(crate) fn as_str(&self) -> Option<&str> {
        core::str::from_utf8(self.bytes.get(..usize::from(self.len))?).ok()
    }
}

impl kf_text256_t {
    pub(crate) const EMPTY: Self = Self {
        len: 0,
        bytes: [0; 256],
    };

    /// Every text of the protocol that goes in here has at most 256 bytes.
    pub(crate) fn new(text: &str) -> Self {
        let mut out = Self::EMPTY;
        let len = text.len().min(256);
        out.bytes[..len].copy_from_slice(&text.as_bytes()[..len]);
        out.len = len as u16;
        out
    }

    pub(crate) fn as_str(&self) -> Option<&str> {
        core::str::from_utf8(self.bytes.get(..usize::from(self.len))?).ok()
    }
}

impl From<&SettingLabel> for kf_text64_t {
    fn from(text: &SettingLabel) -> Self {
        Self::new(text.as_str())
    }
}

impl From<&ProfileId> for kf_text64_t {
    fn from(text: &ProfileId) -> Self {
        Self::new(text.as_str())
    }
}

impl From<&DisplayText> for kf_text64_t {
    fn from(text: &DisplayText) -> Self {
        Self::new(text.as_str())
    }
}

impl From<&VersionLabel> for kf_text64_t {
    fn from(text: &VersionLabel) -> Self {
        Self::new(text.as_str())
    }
}

pub(crate) const fn host_error(code: ErrorCode) -> u32 {
    match code {
        ErrorCode::BadRequest => KF_HOST_BAD_REQUEST,
        ErrorCode::Forbidden => KF_HOST_FORBIDDEN,
        ErrorCode::Busy => KF_HOST_BUSY,
        ErrorCode::LimitExceeded => KF_HOST_LIMIT_EXCEEDED,
        ErrorCode::Unavailable => KF_HOST_UNAVAILABLE,
        ErrorCode::SeqGap => KF_HOST_SEQ_GAP,
        ErrorCode::SeqReuse => KF_HOST_SEQ_REUSE,
        ErrorCode::OutcomeExpired => KF_HOST_OUTCOME_EXPIRED,
        ErrorCode::CursorStale => KF_HOST_CURSOR_STALE,
        ErrorCode::Conflict => KF_HOST_CONFLICT,
    }
}

pub(crate) const fn refused(code: ErrorCode) -> kf_status_t {
    match code {
        ErrorCode::BadRequest => KF_INVALID_ARGUMENT,
        ErrorCode::Forbidden => KF_FORBIDDEN,
        ErrorCode::Busy => KF_BUSY,
        ErrorCode::LimitExceeded => KF_LIMIT_EXCEEDED,
        ErrorCode::Unavailable => KF_UNAVAILABLE,
        ErrorCode::SeqGap | ErrorCode::SeqReuse | ErrorCode::OutcomeExpired => KF_WRITE_BLOCKED,
        ErrorCode::CursorStale => KF_EXPIRED,
        ErrorCode::Conflict => KF_CONFLICT,
    }
}

pub(crate) const fn material(error: PairingError) -> kf_status_t {
    match error {
        PairingError::LimitExceeded | PairingError::BadRequest => KF_INVALID_ARGUMENT,
        PairingError::Forbidden => KF_FORBIDDEN,
    }
}

const fn local(error: LocalError) -> kf_status_t {
    match error {
        LocalError::NotFound => KF_NOT_FOUND,
        LocalError::NotPrivate | LocalError::WrongPeer => KF_NOT_VERIFIED,
        LocalError::TimedOut => KF_TIMED_OUT,
        LocalError::Unsupported | LocalError::PathTooLong | LocalError::Failed => KF_UNAVAILABLE,
    }
}

const fn session(error: SessionError) -> kf_status_t {
    match error {
        SessionError::Closed => KF_STOPPED,
        SessionError::WriteBlocked(_) => KF_WRITE_BLOCKED,
        SessionError::NothingToRecover => KF_NOT_FOUND,
        SessionError::RecoveryClosed => KF_EXPIRED,
        SessionError::ClockUnavailable => KF_CLOCK_UNAVAILABLE,
        _ => KF_UNAVAILABLE,
    }
}

pub(crate) const fn status(error: ScoutError) -> kf_status_t {
    match error {
        ScoutError::InvalidLimits | ScoutError::InvalidBatch => KF_INVALID_ARGUMENT,
        ScoutError::Stopping | ScoutError::Closed => KF_STOPPED,
        ScoutError::StopTimedOut | ScoutError::Busy | ScoutError::OfferPending => KF_BUSY,
        ScoutError::TooManyOffers | ScoutError::TooManySessions => KF_LIMIT_EXCEEDED,
        ScoutError::OfferGone | ScoutError::ViewExpired => KF_EXPIRED,
        ScoutError::ClockUnavailable => KF_CLOCK_UNAVAILABLE,
        ScoutError::Identity => KF_UNAVAILABLE,
        ScoutError::Pairing(error) => material(error),
        ScoutError::Local(error) => local(error),
        ScoutError::Open(error) => match error {
            OpenError::Local(error) => local(error),
            OpenError::UnusableRoot | OpenError::HostNotVerified | OpenError::WrongProtocol => {
                KF_NOT_VERIFIED
            }
            OpenError::TimedOut => KF_TIMED_OUT,
            OpenError::Lost => KF_UNAVAILABLE,
        },
        ScoutError::Exchange(error) => match error {
            ExchangeError::TimedOut => KF_TIMED_OUT,
            ExchangeError::InvalidReply => KF_NOT_VERIFIED,
            ExchangeError::InvalidRequest | ExchangeError::Closed | ExchangeError::Lost => {
                KF_UNAVAILABLE
            }
        },
        ScoutError::Session(error) => session(error),
        ScoutError::Refused(code) => refused(code),
        ScoutError::Unverified => KF_NOT_VERIFIED,
        ScoutError::ViewCancelled => KF_CANCELLED,
    }
}
