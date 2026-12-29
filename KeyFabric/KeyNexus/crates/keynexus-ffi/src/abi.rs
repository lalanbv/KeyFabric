//! Values with a fixed layout, and the status codes. The numbers are repeated in the header.

#![allow(non_camel_case_types)]

use core::mem::{offset_of, size_of};

use keynexus_types::limits::MAX_API_KEY_LEN;
use keynexus_types::{AllowedOperations, NexusError, OperationKind, SlotStateKind, TlsBoundary};

/// Raised by any change that an existing caller would notice.
pub const KF_NEXUS_ABI_VERSION: u32 = 0;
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

    KF_SLOT_BLOCKED = 1;
    KF_SLOT_BASELINE = 2;
    KF_SLOT_LEASED = 3;
    KF_SLOT_CLOSED = 4;

    KF_OP_OPENAI_RESPONSES = 1;
    KF_OP_OPENAI_CHAT_COMPLETIONS = 2;
    KF_OP_ANTHROPIC_MESSAGES = 4;
    KF_OP_GEMINI_GENERATE_CONTENT = 8;
    KF_OP_GEMINI_EMBED_CONTENT = 16;

    KF_TLS_DIRECT = 1;
    KF_TLS_PROXY_TUNNEL = 2;
    KF_TLS_APPROVED_TERMINATION = 3;

    KF_MAX_KEY_BYTES = 4096;
    KF_MAX_URL_BYTES = 2048;
}

const _: () = assert!(KF_MAX_KEY_BYTES as usize == MAX_API_KEY_LEN);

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
pub struct kf_auth_buffer_t {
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
pub struct kf_local_setting_t {
    pub size: u32,
    pub version: u32,
    pub operations: u32,
    pub reserved: u32,
    pub binding_id: kf_id16_t,
    pub base_url: kf_bytes_view_t,
    pub provider_id: kf_text64_t,
    pub endpoint_id: kf_text64_t,
    pub label: kf_text64_t,
    pub reserved_tail: [u8; 5],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct kf_model_spec_t {
    pub operations: u32,
    pub enabled: u8,
    pub reserved: u8,
    pub provider_model_id: kf_text256_t,
    pub label: kf_text64_t,
    pub reserved_tail: [u8; 3],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct kf_selection_t {
    pub size: u32,
    pub version: u32,
    pub selection_rev: u64,
    pub operation: u32,
    pub has_selection: u8,
    pub reserved: [u8; 3],
    pub setting_id: kf_id16_t,
    pub model_entry_id: kf_id16_t,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct kf_local_slot_t {
    pub size: u32,
    pub version: u32,
    pub rev: u64,
    pub policy_rev: u64,
    pub credential_rev: u64,
    pub last_admitted_credential_rev: u64,
    pub change_seq: u64,
    pub state: u32,
    pub external_writes_allowed: u8,
    pub reserved: [u8; 3],
    pub slot_id: kf_id16_t,
    pub binding_id: kf_id16_t,
    pub profile_id: kf_text64_t,
    pub provider_id: kf_text64_t,
    pub endpoint_id: kf_text64_t,
    pub reserved_tail: [u8; 5],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct kf_attempt_info_t {
    pub size: u32,
    pub version: u32,
    pub credential_rev: u64,
    pub selection_rev: u64,
    pub dispatch_rev: u64,
    pub operation: u32,
    pub reserved: u32,
    pub attempt_id: kf_id16_t,
    pub setting_id: kf_id16_t,
    pub model_entry_id: kf_id16_t,
    pub slot_id: kf_id16_t,
    pub binding_id: kf_id16_t,
    pub provider_model_id: kf_text256_t,
    pub reserved_tail: [u8; 6],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct kf_connection_evidence_t {
    pub size: u32,
    pub version: u32,
    pub tls_boundary: u32,
    pub tls_chain_verified: u8,
    pub followed_redirect: u8,
    pub reused_from_pool: u8,
    pub peer_ip_len: u8,
    pub peer_ip: [u8; 16],
    pub pool_policy_epoch: u64,
    pub current_policy_epoch: u64,
    pub dialed_base_url: kf_bytes_view_t,
    pub tls_server_name: kf_bytes_view_t,
    pub proxy_authority: kf_bytes_view_t,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct kf_egress_policy_t {
    pub size: u32,
    pub version: u32,
    pub tls_boundary: u32,
    pub allow_loopback: u8,
    pub allow_private_network: u8,
    pub allow_link_local: u8,
    pub allow_cgnat: u8,
    pub approved_proxy_authority: kf_bytes_view_t,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct kf_admission_t {
    pub credential_rev: u64,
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
    kf_auth_buffer_t = 24 { capacity = 8, len = 16 }
    kf_local_setting_t = 248 { operations = 8, binding_id = 16, base_url = 32, provider_id = 48, label = 178 }
    kf_model_spec_t = 332 { enabled = 4, provider_model_id = 6, label = 264 }
    kf_selection_t = 56 { selection_rev = 8, operation = 16, has_selection = 20, model_entry_id = 40 }
    kf_local_slot_t = 288 { rev = 8, change_seq = 40, state = 48, external_writes_allowed = 52, slot_id = 56, profile_id = 88, endpoint_id = 218 }
    kf_attempt_info_t = 384 { credential_rev = 8, dispatch_rev = 24, operation = 32, attempt_id = 40, binding_id = 104, provider_model_id = 120 }
    kf_connection_evidence_t = 96 { tls_boundary = 8, tls_chain_verified = 12, peer_ip_len = 15, peer_ip = 16, pool_policy_epoch = 32, dialed_base_url = 48, proxy_authority = 80 }
    kf_egress_policy_t = 32 { tls_boundary = 8, allow_loopback = 12, allow_cgnat = 15, approved_proxy_authority = 16 }
    kf_admission_t = 8 { credential_rev = 0 }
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
        // SAFETY: integers, raw pointers and byte arrays only, with the header first.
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
    kf_local_setting_t,
    kf_selection_t,
    kf_local_slot_t,
    kf_attempt_info_t,
    kf_connection_evidence_t,
    kf_egress_policy_t
);

impl kf_id16_t {
    pub(crate) const fn new(bytes: &[u8; 16]) -> Self {
        Self { bytes: *bytes }
    }
}

impl kf_text64_t {
    /// Every text of the host that goes in here has at most 64 bytes.
    pub(crate) fn new(text: &str) -> Self {
        let mut out = Self {
            len: 0,
            bytes: [0; 64],
        };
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
    /// Every text of the host that goes in here has at most 256 bytes.
    pub(crate) fn new(text: &str) -> Self {
        let mut out = Self {
            len: 0,
            bytes: [0; 256],
        };
        let len = text.len().min(256);
        out.bytes[..len].copy_from_slice(&text.as_bytes()[..len]);
        out.len = len as u16;
        out
    }

    pub(crate) fn as_str(&self) -> Option<&str> {
        core::str::from_utf8(self.bytes.get(..usize::from(self.len))?).ok()
    }
}

const OPERATIONS: [(u32, OperationKind); 5] = [
    (KF_OP_OPENAI_RESPONSES, OperationKind::OpenAiResponses),
    (
        KF_OP_OPENAI_CHAT_COMPLETIONS,
        OperationKind::OpenAiChatCompletions,
    ),
    (KF_OP_ANTHROPIC_MESSAGES, OperationKind::AnthropicMessages),
    (
        KF_OP_GEMINI_GENERATE_CONTENT,
        OperationKind::GeminiGenerateContent,
    ),
    (
        KF_OP_GEMINI_EMBED_CONTENT,
        OperationKind::GeminiEmbedContent,
    ),
];

/// Exactly one known bit.
pub(crate) fn operation(bit: u32) -> Option<OperationKind> {
    OPERATIONS
        .iter()
        .find(|(known, _)| *known == bit)
        .map(|(_, operation)| *operation)
}

/// At least one bit, and no unknown one.
pub(crate) fn operations(bits: u32) -> Option<AllowedOperations> {
    let known = OPERATIONS.iter().fold(0, |all, (bit, _)| all | bit);
    (bits != 0 && bits & !known == 0).then(|| {
        OPERATIONS
            .iter()
            .filter(|(bit, _)| bits & bit != 0)
            .fold(AllowedOperations::empty(), |set, (_, one)| set.with(*one))
    })
}

pub(crate) const fn operation_bit(operation: OperationKind) -> u32 {
    match operation {
        OperationKind::OpenAiResponses => KF_OP_OPENAI_RESPONSES,
        OperationKind::OpenAiChatCompletions => KF_OP_OPENAI_CHAT_COMPLETIONS,
        OperationKind::AnthropicMessages => KF_OP_ANTHROPIC_MESSAGES,
        OperationKind::GeminiGenerateContent => KF_OP_GEMINI_GENERATE_CONTENT,
        OperationKind::GeminiEmbedContent => KF_OP_GEMINI_EMBED_CONTENT,
    }
}

pub(crate) const fn slot_state(state: SlotStateKind) -> u32 {
    match state {
        SlotStateKind::Blocked => KF_SLOT_BLOCKED,
        SlotStateKind::Baseline => KF_SLOT_BASELINE,
        SlotStateKind::Leased => KF_SLOT_LEASED,
        SlotStateKind::Closed => KF_SLOT_CLOSED,
    }
}

pub(crate) const fn tls_boundary(value: u32) -> Option<TlsBoundary> {
    match value {
        KF_TLS_DIRECT => Some(TlsBoundary::Direct),
        KF_TLS_PROXY_TUNNEL => Some(TlsBoundary::ProxyTunnel),
        KF_TLS_APPROVED_TERMINATION => Some(TlsBoundary::ApprovedTermination),
        _ => None,
    }
}

/// The host has no status of its own so far: every case shares a number with KeyScout.
pub(crate) const fn status(error: NexusError) -> kf_status_t {
    match error {
        NexusError::InvalidArgument
        | NexusError::InvalidSecretLength
        | NexusError::InvalidSecretByte
        | NexusError::InvalidPolicy
        | NexusError::InvalidDestination => KF_INVALID_ARGUMENT,
        NexusError::WrongTarget
        | NexusError::Forbidden
        | NexusError::ModelDisabled
        | NexusError::OperationNotAllowed => KF_FORBIDDEN,
        NexusError::Conflict | NexusError::AlreadyExists => KF_CONFLICT,
        NexusError::Busy
        | NexusError::RuntimeDraining
        | NexusError::ShutdownTimeout
        | NexusError::CallbackReentrancy => KF_BUSY,
        NexusError::Closed | NexusError::Unavailable | NexusError::ConnectionClosed => {
            KF_UNAVAILABLE
        }
        NexusError::BufferTooSmall => KF_BUFFER_TOO_SMALL,
        NexusError::CapacityExhausted | NexusError::LimitExceeded => KF_LIMIT_EXCEEDED,
        NexusError::RuntimeStopping | NexusError::RuntimeStopped => KF_STOPPED,
        NexusError::OutcomeExpired | NexusError::CursorStale => KF_EXPIRED,
        NexusError::DestinationMismatch => KF_NOT_VERIFIED,
        NexusError::NoCurrentValue | NexusError::NoModelSelected | NexusError::NotFound => {
            KF_NOT_FOUND
        }
        NexusError::SeqGap | NexusError::SeqReuse => KF_WRITE_BLOCKED,
        NexusError::ClockFault => KF_CLOCK_UNAVAILABLE,
    }
}
