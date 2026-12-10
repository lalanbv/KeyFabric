//! Fixed protocol and reference runtime capacity bounds from the I0/M0 contracts.

/// Maximum API key length in bytes (`04-protocol.md` §2).
pub const MAX_API_KEY_LEN: usize = 4096;

/// Maximum length in bytes of restricted ASCII identifier labels (`04-protocol.md` §3).
pub const MAX_ASCII_LABEL_LEN: usize = 64;

/// Maximum UTF-8 byte length of display and setting/model labels (`Contracts/0/settings.md`).
pub const MAX_DISPLAY_LABEL_BYTES: usize = 64;

/// Maximum UTF-8 byte length of a provider model identifier (`Contracts/0/settings.md`).
pub const MAX_PROVIDER_MODEL_ID_BYTES: usize = 256;

/// Maximum slots per host runtime (`Contracts/0/runtime-budgets.md`).
pub const MAX_SLOTS_PER_HOST: usize = 64;

/// Maximum concurrent local-independent host task registrations (`Contracts/0/runtime-budgets.md`).
pub const MAX_HOST_LOCAL_REGISTRATIONS: usize = 64;

/// Maximum concurrent control-linked host task registrations (`Contracts/0/runtime-budgets.md`).
pub const MAX_HOST_CONTROL_REGISTRATIONS: usize = 64;

/// Maximum concurrent local write preparations per host (`Contracts/0/runtime-budgets.md`).
pub const MAX_LOCAL_WRITE_PREPARATIONS: usize = 8;

/// Maximum concurrent local key views per host (`Contracts/0/runtime-budgets.md`).
pub const MAX_LOCAL_VIEWS: usize = 4;

/// Maximum concurrent in-flight local business attempts per host (`Contracts/0/runtime-budgets.md`).
pub const MAX_LOCAL_ATTEMPTS: usize = 32;

/// Maximum concurrent local subscriptions per host (`Contracts/0/runtime-budgets.md`).
pub const MAX_LOCAL_SUBSCRIPTIONS: usize = 64;

/// Maximum issued slot IDs tracked per host runtime (`Contracts/0/runtime-budgets.md`).
pub const MAX_ISSUED_SLOT_IDS_PER_HOST: usize = 4096;

/// Reserved slot revision that represents the irreversible `closed` state (`04-protocol.md` §3).
pub const CLOSED_REV: u64 = u64::MAX;
