#![forbid(unsafe_code)]

//! KeyScout session core: `keyfabric/0` request encoding (`credential-requests-4`) and
//! reply decoding correlated with the pending request (`credential-responses-4`).
//! `TargetSession`, recovery and transport come later.

mod frame;
mod json;
mod request;
mod response;
mod reveal;

pub use frame::{FrameBuffer, MAX_BODY_BYTES, MAX_FRAME_BYTES};
pub use request::{ApiKeyRef, EncodeError, Request, SettingChange, encode_request};
pub use response::{
    DecodeError, LeaseView, MAX_PAGE_RESULT_BYTES, MAX_REMAINING_MS, ModelView, ModelsPage,
    Outcome, Pending, PendingError, Response, ResponseDecoder, SettingBinding, SettingView,
    SettingsPage, SlotSnapshot, WriteStatus,
};
pub use reveal::{MAX_KEY_BYTES, RevealBuffer};

/// The request contract revision this encoder follows.
pub const REQUEST_REVISION: &str = "credential-requests-4";
/// The response contract revision this decoder follows.
pub const RESPONSE_REVISION: &str = "credential-responses-4";
