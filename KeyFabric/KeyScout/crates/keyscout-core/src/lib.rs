#![forbid(unsafe_code)]

//! KeyScout session core. This first slice only encodes `keyfabric/0` request frames
//! (`credential-requests-4`); response decoding, `TargetSession` and recovery come later.

mod frame;
mod request;

pub use frame::{FrameBuffer, MAX_BODY_BYTES, MAX_FRAME_BYTES};
pub use request::{ApiKeyRef, EncodeError, Request, SettingChange, encode_request};

/// The request contract revision this encoder follows.
pub const REQUEST_REVISION: &str = "credential-requests-4";
