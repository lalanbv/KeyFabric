#![forbid(unsafe_code)]

//! KeyScout session core: `keyfabric/0` request encoding (`credential-requests-4`) and
//! reply decoding correlated with the pending request (`credential-responses-4`).
//! A sans-I/O `TargetSession` keeps the grant's `seq`, the single pending write, its
//! `write-recovery-2` recovery and the latest snapshot. `pairing` reads and checks the
//! `pairing-materials-1` documents that produce a session's target. The session also hands
//! over one approved `GetKey` reply per view, unless the view was cancelled or expired
//! first. The byte stream itself belongs to `keyscout-transport`.

mod frame;
mod json;
mod pairing;
mod request;
mod response;
mod retained;
mod reveal;
mod session;

pub use frame::{FrameBuffer, MAX_BODY_BYTES, MAX_FRAME_BYTES};
pub use pairing::{
    AuthScheme, BindingConfirmation, CertificatePin, GrantCapabilities, MAX_CA_DER_BYTES,
    MAX_MATERIAL_BYTES, MAX_REGISTRY_BYTES, NewSlotOffer, OfferMaterial, PAIRING_REVISION,
    PairedGrant, PairingApproval, PairingError, PendingOffer, RegistryCandidate, RuntimeId,
    TlsBoundary, TrustedTarget, decode_approval, decode_binding, decode_directed_target,
    decode_offer, decode_registry,
};
pub use request::{ApiKeyRef, EncodeError, Request, SettingChange, encode_request};
pub use response::{
    DecodeError, LeaseView, MAX_PAGE_RESULT_BYTES, MAX_REMAINING_MS, ModelView, ModelsPage,
    Outcome, Pending, PendingError, Response, ResponseDecoder, SettingBinding, SettingView,
    SettingsPage, SlotSnapshot, WriteStatus,
};
pub use reveal::{MAX_KEY_BYTES, RevealBuffer};
pub use session::{
    Connection, KeyReadApproval, KeyReply, KeyView, MAX_KEY_VIEW_MS, MAX_RECOVERY_QUERIES,
    RECOVERY_WINDOW_MS, ReadIntent, RecoveryClock, RecoveryStatus, Reply, SessionError,
    TargetSession, WriteIntent, WriteState,
};

/// The write recovery contract revision `TargetSession` follows.
pub const RECOVERY_REVISION: &str = "write-recovery-2";

/// The request contract revision this encoder follows.
pub const REQUEST_REVISION: &str = "credential-requests-4";
/// The response contract revision this decoder follows.
pub const RESPONSE_REVISION: &str = "credential-responses-4";
