#![forbid(unsafe_code)]

//! I/O-free values that a KeyScout session places in `keyfabric/0` requests.
//!
//! Every constructor enforces the written contract (`credential-requests-4`), so an encoder
//! never needs to re-check a value. Nothing here holds or prints secrets.

mod id;
mod method;
mod reply;
mod text;
mod value;

pub use id::{ID16_WIRE_LEN, Id16};
pub use method::Method;
pub use reply::{
    Capabilities, Capability, CatalogEvidence, CredentialRelation, ErrorCode, OwnerRelation,
    SlotState,
};
pub use text::{
    DisplayText, ProfileId, ProviderModelId, SettingLabel, SettingsCursor, VersionLabel,
};
pub use value::{
    AcquireMode, CredentialRev, LeaseTtl, ModelOperation, ModelOperations, PageLimit, RequestId,
    Rev, Seq, SettingRev, Target,
};

/// Why a value was refused. Carries no copy of the refused input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ValueError {
    /// Empty, too long, or outside the allowed character set.
    Invalid,
    /// A number outside the contract range.
    OutOfRange,
}

impl core::fmt::Display for ValueError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Invalid => "value violates the keyfabric/0 contract",
            Self::OutOfRange => "number outside the keyfabric/0 contract range",
        })
    }
}

impl std::error::Error for ValueError {}
