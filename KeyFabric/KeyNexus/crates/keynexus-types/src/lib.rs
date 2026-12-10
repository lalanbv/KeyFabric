#![forbid(unsafe_code)]

//! I/O-free value types, validated identifiers, policies, bindings, errors,
//! and non-secret snapshots for KeyNexus.

pub mod binding;
pub mod error;
pub mod id;
pub mod label;
pub mod limits;
pub mod policy;
pub mod snapshot;

pub use binding::{
    AllowedOperations, AuthMode, CanonicalDestination, OperationKind, ProviderBinding,
};
pub use error::NexusError;
pub use id::{AttemptId, BindingId, HostRunId, ModelEntryId, SettingId, SlotId};
pub use label::{
    ApplicationId, DisplayLabel, EndpointId, ProfileId, ProviderId, ProviderModelId, SlotLabel,
    VersionLabel,
};
pub use policy::{SlotAccessPolicy, SlotStateKind, SlotVisibility};
pub use snapshot::{
    AdmissionRecord, RuntimeLifecycleState, ShutdownDeadline, SlotSnapshot, SlotSpec,
};
