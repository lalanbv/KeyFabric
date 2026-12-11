#![forbid(unsafe_code)]

//! I/O-free value types, validated identifiers, policies, bindings, errors,
//! and non-secret snapshots for KeyNexus.

pub mod binding;
pub mod control;
pub mod error;
pub mod id;
pub mod label;
pub mod limits;
pub mod policy;
pub mod settings;
pub mod snapshot;
pub mod source;

pub use binding::{
    AllowedOperations, AuthMode, CanonicalDestination, OperationKind, ProviderBinding,
};
pub use control::{
    AcquireMode, ApprovedGrantMaterial, AuthScheme, BindingConfirmation, ControlRuntimeId,
    ExternalSlotSnapshot, GrantCapabilities, GrantSummary, KeyReadApprovalToken, KeyReadAuditEvent,
    LeaseProjection, OperationOutcome, OperationQueryResult, PairingApproval, PairingOffer,
    RegistryCandidate, TargetAddress, TlsBoundary, VerifiedPeerIdentity,
};
pub use error::NexusError;
pub use id::{
    AttemptId, BindingId, CertFingerprint, ConfirmationTicketId, EpochId, GrantId, HostRunId,
    InstanceId, LeaseId, ModelEntryId, OfferId, OwnerId, ReadId, SettingId, SlotId, SwitchId,
    UseAuthId,
};
pub use label::{
    ApplicationId, DisplayLabel, EndpointId, ExistingEntryId, ProfileId, ProviderId,
    ProviderModelId, SlotLabel, VersionLabel,
};
pub use policy::{SlotAccessPolicy, SlotStateKind, SlotVisibility};
pub use settings::{
    CatalogEvidence, CredentialRelation, ExternalModelProjection, ExternalSettingModelsPage,
    ExternalSettingProjection, ExternalSettingsPage, OwnerRelation, SettingChange,
    SettingObjectAcl, SettingOwner, SettingUseAuthority, validate_cursor_token,
    validate_page_limit,
};
pub use snapshot::{
    AdmissionRecord, RuntimeLifecycleState, ShutdownDeadline, SlotSnapshot, SlotSpec,
};
pub use source::{
    BlockedConfirmationReason, ExistingTarget, NoAuthTarget, SelectedSource, SourceIntentRecord,
    SourceIntentState,
};
