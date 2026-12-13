#![forbid(unsafe_code)]

//! I/O-free value types, validated identifiers, policies, bindings, errors,
//! and non-secret snapshots for KeyNexus.

pub mod audit;
pub mod binding;
pub mod catalog;
pub mod control;
pub mod conversation;
pub mod error;
pub mod id;
pub mod label;
pub mod limits;
pub mod persistence;
pub mod policy;
pub mod routing;
pub mod settings;
pub mod snapshot;
pub mod source;

pub use audit::{HostAuditAction, HostAuditActor, HostAuditEvent, HostAuditOutcome};
pub use binding::{
    AllowedOperations, AuthMode, CanonicalDestination, EgressNetworkPolicy, IpAddressClass,
    NoAuthDestination, OperationKind, ProviderBinding, classify_ip_addr,
};
pub use catalog::{
    AuthGeneration, CatalogCompleteness, CatalogIsolationKey, CatalogModelItem, CatalogPageDraft,
    CatalogQueryScope, CatalogSnapshot, CatalogSourceKind, CatalogSourceRef, ProbeEvidence,
    ProbeKind, ProbeResultCode, UpstreamPageToken,
};
pub use control::{
    AcquireMode, ApprovedGrantMaterial, AuthScheme, BindingConfirmation, ControlResourceWatermarks,
    ControlRuntimeId, DirectedTarget, ExternalSlotSnapshot, GrantCapabilities, GrantPolicyImpact,
    GrantSummary, KeyReadApprovalToken, KeyReadAuditEvent, LeaseProjection, OperationOutcome,
    OperationQueryResult, PairingApproval, PairingOffer, PolicyChangeImpact, RegistryCandidate,
    TargetAddress, TlsBoundary, VerifiedPeerIdentity,
};
pub use conversation::{
    ConditionalTurnTicket, ConversationLeaf, ConversationTargetMode, ConversationUiState,
    MigrationContextPolicy, MigrationProposal, RouteGroupMember, RouteGroupSnapshot,
    ToolActionOutcome, TurnBindingSnapshot, TurnBlockedReason, TurnState,
};
pub use error::NexusError;
pub use id::{
    AttemptId, AutoRecoveryApprovalId, BindingId, CatalogTaskId, CertFingerprint,
    ConditionalTurnTicketId, ConfirmationTicketId, ConversationId, EpochId, GrantId, HostRunId,
    InstanceId, LeaseId, MigrationProposalId, ModelEntryId, OfferId, OwnerId, ProbeTaskId,
    ProjectionDigest, ReadId, RouteAdapterId, RouteGroupId, RouteId, RouteMemberUseId,
    RouteTicketId, SecretRefId, SettingId, SlotId, StorageTaskId, SwitchId, ToolActionId, TurnId,
    UseAuthId,
};
pub use label::{
    ApplicationId, DisplayLabel, EndpointId, ExistingEntryId, ProfileId, ProviderId,
    ProviderModelId, SlotLabel, VersionLabel,
};
pub use persistence::{
    AutoRecoveryApproval, CleanExitMarker, DurableSourceSwitchOutcome, EntryRecoveryOutcome,
    PERSISTENCE_SCHEMA_VERSION, PendingStorageIntent, PendingStorageOpKind, PersistedEntryState,
    PersistedMetadataRecord, PersistenceStageOutcome, RecoveryHoldReason, RunExitMarkerState,
    SourceIntentRestoreOutcome, StartupRecoveryReport, StorageError, VaultRecordMetadata,
};
pub use policy::{SlotAccessPolicy, SlotStateKind, SlotVisibility};
pub use routing::{
    IntegrationLevel, PreparedRouteProjection, RouteAliasDef, RouteAliasTarget, RouteDraft,
    RouteEntryState, RouteGroupDef, RouteGroupMemberRef, RouteInstallReceipt, RouteLeafTarget,
    RouteMode, RoutePolicyKind, RouteProjectionSnapshot, RouteProjectionTicket,
    UninterpretedSemantic,
};
pub use settings::{
    CatalogEvidence, CredentialRelation, ExternalModelProjection, ExternalSettingModelsPage,
    ExternalSettingProjection, ExternalSettingsPage, OwnerRelation, ProjectionApplyState,
    SettingChange, SettingObjectAcl, SettingOwner, SettingUseAuthority, validate_cursor_token,
    validate_page_limit,
};
pub use snapshot::{
    AdmissionRecord, HostResourceWatermarks, PoolWatermarkSnapshot, RuntimeLifecycleState,
    ShutdownDeadline, SlotDependencySummary, SlotSnapshot, SlotSpec,
};
pub use source::{
    BlockedConfirmationReason, ExistingTarget, NoAuthTarget, SelectedSource, SourceIntentRecord,
    SourceIntentState,
};
