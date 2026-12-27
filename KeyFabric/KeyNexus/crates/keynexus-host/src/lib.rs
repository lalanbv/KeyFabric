#![forbid(unsafe_code)]

//! Authoritative local host runtime, profile/setting/model directory, explicit
//! selection, non-secret subscriptions, verified dispatch admission boundary
//! (`KF-09`), and optional control-epoch admission coordinator (`KF-10`).
//!
//! `start_local` does not open IPC listeners, control sockets, certificates, or
//! discovery registries (`rust-sdk.md`). Optional control admission is started
//! explicitly via `LocalNexusRuntime::start_control` when the `control` feature is enabled.

pub mod audit;
pub mod builder;
pub mod catalog;
#[cfg(feature = "control")]
pub mod control;
pub mod conversation;
mod conversation_table;
pub mod directory;
pub mod dispatch;
pub mod id_gen;
pub mod persistence;
pub mod plugin;
pub mod route_compat;
pub mod routing;
pub mod runtime;
mod shutdown;
pub mod subscription;
#[cfg(feature = "control")]
pub mod wire;

pub use audit::HostAuditSink;
pub use builder::{LocalSettingSpec, NexusBuilder, RegisteredLocalSetting, StartedLocalNexus};
pub use catalog::{CatalogPageAttempt, CatalogRefreshTicket, ProbeAttempt, ProbeTicket};
#[cfg(feature = "control")]
pub use control::{
    ApprovedConfigTargetRow, BindingDisclosureSpec, BoundRequestGuard, ConfigTargetRowSpec,
    ControlFairScheduler, ControlRuntime, ControlStartConfig, PendingPairingConfirmation,
};
pub use directory::{
    ModelEntrySnapshot, ModelSpec, SelectedTarget, SelectionSnapshot, SelectionSpec,
    SettingProjectionBuildTicket, SettingProjectionLease, SettingSnapshot,
};
pub use dispatch::{
    AdmittedDispatch, DialedConnectionEvidence, DispatchedRoute, ExistingDispatchHandle,
    NoAuthDispatchHandle, PreparedAttempt, SourceSwitchHandle, VerifiedConnection,
};
pub use persistence::{
    FaultInjectionConfig, InMemoryPersistenceBackend, LocalPersistenceManager,
    MetadataStoreBackend, SecretVaultBackend,
};
pub use plugin::{
    AdmittedSlotGuard, CancellationProbe, ExternalCallbackHandle, HostPluginAdapter,
    PLUGIN_API_VERSION, PluginAdmissionOutcome, PluginAdmissionRequest, PluginCancellationToken,
    PluginDescriptor, RequestAdmitter, validate_plugin_boundary,
};
pub use routing::{
    PreparedRouteAttempt, compile_route_projection, compute_route_projection_digest,
};
pub use runtime::{LocalNexusRuntime, LocalSlotAdmin};
pub use subscription::Subscription;
#[cfg(feature = "control")]
pub use wire::{
    DecodedRegistryCandidate, FrameReadAccumulator, MAX_WIRE_FRAME_BYTES, SecretWireFrameBuffer,
    WireDispatchAction, WireErrorCode, WireMethodRequest, WireRequest,
    decode_binding_confirmation_json, decode_directed_target_json, decode_frame_length,
    decode_pairing_approval_json, decode_pairing_offer_json, decode_registry_candidate_json,
    decode_wire_request_body, decode_wire_request_frame, encode_bind_target_response_frame,
    encode_binding_confirmation_json, encode_directed_target_json, encode_error_response_frame,
    encode_frame_bytes, encode_get_slot_response_frame, encode_operation_query_response_frame,
    encode_pairing_approval_json, encode_pairing_offer_json, encode_preview_config_response_frame,
    encode_registry_candidate_json, encode_setting_models_page_response_frame,
    encode_settings_page_response_frame,
};
