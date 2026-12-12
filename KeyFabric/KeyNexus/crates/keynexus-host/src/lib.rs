#![forbid(unsafe_code)]

//! Authoritative local host runtime, profile/setting/model directory, explicit
//! selection, non-secret subscriptions, verified dispatch admission boundary
//! (`KF-09`), and optional control-epoch admission coordinator (`KF-10`).
//!
//! `start_local` does not open IPC listeners, control sockets, certificates, or
//! discovery registries (`rust-sdk.md`). Optional control admission is started
//! explicitly via [`LocalNexusRuntime::start_control`].

pub mod builder;
pub mod catalog;
pub mod control;
pub mod conversation;
pub mod directory;
pub mod dispatch;
pub mod id_gen;
pub mod persistence;
pub mod plugin;
pub mod routing;
pub mod runtime;
mod shutdown;
pub mod subscription;

pub use builder::{LocalSettingSpec, NexusBuilder, RegisteredLocalSetting, StartedLocalNexus};
pub use catalog::{CatalogPageAttempt, CatalogRefreshTicket, ProbeAttempt, ProbeTicket};
pub use control::{
    ApprovedConfigTargetRow, BindingDisclosureSpec, BoundRequestGuard, ConfigTargetRowSpec,
    ControlFairScheduler, ControlRuntime, ControlStartConfig, PendingPairingConfirmation,
};
pub use directory::{
    ModelEntrySnapshot, ModelSpec, SelectedTarget, SelectionSnapshot, SelectionSpec,
    SettingSnapshot,
};
pub use dispatch::{
    AdmittedDispatch, DispatchedRoute, ExistingDispatchHandle, NoAuthDispatchHandle,
    PreparedAttempt, SourceSwitchHandle, VerifiedConnection,
};
pub use persistence::{
    FaultInjectionConfig, InMemoryPersistenceBackend, LocalPersistenceManager,
    MetadataStoreBackend, SecretVaultBackend,
};
pub use plugin::{
    ExternalCallbackHandle, HostPluginAdapter, PluginAdmissionOutcome, PluginAdmissionRequest,
    PluginCancellationToken, RequestAdmitter, validate_plugin_boundary,
};
pub use routing::{
    PreparedRouteAttempt, compile_route_projection, compute_route_projection_digest,
};
pub use runtime::{LocalNexusRuntime, LocalSlotAdmin};
pub use subscription::Subscription;
