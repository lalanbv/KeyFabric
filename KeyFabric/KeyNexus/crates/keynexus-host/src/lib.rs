#![forbid(unsafe_code)]

//! Authoritative local host runtime, profile/setting/model directory, explicit
//! selection, non-secret subscriptions, and verified dispatch admission boundary
//! for KeyNexus (`KF-09`, I1 local-only closed loop).
//!
//! `start_local` does not open IPC listeners, control sockets, certificates, or
//! discovery registries (`rust-sdk.md`).

pub mod builder;
pub mod directory;
pub mod dispatch;
pub mod id_gen;
pub mod runtime;
pub mod subscription;

pub use builder::{LocalSettingSpec, NexusBuilder, RegisteredLocalSetting, StartedLocalNexus};
pub use directory::{
    ModelEntrySnapshot, ModelSpec, SelectedTarget, SelectionSnapshot, SelectionSpec,
    SettingSnapshot,
};
pub use dispatch::{AdmittedDispatch, PreparedAttempt, VerifiedConnection};
pub use runtime::{LocalNexusRuntime, LocalSlotAdmin};
pub use subscription::Subscription;
