#![forbid(unsafe_code)]

//! Authoritative KeyNexus local and control slot state machine, fixed-capacity
//! secret buffers, monotonic interval clock guard, canonical HMAC-SHA-256
//! idempotency digests, bounded resource pools, and runtime shutdown gate.
//!
//! This crate is intentionally free of async runtimes, HTTP/TLS, filesystem,
//! environment, and logging dependencies (`12-rust-sdk.md` §1).

pub mod clock;
pub mod control;
pub mod crypto;
pub mod gate;
/// <summary>宿主门控固定使用标准库；独立调度夹具在自己的编译单元提供同名同步类型。</summary>
mod gate_sync {
    pub(super) use std::sync::atomic::{AtomicU64, AtomicUsize};
    pub(super) use std::sync::{Condvar, Mutex};
}
pub mod pool;
pub mod secret;
pub mod slot;

pub use clock::{ClockSample, ControlClockGuard, ManualClock, MonotonicClock};
pub use control::{
    ConfirmationMatch, ExternalSettingGrantContext, ExternalWriteCommand, OperationReceipt,
    PendingConfirmationInfo, PreparedExternalKeyRead, PreparedGrantApproval, validate_lease_ttl_ms,
};
pub use crypto::{
    EpochMacKey, WRITE_CANONICAL_DOMAIN, WriteMethodKind, constant_time_eq_32, hmac_sha256, sha256,
};
pub use gate::{CommitPermit, Registration, RuntimeGate, acquire_dual_permits};
pub use pool::{BoundedPool, PoolLease};
pub use secret::{AuthBuffer, RevealBuffer, SecretBuffer, SecretInput};
pub use slot::{
    AttemptAdmission, ControlAdmissionContext, HostSlotMetadata, PreparedLocalSet, SlotCore,
    VerifiedDestinationRef,
};

#[cfg(test)]
mod tests;
