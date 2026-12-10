#![forbid(unsafe_code)]

//! Authoritative KeyNexus local slot state machine, fixed-capacity secret
//! buffers, bounded resource pools, and runtime shutdown gate.
//!
//! This crate is intentionally free of async runtimes, HTTP/TLS, filesystem,
//! environment, and logging dependencies (`12-rust-sdk.md` §1).

pub mod gate;
pub mod pool;
pub mod secret;
pub mod slot;

pub use gate::{CommitPermit, Registration, RuntimeGate, acquire_dual_permits};
pub use pool::{BoundedPool, PoolLease};
pub use secret::{AuthBuffer, RevealBuffer, SecretBuffer, SecretInput};
pub use slot::{PreparedLocalSet, SlotCore, VerifiedDestinationRef};

#[cfg(test)]
mod tests;
