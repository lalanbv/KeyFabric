#![cfg(any(windows, target_os = "linux"))]
#![deny(unsafe_op_in_unsafe_fn)]

//! The C ABI of a KeyScout controller. `include/keyscout.h` is the contract for callers; this
//! crate implements it and adds no behaviour of its own to `keyscout-transport`.
//!
//! No Rust type, allocation or panic crosses the boundary, and there are no callbacks. Text and
//! keys go into buffers of the caller. The clock is built in, because the one the runtime needs
//! must count sleep and a caller could easily pass one that does not.
//!
//! The ABI is not frozen.

mod abi;
mod batch;
mod clock;
mod guard;
mod scout;
mod session;
mod settings;
mod view;

pub use abi::*;
pub use batch::*;
pub use guard::{kf_pairing_t, kf_scout_t, kf_target_session_t};
pub use scout::*;
pub use session::*;
pub use settings::*;
pub use view::*;
