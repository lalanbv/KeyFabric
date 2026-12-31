#![deny(unsafe_op_in_unsafe_fn)]

//! The C ABI of a KeyNexus host. `include/keynexus.h` is the contract for callers; this crate
//! implements it and adds no authority of its own to `keynexus-host`.
//!
//! No Rust type, allocation or panic crosses the boundary, and there are no callbacks. Keys go
//! into buffers of the caller, and only a single prepared attempt can obtain one for a request.
//!
//! The `control` feature adds external management, see `include/keynexus_control.h`. Its one
//! callback is the clock, which the host has to supply.
//!
//! The ABI is not frozen.

#[macro_use]
mod abi;
mod attempt;
// Only this crate's own feature adds exports, and only where there is an endpoint.
#[cfg(all(feature = "control", any(windows, target_os = "linux")))]
pub mod control;
mod guard;
mod host;
mod slot;

use keynexus_core::AuthBuffer;
use keynexus_host::{
    DialedConnectionEvidence, LocalNexusRuntime, PreparedAttempt, VerifiedConnection,
};
use keynexus_types::limits::MAX_API_KEY_LEN;
use keynexus_types::{AdmissionRecord, EgressNetworkPolicy, NexusError, ProfileId};

pub use abi::*;
pub use attempt::*;
pub use guard::{kf_attempt_t, kf_local_admin_t, kf_nexus_t};
pub use host::*;
pub use slot::*;

// 编译期核对受管尝试所依赖的宿主签名（#368）。

/// <summary>准备阶段返回持有宿主登记的单次尝试。后续查验和准入只借用它。</summary>
const _: fn(&LocalNexusRuntime, &ProfileId) -> Result<PreparedAttempt, NexusError> =
    LocalNexusRuntime::prepare_selected_dispatch;

/// <summary>核验入口必须同时接收实际连接证据和出网策略。</summary>
const _: fn(
    &PreparedAttempt,
    &DialedConnectionEvidence,
    &EgressNetworkPolicy,
) -> Result<VerifiedConnection, NexusError> = VerifiedConnection::verify_with_egress_policy;

/// <summary>准入只将认证数据写入有界缓冲，结果记录不转移尝试所有权。</summary>
const _: fn(
    &LocalNexusRuntime,
    &PreparedAttempt,
    &VerifiedConnection,
    &mut AuthBuffer<MAX_API_KEY_LEN>,
) -> Result<AdmissionRecord, NexusError> = LocalNexusRuntime::admit_prepared_auth_record_into;

/// <summary>取消通过借用标记尝试，保留后续清理所需的登记。</summary>
const _: fn(&PreparedAttempt) = PreparedAttempt::cancel;

/// <summary>结束时消耗尝试所有权，释放登记与名额。</summary>
const _: fn(PreparedAttempt) = PreparedAttempt::finish;
