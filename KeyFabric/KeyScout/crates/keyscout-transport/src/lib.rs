#![deny(unsafe_code)]

//! KeyScout transport: where a trusted instance listens, whether the process behind that
//! endpoint runs as the same OS user, and how one `keyfabric/0` request and its reply cross
//! an ordered byte stream.
//!
//! [`ScoutBuilder`] starts a controller runtime that keeps offers, runs sessions over their own
//! connections and stops them together. Below it, [`open`] is the way in: it opens the endpoint, checks the process behind it, and completes
//! TLS 1.3 with the certificates of the imported approval before it hands out a
//! [`FrameConnection`]. Request frames may carry an API key, so a connection built by hand must
//! only be given a stream that has passed the same checks.

// The TLS layer has no platform code; without an endpoint to use it on, only tests need it.
#[cfg(any(windows, test))]
mod acl;
#[cfg(any(windows, target_os = "linux", test))]
mod der;
mod endpoint;
mod exchange;
#[cfg(any(windows, target_os = "linux", test))]
mod identity;
#[cfg(any(windows, target_os = "linux"))]
mod local;
#[cfg(any(windows, target_os = "linux"))]
mod open;
#[cfg(any(windows, target_os = "linux"))]
mod scout;
#[cfg(any(windows, target_os = "linux", test))]
mod tls;

pub use endpoint::{EndpointError, SUN_PATH_CAPACITY_LINUX, pipe_name, socket_path};
pub use exchange::{ExchangeError, FrameConnection, ReplyFrame, TimedStream};
#[cfg(any(windows, target_os = "linux"))]
pub use identity::{ClientIdentity, IdentityError};
#[cfg(any(windows, target_os = "linux"))]
pub use local::{Discovery, LocalError, MAX_SCANNED_ENTRIES, discover};
#[cfg(any(windows, target_os = "linux"))]
pub use open::{OpenError, SecureStream, open};
#[cfg(any(windows, target_os = "linux"))]
pub use scout::{
    BatchCancel, BatchItem, BatchOutcome, BatchResult, KeyCancel, MAX_BATCH_ITEMS, MAX_BATCH_WIDTH,
    MAX_EXCHANGE_TIMEOUT, MAX_OFFER_TTL, MAX_PENDING_OFFERS, MAX_SESSIONS, Pairing, Recovered,
    Scout, ScoutBuilder, ScoutError, ScoutLimits, ScoutSession, WriteReport,
};
