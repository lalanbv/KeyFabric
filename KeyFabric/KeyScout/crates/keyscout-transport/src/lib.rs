#![deny(unsafe_code)]

//! KeyScout transport: where a trusted instance listens, whether the process behind that
//! endpoint runs as the same OS user, and how one `keyfabric/0` request and its reply cross
//! an ordered byte stream.
//!
//! TLS is not here yet. A [`LocalStream`] therefore has no way to send anything, and a
//! [`FrameConnection`] must only be given a stream that has passed every check: request
//! frames may carry an API key.

mod endpoint;
mod exchange;
#[cfg(any(windows, target_os = "linux"))]
mod local;

pub use endpoint::{EndpointError, SUN_PATH_CAPACITY_LINUX, pipe_name, socket_path};
pub use exchange::{ExchangeError, FrameConnection, ReplyFrame, TimedStream};
#[cfg(any(windows, target_os = "linux"))]
pub use local::{Discovery, LocalError, LocalStream, MAX_SCANNED_ENTRIES, connect, discover};
