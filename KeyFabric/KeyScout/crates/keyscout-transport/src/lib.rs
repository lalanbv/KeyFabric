#![forbid(unsafe_code)]

//! KeyScout transport, first part: where a trusted instance listens, and how one
//! `keyfabric/0` request and its reply cross an ordered byte stream.
//!
//! Nothing here opens an endpoint, checks the peer's OS identity or speaks TLS yet. A
//! [`FrameConnection`] must only be given a stream that has already passed those checks:
//! request frames may carry an API key.

mod endpoint;
mod exchange;

pub use endpoint::{EndpointError, SUN_PATH_CAPACITY_LINUX, pipe_name, socket_path};
pub use exchange::{ExchangeError, FrameConnection, ReplyFrame, TimedStream};
