//! From a connected client to a verified peer.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use keynexus_types::{ControlRuntimeId, VerifiedPeerIdentity};
use rustls::ServerConfig;

use crate::endpoint::{EndpointError, Incoming, Stream};
use crate::identity::{IdentityError, ServerIdentity};
use crate::stream::Deadline;
use crate::tls::{ClientRoots, HandshakeError, TlsStream, config};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AcceptError {
    /// The client's process is not this user's, or could not be identified.
    Endpoint(EndpointError),
    /// No certificate, one that no grant in force belongs to, or one that is not valid for its
    /// root, use and time.
    ClientNotVerified,
    /// The client does not speak `keyfabric/0` over TLS 1.3.
    WrongProtocol,
    TimedOut,
    /// The client went away, or broke TLS.
    Lost,
}

impl core::fmt::Display for AcceptError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Endpoint(error) => return error.fmt(f),
            Self::ClientNotVerified => "the client is not a paired controller",
            Self::WrongProtocol => "the client does not speak keyfabric/0 over TLS 1.3",
            Self::TimedOut => "the handshake did not finish in time",
            Self::Lost => "the connection ended during the handshake",
        })
    }
}

impl std::error::Error for AcceptError {}

impl From<EndpointError> for AcceptError {
    fn from(error: EndpointError) -> Self {
        match error {
            EndpointError::TimedOut => Self::TimedOut,
            EndpointError::Lost => Self::Lost,
            other => Self::Endpoint(other),
        }
    }
}

impl From<HandshakeError> for AcceptError {
    fn from(error: HandshakeError) -> Self {
        match error {
            HandshakeError::ClientNotVerified => Self::ClientNotVerified,
            HandshakeError::WrongProtocol => Self::WrongProtocol,
            HandshakeError::TimedOut => Self::TimedOut,
            HandshakeError::Lost => Self::Lost,
        }
    }
}

/// Verifies the clients of one control epoch.
#[derive(Clone)]
pub struct TlsAcceptor {
    config: Arc<ServerConfig>,
    runtime: ControlRuntimeId,
}

impl TlsAcceptor {
    /// `identity` must have been generated for `runtime`'s instance, and its public half must be
    /// what the runtime puts into its approvals.
    ///
    /// # Errors
    /// See [`IdentityError`].
    pub fn new(
        runtime: ControlRuntimeId,
        identity: &ServerIdentity,
        clients: Arc<dyn ClientRoots>,
    ) -> Result<Self, IdentityError> {
        Ok(Self {
            config: config(identity, clients)?,
            runtime,
        })
    }

    /// Checks the client's OS identity, then its certificate. `timeout` covers both; take it
    /// from `WireConnection::remaining_ms`, so that the host's own limit applies. A host that
    /// stops meanwhile waits for it; [`TlsAcceptor::serve`] gives up earlier.
    ///
    /// Reserve the host's `WireConnection` first. When that fails, or this does, drop the
    /// client without an answer.
    ///
    /// # Errors
    /// See [`AcceptError`]. The client learns no more than that the connection ended.
    pub fn accept(
        &self,
        client: Incoming,
        timeout: Duration,
    ) -> Result<SecureConnection, AcceptError> {
        self.accept_by(client, &Deadline::after(timeout))
    }

    pub(crate) fn accept_by(
        &self,
        client: Incoming,
        deadline: &Deadline,
    ) -> Result<SecureConnection, AcceptError> {
        let stream = client.verify(deadline)?;
        let config = Arc::clone(&self.config);
        let (stream, peer) = TlsStream::accept(stream, config, self.runtime, deadline)?;
        Ok(SecureConnection { stream, peer })
    }
}

impl core::fmt::Debug for TlsAcceptor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("TlsAcceptor(..)")
    }
}

/// Why a verified connection can no longer be used. Drop it, and the host's `WireConnection`
/// after it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectionError {
    /// A read that timed out may be repeated. After a write, part of a frame may have left.
    TimedOut,
    Lost,
}

impl core::fmt::Display for ConnectionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::TimedOut => "the connection did not make progress in time",
            Self::Lost => "the connection was lost",
        })
    }
}

impl std::error::Error for ConnectionError {}

/// The error's text is dropped: it may name the endpoint.
fn reduce(error: io::Error) -> ConnectionError {
    match error.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => ConnectionError::TimedOut,
        _ => ConnectionError::Lost,
    }
}

/// A connection to a verified controller. It carries bytes; frames, limits and decisions are
/// the host's `WireConnection`'s.
pub struct SecureConnection {
    stream: TlsStream<Stream>,
    peer: VerifiedPeerIdentity,
}

impl SecureConnection {
    /// For `WireConnection::finish_handshake`.
    #[must_use]
    pub const fn peer(&self) -> VerifiedPeerIdentity {
        self.peer
    }

    /// Reads what there is, up to `buf`. `Ok(0)` means the controller closed the connection.
    /// The caller wipes `buf`: requests may carry a key.
    ///
    /// # Errors
    /// See [`ConnectionError`].
    pub fn read_within(
        &mut self,
        buf: &mut [u8],
        timeout: Duration,
    ) -> Result<usize, ConnectionError> {
        self.stream.read_within(buf, timeout).map_err(reduce)
    }

    /// Sends a whole frame. `timeout` covers all of it.
    ///
    /// # Errors
    /// See [`ConnectionError`]. Whether the controller got the frame is then unknown.
    pub fn write_all_within(
        &mut self,
        frame: &[u8],
        timeout: Duration,
    ) -> Result<(), ConnectionError> {
        self.write_all_by(frame, &Deadline::after(timeout))
    }

    /// As [`SecureConnection::write_all_within`], until `deadline` ends.
    pub(crate) fn write_all_by(
        &mut self,
        frame: &[u8],
        deadline: &Deadline,
    ) -> Result<(), ConnectionError> {
        self.stream
            .write_all_within(frame, deadline)
            .map_err(reduce)
    }
}

impl core::fmt::Debug for SecureConnection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecureConnection(..)")
    }
}
