//! From an imported approval to a connection that can carry requests.

use std::io;
use std::time::Duration;

use keyscout_core::PairedGrant;

use crate::exchange::{Deadline, FrameConnection, TimedStream};
use crate::identity::ClientIdentity;
use crate::local::{self, LocalError};
use crate::tls::{HandshakeError, TlsStream};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenError {
    /// The endpoint could not be opened, or its process is not this user's. Nothing was sent.
    Local(LocalError),
    /// The approval's root certificate is not a CA certificate. Nothing was sent. Only a new
    /// pairing helps.
    UnusableRoot,
    /// The process at the endpoint is not the paired host: its certificates are not those of
    /// the approval, or not valid for this instance and time. Pair again; never retry with a
    /// different pin.
    HostNotVerified,
    /// The peer does not speak `keyfabric/0` over TLS 1.3.
    WrongProtocol,
    /// Not finished in time.
    TimedOut,
    /// The connection ended during the handshake.
    Lost,
}

impl core::fmt::Display for OpenError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Local(error) => return error.fmt(f),
            Self::UnusableRoot => "the approval's root is not a CA certificate",
            Self::HostNotVerified => "the peer is not the paired host",
            Self::WrongProtocol => "the peer does not speak keyfabric/0 over TLS 1.3",
            Self::TimedOut => "the connection was not ready in time",
            Self::Lost => "the connection ended during the handshake",
        })
    }
}

impl std::error::Error for OpenError {}

impl From<LocalError> for OpenError {
    fn from(error: LocalError) -> Self {
        match error {
            LocalError::TimedOut => Self::TimedOut,
            other => Self::Local(other),
        }
    }
}

impl From<HandshakeError> for OpenError {
    fn from(error: HandshakeError) -> Self {
        match error {
            HandshakeError::UnusableRoot => Self::UnusableRoot,
            HandshakeError::HostNotVerified => Self::HostNotVerified,
            HandshakeError::WrongProtocol => Self::WrongProtocol,
            HandshakeError::TimedOut => Self::TimedOut,
            HandshakeError::Lost => Self::Lost,
        }
    }
}

/// A stream to the paired host. Only [`open`] creates one.
pub struct SecureStream(TlsStream<local::Stream>);

impl core::fmt::Debug for SecureStream {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecureStream(..)")
    }
}

impl TimedStream for SecureStream {
    fn read_within(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        self.0.read_within(buf, timeout)
    }
    fn write_within(&mut self, buf: &[u8], timeout: Duration) -> io::Result<usize> {
        self.0.write_within(buf, timeout)
    }
    fn flush_within(&mut self, timeout: Duration) -> io::Result<()> {
        self.0.flush_within(timeout)
    }
}

/// Connects to the host that approved `grant`: opens its endpoint, checks that the process
/// behind it is this user's, and completes a TLS handshake in which the host shows the
/// certificates of the approval. `timeout` covers all of it.
///
/// `identity` must be the one whose pin went into the offer. The host may still refuse it
/// after this returns; the first exchange then fails with [`ExchangeError::Lost`]. That first
/// exchange has to be `BindTarget`, which carries no secret.
///
/// # Errors
/// See [`OpenError`]. No request has been sent in any of these cases.
///
/// [`ExchangeError::Lost`]: crate::ExchangeError::Lost
pub fn open(
    grant: &PairedGrant,
    identity: &ClientIdentity,
    timeout: Duration,
) -> Result<FrameConnection<SecureStream>, OpenError> {
    open_stream(grant, identity, timeout).map(FrameConnection::new)
}

pub(crate) fn open_stream(
    grant: &PairedGrant,
    identity: &ClientIdentity,
    timeout: Duration,
) -> Result<SecureStream, OpenError> {
    let deadline = Deadline::after(timeout);
    let stream = local::connect(&grant.target.instance_id, timeout)?;
    secure(stream, grant, identity, &deadline)
}

pub(crate) fn secure(
    stream: local::Stream,
    grant: &PairedGrant,
    identity: &ClientIdentity,
    deadline: &Deadline,
) -> Result<SecureStream, OpenError> {
    let stream = TlsStream::connect(
        stream,
        &grant.target.instance_id,
        &grant.server,
        identity,
        deadline,
    )?;
    Ok(SecureStream(stream))
}
