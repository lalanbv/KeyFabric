//! The host's local endpoint (`04-protocol.md` §1, `05-security.md` "配对与平台约束"): the run
//! directory, the registry file and the listener, for this OS user only.
//!
//! Getting past these checks shows that a client runs as the same user, and on Windows in the
//! same logon session. Any program of that user passes. Who it is gets decided by TLS and by
//! the host's grants.

use std::time::Duration;

use keynexus_host::wire::encode_registry_candidate_json;
use keynexus_types::{InstanceId, RegistryCandidate};

use crate::stream::Deadline;

#[cfg(target_os = "linux")]
#[path = "endpoint/linux.rs"]
mod sys;
#[cfg(windows)]
#[path = "endpoint/windows.rs"]
mod sys;

#[cfg(test)]
pub(crate) mod tests;

pub(crate) use sys::Stream;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndpointError {
    /// This process has no per-user run directory or logon session to rely on.
    Unsupported,
    /// A directory or file is not the expected kind of object, has another owner, or is open
    /// to other users. It was left as it is.
    NotPrivate,
    /// The name is taken. Whoever holds it, it was left alone.
    AlreadyExists,
    /// The socket path does not fit `sun_path`.
    PathTooLong,
    /// The client is not known to be the same user and logon session.
    WrongPeer,
    TimedOut,
    /// The client went away.
    Lost,
    /// The system refused for another reason.
    Failed,
}

impl core::fmt::Display for EndpointError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Unsupported => "no usable per-user run directory or logon session",
            Self::NotPrivate => "directory or file is not private to this user",
            Self::AlreadyExists => "endpoint or registry name is already in use",
            Self::PathTooLong => "socket path does not fit sun_path",
            Self::WrongPeer => "client is not confirmed as the same user and logon session",
            Self::TimedOut => "not finished in time",
            Self::Lost => "client went away",
            Self::Failed => "system call failed",
        })
    }
}

impl std::error::Error for EndpointError {}

/// `\\.\pipe\keyfabric-<instance-hex>`.
#[cfg(windows)]
fn pipe_name(instance_id: &InstanceId) -> String {
    format!(r"\\.\pipe\keyfabric-{}", instance_id.to_hex())
}

/// The run directory of this user, created where missing and checked level by level.
///
/// An existing directory that others can write to, or that belongs to someone else, is
/// refused, never repaired: what it contains could not be trusted.
pub struct RunDirectory(sys::RunDirectory);

impl RunDirectory {
    /// # Errors
    /// [`EndpointError::Unsupported`], [`EndpointError::NotPrivate`], [`EndpointError::Failed`].
    pub fn open() -> Result<Self, EndpointError> {
        sys::RunDirectory::open_in(&sys::base_dir()?).map(Self)
    }

    /// Publishes a discovery candidate. The file appears whole or not at all.
    ///
    /// Take `candidate` from `ControlRuntime::discovery_candidate`, which decides whether there
    /// is anything to publish, and only once the listener is ready. Withdraw it when that answer
    /// changes.
    ///
    /// # Errors
    /// [`EndpointError::AlreadyExists`] when there is a file for this instance already;
    /// [`EndpointError::NotPrivate`], [`EndpointError::Failed`].
    pub fn publish(&self, candidate: &RegistryCandidate) -> Result<Publication, EndpointError> {
        let json = encode_registry_candidate_json(candidate).map_err(|_| EndpointError::Failed)?;
        self.0
            .publish(&candidate.registry_filename(), &json)
            .map(Publication)
    }
}

/// A published registry file. Dropping it withdraws it.
///
/// Only the very file this process wrote is ever removed. After a crash the file stays; a
/// controller treats it as one more candidate that does not answer.
pub struct Publication(sys::Publication);

impl Publication {
    /// Removes the file and reports whether that worked. Dropping tries the same silently.
    ///
    /// # Errors
    /// [`EndpointError::NotPrivate`] when the name now belongs to another file, which is left
    /// alone; [`EndpointError::Failed`].
    pub fn withdraw(mut self) -> Result<(), EndpointError> {
        self.0.withdraw()
    }
}

/// The endpoint of one control runtime. Dropping it frees the name.
pub struct Listener(sys::Listener);

impl Listener {
    /// Returns once clients can connect and the endpoint has been confirmed as private.
    ///
    /// # Errors
    /// [`EndpointError::AlreadyExists`], [`EndpointError::PathTooLong`],
    /// [`EndpointError::NotPrivate`], [`EndpointError::Failed`].
    pub fn bind(run: &RunDirectory, instance_id: &InstanceId) -> Result<Self, EndpointError> {
        sys::Listener::bind(&run.0, instance_id).map(Self)
    }

    /// Waits for the next client. Nothing about it has been checked yet, and it may never send
    /// anything: verify it elsewhere, so that it does not keep others waiting.
    ///
    /// # Errors
    /// [`EndpointError::TimedOut`] when nobody came, after which the listener goes on;
    /// [`EndpointError::Failed`].
    pub fn accept(&mut self, timeout: Duration) -> Result<Incoming, EndpointError> {
        self.0.accept(timeout).map(Incoming)
    }
}

/// A connected client nothing is known about. Pass it to [`TlsAcceptor::accept`]; dropping it
/// closes the connection.
///
/// [`TlsAcceptor::accept`]: crate::TlsAcceptor::accept
pub struct Incoming(sys::Incoming);

impl Incoming {
    /// On Windows this takes the client's first byte, because only then does the system tell
    /// who it is.
    pub(crate) fn verify(self, deadline: &Deadline) -> Result<Stream, EndpointError> {
        self.0.verify(deadline)
    }
}

macro_rules! opaque_debug {
    ($($name:ident),*) => {$(
        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    )*};
}
opaque_debug!(RunDirectory, Publication, Listener, Incoming);
