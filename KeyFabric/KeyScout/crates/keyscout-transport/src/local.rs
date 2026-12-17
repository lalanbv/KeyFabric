//! Discovery and endpoint opening for the current OS user (`04-protocol.md` §1,
//! `05-security.md` "配对与平台约束").
//!
//! Passing these checks only shows that the peer runs as the same user, and on Windows in the
//! same logon session. Any program of that user passes them too, so nothing may be sent before
//! the TLS handshake has matched the paired certificates.

use std::fs::File;
use std::io::Read;
use std::time::Duration;

use keyscout_core::{MAX_REGISTRY_BYTES, RegistryCandidate, decode_registry};
use keyscout_types::Id16;

#[cfg(target_os = "linux")]
#[path = "local/linux.rs"]
mod sys;
#[cfg(windows)]
#[path = "local/windows.rs"]
mod sys;

#[cfg(test)]
mod tests;

/// Directory entries looked at in one scan (`runtime-budgets.md`).
pub const MAX_SCANNED_ENTRIES: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalError {
    /// This process has no per-user run directory or logon session to rely on.
    Unsupported,
    /// Nothing is listening at the endpoint.
    NotFound,
    /// A directory or endpoint is not the expected kind of object, has another owner, or is
    /// open to other users.
    NotPrivate,
    /// The listening process is not known to be the same user and logon session.
    WrongPeer,
    /// The socket path does not fit `sun_path`.
    PathTooLong,
    TimedOut,
    /// The system refused for another reason.
    Failed,
}

impl core::fmt::Display for LocalError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Unsupported => "no usable per-user run directory or logon session",
            Self::NotFound => "no instance is listening",
            Self::NotPrivate => "directory or endpoint is not private to this user",
            Self::WrongPeer => "peer is not confirmed as the same user and logon session",
            Self::PathTooLong => "socket path does not fit sun_path",
            Self::TimedOut => "endpoint did not become available in time",
            Self::Failed => "system call failed",
        })
    }
}

impl std::error::Error for LocalError {}

/// What one registry scan found.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Discovery {
    /// Ordered by instance. Files that fail a check are left alone and not listed.
    pub candidates: Vec<RegistryCandidate>,
    /// The scan stopped at [`MAX_SCANNED_ENTRIES`]; there may be more candidates.
    pub partial: bool,
}

/// An open endpoint whose peer runs as the same OS user.
///
/// It deliberately offers no I/O: the TLS layer, which comes next in this crate, is its only
/// intended reader and writer.
pub struct LocalStream(
    #[expect(dead_code, reason = "read and written by the TLS layer only")] sys::Stream,
);

impl core::fmt::Debug for LocalStream {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("LocalStream(..)")
    }
}

/// Lists the instances that registered themselves for discovery.
///
/// Candidates may be stale or forged by another program of this user. They neither list slots
/// nor grant anything.
///
/// # Errors
/// [`LocalError::NotPrivate`] when the run directory fails its checks. A run directory or
/// registry that does not exist is an empty result.
pub fn discover() -> Result<Discovery, LocalError> {
    sys::discover_in(&sys::base_dir()?)
}

/// Opens the endpoint of `instance_id` and checks who is listening. `timeout` bounds the wait
/// for a free connection.
///
/// `instance_id` must come from trusted pairing material, not from [`discover`] alone.
///
/// # Errors
/// See [`LocalError`]. Nothing has been sent in any of these cases.
pub fn connect(instance_id: &Id16, timeout: Duration) -> Result<LocalStream, LocalError> {
    sys::connect(instance_id, timeout).map(LocalStream)
}

/// Collects candidates from the directory entry names `names`. `open` opens an entry without
/// following links and returns `None` unless it is a private regular file.
fn scan(
    names: impl Iterator<Item = Result<Option<String>, LocalError>>,
    open: impl Fn(&str) -> Option<File>,
) -> Result<Discovery, LocalError> {
    let mut found = Discovery::default();
    for (seen, name) in names.enumerate() {
        if seen == MAX_SCANNED_ENTRIES {
            found.partial = true;
            break;
        }
        // Not UTF-8, so not a registry name.
        let Some(name) = name? else { continue };
        if is_registry_name(&name) {
            let candidate = open(&name).and_then(|file| read_candidate(&name, file));
            found.candidates.extend(candidate);
        }
    }
    found
        .candidates
        .sort_unstable_by_key(|candidate| candidate.runtime.instance_id);
    Ok(found)
}

/// Only names that could be valid are opened; `decode_registry` compares them in full.
fn is_registry_name(name: &str) -> bool {
    name.strip_suffix(".json").is_some_and(|stem| {
        stem.len() == 32 && stem.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

fn read_candidate(name: &str, file: File) -> Option<RegistryCandidate> {
    let mut bytes = Vec::new();
    // One byte over the limit is enough for the decoder to refuse it.
    file.take(MAX_REGISTRY_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    decode_registry(name, &bytes).ok()
}
