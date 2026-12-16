//! Endpoint names derived from a trusted `instanceId` (`04-protocol.md` §1).
//!
//! The name never comes from a registry file or any other unverified text. Reaching the
//! endpoint proves nothing either: the peer's identity and certificate are checked later.

use keyscout_types::Id16;

/// `sizeof(sun_path)` on Linux, including the trailing NUL.
pub const SUN_PATH_CAPACITY_LINUX: usize = 108;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndpointError {
    /// The run directory is not an absolute path free of NUL bytes.
    BadRunDirectory,
    /// The final path and its NUL do not fit `sun_path`. It is never shortened or moved.
    PathTooLong,
}

impl core::fmt::Display for EndpointError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::BadRunDirectory => "run directory is not a usable absolute path",
            Self::PathTooLong => "socket path does not fit sun_path",
        })
    }
}

impl std::error::Error for EndpointError {}

fn instance_hex(instance_id: &Id16) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for byte in instance_id.as_bytes() {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 15)]));
    }
    out
}

/// The Windows named pipe, `\\.\pipe\keyfabric-<instance-hex>`.
#[must_use]
pub fn pipe_name(instance_id: &Id16) -> String {
    format!(r"\\.\pipe\keyfabric-{}", instance_hex(instance_id))
}

/// The Unix socket `<run_dir>/sock/<instance-hex>.sock`, as raw path bytes.
///
/// `run_dir` is the already verified `keyfabric` run directory. `capacity` is the target's
/// `sizeof(sun_path)`; the check counts raw bytes plus the trailing NUL.
pub fn socket_path(
    run_dir: &[u8],
    instance_id: &Id16,
    capacity: usize,
) -> Result<Vec<u8>, EndpointError> {
    if run_dir.first() != Some(&b'/') || run_dir.contains(&0) {
        return Err(EndpointError::BadRunDirectory);
    }
    let separator: &[u8] = if run_dir.ends_with(b"/") { b"" } else { b"/" };
    let hex = instance_hex(instance_id);
    let path = [run_dir, separator, b"sock/", hex.as_bytes(), b".sock"].concat();
    if path.len() >= capacity {
        return Err(EndpointError::PathTooLong);
    }
    Ok(path)
}
