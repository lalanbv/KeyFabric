use core::fmt;

use crate::{BindingId, EndpointId, NexusError, ProviderId};

/// Authentication mode fixed at slot registration (`04-protocol.md` §3).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum AuthMode {
    ApiKey,
}

impl AuthMode {
    /// Returns the wire representation (`"api-key"`).
    #[must_use]
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::ApiKey => "api-key",
        }
    }
}

/// Typed provider operations matching `Contracts/0/settings.md`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(u8)]
pub enum OperationKind {
    OpenAiResponses = 1,
    OpenAiChatCompletions = 2,
    AnthropicMessages = 3,
    GeminiGenerateContent = 4,
    GeminiEmbedContent = 5,
}

impl OperationKind {
    /// Returns the canonical wire tag (`1..=5`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        self as u8
    }

    /// Returns the canonical wire operation identifier.
    #[must_use]
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::OpenAiResponses => "openai.responses",
            Self::OpenAiChatCompletions => "openai.chat_completions",
            Self::AnthropicMessages => "anthropic.messages",
            Self::GeminiGenerateContent => "gemini.generate_content",
            Self::GeminiEmbedContent => "gemini.embed_content",
        }
    }

    const fn bit(self) -> u8 {
        1u8 << (self as u8 - 1)
    }
}

/// Compact non-allocating bitset of [`OperationKind`] values.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub struct AllowedOperations(u8);

impl AllowedOperations {
    /// Empty operation set.
    #[must_use]
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Single-operation set.
    #[must_use]
    pub const fn single(op: OperationKind) -> Self {
        Self(op.bit())
    }

    /// Builds a set from a slice of operations.
    #[must_use]
    pub fn from_slice(ops: &[OperationKind]) -> Self {
        let mut bits = 0u8;
        for &op in ops {
            bits |= op.bit();
        }
        Self(bits)
    }

    /// Adds an operation to the set.
    #[must_use]
    pub const fn with(self, op: OperationKind) -> Self {
        Self(self.0 | op.bit())
    }

    /// Returns true if the set contains no operations.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns true if `op` is in this set.
    #[must_use]
    pub const fn contains(self, op: OperationKind) -> bool {
        self.0 & op.bit() != 0
    }

    /// Returns true if every operation in `other` is allowed by `self`.
    #[must_use]
    pub const fn contains_all(self, other: Self) -> bool {
        (other.0 & !self.0) == 0
    }

    /// Returns the number of operations present in this set (`0..=5`).
    #[must_use]
    pub const fn len(self) -> usize {
        self.0.count_ones() as usize
    }

    /// Returns the operations in canonical ascending tag order (`1..=5`).
    #[must_use]
    pub fn canonical_operations(self) -> Vec<OperationKind> {
        const ALL: [OperationKind; 5] = [
            OperationKind::OpenAiResponses,
            OperationKind::OpenAiChatCompletions,
            OperationKind::AnthropicMessages,
            OperationKind::GeminiGenerateContent,
            OperationKind::GeminiEmbedContent,
        ];
        let mut out = Vec::with_capacity(self.len());
        for op in ALL {
            if self.contains(op) {
                out.push(op);
            }
        }
        out
    }
}

/// Immutable canonical HTTPS destination approved by the host (`16-provider-catalog.md`).
///
/// Rejects non-HTTPS schemes, userinfo, queries, fragments, backslashes,
/// path traversal segments, and secondary percent-decoding ambiguities.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct CanonicalDestination {
    host: String,
    port: u16,
    path_prefix: String,
}

impl CanonicalDestination {
    /// Parses and canonicalizes an HTTPS base URL.
    pub fn parse_https(raw: &str) -> Result<Self, NexusError> {
        if raw.is_empty() || raw.len() > 2048 {
            return Err(NexusError::InvalidDestination);
        }
        if raw
            .bytes()
            .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'\\' | b'?' | b'#' | b'@'))
        {
            return Err(NexusError::InvalidDestination);
        }
        let Some(rest) = raw.strip_prefix("https://") else {
            return Err(NexusError::InvalidDestination);
        };
        if rest.is_empty() {
            return Err(NexusError::InvalidDestination);
        }

        let (authority, raw_path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        if authority.is_empty() {
            return Err(NexusError::InvalidDestination);
        }

        let (host, port) = parse_authority(authority)?;
        let path_prefix = canonicalize_path_prefix(raw_path)?;
        Ok(Self {
            host,
            port,
            path_prefix,
        })
    }

    /// Lowercased ASCII host (or bracketed IPv6 literal without brackets stripped? Brackets are preserved for IPv6).
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Hostname suitable for TLS SNI / certificate DNS or IP matching (IPv6 without brackets).
    #[must_use]
    pub fn tls_server_name(&self) -> &str {
        self.host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(&self.host)
    }

    /// Destination TCP port (defaults to 443).
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Canonical path prefix starting with `'/'` and without trailing `'/'` (except `"/"`).
    #[must_use]
    pub fn path_prefix(&self) -> &str {
        &self.path_prefix
    }

    /// Joins a fixed relative operation path (without leading slash, query, or traversal)
    /// onto this approved destination prefix.
    pub fn join_operation_path(&self, relative_path: &str) -> Result<String, NexusError> {
        if relative_path.is_empty()
            || relative_path.starts_with('/')
            || relative_path
                .bytes()
                .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'\\' | b'?' | b'#' | b'@'))
        {
            return Err(NexusError::InvalidDestination);
        }
        if has_forbidden_percent_encoding(relative_path) {
            return Err(NexusError::InvalidDestination);
        }
        for segment in relative_path.split('/') {
            if segment.is_empty() || is_dot_segment(segment.as_bytes()) {
                return Err(NexusError::InvalidDestination);
            }
        }
        if self.path_prefix == "/" {
            Ok(format!("/{relative_path}"))
        } else {
            Ok(format!("{}/{relative_path}", self.path_prefix))
        }
    }

    /// Formats the canonical HTTPS base URL.
    #[must_use]
    pub fn canonical_url(&self) -> String {
        if self.port == 443 {
            format!("https://{}{}", self.host, self.path_prefix)
        } else {
            format!("https://{}:{}{}", self.host, self.port, self.path_prefix)
        }
    }
}

impl fmt::Display for CanonicalDestination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical_url())
    }
}

impl fmt::Debug for CanonicalDestination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CanonicalDestination({:?})", self.canonical_url())
    }
}

fn parse_authority(authority: &str) -> Result<(String, u16), NexusError> {
    if authority.starts_with('[') {
        let Some(end) = authority.find(']') else {
            return Err(NexusError::InvalidDestination);
        };
        let ip_inner = &authority[1..end];
        if ip_inner.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(NexusError::InvalidDestination);
        }
        let host = format!("[{}]", ip_inner.to_ascii_lowercase());
        let tail = &authority[end + 1..];
        let port = parse_optional_port(tail)?;
        return Ok((host, port));
    }

    let (raw_host, port) = match authority.rfind(':') {
        Some(idx) => (&authority[..idx], parse_optional_port(&authority[idx..])?),
        None => (authority, 443),
    };
    if raw_host.is_empty()
        || raw_host.contains(':')
        || raw_host.starts_with('.')
        || raw_host.ends_with('.')
        || raw_host.contains("..")
    {
        return Err(NexusError::InvalidDestination);
    }
    if !raw_host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Err(NexusError::InvalidDestination);
    }
    for label in raw_host.split('.') {
        if label.is_empty() || label.starts_with('-') || label.ends_with('-') {
            return Err(NexusError::InvalidDestination);
        }
    }
    Ok((raw_host.to_ascii_lowercase(), port))
}

fn parse_optional_port(tail: &str) -> Result<u16, NexusError> {
    if tail.is_empty() {
        return Ok(443);
    }
    let Some(digits) = tail.strip_prefix(':') else {
        return Err(NexusError::InvalidDestination);
    };
    if digits.is_empty() || digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(NexusError::InvalidDestination);
    }
    let port = digits
        .parse::<u16>()
        .map_err(|_| NexusError::InvalidDestination)?;
    if port == 0 {
        return Err(NexusError::InvalidDestination);
    }
    Ok(port)
}

fn has_forbidden_percent_encoding(path: &str) -> bool {
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return true;
            }
            let h1 = bytes[i + 1].to_ascii_lowercase();
            let h2 = bytes[i + 2].to_ascii_lowercase();
            // Reject encoded slash, backslash, NUL, or percent (double-encoding ambiguity).
            if matches!(
                (h1, h2),
                (b'2', b'f') | (b'5', b'c') | (b'0', b'0') | (b'2', b'5')
            ) {
                return true;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    false
}

fn canonicalize_path_prefix(raw_path: &str) -> Result<String, NexusError> {
    if !raw_path.starts_with('/') || has_forbidden_percent_encoding(raw_path) {
        return Err(NexusError::InvalidDestination);
    }
    let trimmed = if raw_path.len() > 1 {
        raw_path.trim_end_matches('/')
    } else {
        raw_path
    };
    if trimmed.is_empty() || trimmed == "/" {
        return Ok("/".to_string());
    }
    for segment in trimmed[1..].split('/') {
        if segment.is_empty() || is_dot_segment(segment.as_bytes()) {
            return Err(NexusError::InvalidDestination);
        }
    }
    Ok(trimmed.to_string())
}

fn is_dot_segment(mut segment: &[u8]) -> bool {
    for _ in 0..2 {
        segment = match segment {
            [b'.', rest @ ..] | [b'%', b'2', b'e' | b'E', rest @ ..] => rest,
            _ => return false,
        };
        if segment.is_empty() {
            return true;
        }
    }
    false
}

/// Host-approved immutable provider binding (`16-provider-catalog.md`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProviderBinding {
    pub binding_id: BindingId,
    pub provider_id: ProviderId,
    pub endpoint_id: EndpointId,
    pub destination: CanonicalDestination,
    pub auth_mode: AuthMode,
    pub allowed_operations: AllowedOperations,
}

impl ProviderBinding {
    /// Validates that the binding declares at least one allowed operation.
    pub fn validate(&self) -> Result<(), NexusError> {
        if self.allowed_operations.is_empty() {
            return Err(NexusError::InvalidArgument);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_destination_normalizes_valid_urls_and_rejects_ambiguous_ones() {
        let dest = CanonicalDestination::parse_https("https://API.Example.COM/v1/").unwrap();
        assert_eq!(dest.host(), "api.example.com");
        assert_eq!(dest.port(), 443);
        assert_eq!(dest.path_prefix(), "/v1");
        assert_eq!(dest.canonical_url(), "https://api.example.com/v1");
        assert_eq!(
            dest.join_operation_path("responses").unwrap(),
            "/v1/responses"
        );

        let local =
            CanonicalDestination::parse_https("https://127.0.0.1:8443/v1beta/openai/").unwrap();
        assert_eq!(local.port(), 8443);
        assert_eq!(local.path_prefix(), "/v1beta/openai");
        assert_eq!(
            local.join_operation_path("chat/completions").unwrap(),
            "/v1beta/openai/chat/completions"
        );

        let v6 = CanonicalDestination::parse_https("https://[::1]:9443").unwrap();
        assert_eq!(v6.tls_server_name(), "::1");
        assert_eq!(v6.path_prefix(), "/");

        for bad in [
            "http://example.com/v1",
            "https://user@example.com/v1",
            "https://example.com/v1?key=1",
            "https://example.com/v1#frag",
            "https://example.com/v1/../v2",
            "https://example.com/v1/%2fadmin",
            "https://example.com/v1\\evil",
            "https://example.com:0/v1",
            "https://example.com:0443/v1",
        ] {
            assert_eq!(
                CanonicalDestination::parse_https(bad),
                Err(NexusError::InvalidDestination),
                "expected rejection for {bad}"
            );
        }
    }

    #[test]
    fn encoded_dot_segments_are_rejected_without_rejecting_dotted_names() {
        let dest = CanonicalDestination::parse_https("https://api.example.test/v1").unwrap();
        for dot_segment in [".", "..", "%2E", ".%2e", "%2E.", "%2e%2E"] {
            assert!(matches!(
                CanonicalDestination::parse_https(&format!(
                    "https://api.example.test/v1/{dot_segment}/models"
                )),
                Err(NexusError::InvalidDestination)
            ));
            assert_eq!(
                dest.join_operation_path(&format!("{dot_segment}/models")),
                Err(NexusError::InvalidDestination)
            );
        }
        assert_eq!(
            dest.join_operation_path("models/model%2Ev2").unwrap(),
            "/v1/models/model%2Ev2"
        );
    }
}
