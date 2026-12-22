use core::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::{BindingId, EndpointId, NexusError, ProviderId, TlsBoundary};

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
    parse_authority_with_default_port(authority, 443)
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
            // Reject encoded slash, backslash, NUL, percent (double-encoding ambiguity),
            // query/fragment/authority delimiters (`?`, `#`, `@`), and CR/LF (`16-provider-catalog.md`).
            if matches!(
                (h1, h2),
                (b'2', b'f')
                    | (b'5', b'c')
                    | (b'0', b'0')
                    | (b'2', b'5')
                    | (b'3', b'f')
                    | (b'2', b'3')
                    | (b'4', b'0')
                    | (b'0', b'd')
                    | (b'0', b'a')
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

/// Network classification of a resolved IP address, including IPv4-mapped IPv6 unwrapping
/// (`16-provider-catalog.md` §认证绑定, `07-validation.md` §实际连接不变性).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum IpAddressClass {
    GlobalPublic,
    Loopback,
    PrivateRfc1918,
    LinkLocal,
    Cgnat,
    UniqueLocalIpv6,
    Multicast,
    Unspecified,
    ReservedOrDocumentation,
}

/// Classifies an [`IpAddr`], unwrapping IPv4-mapped IPv6 (`::ffff:a.b.c.d`) so mapped
/// private/loopback/link-local addresses cannot bypass egress IP policies.
/// Classification uses address prefixes, not live allocation or routing information.
#[must_use]
pub fn classify_ip_addr(ip: IpAddr) -> IpAddressClass {
    match ip {
        IpAddr::V4(v4) => classify_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return classify_ipv4(mapped);
            }
            classify_ipv6(v6)
        }
    }
}

fn classify_ipv4(v4: Ipv4Addr) -> IpAddressClass {
    let o = v4.octets();
    if v4.is_unspecified() || o[0] == 0 {
        return IpAddressClass::Unspecified;
    }
    if v4.is_loopback() {
        return IpAddressClass::Loopback;
    }
    if v4.is_private() {
        return IpAddressClass::PrivateRfc1918;
    }
    if v4.is_link_local() {
        return IpAddressClass::LinkLocal;
    }
    // RFC 6598 CGNAT 100.64.0.0/10
    if o[0] == 100 && (64..=127).contains(&o[1]) {
        return IpAddressClass::Cgnat;
    }
    if v4.is_multicast() {
        return IpAddressClass::Multicast;
    }
    // Broadcast, documentation (TEST-NET-1/2/3), IETF protocol assignments (192.0.0.0/24),
    // benchmarking (198.18.0.0/15), deprecated 6to4 relay anycast (RFC 7526),
    // and reserved (240.0.0.0/4).
    if v4.is_broadcast()
        || v4.is_documentation()
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || (o[0] == 192 && o[1] == 88 && o[2] == 99)
        || o[0] >= 240
    {
        return IpAddressClass::ReservedOrDocumentation;
    }
    IpAddressClass::GlobalPublic
}

fn embedded_ipv4_tail(s: [u16; 8]) -> Ipv4Addr {
    Ipv4Addr::new(
        (s[6] >> 8) as u8,
        (s[6] & 0xff) as u8,
        (s[7] >> 8) as u8,
        (s[7] & 0xff) as u8,
    )
}

fn classify_ipv6(v6: Ipv6Addr) -> IpAddressClass {
    let s = v6.segments();
    if v6.is_unspecified() {
        return IpAddressClass::Unspecified;
    }
    if v6.is_loopback() {
        return IpAddressClass::Loopback;
    }
    if v6.is_multicast() {
        return IpAddressClass::Multicast;
    }
    // NAT64 well-known prefix 64:ff9b::/96 (RFC 6052) and IPv4-translated ::ffff:0:0/96 (RFC 2765):
    // unwrap embedded IPv4 so mapped loopback/private/link-local/CGNAT cannot bypass egress policy.
    if (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0)
        || (s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0xffff && s[5] == 0)
    {
        return classify_ipv4(embedded_ipv4_tail(s));
    }
    // Deprecated IPv4-compatible IPv6 ::/96 (excluding :: and ::1 already handled above):
    // unwrap non-global IPv4 classes and otherwise treat as reserved.
    if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
        let inner = classify_ipv4(embedded_ipv4_tail(s));
        return if inner == IpAddressClass::GlobalPublic {
            IpAddressClass::ReservedOrDocumentation
        } else {
            inner
        };
    }
    // Deprecated 6to4 2002::/16 embeds an IPv4 address in segments[1..=2].
    if s[0] == 0x2002 {
        let embedded = Ipv4Addr::new(
            (s[1] >> 8) as u8,
            (s[1] & 0xff) as u8,
            (s[2] >> 8) as u8,
            (s[2] & 0xff) as u8,
        );
        let inner = classify_ipv4(embedded);
        return if inner == IpAddressClass::GlobalPublic {
            IpAddressClass::ReservedOrDocumentation
        } else {
            inner
        };
    }
    // Link-local fe80::/10
    if (s[0] & 0xffc0) == 0xfe80 {
        return IpAddressClass::LinkLocal;
    }
    // Unique local fc00::/7
    if (s[0] & 0xfe00) == 0xfc00 {
        return IpAddressClass::UniqueLocalIpv6;
    }
    // NAT64 local-use 64:ff9b:1::/48 (RFC 8215), Teredo 2001::/32, benchmarking 2001:2::/48,
    // IETF Protocol Assignments 2001::/23 (RFC 2928), ORCHID/ORCHIDv2
    // 2001:10::/28 & 2001:20::/28, documentation 2001:db8::/32,
    // RFC 9637 documentation 3fff::/20, RFC 9602 segment-routing SIDs 5f00::/16,
    // deprecated site-local fec0::/10, discard 100::/64, and RFC 9780 dummy prefix 100:0:0:1::/64.
    if (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001)
        || (s[0] == 0x2001 && (s[1] & 0xfe00) == 0)
        || (s[0] == 0x2001 && s[1] == 0)
        || (s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0)
        || (s[0] == 0x2001 && (s[1] & 0xfff0) == 0x0010)
        || (s[0] == 0x2001 && (s[1] & 0xfff0) == 0x0020)
        || (s[0] == 0x2001 && s[1] == 0x0db8)
        || (s[0] == 0x3fff && (s[1] & 0xf000) == 0)
        || s[0] == 0x5f00
        || (s[0] & 0xffc0) == 0xfec0
        || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0)
        || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 1)
    {
        return IpAddressClass::ReservedOrDocumentation;
    }
    // IANA's current global-unicast allocation is the /3 block in its IPv6 Address Space registry.
    // Reject unallocated space while keeping explicit translation and local-scope classes above.
    if (s[0] & 0xe000) == 0x2000 {
        IpAddressClass::GlobalPublic
    } else {
        IpAddressClass::ReservedOrDocumentation
    }
}

/// Host-approved outbound network & TLS termination policy (`16-provider-catalog.md` §认证绑定).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EgressNetworkPolicy {
    pub allow_loopback: bool,
    pub allow_private_network: bool,
    pub allow_link_local: bool,
    pub allow_cgnat: bool,
    pub tls_boundary: TlsBoundary,
    pub approved_proxy_authority: Option<String>,
}

impl EgressNetworkPolicy {
    /// Strict default policy: global public IPs only, direct TLS, no proxy termination.
    #[must_use]
    pub const fn public_direct() -> Self {
        Self {
            allow_loopback: false,
            allow_private_network: false,
            allow_link_local: false,
            allow_cgnat: false,
            tls_boundary: TlsBoundary::Direct,
            approved_proxy_authority: None,
        }
    }

    /// Explicit loopback-enabled direct TLS policy (e.g. local loopback HTTPS test upstreams).
    #[must_use]
    pub const fn loopback_direct() -> Self {
        Self {
            allow_loopback: true,
            allow_private_network: false,
            allow_link_local: false,
            allow_cgnat: false,
            tls_boundary: TlsBoundary::Direct,
            approved_proxy_authority: None,
        }
    }

    /// Validates that this policy is internally consistent (proxies require an explicit
    /// approved authority; direct TLS forbids a proxy authority).
    pub fn validate(&self) -> Result<(), NexusError> {
        match self.tls_boundary {
            TlsBoundary::Direct => {
                if self.approved_proxy_authority.is_some() {
                    return Err(NexusError::InvalidPolicy);
                }
            }
            TlsBoundary::ProxyTunnel | TlsBoundary::ApprovedTermination => {
                let Some(auth) = self.approved_proxy_authority.as_deref() else {
                    return Err(NexusError::InvalidPolicy);
                };
                if auth.is_empty()
                    || auth.len() > 256
                    || auth.bytes().any(|b| b <= 0x20 || b >= 0x7f)
                {
                    return Err(NexusError::InvalidPolicy);
                }
            }
        }
        Ok(())
    }

    /// Validates a resolved remote IP against this egress policy.
    pub fn validate_resolved_ip(&self, ip: IpAddr) -> Result<(), NexusError> {
        match classify_ip_addr(ip) {
            IpAddressClass::GlobalPublic => Ok(()),
            IpAddressClass::Loopback if self.allow_loopback => Ok(()),
            IpAddressClass::PrivateRfc1918 | IpAddressClass::UniqueLocalIpv6
                if self.allow_private_network =>
            {
                Ok(())
            }
            IpAddressClass::LinkLocal if self.allow_link_local => Ok(()),
            IpAddressClass::Cgnat if self.allow_cgnat => Ok(()),
            _ => Err(NexusError::DestinationMismatch),
        }
    }
}

/// Destination type exclusively for explicit `NoAuth` local sources (`16-provider-catalog.md` §认证绑定).
///
/// Permits either loopback HTTP (`http://127.0.0.1`, `http://[::1]`, `http://localhost`) or a
/// validated HTTPS [`CanonicalDestination`]. Intentionally distinct from [`CanonicalDestination`]
/// so a loopback HTTP endpoint can never be accepted by a managed API-key [`ProviderBinding`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum NoAuthDestination {
    Https(CanonicalDestination),
    LoopbackHttp {
        host: String,
        port: u16,
        path_prefix: String,
    },
}

impl NoAuthDestination {
    /// Parses a loopback-only HTTP destination (`http://127.0.0.1`, `http://[::1]`, or `http://localhost`).
    pub fn parse_loopback_http(raw: &str) -> Result<Self, NexusError> {
        if raw.is_empty() || raw.len() > 2048 {
            return Err(NexusError::InvalidDestination);
        }
        if raw
            .bytes()
            .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'\\' | b'?' | b'#' | b'@'))
        {
            return Err(NexusError::InvalidDestination);
        }
        let Some(rest) = raw.strip_prefix("http://") else {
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
        let (host, port) = parse_authority_with_default_port(authority, 80)?;
        let is_loopback_host = host == "localhost"
            || host == "[::1]"
            || host.parse::<Ipv4Addr>().is_ok_and(|ip| ip.is_loopback());
        if !is_loopback_host {
            return Err(NexusError::InvalidDestination);
        }
        let path_prefix = canonicalize_path_prefix(raw_path)?;
        Ok(Self::LoopbackHttp {
            host,
            port,
            path_prefix,
        })
    }

    /// Formats the canonical URL string.
    #[must_use]
    pub fn canonical_url(&self) -> String {
        match self {
            Self::Https(d) => d.canonical_url(),
            Self::LoopbackHttp {
                host,
                port,
                path_prefix,
            } => {
                if *port == 80 {
                    format!("http://{host}{path_prefix}")
                } else {
                    format!("http://{host}:{port}{path_prefix}")
                }
            }
        }
    }
}

impl From<CanonicalDestination> for NoAuthDestination {
    fn from(dest: CanonicalDestination) -> Self {
        Self::Https(dest)
    }
}

fn parse_authority_with_default_port(
    authority: &str,
    default_port: u16,
) -> Result<(String, u16), NexusError> {
    if authority.starts_with('[') {
        let Some(end) = authority.find(']') else {
            return Err(NexusError::InvalidDestination);
        };
        let ip_inner = &authority[1..end];
        let ipv6 = ip_inner
            .parse::<Ipv6Addr>()
            .map_err(|_| NexusError::InvalidDestination)?;
        let host = format!("[{ipv6}]");
        let tail = &authority[end + 1..];
        let port = if tail.is_empty() {
            default_port
        } else {
            parse_optional_port(tail)?
        };
        return Ok((host, port));
    }
    let (raw_host, port) = match authority.rfind(':') {
        Some(idx) => (&authority[..idx], parse_optional_port(&authority[idx..])?),
        None => (authority, default_port),
    };
    if raw_host.is_empty()
        || raw_host.contains(':')
        || raw_host.starts_with('.')
        || raw_host.ends_with('.')
        || raw_host.contains("..")
        || !raw_host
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

    #[test]
    fn classify_ip_addr_unwraps_ipv4_mapped_ipv6_and_enforces_egress_policy() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        assert_eq!(
            classify_ip_addr(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
            IpAddressClass::GlobalPublic
        );
        assert_eq!(
            classify_ip_addr(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
            IpAddressClass::Loopback
        );
        assert_eq!(
            classify_ip_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            IpAddressClass::PrivateRfc1918
        );
        assert_eq!(
            classify_ip_addr(IpAddr::V4(Ipv4Addr::new(172, 16, 5, 1))),
            IpAddressClass::PrivateRfc1918
        );
        assert_eq!(
            classify_ip_addr(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))),
            IpAddressClass::PrivateRfc1918
        );
        assert_eq!(
            classify_ip_addr(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))),
            IpAddressClass::LinkLocal
        );
        assert_eq!(
            classify_ip_addr(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))),
            IpAddressClass::Cgnat
        );
        assert_eq!(
            classify_ip_addr(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1))),
            IpAddressClass::Multicast
        );
        assert_eq!(
            classify_ip_addr(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            IpAddressClass::Unspecified
        );

        // IPv4-mapped IPv6, NAT64, 6to4, Teredo, and reserved transition prefixes MUST NOT bypass policy!
        for (mapped, expected) in [
            ("::ffff:127.0.0.1", IpAddressClass::Loopback),
            ("::ffff:10.0.0.1", IpAddressClass::PrivateRfc1918),
            ("::ffff:169.254.169.254", IpAddressClass::LinkLocal),
            ("::ffff:100.64.0.1", IpAddressClass::Cgnat),
            ("::ffff:93.184.216.34", IpAddressClass::GlobalPublic),
            ("64:ff9b::127.0.0.1", IpAddressClass::Loopback),
            ("64:ff9b::169.254.169.254", IpAddressClass::LinkLocal),
            ("64:ff9b::10.0.0.1", IpAddressClass::PrivateRfc1918),
            ("64:ff9b:1::1", IpAddressClass::ReservedOrDocumentation),
            ("::ffff:0:127.0.0.1", IpAddressClass::Loopback),
            ("2002:7f00:0001::1", IpAddressClass::Loopback),
            ("2002:a9fe:a9fe::1", IpAddressClass::LinkLocal),
            ("2001:0::1", IpAddressClass::ReservedOrDocumentation),
            ("2001:2::1", IpAddressClass::ReservedOrDocumentation),
            ("2001:20::1", IpAddressClass::ReservedOrDocumentation),
            ("::1", IpAddressClass::Loopback),
            ("fc00::1", IpAddressClass::UniqueLocalIpv6),
            ("fe80::1", IpAddressClass::LinkLocal),
            ("2001:db8::1", IpAddressClass::ReservedOrDocumentation),
            (
                "2606:2800:220:1:248:1893:25c8:1946",
                IpAddressClass::GlobalPublic,
            ),
        ] {
            let ip: Ipv6Addr = mapped.parse().unwrap();
            assert_eq!(
                classify_ip_addr(IpAddr::V6(ip)),
                expected,
                "unexpected class for {mapped}"
            );
        }

        let strict = EgressNetworkPolicy::public_direct();
        assert_eq!(strict.validate(), Ok(()));
        assert_eq!(
            strict.validate_resolved_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
            Ok(())
        );
        for blocked in [
            "127.0.0.1",
            "10.0.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "fc00::1",
            "fe80::1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert_eq!(
                strict.validate_resolved_ip(ip),
                Err(NexusError::DestinationMismatch),
                "strict policy should reject {blocked}"
            );
        }

        // IANA special-purpose ranges that are not globally reachable must not be
        // classified as global public destinations.
        for blocked in [
            IpAddr::V4(Ipv4Addr::new(192, 88, 99, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 88, 99, 254)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0001, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(
                0x2001, 0x01ff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
            )),
            IpAddr::V6(Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(
                0x3fff, 0x0fff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
            )),
            IpAddr::V6(Ipv6Addr::new(0x5f00, 0, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0x5f00, 0xffff, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0x0100, 0, 0, 1, 0, 0, 0, 0)),
            IpAddr::V6(Ipv6Addr::new(
                0x0100, 0, 0, 1, 0xffff, 0xffff, 0xffff, 0xffff,
            )),
        ] {
            assert_eq!(
                classify_ip_addr(blocked),
                IpAddressClass::ReservedOrDocumentation,
                "special-purpose range should not be global"
            );
            assert_eq!(
                strict.validate_resolved_ip(blocked),
                Err(NexusError::DestinationMismatch)
            );
        }
        let just_outside_ietf_assignments =
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0200, 0, 0, 0, 0, 0, 1));
        assert_eq!(
            classify_ip_addr(just_outside_ietf_assignments),
            IpAddressClass::GlobalPublic
        );
        assert_eq!(
            strict.validate_resolved_ip(just_outside_ietf_assignments),
            Ok(())
        );

        let bad_proxy = EgressNetworkPolicy {
            tls_boundary: TlsBoundary::ProxyTunnel,
            approved_proxy_authority: None,
            ..EgressNetworkPolicy::public_direct()
        };
        assert_eq!(bad_proxy.validate(), Err(NexusError::InvalidPolicy));

        let bad_direct = EgressNetworkPolicy {
            tls_boundary: TlsBoundary::Direct,
            approved_proxy_authority: Some("proxy.corp.test:8443".to_string()),
            ..EgressNetworkPolicy::public_direct()
        };
        assert_eq!(bad_direct.validate(), Err(NexusError::InvalidPolicy));
    }

    /// Reserved IPv6 space never qualifies through the ordinary public fallback.
    #[test]
    fn public_ipv6_egress_checks_unicast_space_after_explicit_address_classes() {
        let strict = EgressNetworkPolicy::public_direct();
        for address in [
            Ipv6Addr::from((1u128 << 125) - 1),
            Ipv6Addr::from(2u128 << 125),
            Ipv6Addr::new(0xfe7f, 0, 0, 0, 0, 0, 0, 1),
        ] {
            let ip = IpAddr::V6(address);
            assert_eq!(
                classify_ip_addr(ip),
                IpAddressClass::ReservedOrDocumentation
            );
            assert_eq!(
                strict.validate_resolved_ip(ip),
                Err(NexusError::DestinationMismatch)
            );
        }

        for address in [
            Ipv6Addr::new(0x2001, 0x0200, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0x2c00, 0, 0, 0, 0, 0, 0, 1),
            Ipv4Addr::new(93, 184, 216, 34).to_ipv6_mapped(),
            Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0x5db8, 0xd822),
        ] {
            let ip = IpAddr::V6(address);
            assert_eq!(classify_ip_addr(ip), IpAddressClass::GlobalPublic);
            assert_eq!(strict.validate_resolved_ip(ip), Ok(()));
        }
    }

    #[test]
    fn no_auth_loopback_http_accepts_only_loopback_and_rejects_remote_or_ambiguous() {
        let local_v4 =
            NoAuthDestination::parse_loopback_http("http://127.0.0.1:11434/v1/").unwrap();
        assert_eq!(local_v4.canonical_url(), "http://127.0.0.1:11434/v1");

        let local_v6 = NoAuthDestination::parse_loopback_http("http://[::1]:8080/api").unwrap();
        assert_eq!(local_v6.canonical_url(), "http://[::1]:8080/api");

        let expanded_v6 =
            NoAuthDestination::parse_loopback_http("http://[0:0:0:0:0:0:0:1]:8080/api").unwrap();
        assert_eq!(expanded_v6, local_v6);
        assert_eq!(
            CanonicalDestination::parse_https("https://[0:0:0:0:0:0:0:1]:8443/v1").unwrap(),
            CanonicalDestination::parse_https("https://[::1]:8443/v1").unwrap()
        );

        let localhost = NoAuthDestination::parse_loopback_http("http://LOCALHOST/v1").unwrap();
        assert_eq!(localhost.canonical_url(), "http://localhost/v1");

        for bad in [
            "https://127.0.0.1:11434/v1",
            "http://example.com/v1",
            "http://10.0.0.1:11434/v1",
            "http://0.0.0.0:11434/v1",
            "http://user@127.0.0.1:11434/v1",
            "http://127.0.0.1:11434/v1?q=1",
            "http://127.0.0.1:11434/v1/../admin",
            "http://[::ffff:127.0.0.1]:8080/v1",
        ] {
            assert_eq!(
                NoAuthDestination::parse_loopback_http(bad),
                Err(NexusError::InvalidDestination),
                "expected rejection for {bad}"
            );
        }
    }
}
