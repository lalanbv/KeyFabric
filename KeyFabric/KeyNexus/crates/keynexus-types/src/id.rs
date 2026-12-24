use core::fmt;

use crate::NexusError;

const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn encode_id16_base64url(bytes: &[u8; 16]) -> [u8; 22] {
    let mut out = [0u8; 22];
    let mut o = 0;
    let mut i = 0;
    while i < 15 {
        let b0 = bytes[i];
        let b1 = bytes[i + 1];
        let b2 = bytes[i + 2];
        out[o] = B64URL_ALPHABET[(b0 >> 2) as usize];
        out[o + 1] = B64URL_ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize];
        out[o + 2] = B64URL_ALPHABET[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize];
        out[o + 3] = B64URL_ALPHABET[(b2 & 0x3f) as usize];
        i += 3;
        o += 4;
    }
    let last = bytes[15];
    out[20] = B64URL_ALPHABET[(last >> 2) as usize];
    out[21] = B64URL_ALPHABET[((last & 0x03) << 4) as usize];
    out
}

fn decode_b64url_char(byte: u8) -> Result<u8, NexusError> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'-' => Ok(62),
        b'_' => Ok(63),
        _ => Err(NexusError::InvalidArgument),
    }
}

fn decode_id16_base64url(input: &str) -> Result<[u8; 16], NexusError> {
    let raw = input.as_bytes();
    if raw.len() != 22 {
        return Err(NexusError::InvalidArgument);
    }
    let mut out = [0u8; 16];
    let mut o = 0;
    let mut i = 0;
    while i < 20 {
        let v0 = decode_b64url_char(raw[i])?;
        let v1 = decode_b64url_char(raw[i + 1])?;
        let v2 = decode_b64url_char(raw[i + 2])?;
        let v3 = decode_b64url_char(raw[i + 3])?;
        out[o] = (v0 << 2) | (v1 >> 4);
        out[o + 1] = (v1 << 4) | (v2 >> 2);
        out[o + 2] = (v2 << 6) | v3;
        i += 4;
        o += 3;
    }
    let v0 = decode_b64url_char(raw[20])?;
    let v1 = decode_b64url_char(raw[21])?;
    // Enforce canonical unpadded base64url: low 4 bits of the 22nd character must be zero.
    if v1 & 0x0f != 0 {
        return Err(NexusError::InvalidArgument);
    }
    out[15] = (v0 << 2) | (v1 >> 4);
    Ok(out)
}

macro_rules! define_opaque_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash)]
        pub struct $name([u8; 16]);

        impl $name {
            /// Wraps 16 raw bytes as a typed opaque identifier.
            #[must_use]
            pub const fn from_bytes(bytes: [u8; 16]) -> Self {
                Self(bytes)
            }

            /// Returns the underlying 16-byte representation.
            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; 16] {
                &self.0
            }

            /// Decodes a canonical 22-character unpadded base64url identifier.
            pub fn from_base64url(encoded: &str) -> Result<Self, NexusError> {
                decode_id16_base64url(encoded).map(Self)
            }

            /// Formats this identifier as a canonical 22-character unpadded base64url string.
            #[must_use]
            pub fn to_base64url(&self) -> String {
                let encoded = encode_id16_base64url(&self.0);
                String::from_utf8(encoded.to_vec()).expect("base64url alphabet is ASCII")
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let encoded = encode_id16_base64url(&self.0);
                let text = core::str::from_utf8(&encoded).expect("base64url alphabet is ASCII");
                f.write_str(text)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self)
            }
        }
    };
}

define_opaque_id!(
    /// Unique identifier for one host runtime instance (`hostRunId`).
    HostRunId
);

define_opaque_id!(
    /// Unique identifier for a credential slot within a host runtime (`slotId`).
    SlotId
);

define_opaque_id!(
    /// Unique identifier for a host setting object (`settingId`).
    SettingId
);

define_opaque_id!(
    /// Immutable identifier for an approved provider binding (`bindingId`).
    BindingId
);

define_opaque_id!(
    /// Unique identifier for a model entry within a setting (`modelEntryId`).
    ModelEntryId
);

define_opaque_id!(
    /// Unique identifier for a single prepared dispatch attempt.
    AttemptId
);

define_opaque_id!(
    /// Unique identifier for one control runtime instance (`instanceId`).
    InstanceId
);

impl InstanceId {
    /// Formats this 16-byte instance identifier as 32 lowercase hexadecimal characters
    /// for registry filenames and IPC endpoints (`04-protocol.md` §1).
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_lower_hex(&self.0)
    }
}

define_opaque_id!(
    /// Unique identifier for one control epoch (`epoch`).
    EpochId
);

define_opaque_id!(
    /// Unique identifier for one external authorization grant (`grantId`).
    GrantId
);

define_opaque_id!(
    /// Unique identifier for one external credential lease (`leaseId`).
    LeaseId
);

define_opaque_id!(
    /// Unique identifier for one pairing offer (`offerId`).
    OfferId
);

define_opaque_id!(
    /// Unique identifier for one single-use `GetKey` approval (`readId`).
    ReadId
);

define_opaque_id!(
    /// Host-local confirmation ticket identifier for a pending pairing confirmation.
    ConfirmationTicketId
);

define_opaque_id!(
    /// Host-local identifier for one scoped source-switch transaction (`14-existing-app-integration.md`).
    SwitchId
);

define_opaque_id!(
    /// Trusted host-assigned setting owner identifier (`15-visibility-getkey-sharing-hotreload.md`).
    ///
    /// Explicitly associated by the host at pairing/grant approval; never inferred from
    /// process names, display labels, or ephemeral `grantId` values.
    OwnerId
);

define_opaque_id!(
    /// Unique identifier for one host-approved `use` authorization on a setting (`15` §使用权在发送时单独检查).
    ///
    /// Revoking and re-approving `use` mints a fresh `UseAuthId` so stale prepared attempts cannot resume.
    UseAuthId
);

define_opaque_id!(
    /// Host-minted identifier for one conversation scope (`21-conversation-continuity.md`).
    ConversationId
);

define_opaque_id!(
    /// Non-reusable host-minted identifier for one user/agent turn inside a conversation.
    TurnId
);

define_opaque_id!(
    /// Host-minted identifier for one registered tool action inside an active turn.
    ToolActionId
);

define_opaque_id!(
    /// Host-minted identifier for an approved route group (`21-conversation-continuity.md`).
    RouteGroupId
);

define_opaque_id!(
    /// Non-reusable identifier binding a route group entry to a specific leaf (`21` §3.2).
    ///
    /// Pure preference/order changes preserve this ID; removing or revoking a member invalidates it.
    RouteMemberUseId
);

define_opaque_id!(
    /// Host-minted identifier for a pending conversation switch/migration proposal (`21` §4).
    MigrationProposalId
);

define_opaque_id!(
    /// Immutable opaque pointer to one saved secret version in the host's local secure vault (`18` §持久化与恢复).
    SecretRefId
);

define_opaque_id!(
    /// Identifier for one serialized per-setting local storage task.
    StorageTaskId
);

define_opaque_id!(
    /// Identifier for one explicit opt-in local auto-recovery approval (`18` §可选的本地自动恢复).
    AutoRecoveryApprovalId
);

define_opaque_id!(
    /// Host-minted identifier for one catalog refresh task (`16-provider-catalog.md`).
    CatalogTaskId
);

define_opaque_id!(
    /// Host-minted identifier for one host-initiated provider/protocol probe task (`16-provider-catalog.md`).
    ProbeTaskId
);

define_opaque_id!(
    /// Host-minted identifier for one native route entry (`11-routing.md` §2).
    RouteId
);

define_opaque_id!(
    /// Single-use ticket identifier binding a host-approved route draft to sender installation (`11-routing.md` §3).
    RouteTicketId
);

define_opaque_id!(
    /// Identifier for a trusted route/sender adapter (`11-routing.md` §2).
    RouteAdapterId
);

define_opaque_id!(
    /// Single-use host-minted conditional-send turn ticket identifier (`21-conversation-continuity.md` §2).
    ConditionalTurnTicketId
);

/// <summary>字符串转换与格式化共用同一份小写字母表，先输出高四位。</summary>
fn lower_hex_pair(byte: u8) -> [u8; 2] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    [HEX[(byte >> 4) as usize], HEX[(byte & 0x0f) as usize]]
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let [hi, lo] = lower_hex_pair(b);
        out.push(hi as char);
        out.push(lo as char);
    }
    out
}

/// <summary>在栈上编码固定长度的公开摘要，保留原来一次写入正文的行为和接收方错误。</summary>
fn fmt_digest(bytes: &[u8; 32], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let mut encoded = [0u8; 64];
    for (pair, &byte) in encoded.chunks_exact_mut(2).zip(bytes) {
        pair.copy_from_slice(&lower_hex_pair(byte));
    }
    // 所有字节均来自上述 ASCII 表，借用仅持续到本次同步写入结束。
    f.write_str(core::str::from_utf8(&encoded).expect("hex alphabet is ASCII"))
}

fn decode_lower_hex_nibble(byte: u8) -> Result<u8, NexusError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(NexusError::InvalidArgument),
    }
}

/// SHA-256 fingerprint of a TLS leaf certificate DER (`clientLeafSha256` / `serverLeafSha256`).
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct CertFingerprint([u8; 32]);

impl CertFingerprint {
    /// Wraps a raw 32-byte SHA-256 digest.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the raw 32-byte SHA-256 digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Parses a strict 64-character lowercase hexadecimal SHA-256 string (`Contracts/0/pairing.md`).
    pub fn from_lower_hex(input: &str) -> Result<Self, NexusError> {
        let raw = input.as_bytes();
        if raw.len() != 64 {
            return Err(NexusError::InvalidArgument);
        }
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            let hi = decode_lower_hex_nibble(raw[i * 2])?;
            let lo = decode_lower_hex_nibble(raw[i * 2 + 1])?;
            *slot = (hi << 4) | lo;
        }
        Ok(Self(out))
    }

    /// Formats the digest as 64 lowercase hexadecimal characters.
    #[must_use]
    pub fn to_lower_hex(&self) -> String {
        encode_lower_hex(&self.0)
    }
}

impl fmt::Display for CertFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_digest(&self.0, f)
    }
}

impl fmt::Debug for CertFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CertFingerprint({self})")
    }
}

/// Canonical 32-byte non-secret SHA-256 digest of an approved route draft/projection (`11-routing.md` §3).
///
/// Never derived from display names or secret key material.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ProjectionDigest([u8; 32]);

impl ProjectionDigest {
    /// Wraps a raw 32-byte SHA-256 digest.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the raw 32-byte SHA-256 digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Formats the digest as 64 lowercase hexadecimal characters.
    #[must_use]
    pub fn to_lower_hex(&self) -> String {
        encode_lower_hex(&self.0)
    }
}

impl fmt::Display for ProjectionDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_digest(&self.0, f)
    }
}

impl fmt::Debug for ProjectionDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ProjectionDigest({self})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// <summary>覆盖全部字节值，核对两个公开摘要、原有字符串接口及短输出的错误传播。</summary>
    #[test]
    fn digest_formatting_preserves_text_and_write_errors() {
        use std::fmt::Write as _;
        use std::io::Write;

        for block in 0..8 {
            let bytes = core::array::from_fn(|i| (block * 32 + i) as u8);
            let mut expected = String::with_capacity(64);
            for b in bytes {
                write!(expected, "{b:02x}").unwrap();
            }
            let instance = InstanceId::from_bytes(bytes[..16].try_into().unwrap());
            assert_eq!(instance.to_hex(), &expected[..32]);
            let fingerprint = CertFingerprint::from_bytes(bytes);
            let digest = ProjectionDigest::from_bytes(bytes);
            assert_eq!(fingerprint.to_lower_hex(), expected);
            assert_eq!(CertFingerprint::from_lower_hex(&expected), Ok(fingerprint));
            assert_eq!(digest.to_lower_hex(), expected);
            assert_eq!(fingerprint.to_string(), expected);
            assert_eq!(digest.to_string(), expected);
            assert_eq!(
                format!("{fingerprint:?}"),
                format!("CertFingerprint({expected})")
            );
            assert_eq!(
                format!("{digest:?}"),
                format!("ProjectionDigest({expected})")
            );
        }

        let fingerprint = CertFingerprint::from_bytes([0; 32]);
        let digest = ProjectionDigest::from_bytes([0xff; 32]);
        let mut short = [0u8; 63];
        assert!(write!(&mut short[..], "{fingerprint}").is_err());
        assert!(write!(&mut short[..], "{digest}").is_err());
        assert!(write!(&mut short[..], "{fingerprint:?}").is_err());
        assert!(write!(&mut short[..], "{digest:?}").is_err());
    }

    #[test]
    fn canonical_base64url_roundtrip_and_non_canonical_rejection() {
        let raw = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let id = SlotId::from_bytes(raw);
        let encoded = id.to_base64url();
        assert_eq!(encoded.len(), 22);
        assert_eq!(SlotId::from_base64url(&encoded), Ok(id));
        assert_eq!(id.to_string(), encoded);

        // Non-zero trailing padding bits in char 22 must be rejected.
        let mut non_canonical = encoded.into_bytes();
        non_canonical[21] = b'B'; // value 1 has low bit set
        let bad = String::from_utf8(non_canonical).unwrap();
        assert_eq!(
            SlotId::from_base64url(&bad),
            Err(NexusError::InvalidArgument)
        );

        // Wrong length or padded base64 must be rejected.
        assert_eq!(
            SlotId::from_base64url("AAAAAAAAAAAAAAAAAAAAAA=="),
            Err(NexusError::InvalidArgument)
        );
        assert_eq!(
            SlotId::from_base64url("short"),
            Err(NexusError::InvalidArgument)
        );
    }
}
