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

#[cfg(test)]
mod tests {
    use super::*;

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
