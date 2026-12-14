use crate::ValueError;

/// Length of a canonical `id16` on the wire: 16 bytes in unpadded base64url.
pub const ID16_WIRE_LEN: usize = 22;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// A 16-byte identifier (`instanceId`, `epoch`, `slotId`, `grantId`, `leaseId`, ...).
///
/// The wire form is exactly 22 unpadded base64url characters whose unused low bits are zero,
/// so every value has a single spelling.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Id16([u8; 16]);

impl Id16 {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Parses the canonical wire form.
    ///
    /// # Errors
    /// [`ValueError::Invalid`] for any other length, character or non-zero trailing bits.
    pub fn parse_wire(text: &str) -> Result<Self, ValueError> {
        let text = text.as_bytes();
        if text.len() != ID16_WIRE_LEN {
            return Err(ValueError::Invalid);
        }
        let mut sextets = [0u8; ID16_WIRE_LEN];
        for (slot, &c) in sextets.iter_mut().zip(text) {
            *slot = sextet(c).ok_or(ValueError::Invalid)?;
        }
        // 22 sextets carry 132 bits; the last 4 bits must be zero.
        if sextets[21] & 0x0f != 0 {
            return Err(ValueError::Invalid);
        }
        let mut out = [0u8; 16];
        let mut acc: u32 = 0;
        let mut bits = 0;
        let mut at = 0;
        for &s in &sextets {
            acc = (acc << 6) | u32::from(s);
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                if at < 16 {
                    out[at] = (acc >> bits) as u8;
                    at += 1;
                }
                acc &= (1 << bits) - 1;
            }
        }
        Ok(Self(out))
    }

    /// Writes the canonical wire form.
    #[must_use]
    pub fn to_wire(&self) -> [u8; ID16_WIRE_LEN] {
        let mut out = [0u8; ID16_WIRE_LEN];
        let mut acc: u32 = 0;
        let mut bits = 0;
        let mut at = 0;
        for &b in &self.0 {
            acc = (acc << 8) | u32::from(b);
            bits += 8;
            while bits >= 6 {
                bits -= 6;
                out[at] = ALPHABET[((acc >> bits) & 0x3f) as usize];
                at += 1;
            }
            acc &= (1 << bits) - 1;
        }
        // 128 bits leave 2 bits, padded with four zero bits.
        out[at] = ALPHABET[((acc << (6 - bits)) & 0x3f) as usize];
        out
    }
}

impl core::fmt::Debug for Id16 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let wire = self.to_wire();
        // The alphabet is ASCII, so this never fails.
        f.write_str(core::str::from_utf8(&wire).unwrap_or("<id16>"))
    }
}

const fn sextet(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_keeps_a_single_spelling() {
        for seed in 0u8..=255 {
            let mut bytes = [0u8; 16];
            for (i, b) in bytes.iter_mut().enumerate() {
                *b = seed.wrapping_mul(31).wrapping_add(i as u8 * 17);
            }
            let id = Id16::from_bytes(bytes);
            let wire = id.to_wire();
            assert!(matches!(wire[21], b'A' | b'Q' | b'g' | b'w'));
            let text = core::str::from_utf8(&wire).unwrap();
            assert_eq!(Id16::parse_wire(text), Ok(id));
        }
        assert_eq!(
            Id16::from_bytes([0xff; 16]).to_wire(),
            *b"_____________________w"
        );
    }

    #[test]
    fn refuses_other_spellings() {
        for bad in [
            "",
            "AAAAAAAAAAAAAAAAAAAAA",
            "AAAAAAAAAAAAAAAAAAAAAAA",
            "AAAAAAAAAAAAAAAAAAAAAB",
            "AAAAAAAAAAAAAAAAAAAAA=",
            "AAAAAAAAAAAAAAAAAAAA+A",
            "AAAAAAAAAAAAAAAAAAAA/A",
        ] {
            assert_eq!(Id16::parse_wire(bad), Err(ValueError::Invalid), "{bad:?}");
        }
    }
}
