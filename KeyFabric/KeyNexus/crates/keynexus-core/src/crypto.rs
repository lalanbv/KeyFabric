use keynexus_types::limits::MAX_CANONICAL_MAC_INPUT_BYTES;
use keynexus_types::{AcquireMode, GrantId, LeaseId, NexusError, TargetAddress};
use zeroize::Zeroize;

use crate::SecretInput;

/// Domain separation prefix from `credential-requests-4` (`KeyFabric/Tests/contract/src/lib.rs`).
pub const WRITE_CANONICAL_DOMAIN: &[u8] = b"keyfabric/0/write\0";

/// Method tag byte used inside canonical write MAC inputs.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum WriteMethodKind {
    Acquire = 1,
    Rotate = 2,
    Renew = 3,
    Release = 4,
}

impl WriteMethodKind {
    /// Returns the wire canonical method tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        self as u8
    }
}

/// Per-control-epoch random 32-byte HMAC-SHA-256 key (`04-protocol.md` §5).
///
/// Intentionally omits `Clone`, `Debug`, and `Display`, and zeroizes on drop.
pub struct EpochMacKey {
    bytes: [u8; 32],
}

impl EpochMacKey {
    /// Constructs an epoch MAC key from 32 random bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    /// Computes HMAC-SHA-256 over `data` using this epoch key.
    #[must_use]
    pub fn mac(&self, data: &[u8]) -> [u8; 32] {
        hmac_sha256(&self.bytes, data)
    }

    /// Computes the canonical `Acquire` write MAC outside the slot lock using a zeroized staging buffer.
    #[allow(clippy::too_many_arguments)]
    pub fn mac_acquire(
        &self,
        target: &TargetAddress,
        grant_id: GrantId,
        seq: u64,
        if_rev: u64,
        mode: AcquireMode,
        ttl_ms: u32,
        api_key: &SecretInput<'_>,
    ) -> Result<[u8; 32], NexusError> {
        mac_acquire_with_key(
            &self.bytes,
            target,
            grant_id,
            seq,
            if_rev,
            mode,
            ttl_ms,
            api_key,
        )
    }

    /// Computes the canonical `Rotate` write MAC outside the slot lock using a zeroized staging buffer.
    pub fn mac_rotate(
        &self,
        target: &TargetAddress,
        grant_id: GrantId,
        seq: u64,
        if_rev: u64,
        lease_id: LeaseId,
        api_key: &SecretInput<'_>,
    ) -> Result<[u8; 32], NexusError> {
        mac_rotate_with_key(
            &self.bytes,
            target,
            grant_id,
            seq,
            if_rev,
            lease_id,
            api_key,
        )
    }

    /// Computes the canonical `Renew` write MAC outside the slot lock using a zeroized staging buffer.
    pub fn mac_renew(
        &self,
        target: &TargetAddress,
        grant_id: GrantId,
        seq: u64,
        if_rev: u64,
        lease_id: LeaseId,
        ttl_ms: u32,
    ) -> Result<[u8; 32], NexusError> {
        mac_renew_with_key(&self.bytes, target, grant_id, seq, if_rev, lease_id, ttl_ms)
    }

    /// Computes the canonical `Release` write MAC outside the slot lock using a zeroized staging buffer.
    pub fn mac_release(
        &self,
        target: &TargetAddress,
        grant_id: GrantId,
        seq: u64,
        if_rev: u64,
        lease_id: LeaseId,
    ) -> Result<[u8; 32], NexusError> {
        mac_release_with_key(&self.bytes, target, grant_id, seq, if_rev, lease_id)
    }
}

#[allow(clippy::too_many_arguments)]
fn mac_acquire_with_key(
    key: &[u8],
    target: &TargetAddress,
    grant_id: GrantId,
    seq: u64,
    if_rev: u64,
    mode: AcquireMode,
    ttl_ms: u32,
    api_key: &SecretInput<'_>,
) -> Result<[u8; 32], NexusError> {
    let mut buf = ZeroizedStaging::new();
    buf.write_header(target, grant_id, seq, WriteMethodKind::Acquire, if_rev)?;
    buf.push_byte(mode.canonical_tag())?;
    buf.push_slice(&ttl_ms.to_be_bytes())?;
    buf.push_sized(api_key.as_bytes())?;
    Ok(hmac_sha256(key, buf.as_slice()))
}

fn mac_rotate_with_key(
    key: &[u8],
    target: &TargetAddress,
    grant_id: GrantId,
    seq: u64,
    if_rev: u64,
    lease_id: LeaseId,
    api_key: &SecretInput<'_>,
) -> Result<[u8; 32], NexusError> {
    let mut buf = ZeroizedStaging::new();
    buf.write_header(target, grant_id, seq, WriteMethodKind::Rotate, if_rev)?;
    buf.push_slice(lease_id.as_bytes())?;
    buf.push_sized(api_key.as_bytes())?;
    Ok(hmac_sha256(key, buf.as_slice()))
}

fn mac_renew_with_key(
    key: &[u8],
    target: &TargetAddress,
    grant_id: GrantId,
    seq: u64,
    if_rev: u64,
    lease_id: LeaseId,
    ttl_ms: u32,
) -> Result<[u8; 32], NexusError> {
    let mut buf = ZeroizedStaging::new();
    buf.write_header(target, grant_id, seq, WriteMethodKind::Renew, if_rev)?;
    buf.push_slice(lease_id.as_bytes())?;
    buf.push_slice(&ttl_ms.to_be_bytes())?;
    Ok(hmac_sha256(key, buf.as_slice()))
}

fn mac_release_with_key(
    key: &[u8],
    target: &TargetAddress,
    grant_id: GrantId,
    seq: u64,
    if_rev: u64,
    lease_id: LeaseId,
) -> Result<[u8; 32], NexusError> {
    let mut buf = ZeroizedStaging::new();
    buf.write_header(target, grant_id, seq, WriteMethodKind::Release, if_rev)?;
    buf.push_slice(lease_id.as_bytes())?;
    Ok(hmac_sha256(key, buf.as_slice()))
}

impl Drop for EpochMacKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

struct ZeroizedStaging {
    data: Box<[u8; MAX_CANONICAL_MAC_INPUT_BYTES]>,
    len: usize,
}

impl ZeroizedStaging {
    fn new() -> Self {
        Self {
            data: Box::new([0u8; MAX_CANONICAL_MAC_INPUT_BYTES]),
            len: 0,
        }
    }

    fn as_slice(&self) -> &[u8] {
        &self.data[..self.len]
    }

    fn push_byte(&mut self, byte: u8) -> Result<(), NexusError> {
        if self.len >= MAX_CANONICAL_MAC_INPUT_BYTES {
            return Err(NexusError::LimitExceeded);
        }
        self.data[self.len] = byte;
        self.len += 1;
        Ok(())
    }

    fn push_slice(&mut self, slice: &[u8]) -> Result<(), NexusError> {
        let end = self
            .len
            .checked_add(slice.len())
            .ok_or(NexusError::LimitExceeded)?;
        if end > MAX_CANONICAL_MAC_INPUT_BYTES {
            return Err(NexusError::LimitExceeded);
        }
        self.data[self.len..end].copy_from_slice(slice);
        self.len = end;
        Ok(())
    }

    fn push_sized(&mut self, slice: &[u8]) -> Result<(), NexusError> {
        let len_u16 = u16::try_from(slice.len()).map_err(|_| NexusError::LimitExceeded)?;
        self.push_slice(&len_u16.to_be_bytes())?;
        self.push_slice(slice)
    }

    fn write_header(
        &mut self,
        target: &TargetAddress,
        grant_id: GrantId,
        seq: u64,
        method: WriteMethodKind,
        if_rev: u64,
    ) -> Result<(), NexusError> {
        self.push_slice(WRITE_CANONICAL_DOMAIN)?;
        self.push_slice(target.instance_id.as_bytes())?;
        self.push_slice(target.epoch.as_bytes())?;
        self.push_sized(target.profile_id.as_str().as_bytes())?;
        self.push_slice(target.slot_id.as_bytes())?;
        self.push_slice(grant_id.as_bytes())?;
        self.push_slice(&seq.to_be_bytes())?;
        self.push_byte(method.tag())?;
        self.push_slice(&if_rev.to_be_bytes())
    }
}

impl Drop for ZeroizedStaging {
    fn drop(&mut self) {
        self.data.as_mut().zeroize();
        self.len = 0;
    }
}

/// Constant-time comparison of two 32-byte MAC digests (`04-protocol.md` §5).
#[must_use]
pub fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    let mut i = 0;
    while i < 32 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

struct Sha256 {
    state: [u32; 8],
    block: [u8; 64],
    block_len: usize,
    total_bits: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            state: [
                0x6a09_e667,
                0xbb67_ae85,
                0x3c6e_f372,
                0xa54f_f53a,
                0x510e_527f,
                0x9b05_688c,
                0x1f83_d9ab,
                0x5be0_cd19,
            ],
            block: [0u8; 64],
            block_len: 0,
            total_bits: 0,
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        self.total_bits = self.total_bits.wrapping_add((input.len() as u64) << 3);
        if self.block_len > 0 {
            let take = (64 - self.block_len).min(input.len());
            self.block[self.block_len..self.block_len + take].copy_from_slice(&input[..take]);
            self.block_len += take;
            input = &input[take..];
            if self.block_len == 64 {
                let block = self.block;
                self.compress(&block);
                self.block_len = 0;
            }
        }
        while input.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&input[..64]);
            self.compress(&block);
            block.zeroize();
            input = &input[64..];
        }
        if !input.is_empty() {
            self.block[..input.len()].copy_from_slice(input);
            self.block_len = input.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        self.block[self.block_len] = 0x80;
        self.block_len += 1;
        if self.block_len > 56 {
            self.block[self.block_len..64].fill(0);
            let block = self.block;
            self.compress(&block);
            self.block_len = 0;
        }
        self.block[self.block_len..56].fill(0);
        self.block[56..64].copy_from_slice(&self.total_bits.to_be_bytes());
        let block = self.block;
        self.compress(&block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
        w.zeroize();
    }
}

impl Drop for Sha256 {
    fn drop(&mut self) {
        self.state.zeroize();
        self.block.zeroize();
        self.block_len = 0;
        self.total_bits = 0;
    }
}

/// Computes SHA-256 (FIPS 180-4) with zero external dependencies and automatic state zeroization.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize()
}

/// Computes HMAC-SHA-256 (RFC 4231) with automatic zeroization of key pads and inner digest.
#[must_use]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(data);
    let mut inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    let out = outer.finalize();

    key_block.zeroize();
    ipad.zeroize();
    opad.zeroize();
    inner_hash.zeroize();
    out
}

#[cfg(test)]
mod tests {
    use keynexus_types::{EpochId, InstanceId, ProfileId, SlotId};

    use super::*;

    fn hex_32(hex: &str) -> [u8; 32] {
        assert_eq!(hex.len(), 64);
        let bytes = hex.as_bytes();
        let mut out = [0u8; 32];
        for i in 0..32 {
            let hi = (bytes[i * 2] as char).to_digit(16).unwrap() as u8;
            let lo = (bytes[i * 2 + 1] as char).to_digit(16).unwrap() as u8;
            out[i] = (hi << 4) | lo;
        }
        out
    }

    #[test]
    fn matches_keyfabric_credential_requests_4_golden_mac_vectors() {
        // Exact fixture key ("keyfabric-fixture-mac-key-only-v1") and vectors from
        // KeyFabric/Contracts/keyfabric/0/request-vectors.json.
        let fixture_key = b"keyfabric-fixture-mac-key-only-v1";
        let target = TargetAddress {
            instance_id: InstanceId::from_base64url("AAECAwQFBgcICQoLDA0ODw").unwrap(),
            epoch: EpochId::from_base64url("EBESExQVFhcYGRobHB0eHw").unwrap(),
            profile_id: ProfileId::new("main.A-1").unwrap(),
            slot_id: SlotId::from_base64url("ICEiIyQlJicoKSorLC0uLw").unwrap(),
        };
        let grant_id = GrantId::from_base64url("MDEyMzQ1Njc4OTo7PD0-Pw").unwrap();
        let lease_id = LeaseId::from_base64url("QEFCQ0RFRkdISUpLTE1OTw").unwrap();

        let acquire_unleased = mac_acquire_with_key(
            fixture_key,
            &target,
            grant_id,
            1,
            0,
            AcquireMode::Unleased,
            1000,
            &SecretInput::from_bytes(br#"kf-test-"\x"#).unwrap(),
        )
        .unwrap();
        assert_eq!(
            acquire_unleased,
            hex_32("a9ffa9e1435b32aaff99aec503d20fd619bef0a82b8630ca64ba4dd56ccf5e2f")
        );

        let acquire_replace = mac_acquire_with_key(
            fixture_key,
            &target,
            grant_id,
            1,
            0,
            AcquireMode::Replace,
            1000,
            &SecretInput::from_bytes(br#"kf-test-"\x"#).unwrap(),
        )
        .unwrap();
        assert_eq!(
            acquire_replace,
            hex_32("17fcad645b5d493d329927802e9a63002004984cd023c0b705c372ffeebb8237")
        );

        let rotate = mac_rotate_with_key(
            fixture_key,
            &target,
            grant_id,
            2,
            18_446_744_073_709_551_614,
            lease_id,
            &SecretInput::from_bytes(b"kf-rotated").unwrap(),
        )
        .unwrap();
        assert_eq!(
            rotate,
            hex_32("886246014c1d2defa5f6b2875d54c8c32ca31f8342d7a6b5b828d3007be3c8e9")
        );

        let renew =
            mac_renew_with_key(fixture_key, &target, grant_id, 3, 8, lease_id, 900_000).unwrap();
        assert_eq!(
            renew,
            hex_32("dcca9ea5c90e16e17c162be7d95d5707c97e682bb667d3bffb28fb7699525152")
        );

        let release = mac_release_with_key(fixture_key, &target, grant_id, 4, 9, lease_id).unwrap();
        assert_eq!(
            release,
            hex_32("363b50c813d5633c7c89543f3d6de343e64bddcfb0cb8186d54094d6cf12cf57")
        );

        assert!(constant_time_eq_32(&acquire_unleased, &acquire_unleased));
        assert!(!constant_time_eq_32(&acquire_unleased, &acquire_replace));

        // Verify EpochMacKey works identically with 32-byte keys.
        let epoch_key = EpochMacKey::from_bytes([0x5a; 32]);
        let m1 = epoch_key
            .mac_release(&target, grant_id, 4, 9, lease_id)
            .unwrap();
        let m2 = mac_release_with_key(&[0x5a; 32], &target, grant_id, 4, 9, lease_id).unwrap();
        assert!(constant_time_eq_32(&m1, &m2));
    }
}
