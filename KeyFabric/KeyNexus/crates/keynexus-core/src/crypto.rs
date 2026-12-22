use keynexus_types::limits::MAX_CANONICAL_MAC_INPUT_BYTES;
use keynexus_types::{
    AcquireMode, DisplayLabel, GrantId, LeaseId, NexusError, SettingChange, SettingId,
    TargetAddress,
};
use zeroize::{Zeroize, Zeroizing};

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
    CreateSetting = 5,
    CopySetting = 6,
    UpdateOwnSetting = 7,
}

impl WriteMethodKind {
    /// Returns the wire canonical method tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        self as u8
    }

    /// Returns true if this method is one of the setting-management writes (`5..=7`).
    #[must_use]
    pub const fn is_setting_write(self) -> bool {
        matches!(
            self,
            Self::CreateSetting | Self::CopySetting | Self::UpdateOwnSetting
        )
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

    /// Computes the canonical `Acquire` write MAC outside the slot lock using zeroized streaming state.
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

    /// Computes the canonical `Rotate` write MAC outside the slot lock using zeroized streaming state.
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

    /// Computes the canonical `Renew` write MAC outside the slot lock using zeroized streaming state.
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

    /// Computes the canonical `Release` write MAC outside the slot lock using zeroized streaming state.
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

    /// Computes the canonical `CreateSetting` write MAC (`Contracts/0/settings.md`, tag 5).
    pub fn mac_create_setting(
        &self,
        target: &TargetAddress,
        grant_id: GrantId,
        seq: u64,
        if_rev: u64,
        label: &DisplayLabel,
    ) -> Result<[u8; 32], NexusError> {
        mac_create_setting_with_key(&self.bytes, target, grant_id, seq, if_rev, label)
    }

    /// Computes the canonical `CopySetting` write MAC (`Contracts/0/settings.md`, tag 6).
    #[allow(clippy::too_many_arguments)]
    pub fn mac_copy_setting(
        &self,
        target: &TargetAddress,
        grant_id: GrantId,
        seq: u64,
        if_rev: u64,
        setting_id: SettingId,
        if_setting_rev: u64,
        label: &DisplayLabel,
    ) -> Result<[u8; 32], NexusError> {
        mac_copy_setting_with_key(
            &self.bytes,
            target,
            grant_id,
            seq,
            if_rev,
            setting_id,
            if_setting_rev,
            label,
        )
    }

    /// Computes the canonical `UpdateOwnSetting` write MAC (`Contracts/0/settings.md`, tag 7).
    #[allow(clippy::too_many_arguments)]
    pub fn mac_update_own_setting(
        &self,
        target: &TargetAddress,
        grant_id: GrantId,
        seq: u64,
        if_rev: u64,
        setting_id: SettingId,
        if_setting_rev: u64,
        change: &SettingChange,
    ) -> Result<[u8; 32], NexusError> {
        mac_update_own_setting_with_key(
            &self.bytes,
            target,
            grant_id,
            seq,
            if_rev,
            setting_id,
            if_setting_rev,
            change,
        )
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
    let mut buf = CanonicalWriteMac::new(key);
    buf.write_header(target, grant_id, seq, WriteMethodKind::Acquire, if_rev)?;
    buf.push_byte(mode.canonical_tag())?;
    buf.push_slice(&ttl_ms.to_be_bytes())?;
    buf.push_sized(api_key.as_bytes())?;
    Ok(buf.finalize())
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
    let mut buf = CanonicalWriteMac::new(key);
    buf.write_header(target, grant_id, seq, WriteMethodKind::Rotate, if_rev)?;
    buf.push_slice(lease_id.as_bytes())?;
    buf.push_sized(api_key.as_bytes())?;
    Ok(buf.finalize())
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
    let mut buf = CanonicalWriteMac::new(key);
    buf.write_header(target, grant_id, seq, WriteMethodKind::Renew, if_rev)?;
    buf.push_slice(lease_id.as_bytes())?;
    buf.push_slice(&ttl_ms.to_be_bytes())?;
    Ok(buf.finalize())
}

fn mac_release_with_key(
    key: &[u8],
    target: &TargetAddress,
    grant_id: GrantId,
    seq: u64,
    if_rev: u64,
    lease_id: LeaseId,
) -> Result<[u8; 32], NexusError> {
    let mut buf = CanonicalWriteMac::new(key);
    buf.write_header(target, grant_id, seq, WriteMethodKind::Release, if_rev)?;
    buf.push_slice(lease_id.as_bytes())?;
    Ok(buf.finalize())
}

fn mac_create_setting_with_key(
    key: &[u8],
    target: &TargetAddress,
    grant_id: GrantId,
    seq: u64,
    if_rev: u64,
    label: &DisplayLabel,
) -> Result<[u8; 32], NexusError> {
    let mut buf = CanonicalWriteMac::new(key);
    buf.write_header(
        target,
        grant_id,
        seq,
        WriteMethodKind::CreateSetting,
        if_rev,
    )?;
    buf.push_sized(label.as_str().as_bytes())?;
    Ok(buf.finalize())
}

#[allow(clippy::too_many_arguments)]
fn mac_copy_setting_with_key(
    key: &[u8],
    target: &TargetAddress,
    grant_id: GrantId,
    seq: u64,
    if_rev: u64,
    setting_id: SettingId,
    if_setting_rev: u64,
    label: &DisplayLabel,
) -> Result<[u8; 32], NexusError> {
    let mut buf = CanonicalWriteMac::new(key);
    buf.write_header(target, grant_id, seq, WriteMethodKind::CopySetting, if_rev)?;
    buf.push_slice(setting_id.as_bytes())?;
    buf.push_slice(&if_setting_rev.to_be_bytes())?;
    buf.push_sized(label.as_str().as_bytes())?;
    Ok(buf.finalize())
}

#[allow(clippy::too_many_arguments)]
fn mac_update_own_setting_with_key(
    key: &[u8],
    target: &TargetAddress,
    grant_id: GrantId,
    seq: u64,
    if_rev: u64,
    setting_id: SettingId,
    if_setting_rev: u64,
    change: &SettingChange,
) -> Result<[u8; 32], NexusError> {
    change.validate()?;
    let mut buf = CanonicalWriteMac::new(key);
    buf.write_header(
        target,
        grant_id,
        seq,
        WriteMethodKind::UpdateOwnSetting,
        if_rev,
    )?;
    buf.push_slice(setting_id.as_bytes())?;
    buf.push_slice(&if_setting_rev.to_be_bytes())?;
    buf.push_byte(change.canonical_tag())?;
    match change {
        SettingChange::Rename { label } => {
            buf.push_sized(label.as_str().as_bytes())?;
        }
        SettingChange::AddModel {
            provider_model_id,
            label,
            operations,
        } => {
            buf.push_sized(provider_model_id.as_str().as_bytes())?;
            buf.push_sized(label.as_str().as_bytes())?;
            let canonical_ops = operations.canonical_operations();
            buf.push_byte(canonical_ops.len() as u8)?;
            for op in canonical_ops {
                buf.push_byte(op.tag())?;
            }
        }
        SettingChange::RenameModel {
            model_entry_id,
            label,
        } => {
            buf.push_slice(model_entry_id.as_bytes())?;
            buf.push_sized(label.as_str().as_bytes())?;
        }
        SettingChange::SetModelEnabled {
            model_entry_id,
            enabled,
        } => {
            buf.push_slice(model_entry_id.as_bytes())?;
            buf.push_byte(u8::from(*enabled))?;
        }
        SettingChange::RemoveModel { model_entry_id } => {
            buf.push_slice(model_entry_id.as_bytes())?;
        }
    }
    Ok(buf.finalize())
}

impl Drop for EpochMacKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

/// <summary>按合同字段顺序累计规范字节，不在堆上另存整份含密钥的请求。</summary>
struct CanonicalWriteMac {
    mac: HmacSha256,
    len: usize,
}

impl CanonicalWriteMac {
    /// <summary>每份写入使用独立状态，提前返回也由内部摘要状态负责清零。</summary>
    fn new(key: &[u8]) -> Self {
        Self {
            mac: HmacSha256::new(key),
            len: 0,
        }
    }

    /// <summary>仅在完整编码成功后消费本次写入状态。</summary>
    fn finalize(self) -> [u8; 32] {
        self.mac.finalize()
    }

    /// <summary>方法、模式等单字节标记也占用同一份字节预算。</summary>
    fn push_byte(&mut self, byte: u8) -> Result<(), NexusError> {
        self.push_slice(&[byte])
    }

    /// <summary>先核对累计上限，再借用当前片段；重复分段不会重置计数。</summary>
    fn push_slice(&mut self, slice: &[u8]) -> Result<(), NexusError> {
        let end = self
            .len
            .checked_add(slice.len())
            .ok_or(NexusError::LimitExceeded)?;
        if end > MAX_CANONICAL_MAC_INPUT_BYTES {
            return Err(NexusError::LimitExceeded);
        }
        self.mac.update(slice);
        self.len = end;
        Ok(())
    }

    /// <summary>保留原有两字节大端长度前缀，按字节数而非字符数编码。</summary>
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

/// Constant-time comparison of two 32-byte MAC digests (`04-protocol.md` §5).
#[must_use]
pub fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    let mut i = 0;
    while i < 32 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    core::hint::black_box(diff) == 0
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
                compress_block(&mut self.state, &self.block);
                self.block_len = 0;
            }
        }
        while input.len() >= 64 {
            compress_block(&mut self.state, &input[..64]);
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
            compress_block(&mut self.state, &self.block);
            self.block_len = 0;
        }
        self.block[self.block_len..56].fill(0);
        self.block[56..64].copy_from_slice(&self.total_bits.to_be_bytes());
        compress_block(&mut self.state, &self.block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// <summary>压缩完成后清理消息日程、复用派生字和工作寄存器的源码级副本。</summary>
fn compress_block(state: &mut [u32; 8], block: &[u8]) {
    debug_assert_eq!(block.len(), 64);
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

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let mut s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let mut ch = (e & f) ^ ((!e) & g);
        let mut temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let mut s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let mut maj = (a & b) ^ (a & c) ^ (b & c);
        let mut temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);

        s1.zeroize();
        ch.zeroize();
        temp1.zeroize();
        s0.zeroize();
        maj.zeroize();
        temp2.zeroize();
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
    a.zeroize();
    b.zeroize();
    c.zeroize();
    d.zeroize();
    e.zeroize();
    f.zeroize();
    g.zeroize();
    h.zeroize();
    w.zeroize();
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
    let mut mac = HmacSha256::new(key);
    mac.update(data);
    mac.finalize()
}

/// <summary>连续输入和规范字段共用同一实现。两份摘要状态沿用 Sha256 的析构清理。</summary>
struct HmacSha256 {
    inner: Sha256,
    outer: Sha256,
}

impl HmacSha256 {
    /// <summary>初始化内外层后立即释放并清零临时密钥块与填充块，不随请求保存。</summary>
    fn new(key: &[u8]) -> Self {
        let mut key_block = Zeroizing::new([0u8; 64]);
        if key.len() > 64 {
            let hashed = Zeroizing::new(sha256(key));
            key_block[..32].copy_from_slice(&hashed[..]);
        } else {
            key_block[..key.len()].copy_from_slice(key);
        }

        let mut ipad = Zeroizing::new([0x36u8; 64]);
        let mut opad = Zeroizing::new([0x5cu8; 64]);
        for index in 0..64 {
            ipad[index] ^= key_block[index];
            opad[index] ^= key_block[index];
        }
        let mut inner = Sha256::new();
        inner.update(&ipad[..]);
        let mut outer = Sha256::new();
        outer.update(&opad[..]);
        Self { inner, outer }
    }

    /// <summary>分段边界不引入任何协议字节。</summary>
    fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// <summary>只返回最终结果，内部摘要退出作用域时清零。</summary>
    fn finalize(mut self) -> [u8; 32] {
        let inner_hash = Zeroizing::new(self.inner.finalize());
        self.outer.update(&inner_hash[..]);
        self.outer.finalize()
    }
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

    /// <summary>直接用 FIPS 180-4 已知答案覆盖 SHA-256 空消息、短消息、填充边界与完整数据块路径。</summary>
    #[test]
    fn sha256_matches_fips_180_4_known_answer_vectors() {
        assert_eq!(
            sha256(b""),
            hex_32("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
        assert_eq!(
            sha256(b"abc"),
            hex_32("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert_eq!(
            sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            hex_32("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")
        );
        assert_eq!(
            sha256(
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
            ),
            hex_32("cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1")
        );
    }

    /// <summary>分段位置和空片段不改变校验结果；只报告合成用例，不打印摘要。</summary>
    #[test]
    fn canonical_mac_fragments_match_contiguous_input() {
        let data: Vec<u8> = (0..=130).collect();
        for key in [&[0x45; 32][..], &[0x46; 64], &[0x47; 65]] {
            let expected = hmac_sha256(key, &data);
            for split in 0..=data.len() {
                let mut input = CanonicalWriteMac::new(key);
                input.push_slice(&data[..split]).unwrap();
                input.push_slice(&[]).unwrap();
                input.push_slice(&data[split..]).unwrap();
                assert!(input.finalize() == expected, "fragment boundary {split}");
            }
            let mut single_bytes = CanonicalWriteMac::new(key);
            for &byte in &data {
                single_bytes.push_byte(byte).unwrap();
            }
            assert!(single_bytes.finalize() == expected);
        }
    }

    /// <summary>完整预算包含长度前缀，分段不能越过上限，超长字段不能截断长度。</summary>
    #[test]
    fn canonical_mac_preserves_the_total_and_field_limits() {
        let key = [0x48; 32];
        let mut data = vec![0x51; MAX_CANONICAL_MAC_INPUT_BYTES];
        let size = u16::try_from(data.len() - 2).unwrap();
        data[..2].copy_from_slice(&size.to_be_bytes());
        let mut exact = CanonicalWriteMac::new(&key);
        exact.push_sized(&data[2..]).unwrap();
        assert!(exact.finalize() == hmac_sha256(&key, &data));

        let mut full = CanonicalWriteMac::new(&key);
        full.push_slice(&data[..1]).unwrap();
        full.push_slice(&data[1..]).unwrap();
        assert_eq!(full.push_byte(1), Err(NexusError::LimitExceeded));
        let mut overflow = CanonicalWriteMac::new(&key);
        assert_eq!(
            overflow.push_sized(&data[1..]),
            Err(NexusError::LimitExceeded)
        );
        let mut oversized = CanonicalWriteMac::new(&key);
        let too_long = vec![0; usize::from(u16::MAX) + 1];
        assert_eq!(
            oversized.push_sized(&too_long),
            Err(NexusError::LimitExceeded)
        );
        assert_eq!(oversized.len, 0);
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

    #[test]
    fn matches_keyfabric_settings_write_golden_mac_vectors() {
        use keynexus_types::{AllowedOperations, ModelEntryId, OperationKind, ProviderModelId};

        let fixture_key = b"keyfabric-fixture-mac-key-only-v1";
        let target = TargetAddress {
            instance_id: InstanceId::from_base64url("YGFiY2RlZmdoaWprbG1ubw").unwrap(),
            epoch: EpochId::from_base64url("cHFyc3R1dnd4eXp7fH1-fw").unwrap(),
            profile_id: ProfileId::new("sample.settings").unwrap(),
            slot_id: SlotId::from_base64url("gIGCg4SFhoeIiYqLjI2Ojw").unwrap(),
        };
        let grant_id = GrantId::from_base64url("kJGSk5SVlpeYmZqbnJ2enw").unwrap();
        let setting_id = SettingId::from_base64url("oKGio6SlpqeoqaqrrK2urw").unwrap();
        let model_id = ModelEntryId::from_base64url("sLGys7S1tre4ubq7vL2-vw").unwrap();

        // settings-create-utf8-label
        assert_eq!(
            mac_create_setting_with_key(
                fixture_key,
                &target,
                grant_id,
                8,
                0,
                &DisplayLabel::new("备用").unwrap(),
            )
            .unwrap(),
            hex_32("38ae2f3c8956d4515eee6d8ea2c916738084dfc365a42368ad6c9d06af9fff74")
        );

        // settings-create-max-label-bytes-escaped (32 x U+00E9 = 64 UTF-8 bytes)
        assert_eq!(
            mac_create_setting_with_key(
                fixture_key,
                &target,
                grant_id,
                8,
                0,
                &DisplayLabel::new("é".repeat(32)).unwrap(),
            )
            .unwrap(),
            hex_32("85b6e33fe1516e12ffe0e4a303b0001f329d01db55118f1fe8e1d6cc857c6e82")
        );

        // settings-copy-from-initial-revision
        assert_eq!(
            mac_copy_setting_with_key(
                fixture_key,
                &target,
                grant_id,
                9,
                3,
                setting_id,
                0,
                &DisplayLabel::new("copy").unwrap(),
            )
            .unwrap(),
            hex_32("121e6e3dd41581b485a1978cf1a3997b0ac7be44c61b6c10939a90ac02c1c5cb")
        );

        // settings-copy-max-setting-rev
        assert_eq!(
            mac_copy_setting_with_key(
                fixture_key,
                &target,
                grant_id,
                9,
                3,
                setting_id,
                18_446_744_073_709_551_614,
                &DisplayLabel::new("copy").unwrap(),
            )
            .unwrap(),
            hex_32("fd8dd6b4866abecf94b550f3008bd443690cefbe1cc5140542760747ca911c5a")
        );

        // settings-update-rename
        assert_eq!(
            mac_update_own_setting_with_key(
                fixture_key,
                &target,
                grant_id,
                10,
                3,
                setting_id,
                4,
                &SettingChange::Rename {
                    label: DisplayLabel::new("new-name").unwrap(),
                },
            )
            .unwrap(),
            hex_32("e54c85a1ce9259d1f31fe4cd6fc58104258681b939692664acac6469ab326ff4")
        );

        // settings-update-add-model (all 5 ops in reverse order -> canonical sorted 1..=5)
        let all_ops = AllowedOperations::from_slice(&[
            OperationKind::GeminiEmbedContent,
            OperationKind::GeminiGenerateContent,
            OperationKind::AnthropicMessages,
            OperationKind::OpenAiChatCompletions,
            OperationKind::OpenAiResponses,
        ]);
        assert_eq!(
            mac_update_own_setting_with_key(
                fixture_key,
                &target,
                grant_id,
                10,
                3,
                setting_id,
                4,
                &SettingChange::AddModel {
                    provider_model_id: ProviderModelId::new("model/β").unwrap(),
                    label: DisplayLabel::new("Probe").unwrap(),
                    operations: all_ops,
                },
            )
            .unwrap(),
            hex_32("26730a9af126baf0b3bc63eec2a2021fb8eaed3c71e7c74ecabe111a8fb9fca8")
        );

        // settings-update-add-different-set (4 ops)
        let four_ops = AllowedOperations::from_slice(&[
            OperationKind::OpenAiResponses,
            OperationKind::OpenAiChatCompletions,
            OperationKind::AnthropicMessages,
            OperationKind::GeminiGenerateContent,
        ]);
        assert_eq!(
            mac_update_own_setting_with_key(
                fixture_key,
                &target,
                grant_id,
                10,
                3,
                setting_id,
                4,
                &SettingChange::AddModel {
                    provider_model_id: ProviderModelId::new("model/β").unwrap(),
                    label: DisplayLabel::new("Probe").unwrap(),
                    operations: four_ops,
                },
            )
            .unwrap(),
            hex_32("0376ebe72b4c663119df374975126f433911e2577512c49ab41a894b84fe16bb")
        );

        // settings-update-add-max-model-bytes (64 x U+1F7E2 = 256 UTF-8 bytes)
        assert_eq!(
            mac_update_own_setting_with_key(
                fixture_key,
                &target,
                grant_id,
                10,
                3,
                setting_id,
                4,
                &SettingChange::AddModel {
                    provider_model_id: ProviderModelId::new("🟢".repeat(64)).unwrap(),
                    label: DisplayLabel::new("Probe").unwrap(),
                    operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                },
            )
            .unwrap(),
            hex_32("c760a09e9e5f1f89111287d5157a4cb14b4834ff20900cfdac360309b462bc3a")
        );

        // settings-update-rename-model
        assert_eq!(
            mac_update_own_setting_with_key(
                fixture_key,
                &target,
                grant_id,
                10,
                3,
                setting_id,
                4,
                &SettingChange::RenameModel {
                    model_entry_id: model_id,
                    label: DisplayLabel::new("display").unwrap(),
                },
            )
            .unwrap(),
            hex_32("8feadddd4bc82ce49184f2b400a900028e72651658cc5b42fb7db446889e1244")
        );

        // settings-update-model-enabled-false
        assert_eq!(
            mac_update_own_setting_with_key(
                fixture_key,
                &target,
                grant_id,
                10,
                3,
                setting_id,
                4,
                &SettingChange::SetModelEnabled {
                    model_entry_id: model_id,
                    enabled: false,
                },
            )
            .unwrap(),
            hex_32("d4f20ede9e979823387475110f4557be5e2ef29d248773f1df9f0510961dacb7")
        );

        // settings-update-model-enabled-true
        assert_eq!(
            mac_update_own_setting_with_key(
                fixture_key,
                &target,
                grant_id,
                10,
                3,
                setting_id,
                4,
                &SettingChange::SetModelEnabled {
                    model_entry_id: model_id,
                    enabled: true,
                },
            )
            .unwrap(),
            hex_32("cc20e5638afc5b4a707ca7718952d4984d9afd8ff5f70a5a5b30da48140ddcef")
        );

        // settings-update-remove-model
        assert_eq!(
            mac_update_own_setting_with_key(
                fixture_key,
                &target,
                grant_id,
                10,
                3,
                setting_id,
                4,
                &SettingChange::RemoveModel {
                    model_entry_id: model_id,
                },
            )
            .unwrap(),
            hex_32("7c2f007ddb555f8450fde532144673e45cedc4e856c8f361b8b14e92e824f7c2")
        );
    }
}
