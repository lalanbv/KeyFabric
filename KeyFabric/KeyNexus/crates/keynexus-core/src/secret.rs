use keynexus_types::NexusError;
use keynexus_types::limits::MAX_API_KEY_LEN;
use zeroize::Zeroize;

/// Validated borrowed view of caller-provided API key bytes.
///
/// Intentionally does not implement `Clone`, `Debug`, `Display`, or serialization.
pub struct SecretInput<'a> {
    bytes: &'a [u8],
}

impl<'a> SecretInput<'a> {
    /// Validates non-empty printable ASCII (`0x21..=0x7e`) bytes up to `MAX_API_KEY_LEN`.
    pub fn from_bytes(bytes: &'a [u8]) -> Result<Self, NexusError> {
        if bytes.is_empty() || bytes.len() > MAX_API_KEY_LEN {
            return Err(NexusError::InvalidSecretLength);
        }
        if bytes.iter().any(|&b| !(0x21..=0x7e).contains(&b)) {
            return Err(NexusError::InvalidSecretByte);
        }
        Ok(Self { bytes })
    }

    /// Re-borrows this validated secret view without copying or exposing raw bytes.
    #[must_use]
    pub const fn reborrow(&self) -> SecretInput<'_> {
        SecretInput { bytes: self.bytes }
    }

    pub(crate) const fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }
}

/// Fixed-capacity owned secret buffer stored inside a slot or write preparation.
///
/// Always zeroized on [`Self::clear`] and [`Drop`]. Never grows on the heap and
/// intentionally omits `Clone`, `Debug`, and `Display`.
pub struct SecretBuffer {
    bytes: [u8; MAX_API_KEY_LEN],
    len: usize,
}

impl SecretBuffer {
    /// Creates an empty zeroed buffer.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            bytes: [0u8; MAX_API_KEY_LEN],
            len: 0,
        }
    }

    /// Initializes a fixed-capacity buffer in place from validated [`SecretInput`].
    #[must_use]
    pub fn from_input(input: SecretInput<'_>) -> Self {
        let mut buffer = Self::empty();
        let src = input.as_bytes();
        buffer.bytes[..src.len()].copy_from_slice(src);
        buffer.len = src.len();
        buffer
    }

    /// Returns the number of active secret bytes (`0` when empty).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns true when no active bytes are stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Overwrites this buffer in place from `src`, clearing any previous tail bytes.
    pub fn copy_from_secret(&mut self, src: &Self) {
        self.clear();
        if src.len > 0 {
            self.bytes[..src.len].copy_from_slice(&src.bytes[..src.len]);
            self.len = src.len;
        }
    }

    /// Copies active bytes into `dst`, returning `BufferTooSmall` if `dst` cannot fit them.
    pub(crate) fn copy_into_slice(&self, dst: &mut [u8]) -> Result<usize, NexusError> {
        if self.len == 0 {
            return Err(NexusError::NoCurrentValue);
        }
        let target = dst.get_mut(..self.len).ok_or(NexusError::BufferTooSmall)?;
        target.copy_from_slice(&self.bytes[..self.len]);
        Ok(self.len)
    }

    /// Borrows the active validated bytes as a [`SecretInput`] for trusted local application
    /// without exposing raw slices (`G13` local persistence apply/recovery).
    pub fn as_secret_input(&self) -> Result<SecretInput<'_>, NexusError> {
        if self.len == 0 {
            return Err(NexusError::NoCurrentValue);
        }
        SecretInput::from_bytes(&self.bytes[..self.len])
    }

    /// Zeroizes active secret bytes and resets active length to zero.
    ///
    /// Maintains the invariant that `self.bytes[self.len..]` is always all zeros.
    pub fn clear(&mut self) {
        if self.len > 0 {
            self.bytes[..self.len].zeroize();
            self.len = 0;
        }
    }

    #[cfg(test)]
    pub(crate) fn raw_bytes_for_test(&self) -> &[u8; MAX_API_KEY_LEN] {
        &self.bytes
    }
}

impl Drop for SecretBuffer {
    fn drop(&mut self) {
        self.clear();
    }
}

/// Caller-owned fixed-capacity buffer dedicated to request authentication admission.
///
/// Separate from [`RevealBuffer`] so request-path credentials and UI viewing buffers
/// cannot be conflated (`rust-sdk.md`). Zeroized on [`Self::clear`] and [`Drop`].
pub struct AuthBuffer<const N: usize = MAX_API_KEY_LEN> {
    bytes: [u8; N],
    len: usize,
}

impl<const N: usize> AuthBuffer<N> {
    /// Creates an empty zeroed authentication buffer of fixed capacity `N`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bytes: [0u8; N],
            len: 0,
        }
    }

    /// Returns the fixed byte capacity `N`.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Returns the active admitted credential length (`0` when empty or cleared).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns true if no admitted bytes are currently stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the admitted credential bytes (empty slice when cleared).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// Zeroizes active credential bytes and sets length to zero.
    ///
    /// Because `bytes` is private and initialized to all zeros, `self.bytes[self.len..]`
    /// is always all zeros; zeroizing `..self.len` guarantees the entire backing array is zeroed
    /// while avoiding redundant full-capacity volatile wipes on empty or short-key hot paths.
    pub fn clear(&mut self) {
        if self.len > 0 {
            self.bytes[..self.len].zeroize();
            self.len = 0;
        }
    }

    pub(crate) fn write_from_secret(&mut self, secret: &SecretBuffer) -> Result<usize, NexusError> {
        self.clear();
        let written = secret.copy_into_slice(&mut self.bytes)?;
        self.len = written;
        Ok(written)
    }

    #[cfg(test)]
    pub(crate) fn dirty_for_test(&mut self, fill: u8) {
        self.bytes.fill(fill);
        self.len = N;
    }

    #[cfg(test)]
    pub(crate) fn backing_for_test(&self) -> &[u8; N] {
        &self.bytes
    }
}

impl<const N: usize> Default for AuthBuffer<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Drop for AuthBuffer<N> {
    fn drop(&mut self) {
        self.clear();
    }
}

/// Caller-owned fixed-capacity buffer dedicated to trusted local secret viewing.
///
/// Separate from [`AuthBuffer`]. Always cleared before any view check and zeroized on [`Drop`].
pub struct RevealBuffer<const N: usize = MAX_API_KEY_LEN> {
    bytes: [u8; N],
    len: usize,
}

impl<const N: usize> RevealBuffer<N> {
    /// Creates an empty zeroed reveal buffer of fixed capacity `N`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bytes: [0u8; N],
            len: 0,
        }
    }

    /// Returns the fixed byte capacity `N`.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Returns the active viewed credential length (`0` when empty or cleared).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns true if no viewed bytes are currently stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the viewed credential bytes (empty slice when cleared).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// Zeroizes active credential bytes and sets length to zero.
    ///
    /// Because `bytes` is private and initialized to all zeros, `self.bytes[self.len..]`
    /// is always all zeros; zeroizing `..self.len` guarantees the entire backing array is zeroed
    /// while avoiding redundant full-capacity volatile wipes on empty or short-key hot paths.
    pub fn clear(&mut self) {
        if self.len > 0 {
            self.bytes[..self.len].zeroize();
            self.len = 0;
        }
    }

    pub(crate) fn write_from_secret(&mut self, secret: &SecretBuffer) -> Result<usize, NexusError> {
        self.clear();
        let written = secret.copy_into_slice(&mut self.bytes)?;
        self.len = written;
        Ok(written)
    }

    /// Directly copies active bytes from another [`RevealBuffer`] without creating an
    /// intermediate stack secret buffer.
    pub(crate) fn copy_from_reveal<const M: usize>(
        &mut self,
        src: &RevealBuffer<M>,
    ) -> Result<usize, NexusError> {
        self.clear();
        if src.len == 0 {
            return Err(NexusError::NoCurrentValue);
        }
        let target = self
            .bytes
            .get_mut(..src.len)
            .ok_or(NexusError::BufferTooSmall)?;
        target.copy_from_slice(&src.bytes[..src.len]);
        self.len = src.len;
        Ok(src.len)
    }

    #[cfg(test)]
    pub(crate) fn dirty_for_test(&mut self, fill: u8) {
        self.bytes.fill(fill);
        self.len = N;
    }

    #[cfg(test)]
    pub(crate) fn backing_for_test(&self) -> &[u8; N] {
        &self.bytes
    }
}

impl<const N: usize> Default for RevealBuffer<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Drop for RevealBuffer<N> {
    fn drop(&mut self) {
        self.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::{AuthBuffer, RevealBuffer, SecretBuffer, SecretInput};

    #[test]
    fn active_prefix_zeroize_preserves_full_backing_zero_invariant() {
        let long = SecretBuffer::from_input(SecretInput::from_bytes(&[b'A'; 512]).unwrap());
        let short = SecretBuffer::from_input(SecretInput::from_bytes(&[b'B'; 16]).unwrap());

        let mut sec = SecretBuffer::empty();
        sec.copy_from_secret(&long);
        assert_eq!(sec.len(), 512);
        sec.copy_from_secret(&short);
        assert_eq!(sec.len(), 16);
        assert!(sec.raw_bytes_for_test()[16..].iter().all(|&b| b == 0));
        sec.clear();
        assert!(sec.raw_bytes_for_test().iter().all(|&b| b == 0));

        let mut auth = AuthBuffer::<1024>::new();
        auth.dirty_for_test(0x5a);
        auth.clear();
        assert!(auth.backing_for_test().iter().all(|&b| b == 0));
        auth.write_from_secret(&long).unwrap();
        assert_eq!(auth.len(), 512);
        auth.write_from_secret(&short).unwrap();
        assert_eq!(auth.len(), 16);
        assert!(auth.backing_for_test()[16..].iter().all(|&b| b == 0));
        auth.clear();
        assert!(auth.backing_for_test().iter().all(|&b| b == 0));

        let mut reveal = RevealBuffer::<1024>::new();
        reveal.dirty_for_test(0xa5);
        reveal.clear();
        assert!(reveal.backing_for_test().iter().all(|&b| b == 0));
        reveal.write_from_secret(&long).unwrap();
        reveal.write_from_secret(&short).unwrap();
        assert!(reveal.backing_for_test()[16..].iter().all(|&b| b == 0));

        let mut reveal_dst = RevealBuffer::<64>::new();
        assert_eq!(reveal_dst.copy_from_reveal(&reveal), Ok(16));
        assert_eq!(reveal_dst.as_bytes(), &[b'B'; 16]);
        assert!(reveal_dst.backing_for_test()[16..].iter().all(|&b| b == 0));
        reveal_dst.clear();
        assert!(reveal_dst.backing_for_test().iter().all(|&b| b == 0));

        reveal.clear();
        assert!(reveal.backing_for_test().iter().all(|&b| b == 0));
        assert_eq!(
            reveal_dst.copy_from_reveal(&reveal),
            Err(keynexus_types::NexusError::NoCurrentValue)
        );
    }
}
