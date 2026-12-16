use zeroize::Zeroize;

/// Largest API key the contract allows.
pub const MAX_KEY_BYTES: usize = 4_096;

/// Destination for the one key a `GetKey` reply carries.
///
/// Allocated once. The decoder clears it before writing and again if the reply turns out
/// invalid, so it never holds a key from a rejected frame. Wiped on [`Self::clear`] and on
/// drop; `Debug` shows nothing. It always has room for the longest allowed key, so no key
/// fails to fit. `TargetSession::receive_key` decides whether the key is handed over; the
/// caller clears it when the view ends.
pub struct RevealBuffer {
    bytes: Box<[u8]>,
    len: usize,
}

impl RevealBuffer {
    #[must_use]
    pub fn new() -> Self {
        Self {
            bytes: vec![0u8; MAX_KEY_BYTES].into_boxed_slice(),
            len: 0,
        }
    }

    /// The key from the last accepted `GetKey` reply, or empty.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn clear(&mut self) {
        self.bytes.zeroize();
        self.len = 0;
    }

    pub(crate) fn space(&mut self) -> &mut [u8] {
        self.clear();
        &mut self.bytes
    }

    pub(crate) fn set_len(&mut self, len: usize) {
        self.len = len.min(self.bytes.len());
    }

    #[cfg(test)]
    pub(crate) fn raw_for_test(&self) -> &[u8] {
        &self.bytes
    }
}

impl Default for RevealBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for RevealBuffer {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl core::fmt::Debug for RevealBuffer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RevealBuffer(..)")
    }
}
