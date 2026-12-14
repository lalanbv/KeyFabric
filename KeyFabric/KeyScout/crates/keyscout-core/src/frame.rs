use zeroize::Zeroize;

/// Largest body the contract accepts.
pub const MAX_BODY_BYTES: usize = 16_384;
/// Length prefix plus the largest body.
pub const MAX_FRAME_BYTES: usize = 4 + MAX_BODY_BYTES;

/// One outgoing frame: 4-byte big-endian body length followed by the UTF-8 JSON body.
///
/// Allocated once and reused. Write bodies may carry an API key, so the whole buffer is
/// wiped on [`Self::clear`], on a failed encode and on drop. `Debug` never shows content.
pub struct FrameBuffer {
    bytes: Box<[u8]>,
    len: usize,
}

impl FrameBuffer {
    #[must_use]
    pub fn new() -> Self {
        Self {
            bytes: vec![0u8; MAX_FRAME_BYTES].into_boxed_slice(),
            len: 0,
        }
    }

    /// The encoded frame, including the length prefix. Empty after `clear`.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Wipes the previous frame.
    pub fn clear(&mut self) {
        self.bytes[..self.len].zeroize();
        self.len = 0;
    }

    pub(crate) fn begin(&mut self) {
        self.clear();
        self.len = 4;
    }

    pub(crate) fn push(&mut self, data: &[u8]) -> Result<(), Overflow> {
        let end = self.len.checked_add(data.len()).ok_or(Overflow)?;
        if end > self.bytes.len() {
            return Err(Overflow);
        }
        self.bytes[self.len..end].copy_from_slice(data);
        self.len = end;
        Ok(())
    }

    pub(crate) fn finish(&mut self) -> Result<(), Overflow> {
        let body = self.len - 4;
        if body == 0 || body > MAX_BODY_BYTES {
            return Err(Overflow);
        }
        let prefix = u32::try_from(body).map_err(|_| Overflow)?.to_be_bytes();
        self.bytes[..4].copy_from_slice(&prefix);
        Ok(())
    }
}

impl Default for FrameBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for FrameBuffer {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl core::fmt::Debug for FrameBuffer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Even the length would hint at a key's length, so show nothing.
        f.write_str("FrameBuffer(..)")
    }
}

#[derive(Debug)]
pub(crate) struct Overflow;
