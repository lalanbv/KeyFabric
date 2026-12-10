use std::collections::HashSet;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use keynexus_types::NexusError;

static GLOBAL_ID_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Generates a non-zero 16-byte opaque identifier that never repeats within the process.
pub(crate) fn next_unique_bytes() -> [u8; 16] {
    let seq = GLOBAL_ID_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut h1 = RandomState::new().build_hasher();
    h1.write_u64(seq);
    let lo = h1.finish();
    let mut h2 = RandomState::new().build_hasher();
    h2.write_u64(seq ^ 0x9e37_79b9_7f4a_7c15);
    let hi = h2.finish();

    // Mix counter directly into the first 8 bytes and randomized bits into the second 8 bytes
    // so uniqueness is guaranteed monotonically even without OS entropy retries.
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&seq.to_be_bytes());
    bytes[8..].copy_from_slice(&(lo ^ hi.rotate_left(17)).to_be_bytes());
    bytes
}

/// Bounded per-scope registry of issued 16-byte identifiers (`27-runtime-lifecycle-contract.md` §1).
///
/// Identifiers are never reused within the scope; exhausting `max_issued` rejects
/// new allocations with [`NexusError::CapacityExhausted`] without evicting old records.
pub(crate) struct IssuedIdRegistry {
    max_issued: usize,
    issued: Mutex<HashSet<[u8; 16]>>,
}

impl IssuedIdRegistry {
    pub(crate) fn new(max_issued: usize) -> Self {
        Self {
            max_issued,
            issued: Mutex::new(HashSet::new()),
        }
    }

    pub(crate) fn issue(&self) -> Result<[u8; 16], NexusError> {
        let mut issued = self.issued.lock().map_err(|_| NexusError::Unavailable)?;
        if issued.len() >= self.max_issued {
            return Err(NexusError::CapacityExhausted);
        }
        loop {
            let candidate = next_unique_bytes();
            if issued.insert(candidate) {
                return Ok(candidate);
            }
        }
    }

    pub(crate) fn reserve_explicit(&self, id: [u8; 16]) -> Result<(), NexusError> {
        let mut issued = self.issued.lock().map_err(|_| NexusError::Unavailable)?;
        if issued.contains(&id) {
            return Err(NexusError::AlreadyExists);
        }
        if issued.len() >= self.max_issued {
            return Err(NexusError::CapacityExhausted);
        }
        issued.insert(id);
        Ok(())
    }
}
