use std::collections::HashSet;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use keynexus_types::{HostRunId, NexusError};

static NEXT_ATTEMPT_SEQUENCE: AtomicU64 = AtomicU64::new(1);

pub(crate) fn next_sequence(counter: &AtomicU64) -> Result<u64, NexusError> {
    let mut current = counter.load(Ordering::Relaxed);
    loop {
        let next = current
            .checked_add(1)
            .ok_or(NexusError::CapacityExhausted)?;
        match counter.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return Ok(current),
            Err(observed) => current = observed,
        }
    }
}

/// Generates a fixed-memory identifier for one local dispatch attempt.
///
/// The random host-run prefix separates runtimes; the monotonically increasing suffix makes
/// attempts unique within this process without a lock, heap allocation, or entropy call on the
/// dispatch preparation path.
pub(crate) fn next_attempt_bytes(host_run_id: HostRunId) -> Result<[u8; 16], NexusError> {
    let sequence = next_sequence(&NEXT_ATTEMPT_SEQUENCE)?;
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&host_run_id.as_bytes()[..8]);
    bytes[8..].copy_from_slice(&sequence.to_be_bytes());
    Ok(bytes)
}

pub(crate) fn random_id() -> Result<[u8; 16], NexusError> {
    let mut candidate = [0; 16];
    getrandom::getrandom(&mut candidate).map_err(|_| NexusError::Unavailable)?;
    Ok(candidate)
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
        for _ in 0..8 {
            let candidate = random_id()?;
            match self.reserve_explicit(candidate) {
                Ok(()) => return Ok(candidate),
                Err(NexusError::AlreadyExists) => continue,
                Err(error) => return Err(error),
            }
        }
        Err(NexusError::Unavailable)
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

    #[cfg(feature = "control")]
    pub(crate) fn issue_with_candidate(&self, candidate: [u8; 16]) -> Result<[u8; 16], NexusError> {
        match self.reserve_explicit(candidate) {
            Ok(()) => Ok(candidate),
            Err(NexusError::AlreadyExists) => self.issue(),
            Err(error) => Err(error),
        }
    }

    #[cfg(feature = "control")]
    pub(crate) fn has_capacity(&self) -> bool {
        self.issued
            .lock()
            .map(|g| g.len() < self.max_issued)
            .unwrap_or(false)
    }

    pub(crate) fn reserve(&self) -> Result<IssuedIdReservation<'_>, NexusError> {
        let id = self.issue()?;
        Ok(IssuedIdReservation {
            registry: self,
            id,
            committed: false,
        })
    }

    pub(crate) fn len(&self) -> usize {
        self.issued.lock().map(|g| g.len()).unwrap_or(0)
    }
}

/// RAII reservation of one unique 16-byte identifier from [`IssuedIdRegistry`].
///
/// Acquired lock-outside before taking business locks or [`keynexus_core::CommitPermit`]s:
/// - Calling [`Self::commit`] marks the ID permanently issued with zero locks, zero allocations,
///   and zero I/O (safe inside a `CommitPermit`).
/// - Dropping without committing returns the reserved ID to the registry so rejected or
///   conflicted retries never burn bounded ID quota.
pub(crate) struct IssuedIdReservation<'a> {
    registry: &'a IssuedIdRegistry,
    id: [u8; 16],
    committed: bool,
}

impl IssuedIdReservation<'_> {
    #[inline]
    pub(crate) const fn id(&self) -> [u8; 16] {
        self.id
    }

    #[inline]
    pub(crate) fn commit(mut self) -> [u8; 16] {
        self.committed = true;
        self.id
    }
}

impl Drop for IssuedIdReservation<'_> {
    fn drop(&mut self) {
        if !self.committed {
            if let Ok(mut issued) = self.registry.issued.lock() {
                issued.remove(&self.id);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_unpublished_reservations_return_capacity() {
        let registry = IssuedIdRegistry::new(1);
        let reservation = registry.reserve().unwrap();
        assert_eq!(
            registry.reserve().err(),
            Some(NexusError::CapacityExhausted)
        );
        drop(reservation);
        assert_eq!(registry.len(), 0);
        let reservation = registry.reserve().unwrap();
        let id = reservation.id();
        reservation.commit();
        assert_eq!(
            registry.reserve_explicit(id),
            Err(NexusError::AlreadyExists)
        );
        assert_eq!(
            registry.reserve().err(),
            Some(NexusError::CapacityExhausted)
        );
    }
}
