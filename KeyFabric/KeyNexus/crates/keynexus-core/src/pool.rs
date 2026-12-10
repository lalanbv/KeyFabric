use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use keynexus_types::NexusError;

/// Lock-free fixed-capacity resource pool with zero-allocation reservation and release.
pub struct BoundedPool {
    capacity: usize,
    in_use: AtomicUsize,
}

impl BoundedPool {
    /// Creates a bounded pool with `capacity` total slots.
    #[must_use]
    pub fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            capacity,
            in_use: AtomicUsize::new(0),
        })
    }

    /// Returns the configured maximum capacity.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns the number of currently reserved slots.
    #[must_use]
    pub fn in_use(&self) -> usize {
        self.in_use.load(Ordering::Acquire)
    }

    /// Reserves one slot without blocking, returning [`NexusError::CapacityExhausted`] when full.
    pub fn try_reserve(self: &Arc<Self>) -> Result<PoolLease, NexusError> {
        let mut current = self.in_use.load(Ordering::Acquire);
        loop {
            if current >= self.capacity {
                return Err(NexusError::CapacityExhausted);
            }
            match self.in_use.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(PoolLease {
                        pool: Arc::clone(self),
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }
}

/// RAII reservation handle that automatically returns its slot to [`BoundedPool`] on drop.
pub struct PoolLease {
    pool: Arc<BoundedPool>,
}

impl Drop for PoolLease {
    fn drop(&mut self) {
        let prev = self.pool.in_use.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(prev > 0, "pool lease count underflowed");
    }
}
