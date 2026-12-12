use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use keynexus_types::{NexusError, PoolWatermarkSnapshot};

/// Lock-free fixed-capacity resource pool with zero-allocation reservation, release,
/// peak watermark tracking, and rejection counting (`Contracts/0/runtime-budgets.md`).
pub struct BoundedPool {
    capacity: usize,
    in_use: AtomicUsize,
    peak_in_use: AtomicUsize,
    rejections: AtomicU64,
}

impl BoundedPool {
    /// Creates a bounded pool with `capacity` total slots.
    #[must_use]
    pub fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            capacity,
            in_use: AtomicUsize::new(0),
            peak_in_use: AtomicUsize::new(0),
            rejections: AtomicU64::new(0),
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

    /// Returns the peak number of simultaneously reserved slots observed since creation.
    #[must_use]
    pub fn peak_in_use(&self) -> usize {
        self.peak_in_use.load(Ordering::Acquire)
    }

    /// Returns the cumulative number of capacity rejections observed since creation.
    #[must_use]
    pub fn rejections(&self) -> u64 {
        self.rejections.load(Ordering::Acquire)
    }

    /// Returns a non-secret [`PoolWatermarkSnapshot`] for observability and release checks.
    #[must_use]
    pub fn watermark(&self) -> PoolWatermarkSnapshot {
        let in_use = self.in_use.load(Ordering::Acquire);
        let peak_in_use = self.peak_in_use.load(Ordering::Acquire).max(in_use);
        PoolWatermarkSnapshot {
            capacity: self.capacity,
            in_use,
            peak_in_use,
            rejections: self.rejections.load(Ordering::Acquire),
        }
    }

    /// Reserves one slot without blocking, returning [`NexusError::CapacityExhausted`] when full.
    pub fn try_reserve(self: &Arc<Self>) -> Result<PoolLease, NexusError> {
        let mut current = self.in_use.load(Ordering::Acquire);
        loop {
            if current >= self.capacity {
                self.rejections.fetch_add(1, Ordering::Relaxed);
                return Err(NexusError::CapacityExhausted);
            }
            let next = current + 1;
            match self.in_use.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.peak_in_use.fetch_max(next, Ordering::Relaxed);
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
