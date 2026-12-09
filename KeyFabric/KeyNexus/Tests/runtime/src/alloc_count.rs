//! Per-thread allocation counting for the zero-heap-allocation gate.
//!
//! A binary opts in with
//! `#[global_allocator] static GLOBAL: CountingAllocator = CountingAllocator;`
//! and nothing else changes. Counts are kept per thread, so concurrent test
//! threads cannot pollute a measurement window, and allocations a subject
//! delegates to another thread are not attributed to it: a subject that hands
//! work to other threads needs those threads measured as well.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;
use std::io;

/// Calls into the global allocator observed on one thread.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AllocCounts {
    pub alloc: u64,
    pub alloc_zeroed: u64,
    pub realloc: u64,
    pub dealloc: u64,
}

impl AllocCounts {
    const ZERO: Self = Self {
        alloc: 0,
        alloc_zeroed: 0,
        realloc: 0,
        dealloc: 0,
    };

    /// Calls that obtain or resize memory: `alloc`, `alloc_zeroed` and
    /// `realloc`. These are what the gate forbids; `dealloc` is reported only.
    pub fn allocations(self) -> u64 {
        self.alloc + self.alloc_zeroed + self.realloc
    }

    fn since(self, earlier: Self) -> Self {
        Self {
            alloc: self.alloc.wrapping_sub(earlier.alloc),
            alloc_zeroed: self.alloc_zeroed.wrapping_sub(earlier.alloc_zeroed),
            realloc: self.realloc.wrapping_sub(earlier.realloc),
            dealloc: self.dealloc.wrapping_sub(earlier.dealloc),
        }
    }

    fn add(&mut self, other: Self) {
        self.alloc += other.alloc;
        self.alloc_zeroed += other.alloc_zeroed;
        self.realloc += other.realloc;
        self.dealloc += other.dealloc;
    }
}

thread_local! {
    // Const-initialized and without a destructor, so the allocator can touch
    // it at any point of a thread's life without allocating or re-entering.
    static COUNTS: Cell<AllocCounts> = const { Cell::new(AllocCounts::ZERO) };
}

fn record(update: impl FnOnce(&mut AllocCounts)) {
    let _ = COUNTS.try_with(|cell| {
        let mut counts = cell.get();
        update(&mut counts);
        cell.set(counts);
    });
}

/// Delegates to [`System`] and counts each entry point separately. The default
/// `alloc_zeroed` and `realloc` would route through `alloc`; overriding them
/// keeps every call counted exactly once under its own name.
pub struct CountingAllocator;

#[allow(unsafe_code)]
// SAFETY: every method forwards its arguments unchanged to `System`, which
// upholds the `GlobalAlloc` contract; counting touches only thread-local state.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record(|counts| counts.alloc += 1);
        // SAFETY: the caller's guarantees for `layout` carry over unchanged.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record(|counts| counts.alloc_zeroed += 1);
        // SAFETY: as for `alloc`.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record(|counts| counts.realloc += 1);
        // SAFETY: `ptr` and `layout` came from this allocator, which is `System`.
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        record(|counts| counts.dealloc += 1);
        // SAFETY: `ptr` and `layout` came from this allocator, which is `System`.
        unsafe { System.dealloc(ptr, layout) }
    }
}

/// Running totals for the current thread.
pub fn thread_counts() -> AllocCounts {
    COUNTS.try_with(Cell::get).unwrap_or_default()
}

/// Whether [`CountingAllocator`] is this binary's global allocator. Without
/// it every count stays zero and a gate would pass vacuously, so a gate run
/// must check this first and fail when it is false.
pub fn counter_installed() -> bool {
    let before = thread_counts();
    drop(black_box(Box::new(black_box(0_u64))));
    thread_counts().since(before).alloc > 0
}

/// Result of counting allocations one operation at a time.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GateCount {
    /// Measured operations, excluding warm-up.
    pub ops: u64,
    /// Operations whose own window saw at least one allocation.
    pub ops_with_allocations: u64,
    /// Largest number of allocations in a single operation's window.
    pub max_allocations_per_op: u64,
    /// Zero-based index in measurement order (thread merge order for a group).
    pub first_offending_op: Option<u64>,
    /// Sums over all measured windows, `dealloc` included.
    pub total: AllocCounts,
}

impl GateCount {
    /// Zero allocations in every single operation, not merely on average.
    pub fn passes(&self) -> bool {
        self.ops > 0 && self.ops_with_allocations == 0
    }

    /// Combines per-thread results of one contended run.
    pub fn merge(&mut self, other: &Self) {
        if self.first_offending_op.is_none() {
            self.first_offending_op = other.first_offending_op.map(|index| self.ops + index);
        }
        self.ops += other.ops;
        self.ops_with_allocations += other.ops_with_allocations;
        self.max_allocations_per_op = self
            .max_allocations_per_op
            .max(other.max_allocations_per_op);
        self.total.add(other.total);
    }
}

/// Runs `warmup` unmeasured operations, then `ops` operations, each in its own
/// counting window on the calling thread.
pub fn count_per_op(warmup: u64, ops: u64, mut op: impl FnMut()) -> GateCount {
    for _ in 0..warmup {
        op();
    }
    let mut result = GateCount {
        ops,
        ..GateCount::default()
    };
    for index in 0..ops {
        let before = thread_counts();
        op();
        let delta = thread_counts().since(before);
        result.total.add(delta);
        let allocations = delta.allocations();
        if allocations > 0 {
            result.ops_with_allocations += 1;
            result.max_allocations_per_op = result.max_allocations_per_op.max(allocations);
            result.first_offending_op.get_or_insert(index);
        }
    }
    result
}

/// Counts a contended round only once every worker has finished warming up.
pub fn count_contended<State>(
    threads: usize,
    warmup: u64,
    ops: u64,
    init: impl Fn(usize) -> State + Sync,
    op: impl Fn(&mut State) + Sync,
) -> io::Result<GateCount> {
    let results = crate::contention::run(
        threads,
        |index| {
            let mut state = init(index);
            for _ in 0..warmup {
                op(&mut state);
            }
            Ok(state)
        },
        |mut state| count_per_op(0, ops, || op(&mut state)),
    )?;
    let mut merged = GateCount::default();
    for result in results {
        merged.merge(&result);
    }
    Ok(merged)
}

#[cfg(test)]
mod tests {
    // The library's unit-test binary does not install the counter, which is
    // exactly the case `counter_installed` must catch.
    #[test]
    fn uninstalled_counter_is_detected() {
        assert!(!super::counter_installed());
        let result = super::count_per_op(0, 10, || {
            std::hint::black_box(Box::new(1_u8));
        });
        assert!(result.passes(), "vacuous pass is why the check exists");
    }
}
