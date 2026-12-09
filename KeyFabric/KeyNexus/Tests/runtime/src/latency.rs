//! Latency sampling and nearest-rank percentiles.
//!
//! An operation returns its own sample in nanoseconds, so one sampler serves
//! wall-clock latency, lock wait or any other per-operation duration. Sample
//! buffers are reserved before measuring and never grow inside a round.

use std::sync::Barrier;
use std::time::Instant;

/// Nanoseconds since `start`, saturating at `u64::MAX`.
pub fn elapsed_ns(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

/// Order statistics of one round, in nanoseconds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Summary {
    pub samples: usize,
    pub min: u64,
    pub p50: u64,
    pub p95: u64,
    pub p99: u64,
    pub max: u64,
}

/// Nearest-rank percentile of ascending `sorted`, with `per_mille` in
/// `1..=1000`: the smallest sample with at least that share of samples at or
/// below it, i.e. rank `ceil(per_mille × n / 1000)`. No interpolation, so
/// every reported value is an observed sample.
pub fn nearest_rank(sorted: &[u64], per_mille: u32) -> Option<u64> {
    if sorted.is_empty() || !(1..=1000).contains(&per_mille) {
        return None;
    }
    let n = sorted.len() as u128;
    let rank = (u128::from(per_mille) * n).div_ceil(1000);
    let index = usize::try_from(rank).ok()?.clamp(1, sorted.len()) - 1;
    Some(sorted[index])
}

/// Sorts `samples` in place and summarizes them; `None` when empty.
pub fn summarize(samples: &mut [u64]) -> Option<Summary> {
    samples.sort_unstable();
    Some(Summary {
        samples: samples.len(),
        min: *samples.first()?,
        p50: nearest_rank(samples, 500)?,
        p95: nearest_rank(samples, 950)?,
        p99: nearest_rank(samples, 990)?,
        max: *samples.last()?,
    })
}

/// The buffer cannot hold a round without growing.
#[derive(Debug, Eq, PartialEq)]
pub struct CapacityTooSmall {
    pub needed: usize,
    pub capacity: usize,
}

/// Runs `warmup` discarded operations, then records `n` samples into `buf`,
/// which must already have capacity `n` so that recording never allocates.
pub fn sample(
    buf: &mut Vec<u64>,
    warmup: usize,
    n: usize,
    mut op: impl FnMut() -> u64,
) -> Result<(), CapacityTooSmall> {
    if buf.capacity() < n {
        return Err(CapacityTooSmall {
            needed: n,
            capacity: buf.capacity(),
        });
    }
    buf.clear();
    for _ in 0..warmup {
        std::hint::black_box(op());
    }
    for _ in 0..n {
        let value = op();
        buf.push(value);
    }
    Ok(())
}

/// Runs `op` on `threads` threads that start each phase together: all finish
/// `warmup` before any records, then each records `per_thread` samples. Each
/// thread builds its own state with `init(thread_index)` before the first
/// phase, so per-thread buffers need no sharing. Returns the per-thread
/// sample vectors in thread order.
pub fn sample_contended<S, I, F>(
    threads: usize,
    warmup: usize,
    per_thread: usize,
    init: I,
    op: F,
) -> Vec<Vec<u64>>
where
    I: Fn(usize) -> S + Sync,
    F: Fn(&mut S) -> u64 + Sync,
{
    let barrier = Barrier::new(threads);
    let (barrier, init, op) = (&barrier, &init, &op);
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..threads)
            .map(|index| {
                scope.spawn(move || {
                    let ready = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        (init(index), Vec::with_capacity(per_thread))
                    }));
                    barrier.wait();
                    let warmed = ready.and_then(|(mut state, buf)| {
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            for _ in 0..warmup {
                                std::hint::black_box(op(&mut state));
                            }
                            (state, buf)
                        }))
                    });
                    barrier.wait();
                    let (mut state, mut buf) =
                        warmed.unwrap_or_else(|payload| std::panic::resume_unwind(payload));
                    sample(&mut buf, 0, per_thread, || op(&mut state))
                        .expect("buffer was reserved for the round");
                    buf
                })
            })
            .collect();
        workers
            .into_iter()
            .map(|worker| worker.join().expect("sampling thread panicked"))
            .collect()
    })
}

/// Cost and granularity of one `Instant` pair around an empty body.
pub struct TimerFloor {
    pub summary: Summary,
    /// Smallest non-zero reading: the clock's effective tick on this machine,
    /// if any reading was non-zero. Samples are multiples of it, so operations
    /// shorter than one tick cannot be resolved individually.
    pub granularity: Option<u64>,
}

/// Measures [`TimerFloor`]. Report it next to every round: results close to
/// it measure the timer, not the subject.
pub fn timer_floor(warmup: usize, n: usize) -> Option<TimerFloor> {
    let mut buf = Vec::with_capacity(n);
    sample(&mut buf, warmup, n, || {
        let start = Instant::now();
        std::hint::black_box(());
        elapsed_ns(start)
    })
    .ok()?;
    let summary = summarize(&mut buf)?;
    let granularity = buf.iter().copied().find(|&sample| sample > 0);
    Some(TimerFloor {
        summary,
        granularity,
    })
}
