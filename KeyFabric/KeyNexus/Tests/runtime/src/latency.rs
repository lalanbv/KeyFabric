//! Latency sampling and nearest-rank percentiles.
//!
//! An operation returns its own sample in nanoseconds, so one sampler serves
//! wall-clock latency, lock wait or any other per-operation duration. Sample
//! buffers are reserved before measuring and never grow inside a round.

use std::io;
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

/// All workers initialize and finish warming up before any record samples.
/// Returns the sample vectors in worker order, or an error for a failed round.
pub fn sample_contended<State>(
    threads: usize,
    warmup: usize,
    per_thread: usize,
    init: impl Fn(usize) -> State + Sync,
    op: impl Fn(&mut State) -> u64 + Sync,
) -> io::Result<Vec<Vec<u64>>> {
    crate::contention::run(
        threads,
        |index| {
            let mut state = init(index);
            let mut buf = Vec::new();
            buf.try_reserve_exact(per_thread)
                .map_err(io::Error::other)?;
            for _ in 0..warmup {
                std::hint::black_box(op(&mut state));
            }
            Ok((state, buf))
        },
        |(mut state, mut buf)| {
            sample(&mut buf, 0, per_thread, || op(&mut state))
                .expect("buffer was reserved for the round");
            buf
        },
    )
}

/// Cost and granularity of one `Instant` pair around an empty body.
pub struct TimerFloor {
    pub summary: Summary,
    /// Smallest non-zero sample observed in this round, not a clock guarantee.
    pub granularity: Option<u64>,
}

/// Measures [`TimerFloor`]. Report it next to every round: results close to
/// it measure the timer, not the subject.
pub fn timer_floor(warmup: usize, n: usize) -> Option<TimerFloor> {
    let mut buf = Vec::new();
    buf.try_reserve_exact(n).ok()?;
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
