// KF-05 performance-baseline method: checks that the measuring harness itself
// is trustworthy (counts every allocation kind per operation and per thread,
// never averages an allocation away, computes nearest-rank percentiles and
// records rounds without allocating) and that the stand-in subject is
// allocation-free in every scenario. These are method checks, not KeyNexus
// performance results.
use std::hint::black_box;
use std::sync::Barrier;
use std::sync::atomic::{AtomicBool, Ordering};

use keynexus_runtime_check::alloc_count::{self, CountingAllocator, GateCount};
use keynexus_runtime_check::latency::{self, CapacityTooSmall, Summary};
use keynexus_runtime_check::stand_in::{
    Admission, KEY_CAPACITY, Rejection, Scenario, StandInSlot, admit_and_clear, synthetic_key,
};

#[global_allocator]
static GLOBAL: CountingAllocator = CountingAllocator;

#[test]
fn counter_is_installed_in_this_binary() {
    assert!(alloc_count::counter_installed());
}

#[test]
fn each_allocation_kind_is_counted_under_its_own_name() {
    let boxed = alloc_count::count_per_op(0, 1, || {
        drop(black_box(Box::new(black_box(7_u64))));
    });
    assert_eq!((boxed.total.alloc, boxed.total.dealloc), (1, 1));

    let zeroed = alloc_count::count_per_op(0, 1, || {
        drop(black_box(vec![0_u8; black_box(64)]));
    });
    assert_eq!(zeroed.total.alloc_zeroed, 1);
    assert_eq!(zeroed.total.alloc, 0);

    let mut grown: Vec<u8> = Vec::with_capacity(1);
    let resized = alloc_count::count_per_op(0, 1, || {
        grown.extend_from_slice(black_box(&[1_u8; 32]));
    });
    assert_eq!(resized.total.realloc, 1);
    assert_eq!(resized.total.allocations(), 1);
    assert!(!resized.passes());
}

#[test]
fn a_rare_allocation_fails_the_gate_however_many_clean_operations_surround_it() {
    let mut calls = 0_u64;
    let result = alloc_count::count_per_op(10, 10_000, || {
        calls += 1;
        if calls == 10 + 7_777 {
            drop(black_box(Box::new(black_box(1_u8))));
        }
    });
    assert_eq!(result.ops, 10_000);
    assert_eq!(result.ops_with_allocations, 1);
    assert_eq!(result.max_allocations_per_op, 1);
    assert_eq!(result.first_offending_op, Some(7_776));
    assert!(!result.passes());
}

#[test]
fn warm_up_allocations_are_excluded_from_the_count() {
    let mut first = true;
    let result = alloc_count::count_per_op(1, 100, || {
        if std::mem::take(&mut first) {
            drop(black_box(Box::new(black_box(1_u8))));
        }
    });
    assert!(result.passes());
}

#[test]
fn an_empty_measurement_does_not_pass() {
    assert!(!alloc_count::count_per_op(0, 0, || {}).passes());
}

#[test]
fn allocations_on_other_threads_do_not_enter_this_threads_window() {
    let stop = AtomicBool::new(false);
    let started = Barrier::new(2);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            started.wait();
            while !stop.load(Ordering::Relaxed) {
                drop(black_box(vec![1_u8; 128]));
            }
        });
        started.wait();
        let result = alloc_count::count_per_op(0, 50_000, || {
            black_box(());
        });
        stop.store(true, Ordering::Relaxed);
        assert!(result.passes(), "{result:?}");
    });
}

#[test]
fn merged_contention_results_keep_any_offending_thread() {
    let clean = GateCount {
        ops: 10,
        ..GateCount::default()
    };
    let dirty = alloc_count::count_per_op(0, 3, || {
        drop(black_box(Box::new(black_box(1_u8))));
    });
    let mut merged = clean;
    merged.merge(&dirty);
    merged.merge(&clean);
    assert_eq!(merged.ops, 23);
    assert_eq!(merged.ops_with_allocations, 3);
    assert!(!merged.passes());
}

#[test]
fn nearest_rank_matches_the_written_definition() {
    let ascending: Vec<u64> = (1..=100).collect();
    assert_eq!(latency::nearest_rank(&ascending, 500), Some(50));
    assert_eq!(latency::nearest_rank(&ascending, 950), Some(95));
    assert_eq!(latency::nearest_rank(&ascending, 990), Some(99));
    assert_eq!(latency::nearest_rank(&ascending, 1000), Some(100));
    assert_eq!(latency::nearest_rank(&ascending, 1), Some(1));

    // ceil(0.99 × 1001) = 991: never rounds down to a faster sample.
    let thousand_and_one: Vec<u64> = (1..=1001).collect();
    assert_eq!(latency::nearest_rank(&thousand_and_one, 990), Some(991));

    assert_eq!(latency::nearest_rank(&[42], 990), Some(42));
    assert_eq!(latency::nearest_rank(&[], 500), None);
    assert_eq!(latency::nearest_rank(&ascending, 0), None);
    assert_eq!(latency::nearest_rank(&ascending, 1001), None);
}

#[test]
fn summary_reports_observed_order_statistics() {
    // 98 fast samples and two slow ones: p99 lands on a slow sample.
    let mut samples: Vec<u64> = std::iter::repeat_n(100, 98).chain([5_000, 9_000]).collect();
    samples.reverse();
    let summary = latency::summarize(&mut samples).expect("non-empty");
    assert_eq!(
        summary,
        Summary {
            samples: 100,
            min: 100,
            p50: 100,
            p95: 100,
            p99: 5_000,
            max: 9_000,
        }
    );
    assert_eq!(latency::summarize(&mut []), None);
}

#[test]
fn recording_a_round_does_not_allocate_or_grow_the_buffer() {
    let mut buf = Vec::with_capacity(1_000);
    let capacity = buf.capacity();
    let before = alloc_count::thread_counts();
    let mut next = 0_u64;
    latency::sample(&mut buf, 10, 1_000, || {
        next += 1;
        next
    })
    .expect("capacity reserved");
    let during = alloc_count::thread_counts();
    assert_eq!(during.allocations(), before.allocations());
    assert_eq!(buf.capacity(), capacity);
    assert_eq!(buf.len(), 1_000);
    assert_eq!(buf.first(), Some(&11), "warm-up samples are discarded");
}

#[test]
fn a_round_that_would_grow_the_buffer_is_refused() {
    let mut buf = Vec::with_capacity(10);
    let capacity = buf.capacity();
    let refused = latency::sample(&mut buf, 0, capacity + 1, || 0);
    assert_eq!(
        refused,
        Err(CapacityTooSmall {
            needed: capacity + 1,
            capacity,
        })
    );
    assert!(buf.is_empty());
}

#[test]
fn contended_sampling_returns_every_threads_samples() {
    let per_thread = latency::sample_contended(4, 5, 100, |index| index as u64, |state| *state);
    assert_eq!(per_thread.len(), 4);
    for (index, samples) in per_thread.iter().enumerate() {
        assert_eq!(samples.len(), 100);
        assert!(samples.iter().all(|&sample| sample == index as u64));
    }
}

#[test]
fn timer_floor_is_measurable() {
    let floor = latency::timer_floor(10, 1_000).expect("samples");
    let summary = floor.summary;
    assert_eq!(summary.samples, 1_000);
    assert!(summary.min <= summary.p50 && summary.p50 <= summary.p99 && summary.p99 <= summary.max);
    if let Some(tick) = floor.granularity {
        assert!(tick > 0 && tick <= summary.max);
    }
}

#[test]
fn stand_in_outcomes_follow_the_scenarios() {
    let mut out = vec![0_u8; KEY_CAPACITY];
    for scenario in Scenario::ALL {
        let slot = scenario.prepare();
        out.fill(0xA5);
        let outcome = slot.admit_into(&mut out);
        assert_eq!(outcome, scenario.expected(), "{}", scenario.name());
        match outcome {
            Admission::Admitted(len) => {
                assert_eq!(&out[..len], &synthetic_key(len)[..]);
                assert!(out[len..].iter().all(|&byte| byte == 0xA5));
            }
            Admission::Rejected(_) => {
                assert!(
                    out.iter().all(|&byte| byte == 0xA5),
                    "rejection wrote output"
                );
            }
        }
    }
}

#[test]
fn stand_in_rejects_a_short_buffer_and_stops_after_revocation() {
    let slot = Scenario::Admit256.prepare();
    let mut short = [0_u8; 255];
    assert_eq!(
        slot.admit_into(&mut short),
        Admission::Rejected(Rejection::BufferTooSmall)
    );
    assert!(short.iter().all(|&byte| byte == 0));

    let mut out = [0_u8; 256];
    assert_eq!(slot.admit_into(&mut out), Admission::Admitted(256));
    slot.revoke();
    out.fill(0);
    assert_eq!(
        slot.admit_into(&mut out),
        Admission::Rejected(Rejection::Revoked)
    );
    assert!(out.iter().all(|&byte| byte == 0));
    assert_eq!(slot.observations(), (1, 2));
}

#[test]
fn stand_in_is_allocation_free_in_every_scenario() {
    let mut out = vec![0_u8; KEY_CAPACITY];
    for scenario in Scenario::ALL {
        let slot = scenario.prepare();
        let expected = scenario.expected();
        let result = alloc_count::count_per_op(100, 2_000, || {
            admit_and_clear(&slot, &mut out, expected);
        });
        assert!(result.passes(), "{}: {result:?}", scenario.name());
    }
}

#[test]
fn stand_in_is_allocation_free_under_same_slot_contention() {
    const THREADS: usize = 8;
    let slot = Scenario::Admit256.prepare();
    let expected = Scenario::Admit256.expected();
    let barrier = Barrier::new(THREADS);
    let (slot, barrier): (&StandInSlot, &Barrier) = (&slot, &barrier);
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..THREADS)
            .map(|_| {
                scope.spawn(move || {
                    let mut out = vec![0_u8; KEY_CAPACITY];
                    barrier.wait();
                    alloc_count::count_per_op(50, 500, || {
                        admit_and_clear(slot, &mut out, expected);
                    })
                })
            })
            .collect();
        for worker in workers {
            let result = worker.join().expect("counting thread");
            assert!(result.passes(), "{result:?}");
        }
    });
}
