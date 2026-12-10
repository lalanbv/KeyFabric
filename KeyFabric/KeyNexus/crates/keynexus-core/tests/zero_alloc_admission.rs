use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;
use std::sync::{Arc, Barrier};
use std::thread;

use keynexus_core::{
    AuthBuffer, BoundedPool, RuntimeGate, SecretInput, SlotCore, VerifiedDestinationRef,
};
use keynexus_types::limits::{MAX_API_KEY_LEN, MAX_LOCAL_WRITE_PREPARATIONS};
use keynexus_types::{
    AuthMode, BindingId, EndpointId, HostRunId, NexusError, ProfileId, ProviderId,
    SlotAccessPolicy, SlotId, SlotSpec,
};

struct CountingAlloc;

#[derive(Clone, Copy, Default, Debug, Eq, PartialEq)]
struct AllocCounts {
    alloc: u64,
    alloc_zeroed: u64,
    realloc: u64,
}

impl AllocCounts {
    fn total(self) -> u64 {
        self.alloc + self.alloc_zeroed + self.realloc
    }
}

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static ALLOCS: Cell<u64> = const { Cell::new(0) };
    static ZEROED: Cell<u64> = const { Cell::new(0) };
    static REALLOCS: Cell<u64> = const { Cell::new(0) };
}

// SAFETY: Delegates directly to `std::alloc::System` while incrementing
// thread-local counters only when explicitly enabled on the current thread.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        COUNTING.with(|active| {
            if active.get() {
                ALLOCS.with(|c| c.set(c.get() + 1));
            }
        });
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        COUNTING.with(|active| {
            if active.get() {
                ZEROED.with(|c| c.set(c.get() + 1));
            }
        });
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        COUNTING.with(|active| {
            if active.get() {
                REALLOCS.with(|c| c.set(c.get() + 1));
            }
        });
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

fn count_window<R>(f: impl FnOnce() -> R) -> (R, AllocCounts) {
    ALLOCS.with(|c| c.set(0));
    ZEROED.with(|c| c.set(0));
    REALLOCS.with(|c| c.set(0));
    COUNTING.with(|active| active.set(true));
    let out = f();
    COUNTING.with(|active| active.set(false));
    let counts = AllocCounts {
        alloc: ALLOCS.with(Cell::get),
        alloc_zeroed: ZEROED.with(Cell::get),
        realloc: REALLOCS.with(Cell::get),
    };
    (out, counts)
}

fn synthetic_key(len: usize) -> Vec<u8> {
    b"synthetic-kf08-zero-alloc-"
        .iter()
        .copied()
        .cycle()
        .take(len)
        .collect()
}

fn make_slot(gate: &Arc<RuntimeGate>) -> SlotCore {
    SlotCore::new(
        HostRunId::from_bytes([0x11; 16]),
        SlotId::from_bytes([0x22; 16]),
        SlotSpec {
            profile_id: ProfileId::new("default").unwrap(),
            binding_id: BindingId::from_bytes([0x33; 16]),
            provider_id: ProviderId::new("openai").unwrap(),
            endpoint_id: EndpointId::new("primary").unwrap(),
            slot_label: None,
            auth_mode: AuthMode::ApiKey,
            access_policy: SlotAccessPolicy::private(),
        },
        Arc::clone(gate),
    )
    .unwrap()
}

#[test]
fn counter_detects_intentional_allocation() {
    let (_, counts) = count_window(|| {
        let v: Vec<u8> = black_box(vec![1u8; 64]);
        black_box(v.len())
    });
    assert!(
        counts.total() >= 1,
        "counting allocator must observe heap allocations"
    );
}

#[test]
fn admit_auth_into_is_zero_allocation_on_success_and_all_failure_paths() {
    let gate = RuntimeGate::new(16);
    let reg = gate.register().unwrap();
    let write_pool = BoundedPool::new(MAX_LOCAL_WRITE_PREPARATIONS);
    let slot = make_slot(&gate);
    let verified = VerifiedDestinationRef {
        host_run_id: slot.host_run_id(),
        slot_id: slot.slot_id(),
        binding_id: slot.spec().binding_id,
    };

    let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
    let mut short_auth = AuthBuffer::<16>::new();

    // 1. Empty/blocked rejection path: 0 heap allocations per call.
    for _ in 0..500 {
        let (res, counts) = count_window(|| slot.admit_auth_into(&reg, verified, None, &mut auth));
        assert_eq!(res, Err(NexusError::NoCurrentValue));
        assert_eq!(counts.total(), 0);
    }

    // 2. 256-byte success path: 0 heap allocations per call.
    let key_256 = synthetic_key(256);
    let prep = slot
        .prepare_local_set(0, SecretInput::from_bytes(&key_256).unwrap(), &write_pool)
        .unwrap();
    assert_eq!(slot.set_local(&reg, prep), Ok(1));

    // Warm up once before measuring.
    let warm = slot
        .admit_auth_into(&reg, verified, Some(1), &mut auth)
        .unwrap();
    assert_eq!(warm.len, 256);
    auth.clear();

    for _ in 0..1_000 {
        let (res, counts) = count_window(|| {
            let rec = slot.admit_auth_into(&reg, verified, Some(1), &mut auth);
            black_box(auth.as_bytes());
            auth.clear();
            rec
        });
        assert_eq!(res.unwrap().len, 256);
        assert_eq!(counts.total(), 0);
    }

    // 3. Rejection paths on populated slot: wrong target, wrong binding, conflict, short buffer.
    let wrong_slot = VerifiedDestinationRef {
        slot_id: SlotId::from_bytes([0x99; 16]),
        ..verified
    };
    let wrong_binding = VerifiedDestinationRef {
        binding_id: BindingId::from_bytes([0x88; 16]),
        ..verified
    };
    for _ in 0..200 {
        let (r1, c1) = count_window(|| slot.admit_auth_into(&reg, wrong_slot, None, &mut auth));
        assert_eq!(r1, Err(NexusError::WrongTarget));
        assert_eq!(c1.total(), 0);

        let (r2, c2) = count_window(|| slot.admit_auth_into(&reg, wrong_binding, None, &mut auth));
        assert_eq!(r2, Err(NexusError::DestinationMismatch));
        assert_eq!(c2.total(), 0);

        let (r3, c3) = count_window(|| slot.admit_auth_into(&reg, verified, Some(99), &mut auth));
        assert_eq!(r3, Err(NexusError::Conflict));
        assert_eq!(c3.total(), 0);

        let (r4, c4) =
            count_window(|| slot.admit_auth_into(&reg, verified, Some(1), &mut short_auth));
        assert_eq!(r4, Err(NexusError::BufferTooSmall));
        assert_eq!(c4.total(), 0);
    }

    // 4. 4096-byte max key success path: 0 heap allocations per call.
    let key_4096 = synthetic_key(MAX_API_KEY_LEN);
    let prep_max = slot
        .prepare_local_set(1, SecretInput::from_bytes(&key_4096).unwrap(), &write_pool)
        .unwrap();
    assert_eq!(slot.set_local(&reg, prep_max), Ok(2));

    for _ in 0..1_000 {
        let (res, counts) = count_window(|| {
            let rec = slot.admit_auth_into(&reg, verified, Some(2), &mut auth);
            black_box(auth.as_bytes());
            auth.clear();
            rec
        });
        assert_eq!(res.unwrap().len, MAX_API_KEY_LEN);
        assert_eq!(counts.total(), 0);
    }

    // 5. Disarmed/stopped rejection paths: 0 heap allocations.
    assert_eq!(slot.block_and_disarm(), Ok(3));
    let (r_disarm, c_disarm) =
        count_window(|| slot.admit_auth_into(&reg, verified, None, &mut auth));
    assert_eq!(r_disarm, Err(NexusError::NoCurrentValue));
    assert_eq!(c_disarm.total(), 0);

    gate.request_stop();
    let (r_stop, c_stop) = count_window(|| slot.admit_auth_into(&reg, verified, None, &mut auth));
    assert_eq!(r_stop, Err(NexusError::RuntimeStopping));
    assert_eq!(c_stop.total(), 0);
}

#[test]
fn admit_auth_into_is_zero_allocation_under_8_thread_same_slot_contention() {
    let gate = RuntimeGate::new(16);
    let write_pool = BoundedPool::new(MAX_LOCAL_WRITE_PREPARATIONS);
    let slot = Arc::new(make_slot(&gate));
    let verified = VerifiedDestinationRef {
        host_run_id: slot.host_run_id(),
        slot_id: slot.slot_id(),
        binding_id: slot.spec().binding_id,
    };

    let setup_reg = gate.register().unwrap();
    let key = synthetic_key(256);
    let prep = slot
        .prepare_local_set(0, SecretInput::from_bytes(&key).unwrap(), &write_pool)
        .unwrap();
    assert_eq!(slot.set_local(&setup_reg, prep), Ok(1));
    setup_reg.finish();

    let threads = 8usize;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);

    for _ in 0..threads {
        let gate = Arc::clone(&gate);
        let slot = Arc::clone(&slot);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let reg = gate.register().unwrap();
            let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
            // Warm up before barrier.
            let _ = slot
                .admit_auth_into(&reg, verified, Some(1), &mut auth)
                .unwrap();
            auth.clear();
            barrier.wait();
            for _ in 0..1_000 {
                let (res, counts) = count_window(|| {
                    let rec = slot.admit_auth_into(&reg, verified, Some(1), &mut auth);
                    black_box(auth.as_bytes());
                    auth.clear();
                    rec
                });
                assert_eq!(res.unwrap().len, 256);
                assert_eq!(counts.total(), 0);
            }
            reg.finish();
        }));
    }

    for handle in handles {
        handle.join().unwrap();
    }
}
