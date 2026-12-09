use loom::sync::atomic::{AtomicUsize, Ordering::*};
use loom::sync::{Arc, Notify};
use loom::thread;

const STOP_REQUESTED: usize = 1;
const SEALED: usize = 1 << 1;
const REGISTRATION: usize = 1 << 2;
const PERMIT: usize = 1 << 4;
const REGISTRATIONS: usize = PERMIT - REGISTRATION;

// The stop flags and both counts share one modification order. This finite
// fixture has at most two worker registrations and one shutdown waiter.
struct Gate {
    state: AtomicUsize,
    changed: Notify,
}

impl Gate {
    fn new() -> Self {
        Self {
            state: AtomicUsize::new(0),
            changed: Notify::new(),
        }
    }

    fn register(&self) -> Option<Registration<'_>> {
        self.state
            .fetch_update(AcqRel, Acquire, |state| {
                let open = state & STOP_REQUESTED == 0;
                let has_room = state & REGISTRATIONS < REGISTRATIONS;
                (open && has_room).then_some(state + REGISTRATION)
            })
            .ok()?;
        Some(Registration { gate: self })
    }

    fn request_stop(&self) {
        self.state.fetch_or(STOP_REQUESTED, AcqRel);
    }

    fn try_seal(&self) -> bool {
        self.state
            .fetch_update(AcqRel, Acquire, |state| {
                let stopping = state & STOP_REQUESTED != 0;
                let no_permits = state < PERMIT;
                (stopping && no_permits).then_some(state | SEALED)
            })
            .is_ok()
    }

    fn is_drained(&self) -> bool {
        let state = self.state.load(Acquire);
        state & SEALED != 0 && state & REGISTRATIONS == 0
    }

    fn seal(&self) {
        while !self.try_seal() {
            self.changed.wait();
        }
    }

    fn drain(&self) {
        while !self.is_drained() {
            self.changed.wait();
        }
    }
}

struct Registration<'a> {
    gate: &'a Gate,
}

impl Registration<'_> {
    fn permit(&mut self) -> Option<Permit<'_>> {
        self.gate
            .state
            .fetch_update(AcqRel, Acquire, |state| {
                (state & STOP_REQUESTED == 0).then_some(state + PERMIT)
            })
            .ok()?;
        Some(Permit { gate: self.gate })
    }

    fn finish(self) {
        let state = self.gate.state.fetch_sub(REGISTRATION, AcqRel);
        assert!(state & REGISTRATIONS >= REGISTRATION);
        if state & STOP_REQUESTED != 0 && state & REGISTRATIONS == REGISTRATION {
            self.gate.changed.notify();
        }
    }
}

struct Permit<'a> {
    gate: &'a Gate,
}

impl Permit<'_> {
    fn commit(&self, committed: &AtomicUsize) {
        assert_eq!(self.gate.state.load(Acquire) & SEALED, 0);
        committed.fetch_add(1, Relaxed);
    }

    fn release(self) {
        let state = self.gate.state.fetch_sub(PERMIT, AcqRel);
        assert!(state >= PERMIT);
        if state & STOP_REQUESTED != 0 && state / PERMIT == 1 {
            self.gate.changed.notify();
        }
    }
}

#[test]
fn stop_orders_registration_and_permit() {
    loom::model(|| {
        let gate = Arc::new(Gate::new());
        let mut existing = gate.register().unwrap();
        let committed = Arc::new(AtomicUsize::new(0));
        let worker = {
            let gate = gate.clone();
            let committed = committed.clone();
            thread::spawn(move || {
                let Some(mut registration) = gate.register() else {
                    return false;
                };
                let admitted = if let Some(permit) = registration.permit() {
                    permit.commit(&committed);
                    permit.release();
                    true
                } else {
                    false
                };
                registration.finish();
                admitted
            })
        };

        gate.request_stop();
        assert!(gate.register().is_none());
        assert!(existing.permit().is_none());
        existing.finish();
        gate.seal();
        gate.drain();
        assert_eq!(committed.load(Relaxed), usize::from(worker.join().unwrap()));
    });
}

#[test]
fn last_permit_wakes_seal_and_last_task_wakes_drain() {
    loom::model(|| {
        let gate = Arc::new(Gate::new());
        let committed = Arc::new(AtomicUsize::new(0));
        let cleaned = Arc::new(AtomicUsize::new(0));
        let mut first = gate.register().unwrap();
        let permit = first.permit().unwrap();

        let worker = {
            let gate = gate.clone();
            let committed = committed.clone();
            let cleaned = cleaned.clone();
            thread::spawn(move || {
                let Some(mut second) = gate.register() else {
                    return false;
                };
                if let Some(permit) = second.permit() {
                    permit.commit(&committed);
                    permit.release();
                }
                cleaned.fetch_add(1, Relaxed);
                second.finish();
                true
            })
        };
        gate.request_stop();
        assert!(!gate.try_seal(), "sealing waits for the old permit");
        permit.commit(&committed);
        assert!(!gate.try_seal(), "commit does not release the permit");
        permit.release();

        gate.seal();
        assert!(!gate.is_drained(), "sealing does not release a task");
        assert!((1..=2).contains(&committed.load(Relaxed)));
        cleaned.fetch_add(1, Relaxed);
        first.finish();
        gate.drain();
        let observed_cleanups = cleaned.load(Relaxed);
        assert_eq!(observed_cleanups, 1 + usize::from(worker.join().unwrap()));
    });
}
