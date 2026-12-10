use loom::sync::atomic::{AtomicBool, AtomicUsize, Ordering::*};
use loom::sync::{Arc, Condvar, Mutex, mpsc};
use loom::thread;

const STOP_REQUESTED: usize = 1;
const SEALED: usize = 1 << 1;
const REGISTRATION: usize = 1 << 2;
const PERMIT: usize = 1 << 4;
const REGISTRATIONS: usize = PERMIT - REGISTRATION;

// The stop flags and both counts share one modification order. The mutex
// pairs each predicate check with parking so a final transition cannot be
// missed between the check and the wait.
struct Gate {
    state: AtomicUsize,
    wait_lock: Mutex<()>,
    changed: Condvar,
}

impl Gate {
    fn new() -> Self {
        Self {
            state: AtomicUsize::new(0),
            wait_lock: Mutex::new(()),
            changed: Condvar::new(),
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
        let mut guard = self.wait_lock.lock().unwrap();
        while !self.try_seal() {
            guard = self.changed.wait(guard).unwrap();
        }
    }

    fn drain(&self) {
        let mut guard = self.wait_lock.lock().unwrap();
        while !self.is_drained() {
            guard = self.changed.wait(guard).unwrap();
        }
    }

    fn wake_waiters(&self) {
        let _guard = self.wait_lock.lock().unwrap();
        self.changed.notify_all();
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
            self.gate.wake_waiters();
        }
    }
}

struct Permit<'a> {
    gate: &'a Gate,
}

impl Permit<'_> {
    fn assert_unsealed(&self) {
        assert_eq!(self.gate.state.load(Acquire) & SEALED, 0);
    }

    fn commit(&self, committed: &AtomicUsize) {
        self.assert_unsealed();
        committed.fetch_add(1, Relaxed);
    }

    fn release(self) {
        let state = self.gate.state.fetch_sub(PERMIT, AcqRel);
        assert!(state >= PERMIT);
        if state & STOP_REQUESTED != 0 && state / PERMIT == 1 {
            self.gate.wake_waiters();
        }
    }
}

fn try_controlled_decision(
    host_permit: Permit<'_>,
    control: &mut Registration<'_>,
    committed: &AtomicUsize,
) -> bool {
    let Some(control_permit) = control.permit() else {
        host_permit.release();
        return false;
    };

    host_permit.assert_unsealed();
    control_permit.commit(committed);
    control_permit.release();
    host_permit.release();
    true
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

#[test]
fn both_shutdown_waiters_finish_after_the_last_task_cleans_up() {
    let mut model = loom::model::Builder::new();
    model.max_threads = 3;
    // Bound preemptions so this regression remains practical in debug builds.
    model.preemption_bound = Some(2);
    model.check(|| {
        let gate = Arc::new(Gate::new());
        let cleaned = Arc::new(AtomicBool::new(false));
        let (sealed, observed_seal) = mpsc::channel();
        let mut task = gate.register().unwrap();
        let permit = task.permit().unwrap();
        gate.request_stop();

        let waiters: [_; 2] = std::array::from_fn(|_| {
            let gate = gate.clone();
            let cleaned = cleaned.clone();
            let sealed = sealed.clone();
            thread::spawn(move || {
                gate.seal();
                sealed.send(()).unwrap();
                gate.drain();
                assert!(cleaned.load(Relaxed));
            })
        });

        assert!(!gate.try_seal());
        permit.release();
        // Neither waiter may need the later cleanup notification to seal.
        for _ in &waiters {
            observed_seal.recv().unwrap();
        }
        assert!(!gate.is_drained());
        cleaned.store(true, Relaxed);
        task.finish();

        for waiter in waiters {
            waiter.join().unwrap();
        }
    });
}

#[test]
fn control_stop_races_second_permit_after_host_permit() {
    loom::model(|| {
        let host = Gate::new();
        let control = Arc::new(Gate::new());
        let committed = Arc::new(AtomicUsize::new(0));
        let mut host_job = host.register().unwrap();
        let mut control_job = control.register().unwrap();
        let host_permit = host_job.permit().unwrap();

        let stopper = {
            let control = control.clone();
            let committed = committed.clone();
            thread::spawn(move || {
                control.request_stop();
                control.seal();
                committed.load(Relaxed)
            })
        };

        let admitted = try_controlled_decision(host_permit, &mut control_job, &committed);
        assert_eq!(stopper.join().unwrap(), usize::from(admitted));
        assert!(!control.is_drained());
        control_job.finish();
        assert!(control.is_drained());

        host.request_stop();
        assert!(host.try_seal(), "the decision returns its host permit");
        assert!(!host.is_drained());
        host_job.finish();
        assert!(host.is_drained());
    });
}

#[test]
fn control_refusal_returns_host_permit_and_leaves_local_decisions_available() {
    loom::model(|| {
        let host = Gate::new();
        let control = Gate::new();
        let committed = AtomicUsize::new(0);
        let mut host_job = host.register().unwrap();
        let mut control_job = control.register().unwrap();
        let host_permit = host_job.permit().unwrap();

        control.request_stop();
        assert!(!try_controlled_decision(
            host_permit,
            &mut control_job,
            &committed
        ));
        assert_eq!(committed.load(Relaxed), 0, "no partial decision");
        assert!(control.try_seal());
        assert!(!control.is_drained());

        let mut local_job = host.register().unwrap();
        let local_permit = local_job.permit().unwrap();
        local_permit.commit(&committed);
        local_permit.release();
        local_job.finish();
        assert_eq!(committed.load(Relaxed), 1);

        host.request_stop();
        assert!(host.try_seal(), "control refusal returns the host permit");
        assert!(!host.is_drained());
        control_job.finish();
        host_job.finish();
        assert!(control.is_drained());
        assert!(host.is_drained());
    });
}
