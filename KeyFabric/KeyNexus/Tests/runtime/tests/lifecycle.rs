#![forbid(unsafe_code)]

use std::collections::{HashSet, VecDeque};

#[derive(Clone, Copy, Debug)]
enum Scope {
    Host,
    Control,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Job {
    Local,
    Controlled,
}

const JOBS: [Job; 2] = [Job::Local, Job::Controlled];
const SCOPES: [Scope; 2] = [Scope::Host, Scope::Control];

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
enum Phase {
    #[default]
    New,
    Registered,
    HostPermit,
    Permitted,
    Decided {
        admitted: bool,
    },
    Cleaning,
    HostOnly,
    Finished,
}

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
enum ChildPhase {
    #[default]
    New,
    Reserved,
    OwnsCleanup,
    Finished,
}

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
enum CallbackPhase {
    #[default]
    New,
    Queued,
    Running,
    Finished,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DrainWait {
    Busy,
    WouldWaitForSelf,
    Stopped,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Waiter {
    External,
    Callback,
}

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
struct Gate {
    stopping: bool,
    registrations: u8,
    permits: u8,
    disposed: bool,
}

impl Gate {
    fn sealed(self) -> bool {
        self.stopping && self.permits == 0
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
struct State {
    gates: [Gate; 2],
    jobs: [Phase; 2],
    blocked: [bool; 2],
    child: ChildPhase,
    callback: CallbackPhase,
}

#[derive(Clone, Copy, Debug)]
enum Event {
    Register(Job),
    AcquireHost(Job),
    AcquireControl,
    Decide(Job),
    ReleasePermits(Job),
    ReleaseControlRegistration,
    ReserveChild,
    HandoffChild,
    FinishChild,
    QueueCallback,
    StartCallback,
    FinishCallback,
    Finish(Job),
    Block(Job),
    Stop(Scope),
    Dispose(Scope),
}

impl State {
    fn gate(self, scope: Scope) -> Gate {
        self.gates[scope as usize]
    }

    fn phase(self, job: Job) -> Phase {
        self.jobs[job as usize]
    }

    fn wait_for_stop(self, scope: Scope, waiter: Waiter) -> DrainWait {
        assert!(self.gate(scope).stopping);
        if waiter == Waiter::Callback && self.callback == CallbackPhase::Running {
            return DrainWait::WouldWaitForSelf;
        }
        if self.gate(scope).disposed {
            DrainWait::Stopped
        } else {
            DrainWait::Busy
        }
    }

    fn step(mut self, event: Event) -> Option<Self> {
        let [host, control] = &mut self.gates;
        match event {
            Event::Register(job)
                if self.jobs[job as usize] == Phase::New
                    && !host.stopping
                    && (job == Job::Local || !control.stopping) =>
            {
                host.registrations += 1;
                if job == Job::Controlled {
                    control.registrations += 1;
                }
                self.jobs[job as usize] = Phase::Registered;
            }
            Event::AcquireHost(job)
                if self.jobs[job as usize] == Phase::Registered && !host.stopping =>
            {
                host.permits += 1;
                self.jobs[job as usize] = match job {
                    Job::Local => Phase::Permitted,
                    Job::Controlled => Phase::HostPermit,
                };
            }
            Event::AcquireControl if self.jobs[Job::Controlled as usize] == Phase::HostPermit => {
                self.jobs[Job::Controlled as usize] = if control.stopping {
                    host.permits -= 1;
                    Phase::Registered
                } else {
                    control.permits += 1;
                    Phase::Permitted
                };
            }
            Event::Decide(job) if self.jobs[job as usize] == Phase::Permitted => {
                self.jobs[job as usize] = Phase::Decided {
                    admitted: !self.blocked[job as usize],
                };
            }
            Event::ReleasePermits(job)
                if matches!(self.jobs[job as usize], Phase::Decided { .. }) =>
            {
                host.permits -= 1;
                if job == Job::Controlled {
                    control.permits -= 1;
                }
                self.jobs[job as usize] = Phase::Cleaning;
            }
            Event::ReleaseControlRegistration
                if self.jobs[Job::Controlled as usize] == Phase::Cleaning
                    && self.child != ChildPhase::Reserved =>
            {
                control.registrations -= 1;
                self.jobs[Job::Controlled as usize] = Phase::HostOnly;
            }
            Event::ReserveChild
                if self.jobs[Job::Controlled as usize] == Phase::Cleaning
                    && self.child == ChildPhase::New
                    && !host.stopping
                    && !control.stopping =>
            {
                host.registrations += 1;
                control.registrations += 1;
                self.child = ChildPhase::Reserved;
            }
            Event::HandoffChild if self.child == ChildPhase::Reserved => {
                // The child already has both registrations. Ownership moves
                // before the parent can return its registrations. After stop,
                // the previously reserved child can only perform cleanup.
                self.child = ChildPhase::OwnsCleanup;
                self.jobs[Job::Controlled as usize] = Phase::Finished;
                host.registrations -= 1;
                control.registrations -= 1;
            }
            Event::FinishChild
                if matches!(self.child, ChildPhase::Reserved | ChildPhase::OwnsCleanup) =>
            {
                host.registrations -= 1;
                control.registrations -= 1;
                self.child = ChildPhase::Finished;
            }
            Event::QueueCallback
                if self.callback == CallbackPhase::New && !host.stopping && !control.stopping =>
            {
                host.registrations += 1;
                control.registrations += 1;
                self.callback = CallbackPhase::Queued;
            }
            Event::StartCallback
                if self.callback == CallbackPhase::Queued
                    && !host.stopping
                    && !control.stopping =>
            {
                self.callback = CallbackPhase::Running;
            }
            Event::FinishCallback
                if self.callback == CallbackPhase::Running
                    || (self.callback == CallbackPhase::Queued && control.stopping) =>
            {
                host.registrations -= 1;
                control.registrations -= 1;
                self.callback = CallbackPhase::Finished;
            }
            Event::Finish(job) => {
                match (job, self.jobs[job as usize]) {
                    (Job::Controlled, Phase::Registered) => control.registrations -= 1,
                    (Job::Controlled, Phase::HostOnly)
                    | (Job::Local, Phase::Registered | Phase::Cleaning) => {}
                    _ => return None,
                }
                host.registrations -= 1;
                self.jobs[job as usize] = Phase::Finished;
            }
            Event::Block(job) if !host.stopping && !self.blocked[job as usize] => {
                self.blocked[job as usize] = true;
            }
            Event::Stop(Scope::Host) if !host.stopping => {
                host.stopping = true;
                control.stopping = true;
            }
            Event::Stop(Scope::Control) if !control.stopping => control.stopping = true,
            Event::Dispose(Scope::Host) if control.disposed && ready_to_dispose(*host) => {
                host.disposed = true;
            }
            Event::Dispose(Scope::Control) if ready_to_dispose(*control) => control.disposed = true,
            _ => return None,
        }
        Some(self)
    }
}

fn ready_to_dispose(gate: Gate) -> bool {
    gate.sealed() && gate.registrations == 0 && !gate.disposed
}

fn events() -> Vec<Event> {
    let mut events = vec![
        Event::AcquireControl,
        Event::ReleaseControlRegistration,
        Event::ReserveChild,
        Event::HandoffChild,
        Event::FinishChild,
        Event::QueueCallback,
        Event::StartCallback,
        Event::FinishCallback,
    ];
    for job in JOBS {
        events.extend([
            Event::Register(job),
            Event::AcquireHost(job),
            Event::Decide(job),
            Event::ReleasePermits(job),
            Event::Finish(job),
            Event::Block(job),
        ]);
    }
    for scope in SCOPES {
        events.extend([Event::Stop(scope), Event::Dispose(scope)]);
    }
    events
}

fn assert_ownership(state: State) {
    let host = state.gate(Scope::Host);
    let control = state.gate(Scope::Control);
    let [local, controlled] = state.jobs;
    let active = |phase| !matches!(phase, Phase::New | Phase::Finished);
    let deciding = |phase| matches!(phase, Phase::Permitted | Phase::Decided { .. });
    let child_registered = matches!(state.child, ChildPhase::Reserved | ChildPhase::OwnsCleanup);
    let callback_registered = matches!(
        state.callback,
        CallbackPhase::Queued | CallbackPhase::Running
    );
    let shared_registrations = u8::from(child_registered) + u8::from(callback_registered);
    assert_eq!(
        host.registrations,
        u8::from(active(local)) + u8::from(active(controlled)) + shared_registrations
    );
    assert_eq!(
        control.registrations,
        u8::from(active(controlled) && controlled != Phase::HostOnly) + shared_registrations
    );
    if state.child == ChildPhase::Reserved {
        assert_eq!(controlled, Phase::Cleaning);
    }
    if state.child == ChildPhase::OwnsCleanup {
        assert_eq!(controlled, Phase::Finished);
    }
    assert_eq!(
        host.permits,
        u8::from(deciding(local))
            + u8::from(deciding(controlled) || controlled == Phase::HostPermit)
    );
    assert_eq!(control.permits, u8::from(deciding(controlled)));
    assert!(!host.stopping || control.stopping);
    assert!(!host.disposed || control.disposed);
    for gate in state.gates {
        assert!(gate.permits <= gate.registrations);
        assert!(!gate.disposed || (gate.sealed() && gate.registrations == 0));
    }
}

fn after(state: State, events: &[Event]) -> State {
    events.iter().fold(state, |current, &event| {
        current
            .step(event)
            .unwrap_or_else(|| panic!("{event:?} disabled in {current:?}"))
    })
}

#[test]
fn every_reachable_order_preserves_lifecycle_invariants() {
    let start = State::default();
    let mut visited = HashSet::from([start]);
    let mut pending = VecDeque::from([start]);
    let events = events();
    let mut reached_stopped = false;
    while let Some(state) = pending.pop_front() {
        assert_ownership(state);
        reached_stopped |= state.gate(Scope::Host).disposed;
        for &event in &events {
            let Some(next) = state.step(event) else {
                continue;
            };
            for scope in SCOPES {
                let before = state.gate(scope);
                let after = next.gate(scope);
                if before.stopping {
                    assert!(after.stopping);
                    assert!(after.registrations <= before.registrations);
                    assert!(after.permits <= before.permits);
                }
                assert!(!before.sealed() || after.sealed());
                assert!(!before.disposed || after.disposed);
            }
            if let Event::Decide(job) = event {
                assert!(!state.gate(Scope::Host).sealed());
                assert!(job != Job::Controlled || !state.gate(Scope::Control).sealed());
                if state.blocked[job as usize] {
                    assert_eq!(next.phase(job), Phase::Decided { admitted: false });
                }
            }
            if visited.insert(next) {
                pending.push_back(next);
            }
        }
    }
    assert!(reached_stopped);
}

#[test]
fn stop_between_permits_rolls_back_the_partial_acquisition() {
    use Event::*;
    let state = after(
        State::default(),
        &[
            Register(Job::Controlled),
            AcquireHost(Job::Controlled),
            Stop(Scope::Control),
        ],
    );
    assert!(state.step(Decide(Job::Controlled)).is_none());
    let state = after(state, &[AcquireControl]);
    assert_eq!(state.phase(Job::Controlled), Phase::Registered);
    assert_eq!(state.gate(Scope::Host).permits, 0);
    assert!(state.gate(Scope::Control).sealed());
    assert!(state.step(Dispose(Scope::Control)).is_none());
    let state = after(state, &[Finish(Job::Controlled), Dispose(Scope::Control)]);
    assert!(state.gate(Scope::Control).disposed);
    assert!(state.step(Register(Job::Local)).is_some());
}

#[test]
fn sealing_and_disposal_wait_for_different_resources() {
    use Event::*;
    let state = after(
        State::default(),
        &[
            Register(Job::Controlled),
            AcquireHost(Job::Controlled),
            AcquireControl,
            Stop(Scope::Control),
        ],
    );
    assert!(!state.gate(Scope::Control).sealed());
    let state = after(state, &[Block(Job::Local), Decide(Job::Controlled)]);
    assert_eq!(
        state.phase(Job::Controlled),
        Phase::Decided { admitted: true }
    );
    let state = after(state, &[ReleasePermits(Job::Controlled)]);
    assert!(state.gate(Scope::Control).sealed());
    assert!(state.step(Dispose(Scope::Control)).is_none());
    let state = after(
        state,
        &[
            ReleaseControlRegistration,
            Dispose(Scope::Control),
            Stop(Scope::Host),
        ],
    );
    assert!(state.gate(Scope::Host).sealed());
    assert!(state.step(Dispose(Scope::Host)).is_none());
    let state = after(state, &[Finish(Job::Controlled), Dispose(Scope::Host)]);
    assert!(state.gate(Scope::Host).disposed);
}

#[test]
fn stop_before_a_permit_and_block_before_admission_both_reject() {
    use Event::*;
    let registered = after(State::default(), &[Register(Job::Local)]);
    let stopping = after(registered, &[Stop(Scope::Host)]);
    assert!(stopping.step(AcquireHost(Job::Local)).is_none());

    let blocked = after(
        registered,
        &[
            AcquireHost(Job::Local),
            Block(Job::Local),
            Decide(Job::Local),
        ],
    );
    assert_eq!(
        blocked.phase(Job::Local),
        Phase::Decided { admitted: false }
    );
}

#[test]
fn child_cleanup_handoff_requires_both_registrations() {
    use Event::*;
    let parent = after(
        State::default(),
        &[
            Register(Job::Controlled),
            AcquireHost(Job::Controlled),
            AcquireControl,
            Decide(Job::Controlled),
            ReleasePermits(Job::Controlled),
        ],
    );
    assert!(parent.step(HandoffChild).is_none());

    let reserved = after(parent, &[ReserveChild]);
    assert_eq!(reserved.gate(Scope::Host).registrations, 2);
    assert_eq!(reserved.gate(Scope::Control).registrations, 2);
    assert!(reserved.step(ReleaseControlRegistration).is_none());

    for order in [
        [HandoffChild, Stop(Scope::Control)],
        [Stop(Scope::Control), HandoffChild],
    ] {
        let handed_off = after(reserved, &order);
        assert_eq!(handed_off.phase(Job::Controlled), Phase::Finished);
        assert!(handed_off.gate(Scope::Control).sealed());
        assert_eq!(handed_off.gate(Scope::Control).registrations, 1);
        assert_eq!(
            handed_off.wait_for_stop(Scope::Control, Waiter::External),
            DrainWait::Busy
        );
        assert!(handed_off.step(Dispose(Scope::Control)).is_none());
        let joined = after(handed_off, &[FinishChild, Dispose(Scope::Control)]);
        assert_eq!(
            joined.wait_for_stop(Scope::Control, Waiter::External),
            DrainWait::Stopped
        );
    }

    let stopping = after(parent, &[Stop(Scope::Control)]);
    assert!(stopping.step(ReserveChild).is_none());
    assert!(stopping.step(HandoffChild).is_none());
    assert!(stopping.step(Dispose(Scope::Control)).is_none());

    let cancelled = after(reserved, &[Stop(Scope::Control), FinishChild]);
    assert!(cancelled.step(HandoffChild).is_none());
    assert_eq!(cancelled.phase(Job::Controlled), Phase::Cleaning);
    assert_eq!(cancelled.gate(Scope::Control).registrations, 1);
    assert!(cancelled.step(Dispose(Scope::Control)).is_none());
    let cleaned = after(
        cancelled,
        &[ReleaseControlRegistration, Dispose(Scope::Control)],
    );
    assert_eq!(
        cleaned.wait_for_stop(Scope::Control, Waiter::External),
        DrainWait::Stopped
    );
}

#[test]
fn a_callback_can_request_stop_without_waiting_for_its_own_return() {
    use Event::*;
    let queued = after(State::default(), &[QueueCallback]);
    let stopping = after(queued, &[StartCallback, Stop(Scope::Host)]);
    for scope in SCOPES {
        assert!(stopping.gate(scope).sealed());
        assert_eq!(
            stopping.wait_for_stop(scope, Waiter::Callback),
            DrainWait::WouldWaitForSelf
        );
        for _ in 0..2 {
            assert_eq!(
                stopping.wait_for_stop(scope, Waiter::External),
                DrainWait::Busy
            );
        }
        assert!(stopping.step(Dispose(scope)).is_none());
    }
    let drained = after(
        stopping,
        &[
            FinishCallback,
            Dispose(Scope::Control),
            Dispose(Scope::Host),
        ],
    );
    for scope in SCOPES {
        assert_eq!(
            drained.wait_for_stop(scope, Waiter::External),
            DrainWait::Stopped
        );
    }

    let stopped_before_dispatch = after(queued, &[Stop(Scope::Control)]);
    assert!(stopped_before_dispatch.step(StartCallback).is_none());
    assert_eq!(
        stopped_before_dispatch.wait_for_stop(Scope::Control, Waiter::External),
        DrainWait::Busy
    );
    let discarded = after(
        stopped_before_dispatch,
        &[FinishCallback, Dispose(Scope::Control)],
    );
    assert_eq!(
        discarded.wait_for_stop(Scope::Control, Waiter::External),
        DrainWait::Stopped
    );
    let stop_before_queue = after(State::default(), &[Stop(Scope::Control)]);
    assert!(stop_before_queue.step(QueueCallback).is_none());
}
