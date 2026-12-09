#![forbid(unsafe_code)]

// RT-03 and RT-05 cover the event ordering within one generation. This
// fixture exercises what the supervisor may start after those gates drain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Serving,
    Draining,
    Stopped,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct WireIdentity {
    instance: u64,
    epoch: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Registration {
    host_run: u64,
    wire: WireIdentity,
    index: u8,
    generation: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct ControlAuthority {
    grant: bool,
    derived_use: bool,
    read_approval: bool,
    receipt: bool,
    writes_enabled: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Control {
    wire: WireIdentity,
    phase: Phase,
    short_permit: bool,
    registration: Option<Registration>,
    next_registration: u64,
    authority: ControlAuthority,
}

impl Control {
    fn new(wire: WireIdentity) -> Self {
        Self {
            wire,
            phase: Phase::Serving,
            short_permit: false,
            registration: None,
            next_registration: 0,
            authority: ControlAuthority::default(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Value {
    Local,
    External,
    Blocked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Slot {
    id: u64,
    revision: u64,
    value: Value,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Selection {
    Selected(u64),
    Pending(u64),
}

struct Host {
    run: u64,
    phase: Phase,
    control: Option<Control>,
    slots: [Slot; 2],
    selection: Selection,
    host_only_stream: bool,
}

const OLD_WIRE: WireIdentity = WireIdentity {
    instance: 21,
    epoch: 31,
};
const NEW_WIRE: WireIdentity = WireIdentity {
    instance: 22,
    epoch: 32,
};
const EXTERNAL_SETTING: u64 = 51;

impl Host {
    fn serving() -> Self {
        let mut control = Control::new(OLD_WIRE);
        // The external grant and its resources belong to the second slot.
        control.authority = ControlAuthority {
            grant: true,
            derived_use: true,
            read_approval: true,
            receipt: true,
            writes_enabled: true,
        };
        Self {
            run: 11,
            phase: Phase::Serving,
            control: Some(control),
            slots: [
                Slot {
                    id: 41,
                    revision: 7,
                    value: Value::Local,
                },
                Slot {
                    id: 42,
                    revision: 5,
                    value: Value::External,
                },
            ],
            selection: Selection::Selected(EXTERNAL_SETTING),
            host_only_stream: true,
        }
    }

    fn register_cleanup(&mut self) -> Option<Registration> {
        let control = self.control.as_mut()?;
        if self.phase != Phase::Serving || control.phase != Phase::Serving {
            return None;
        }
        assert!(control.registration.is_none());
        let registration = Registration {
            host_run: self.run,
            wire: control.wire,
            index: 0,
            generation: control.next_registration,
        };
        control.next_registration = control.next_registration.checked_add(1).unwrap();
        control.registration = Some(registration);
        Some(registration)
    }

    fn release_cleanup(&mut self, registration: Registration) -> bool {
        let Some(control) = self.control.as_mut() else {
            return false;
        };
        if control.registration != Some(registration) {
            return false;
        }
        control.registration = None;
        true
    }

    fn request_control_stop(&mut self) {
        if let Some(control) = self.control.as_mut() {
            if control.phase == Phase::Serving {
                control.phase = Phase::Draining;
            }
        }
    }

    fn finish_control_stop(&mut self) -> bool {
        let control = self.control.as_mut().unwrap();
        if control.phase != Phase::Draining
            || control.short_permit
            || control.registration.is_some()
        {
            return false;
        }
        control.authority = ControlAuthority::default();
        for slot in &mut self.slots {
            if slot.value == Value::External {
                slot.value = Value::Blocked;
                slot.revision += 1;
            }
        }
        control.phase = Phase::Stopped;
        true
    }

    fn start_control(&mut self, wire: WireIdentity) -> bool {
        if self.phase != Phase::Serving
            || self.control.is_some_and(|old| {
                old.phase != Phase::Stopped
                    || old.wire.instance == wire.instance
                    || old.wire.epoch == wire.epoch
            })
        {
            return false;
        }
        self.control = Some(Control::new(wire));
        true
    }

    fn request_host_stop(&mut self) {
        self.phase = Phase::Draining;
        self.request_control_stop();
    }

    fn finish_host_stop(&mut self) -> bool {
        if self.phase != Phase::Draining
            || self.host_only_stream
            || self
                .control
                .is_some_and(|control| control.phase != Phase::Stopped)
        {
            return false;
        }
        for slot in &mut self.slots {
            slot.value = Value::Blocked;
        }
        self.phase = Phase::Stopped;
        true
    }

    fn reopen_host(&self, new_run: u64, new_slot_ids: [u64; 2]) -> Option<Self> {
        if self.phase != Phase::Stopped || self.run == new_run {
            return None;
        }
        let (Selection::Selected(setting) | Selection::Pending(setting)) = self.selection;
        Some(Self {
            run: new_run,
            phase: Phase::Serving,
            control: None,
            slots: new_slot_ids.map(|id| Slot {
                id,
                revision: 0,
                value: Value::Blocked,
            }),
            selection: Selection::Pending(setting),
            host_only_stream: false,
        })
    }

    fn accepts_wire(&self, wire: WireIdentity) -> bool {
        self.phase == Phase::Serving
            && self.control.is_some_and(|control| {
                control.phase == Phase::Serving && control.wire == wire && control.authority.grant
            })
    }

    fn selected_value(&self) -> Option<Value> {
        let external_slot = self.slots[1];
        (self.phase == Phase::Serving
            && self.selection == Selection::Selected(EXTERNAL_SETTING)
            && external_slot.value != Value::Blocked)
            .then_some(external_slot.value)
    }
}

#[test]
fn control_reopen_waits_for_permit_and_cleanup_then_preserves_local_state() {
    let mut host = Host::serving();
    let local = host.slots[0];
    let external = host.slots[1];
    let old = host.register_cleanup().unwrap();
    host.control.as_mut().unwrap().short_permit = true;
    assert!(host.accepts_wire(OLD_WIRE));
    assert_eq!(host.selected_value(), Some(Value::External));

    host.request_control_stop();
    assert!(host.register_cleanup().is_none());
    assert!(!host.accepts_wire(OLD_WIRE));
    assert!(!host.start_control(NEW_WIRE));
    assert!(!host.finish_control_stop());
    host.control.as_mut().unwrap().short_permit = false;
    assert!(!host.finish_control_stop());
    assert!(!host.start_control(NEW_WIRE));
    assert!(host.release_cleanup(old));
    assert!(host.finish_control_stop());

    assert!(host.host_only_stream);
    assert!(host.start_control(NEW_WIRE));
    assert_eq!(host.run, old.host_run);
    assert_eq!(host.slots[0], local);
    assert_eq!(host.slots[1].id, external.id);
    assert_eq!(host.slots[1].revision, external.revision + 1);
    assert_eq!(host.slots[1].value, Value::Blocked);
    assert_eq!(host.selection, Selection::Selected(EXTERNAL_SETTING));
    assert_eq!(host.selected_value(), None);
    assert_eq!(host.control.unwrap(), Control::new(NEW_WIRE));
    assert!(!host.accepts_wire(OLD_WIRE));
    assert!(!host.accepts_wire(NEW_WIRE));
}

#[test]
fn delayed_cleanup_cannot_release_the_same_pool_index_in_a_new_epoch() {
    let mut host = Host::serving();
    let old = host.register_cleanup().unwrap();
    host.request_control_stop();
    assert!(host.release_cleanup(old));
    assert!(host.finish_control_stop());
    assert!(!host.start_control(WireIdentity {
        epoch: NEW_WIRE.epoch,
        ..OLD_WIRE
    }));
    assert!(!host.start_control(WireIdentity {
        instance: NEW_WIRE.instance,
        ..OLD_WIRE
    }));
    assert!(host.start_control(NEW_WIRE));
    let current = host.register_cleanup().unwrap();
    assert_eq!(current.index, old.index);
    assert_eq!(current.generation, old.generation);

    host.request_control_stop();
    assert!(!host.release_cleanup(old));
    assert!(!host.finish_control_stop());
    assert!(host.release_cleanup(current));
    assert!(host.finish_control_stop());
}

#[test]
fn whole_host_reopen_waits_for_the_host_stream_and_loads_only_pending_selection() {
    let mut host = Host::serving();
    let old_run = host.run;
    let old_slots = host.slots;
    let old_task = host.register_cleanup().unwrap();

    host.request_host_stop();
    assert!(!host.finish_host_stop());
    assert!(host.reopen_host(12, [43, 44]).is_none());
    assert!(!host.finish_control_stop());
    assert!(host.release_cleanup(old_task));
    assert!(host.finish_control_stop());
    assert!(!host.start_control(NEW_WIRE));
    assert!(!host.finish_host_stop());
    assert!(host.reopen_host(12, [43, 44]).is_none());

    host.host_only_stream = false;
    assert!(host.finish_host_stop());
    assert!(host.slots.iter().all(|slot| slot.value == Value::Blocked));
    assert!(host.reopen_host(old_run, [43, 44]).is_none());

    let mut reopened = host.reopen_host(12, [43, 44]).unwrap();
    assert_ne!(reopened.run, old_run);
    assert!(reopened.control.is_none());
    assert_eq!(reopened.selection, Selection::Pending(EXTERNAL_SETTING));
    assert_eq!(reopened.selected_value(), None);
    for (current, old) in reopened.slots.iter().zip(old_slots) {
        assert_ne!(current.id, old.id);
        assert_eq!(current.revision, 0);
        assert_eq!(current.value, Value::Blocked);
    }
    assert!(reopened.start_control(NEW_WIRE));
    let current = reopened.register_cleanup().unwrap();
    assert_eq!(current.index, old_task.index);
    assert!(!reopened.accepts_wire(OLD_WIRE));
    assert!(!reopened.release_cleanup(old_task));
    assert!(reopened.release_cleanup(current));
}
