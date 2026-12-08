#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

// RT-03 exercises identity checks in a tiny deterministic model. The fixed
// pool index is reused while a retired operation still owns its old key.
const POOL_INDEX: usize = 0;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Identity {
    host_run: u64,
    slot_index: usize,
    generation: u64,
    object_id: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Prepared {
    identity: Identity,
    object_revision: u64,
    registration: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Entry {
    identity: Identity,
    label: &'static str,
    revision: u64,
}

#[derive(Debug)]
struct Catalog {
    host_run: u64,
    next_generation: u64,
    next_object_id: u64,
    next_registration: u64,
    active: Option<Entry>,
    retired: BTreeSet<Identity>,
    registrations: BTreeMap<u64, Identity>,
}

impl Catalog {
    fn new(host_run: u64) -> Self {
        Self {
            host_run,
            next_generation: 1,
            next_object_id: 1,
            next_registration: 1,
            active: None,
            retired: BTreeSet::new(),
            registrations: BTreeMap::new(),
        }
    }

    fn create(&mut self, label: &'static str, revision: u64) -> Identity {
        assert!(self.active.is_none(), "the fixed pool slot is occupied");
        let identity = Identity {
            host_run: self.host_run,
            slot_index: POOL_INDEX,
            generation: self.next_generation,
            object_id: self.next_object_id,
        };
        self.next_generation = self.next_generation.checked_add(1).unwrap();
        self.next_object_id = self.next_object_id.checked_add(1).unwrap();
        self.active = Some(Entry {
            identity,
            label,
            revision,
        });
        identity
    }

    fn prepare(&mut self) -> Prepared {
        let entry = self.active.expect("an active entry is required");
        let registration = self.next_registration;
        self.next_registration = self.next_registration.checked_add(1).unwrap();
        self.registrations.insert(registration, entry.identity);
        Prepared {
            identity: entry.identity,
            object_revision: entry.revision,
            registration,
        }
    }

    fn delete(&mut self) {
        let removed = self.active.take().expect("an active entry is required");
        if self
            .registrations
            .values()
            .any(|&id| id == removed.identity)
        {
            self.retired.insert(removed.identity);
        }
    }

    fn publish(&mut self, prepared: Prepared, new_revision: u64) -> bool {
        if !self.is_registered(prepared) {
            return false;
        }
        let Some(entry) = self.active.as_mut() else {
            return false;
        };
        if entry.identity != prepared.identity || entry.revision != prepared.object_revision {
            return false;
        }
        entry.revision = new_revision;
        true
    }

    fn is_registered(&self, prepared: Prepared) -> bool {
        self.registrations.get(&prepared.registration) == Some(&prepared.identity)
    }

    fn finish(&mut self, prepared: Prepared) -> bool {
        if !self.is_registered(prepared) {
            return false;
        }
        self.registrations.remove(&prepared.registration);
        if !self
            .registrations
            .values()
            .any(|&id| id == prepared.identity)
        {
            self.retired.remove(&prepared.identity);
        }
        true
    }
}

#[test]
fn delayed_work_cannot_publish_to_same_name_recreated_in_reused_pool_slot() {
    const LABEL: &str = "profile";
    let mut catalog = Catalog::new(11);
    let old_identity = catalog.create(LABEL, 7);
    let prepared = catalog.prepare();

    catalog.delete();
    let new_identity = catalog.create(LABEL, 7);
    assert_eq!(old_identity.slot_index, new_identity.slot_index);
    assert_ne!(old_identity.generation, new_identity.generation);
    assert_ne!(old_identity.object_id, new_identity.object_id);
    assert!(catalog.is_registered(prepared));
    assert!(!catalog.publish(prepared, 8));
    assert_eq!(
        catalog.active,
        Some(Entry {
            identity: new_identity,
            label: LABEL,
            revision: 7,
        })
    );

    let current = catalog.prepare();
    assert!(catalog.publish(current, 8));
    assert_eq!(catalog.active.unwrap().revision, 8);
    assert!(
        !catalog.publish(current, 9),
        "the prepared revision is stale"
    );
}

#[test]
fn late_cleanup_releases_only_its_original_registration_and_reference() {
    let mut catalog = Catalog::new(21);
    let old_identity = catalog.create("profile", 3);
    let late_callback = catalog.prepare();
    let old_reader = catalog.prepare();
    catalog.delete();
    let new_identity = catalog.create("profile", 3);
    let new_reader = catalog.prepare();

    assert!(catalog.finish(late_callback));
    assert!(!catalog.finish(late_callback));
    assert!(catalog.retired.contains(&old_identity));
    assert!(catalog.is_registered(old_reader));
    assert!(catalog.is_registered(new_reader));

    assert!(catalog.finish(old_reader));
    assert!(!catalog.retired.contains(&old_identity));
    assert_eq!(catalog.active.unwrap().identity, new_identity);
    assert!(catalog.is_registered(new_reader));
    assert!(catalog.finish(new_reader));
    assert!(!catalog.publish(new_reader, 4));
}

#[test]
fn previous_runtime_work_cannot_use_a_new_runtimes_registration() {
    let mut old_run = Catalog::new(31);
    old_run.create("profile", 5);
    let delayed = old_run.prepare();

    let mut new_run = Catalog::new(32);
    new_run.create("profile", 5);
    let current = new_run.prepare();

    assert_eq!(delayed.registration, current.registration);
    assert_eq!(delayed.identity.slot_index, current.identity.slot_index);
    assert_eq!(delayed.identity.generation, current.identity.generation);
    assert_eq!(delayed.identity.object_id, current.identity.object_id);
    assert!(!new_run.publish(delayed, 6));
    assert!(!new_run.finish(delayed));
    assert_eq!(new_run.active.unwrap().revision, 5);
    assert!(new_run.publish(current, 6));
    assert!(old_run.finish(delayed));
}
