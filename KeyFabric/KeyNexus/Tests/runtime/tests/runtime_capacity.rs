#![forbid(unsafe_code)]

// Small fixed pools exercise the RT-04 transitions with synthetic IDs and receipts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Rejection {
    ActiveGrantsFull,
    IssuedIdsFull,
    IdAlreadyIssued,
    RetiredProjectionsFull,
}

#[derive(Clone, Copy)]
struct Grant {
    id: u8,
    receipt: Option<u64>,
}

#[derive(Default)]
struct Control {
    active: [Option<Grant>; 2],
    issued_ids: [Option<u8>; 3],
}

impl Control {
    fn approve(&mut self, id: u8) -> Result<(), Rejection> {
        if self.issued_ids.contains(&Some(id)) {
            return Err(Rejection::IdAlreadyIssued);
        }
        let active = self
            .active
            .iter_mut()
            .find(|entry| entry.is_none())
            .ok_or(Rejection::ActiveGrantsFull)?;
        let issued = self
            .issued_ids
            .iter_mut()
            .find(|entry| entry.is_none())
            .ok_or(Rejection::IssuedIdsFull)?;
        *issued = Some(id);
        *active = Some(Grant { id, receipt: None });
        Ok(())
    }

    fn revoke(&mut self, id: u8) {
        let entry = self
            .active
            .iter_mut()
            .find(|entry| entry.is_some_and(|grant| grant.id == id))
            .expect("fixture revokes a live grant");
        *entry = None;
    }

    fn receipt(&self, id: u8) -> Option<u64> {
        self.active
            .iter()
            .flatten()
            .find(|grant| grant.id == id)
            .and_then(|grant| grant.receipt)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Projection {
    version: u64,
    has_reader: bool,
    has_cleanup: bool,
}

impl Projection {
    fn is_retained(self) -> bool {
        self.has_reader || self.has_cleanup
    }
}

#[derive(Default)]
struct Host {
    active: Projection,
    retired: [Option<Projection>; 2],
    blocked: bool,
}

impl Host {
    fn publish(&mut self, candidate: Projection) -> Result<(), Rejection> {
        if self.active.is_retained() {
            let entry = self
                .retired
                .iter_mut()
                .find(|entry| entry.is_none())
                .ok_or(Rejection::RetiredProjectionsFull)?;
            *entry = Some(self.active);
        }
        self.active = candidate;
        Ok(())
    }

    fn release_reader(&mut self, version: u64) {
        self.release(version, |projection| projection.has_reader = false);
    }

    fn finish_cleanup(&mut self, version: u64) {
        self.release(version, |projection| projection.has_cleanup = false);
    }

    fn release(&mut self, version: u64, update: impl FnOnce(&mut Projection)) {
        let entry = self
            .retired
            .iter_mut()
            .find(|entry| entry.is_some_and(|projection| projection.version == version))
            .expect("fixture releases an exact retired version");
        let projection = entry.as_mut().unwrap();
        update(projection);
        if !projection.is_retained() {
            *entry = None;
        }
    }

    fn admitted_version(&self) -> Option<u64> {
        (!self.blocked).then_some(self.active.version)
    }

    fn block_and_disarm(&mut self) {
        self.blocked = true;
    }
}

#[test]
fn exhausted_issued_ids_preserve_the_live_grant_and_its_receipt() {
    let mut control = Control::default();
    control.approve(1).unwrap();
    control.active[0].as_mut().unwrap().receipt = Some(42);
    control.approve(2).unwrap();
    assert_eq!(control.approve(3), Err(Rejection::ActiveGrantsFull));
    assert_eq!(control.receipt(1), Some(42));

    control.revoke(2);
    assert_eq!(control.approve(2), Err(Rejection::IdAlreadyIssued));
    control.approve(3).unwrap(); // The failed approval had kept ID 3 available.
    control.revoke(3);

    let issued_ids = control.issued_ids;
    assert_eq!(control.approve(4), Err(Rejection::IssuedIdsFull));
    assert_eq!(control.issued_ids, issued_ids);
    assert!(control.active[1].is_none());
    assert_eq!(control.receipt(1), Some(42));

    let mut host = Host::default();
    assert_eq!(host.admitted_version(), Some(0));
    host.block_and_disarm();
    assert_eq!(host.admitted_version(), None);
    assert_eq!(control.receipt(1), Some(42));
}

#[test]
fn retirement_pressure_releases_capacity_only_after_the_last_owner_finishes() {
    for reader_finishes_first in [true, false] {
        let mut host = Host::default();
        let held = |version| Projection {
            version,
            has_reader: true,
            has_cleanup: true,
        };
        for version in 1..=3 {
            host.publish(held(version)).unwrap();
        }
        assert_eq!(host.admitted_version(), Some(3));
        let original_retired = host.retired;
        assert_eq!(
            host.publish(held(4)),
            Err(Rejection::RetiredProjectionsFull)
        );
        assert_eq!(host.retired, original_retired);
        assert_eq!(host.active, held(3));
        host.block_and_disarm();
        assert_eq!(host.admitted_version(), None);

        if reader_finishes_first {
            host.release_reader(1);
        } else {
            host.finish_cleanup(1);
        }
        assert_eq!(
            host.publish(held(4)),
            Err(Rejection::RetiredProjectionsFull)
        );
        assert_eq!(host.active, held(3));
        assert_eq!(host.retired[1], Some(held(2)));

        if reader_finishes_first {
            host.finish_cleanup(1);
        } else {
            host.release_reader(1);
        }
        host.publish(held(4)).unwrap();
        assert_eq!(host.retired, [Some(held(3)), Some(held(2))]);
        assert_eq!(
            host.publish(held(5)),
            Err(Rejection::RetiredProjectionsFull)
        );
        assert_eq!(host.active, held(4));
        assert_eq!(host.admitted_version(), None);
    }
}
