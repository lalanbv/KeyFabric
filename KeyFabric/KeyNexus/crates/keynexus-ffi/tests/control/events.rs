//! Changes and records. Key reads need a controller, see `Tests/ffi-control` of the main
//! repository.

use super::*;

/// Released on drop.
struct Subscription(*mut kf_subscription_t);

// SAFETY: every function of the library may be called from any thread.
unsafe impl Sync for Subscription {}

impl Subscription {
    fn open(host: &Host) -> Result<Self, u32> {
        let mut subscription = core::ptr::dangling_mut();
        // SAFETY: living handle and valid pointers.
        let status = unsafe { kf_subscription_open(host.nexus, &mut subscription) };
        assert_eq!(subscription.is_null(), status != KF_OK);
        if status == KF_OK {
            Ok(Self(subscription))
        } else {
            Err(status)
        }
    }

    fn wait(&self, timeout_ms: u32) -> Result<u64, u32> {
        let mut seq = 77;
        // SAFETY: living handle and valid pointers.
        let status = unsafe { kf_subscription_wait(self.0, timeout_ms, &mut seq) };
        if status == KF_OK {
            Ok(seq)
        } else {
            assert_eq!(seq, 0);
            Err(status)
        }
    }

    /// Without a place for the result.
    fn wait_raw(&self) -> u32 {
        // SAFETY: a living handle or null; null is checked.
        unsafe { kf_subscription_wait(self.0, 0, null_mut()) }
    }

    fn release(&mut self) -> u32 {
        // SAFETY: a living handle or null, and a valid owner.
        unsafe { kf_subscription_release(&mut self.0) }
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        let released = self.release();
        assert!(std::thread::panicking() || released == KF_OK && self.0.is_null());
    }
}

#[test]
fn every_change_reaches_every_subscription() {
    let host = Host::ready();
    let (first, second) = (
        Subscription::open(&host).unwrap(),
        Subscription::open(&host).unwrap(),
    );
    assert_eq!(
        first.wait(0),
        Err(KF_TIMED_OUT),
        "nothing before the opening"
    );
    let begin = Instant::now();
    assert_eq!(first.wait(60), Err(KF_TIMED_OUT));
    assert!(begin.elapsed() >= Duration::from_millis(60));

    assert_eq!(host.set_key(0, 1, b"kf-synthetic-b").0, KF_OK);
    let seen = first.wait(0).unwrap();
    assert_eq!(first.wait(0), Err(KF_TIMED_OUT));
    // Two changes are one for those who come later.
    assert_eq!(host.block(1).0, KF_OK);
    assert!(first.wait(0).unwrap() > seen);
    assert!(second.wait(0).unwrap() > seen);
    assert_eq!(second.wait(0), Err(KF_TIMED_OUT));

    let mut null = Subscription(null_mut());
    assert_eq!(null.wait_raw(), KF_INVALID_ARGUMENT);
    assert_eq!(null.release(), KF_OK, "null is fine");
}

#[test]
fn one_thread_waits_and_a_change_wakes_it() {
    let host = Host::ready();
    let subscription = Subscription::open(&host).unwrap();
    let begin = Instant::now();
    std::thread::scope(|scope| {
        let waiting = scope.spawn(|| subscription.wait(60_000));
        std::thread::sleep(Duration::from_millis(80));
        assert_eq!(subscription.wait(60_000), Err(KF_BUSY));
        let mut same = subscription.0;
        // SAFETY: a living handle; nothing is freed while a call is running.
        assert_eq!(unsafe { kf_subscription_release(&mut same) }, KF_BUSY);
        assert_eq!(host.block(0).0, KF_OK);
        assert!(waiting.join().unwrap().is_ok());

        let waiting = scope.spawn(|| subscription.wait(60_000));
        std::thread::sleep(Duration::from_millis(80));
        assert_eq!(host.stop(5_000), KF_OK);
        assert_eq!(waiting.join().unwrap(), Err(KF_STOPPED));
    });
    assert!(begin.elapsed() < Duration::from_secs(10));
}

#[test]
fn a_subscription_ends_with_the_runtime() {
    let host = Host::ready();
    let mut all: Vec<_> = (0..64)
        .map(|_| Subscription::open(&host).unwrap())
        .collect();
    assert_eq!(Subscription::open(&host).err(), Some(KF_LIMIT_EXCEEDED));
    all.truncate(1);
    let other = Subscription::open(&host).unwrap();
    assert_eq!(other.wait(0), Err(KF_TIMED_OUT));

    assert_eq!(host.set_key(0, 1, b"kf-synthetic-b").0, KF_OK);
    assert_eq!(host.stop(5_000), KF_OK);
    // What happened before is not lost.
    assert!(all[0].wait(60_000).is_ok());
    assert_eq!(all[0].wait(60_000), Err(KF_STOPPED));
    assert_eq!(Subscription::open(&host).err(), Some(KF_STOPPED));

    let mut nexus = host.nexus;
    drop(other);
    // SAFETY: a living handle; one subscription is left.
    assert_eq!(unsafe { kf_nexus_destroy(&mut nexus) }, KF_BUSY);
}

/// At most `room` records, and how many are lost.
fn drain(host: &Host, room: usize) -> (Vec<kf_audit_event_t>, u64) {
    let mut items = vec![garbage::<kf_audit_event_t>(); 300];
    let (mut count, mut lost) = (77, 77);
    // SAFETY: living handle, valid pointers, and `room` is in range.
    let status = unsafe {
        kf_nexus_drain_audit(host.nexus, items.as_mut_ptr(), room, &mut count, &mut lost)
    };
    assert_eq!(status, KF_OK);
    assert!(count <= room);
    if let Some(behind) = items.get(room) {
        assert_eq!(behind.action, 0xaaaa_aaaa, "beyond the room");
    }
    assert!(items[count..room].iter().all(|item| item.action == 0));
    items.truncate(count);
    (items, lost)
}

#[test]
#[cfg_attr(target_os = "linux", ignore = "run by in_a_run_directory_of_its_own")]
fn what_the_host_did_is_handed_out_once_and_in_order() {
    let (clock, host) = (Clock::default(), Host::ready());
    let control = Control::open(&host, &clock);
    let subscription = Subscription::open(&host).unwrap();
    assert_eq!(set_access(&host, 1, ACCESS), (KF_OK, 2));
    let mut rev = 0;
    // SAFETY: living handle and valid pointers.
    unsafe {
        let admin = host.admins[0];
        assert_eq!(kf_local_allow_external(admin, 2, &mut rev), KF_OK);
        assert_eq!(kf_local_pause_external(admin, 3, &mut rev), KF_OK);
    }
    let offer = offer(&control.info(), 1);
    let open = control
        .import(&host, offer.as_bytes(), &request(REQUEST))
        .unwrap();
    let (status, grant, _) = open.approve();
    assert_eq!(status, KF_OK);
    assert!(subscription.wait(0).is_ok());
    // It runs out, and nobody says so.
    clock.now.store(700_000, Ordering::SeqCst);
    assert_eq!(subscription.wait(0), Err(KF_TIMED_OUT));
    assert!(grants(&host).is_empty());
    assert_eq!(host.block(0).0, KF_OK);
    assert_eq!(remove(&host, &grant), KF_NOT_FOUND);

    let (first, lost) = drain(&host, 2);
    assert_eq!((first.len(), lost), (2, 0));
    let (rest, lost) = drain(&host, 300);
    assert_eq!(lost, 0);
    let all: Vec<_> = first.iter().chain(&rest).collect();
    let actions: Vec<_> = all.iter().map(|event| event.action).collect();
    assert_eq!(
        actions[..6],
        [
            KF_AUDIT_SET_KEY,
            KF_AUDIT_SET_ACCESS,
            KF_AUDIT_ALLOW_EXTERNAL,
            KF_AUDIT_PAUSE_EXTERNAL,
            KF_AUDIT_APPROVE_GRANT,
            KF_AUDIT_BLOCK_AND_DISARM,
        ]
    );
    for (event, rev) in all.iter().zip([1, 2, 3, 4, 5]) {
        assert_eq!((event.rev, event.outcome), (rev, KF_OK));
        assert_eq!((event.has_slot, event.has_grant), (1, 0));
        assert_eq!(event.slot_id, host.settings[0].slot);
        assert_eq!(event.grant_id, kf_id16_t::default());
        assert_eq!(event.reserved, [0; 5]);
    }
    assert_eq!(all[0].credential_rev, 1);
    assert_eq!(all[4].has_instance, 1);
    assert_eq!(all[4].instance_id, control.info().instance_id);
    assert_eq!(drain(&host, 300).0.len(), 0, "once");
}

#[test]
fn records_that_nobody_takes_are_counted() {
    let host = Host::new();
    for rev in 0..260 {
        assert_eq!(host.set_key(0, rev, KEY), (KF_OK, rev + 1));
    }
    assert_eq!(drain(&host, 0).1, 4);
    assert_eq!(host.stop(5_000), KF_OK);
    let (events, lost) = drain(&host, 300);
    assert_eq!((events.len(), lost), (KF_MAX_AUDIT_EVENTS as usize, 4));
    assert!(events.iter().map(|event| event.rev).eq(5..=260));

    let (mut item, mut count) = (garbage::<kf_audit_event_t>(), 77);
    // SAFETY: a living handle, and every bad pointer is null.
    unsafe {
        let drain = kf_nexus_drain_audit;
        let nexus = host.nexus;
        assert_eq!(drain(nexus, &mut item, 1, &mut count, null_mut()), KF_OK);
        assert_eq!(count, 0);
        for status in [
            drain(null_mut(), &mut item, 1, &mut count, null_mut()),
            drain(nexus, null_mut(), 1, &mut count, null_mut()),
            drain(nexus, &mut item, 1, null_mut(), null_mut()),
            drain(nexus, &mut item, usize::MAX, &mut count, null_mut()),
        ] {
            assert_eq!(status, KF_INVALID_ARGUMENT);
        }
    }
}

#[test]
#[cfg_attr(target_os = "linux", ignore = "run by in_a_run_directory_of_its_own")]
fn nobody_has_read_a_key() {
    let (clock, host) = (Clock::default(), Host::ready());
    let control = Control::open(&host, &clock);
    let mut items = [garbage::<kf_key_read_t>(); 2];
    let mut count = 77;
    // SAFETY: living handle, valid pointers, and every bad pointer is null.
    unsafe {
        let drain = kf_control_drain_key_reads;
        let status = drain(control.0, items.as_mut_ptr(), 1, &mut count);
        assert_eq!((status, count), (KF_OK, 0));
        assert_eq!(
            (items[0].credential_rev, items[1].slot_id.bytes[0]),
            (0, 0xaa)
        );
        assert_eq!(drain(control.0, null_mut(), 0, &mut count), KF_OK);
        for status in [
            drain(null_mut(), items.as_mut_ptr(), 1, &mut count),
            drain(control.0, null_mut(), 1, &mut count),
            drain(control.0, items.as_mut_ptr(), 1, null_mut()),
        ] {
            assert_eq!(status, KF_INVALID_ARGUMENT);
        }
        assert_eq!(control.stop(1_000), KF_OK);
        assert_eq!(drain(control.0, items.as_mut_ptr(), 1, &mut count), KF_OK);
    }
}
