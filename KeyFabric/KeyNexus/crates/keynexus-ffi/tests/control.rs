//! External management through the C functions, up to the endpoint. A controller that connects
//! needs KeyScout and is in the main repository, see `KeyFabric/Tests/ffi-control`.

#![cfg(all(feature = "control", any(windows, target_os = "linux")))]

#[macro_use]
#[path = "control/events.rs"]
mod events;
#[path = "control/onboarding.rs"]
mod onboarding;
#[path = "control/settings.rs"]
mod settings;
mod support;

use core::ffi::c_void;
use core::ptr::{null, null_mut};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use keynexus_ffi::control::*;
use keynexus_ffi::*;
use support::*;

/// A clock that only the test moves.
#[derive(Default)]
struct Clock {
    now: AtomicU64,
    broken: AtomicBool,
    calls: AtomicUsize,
    /// Called once from inside the clock, with what it returned.
    inside: Mutex<Option<Box<dyn FnOnce() -> u32 + Send>>>,
    returned: Mutex<Option<u32>>,
}

unsafe extern "C" fn sample(context: *mut c_void, earliest: *mut u64, latest: *mut u64) -> u32 {
    // SAFETY: every test passes a `Clock` that outlives the handle, and the outputs are valid.
    unsafe {
        let clock = &*context.cast::<Clock>();
        clock.calls.fetch_add(1, Ordering::SeqCst);
        let inside = clock.inside.lock().unwrap().take();
        if let Some(inside) = inside {
            *clock.returned.lock().unwrap() = Some(inside());
        }
        *earliest = clock.now.load(Ordering::SeqCst);
        *latest = *earliest + 1;
        if clock.broken.load(Ordering::SeqCst) {
            KF_UNAVAILABLE
        } else {
            KF_OK
        }
    }
}

fn options(clock: &Clock) -> kf_control_options_t {
    kf_control_options_t {
        size: size_of::<kf_control_options_t>() as u32,
        version: KF_STRUCT_VERSION,
        clock_sample: Some(sample),
        clock_context: core::ptr::from_ref(clock).cast_mut().cast(),
        label: text("Synthetic host"),
        reserved_tail: [0; 7],
    }
}

/// Stopped and released on drop.
struct Control(*mut kf_control_t);

// SAFETY: every function of the library may be called from any thread.
unsafe impl Sync for Control {}
// SAFETY: as above.
unsafe impl Send for Control {}

impl Control {
    fn try_open(host: &Host, options: &kf_control_options_t) -> Result<Self, u32> {
        let mut control = core::ptr::dangling_mut();
        // SAFETY: living handle and valid pointers.
        let status = unsafe { kf_control_open(host.nexus, options, &mut control) };
        assert_eq!(control.is_null(), status != KF_OK);
        if status == KF_OK {
            Ok(Self(control))
        } else {
            Err(status)
        }
    }

    fn open(host: &Host, clock: &Clock) -> Self {
        Self::try_open(host, &options(clock)).unwrap()
    }

    fn info(&self) -> kf_control_info_t {
        let mut info = sized!(kf_control_info_t);
        // SAFETY: living handle and valid pointers.
        assert_eq!(unsafe { kf_control_info(self.0, &mut info) }, KF_OK);
        info
    }

    fn serve(&self, timeout_ms: u32) -> u32 {
        let mut end = 77;
        // SAFETY: living handle and valid pointers.
        let status = unsafe { kf_control_serve(self.0, timeout_ms, &mut end) };
        assert_eq!(end, KF_OK, "nobody was served");
        status
    }

    fn stop(&self, timeout_ms: u32) -> u32 {
        // SAFETY: living handle.
        unsafe { kf_control_stop(self.0, timeout_ms) }
    }

    fn release(&mut self) -> u32 {
        // SAFETY: a living handle or null, and a valid owner.
        unsafe { kf_control_release(&mut self.0) }
    }

    fn target(&self) -> Result<Vec<u8>, u32> {
        let mut buffer = [0x5a; KF_CONTROL_MAX_MATERIAL_BYTES as usize];
        let mut len = 77;
        // SAFETY: living handle and valid pointers.
        let status =
            unsafe { kf_control_target(self.0, buffer.as_mut_ptr(), buffer.len(), &mut len) };
        assert!(buffer[len..].iter().all(|&byte| byte == 0));
        if status == KF_OK {
            Ok(buffer[..len].to_vec())
        } else {
            Err(status)
        }
    }

    fn import(
        &self,
        host: &Host,
        offer: &[u8],
        request: &kf_grant_request_t,
    ) -> Result<Confirmation, u32> {
        let mut confirmation = core::ptr::dangling_mut();
        // SAFETY: living handle and valid pointers.
        let status = unsafe {
            kf_confirmation_open(
                self.0,
                &text("main"),
                &host.settings[0].slot,
                view(offer),
                request,
                &mut confirmation,
            )
        };
        assert_eq!(confirmation.is_null(), status != KF_OK);
        if status == KF_OK {
            Ok(Confirmation(confirmation))
        } else {
            Err(status)
        }
    }

    fn approve_read(&self, host: &Host, grant: &kf_id16_t) -> (u32, kf_id16_t) {
        let slot = host.slot(0);
        let mut read = kf_id16_t { bytes: [7; 16] };
        // SAFETY: living handle and valid pointers.
        let status = unsafe {
            kf_control_approve_key_read(
                self.0,
                &text("main"),
                &slot.slot_id,
                grant,
                slot.policy_rev,
                slot.credential_rev,
                &mut read,
            )
        };
        (status, read)
    }
}

impl Drop for Control {
    fn drop(&mut self) {
        if !self.0.is_null() {
            self.stop(5_000);
        }
        let released = self.release();
        assert!(std::thread::panicking() || released == KF_OK);
    }
}

struct Confirmation(*mut kf_confirmation_t);

impl Confirmation {
    fn info(&self) -> kf_confirmation_info_t {
        let mut info = sized!(kf_confirmation_info_t);
        // SAFETY: living handle and valid pointers.
        assert_eq!(unsafe { kf_confirmation_info(self.0, &mut info) }, KF_OK);
        info
    }

    fn approve(&self) -> (u32, kf_id16_t, u64) {
        let (mut grant, mut rev) = (kf_id16_t { bytes: [7; 16] }, 77);
        // SAFETY: living handle and valid pointers.
        let status = unsafe { kf_confirmation_approve(self.0, &mut grant, &mut rev) };
        (status, grant, rev)
    }

    fn material(&self, kind: u32) -> Result<String, u32> {
        let mut buffer = [0x5a; KF_CONTROL_MAX_MATERIAL_BYTES as usize];
        let mut len = 77;
        // SAFETY: living handle and valid pointers.
        let status = unsafe {
            kf_confirmation_material(self.0, kind, buffer.as_mut_ptr(), buffer.len(), &mut len)
        };
        if status == KF_OK {
            Ok(String::from_utf8(buffer[..len].to_vec()).unwrap())
        } else {
            assert!(len == 0 && buffer.iter().all(|&byte| byte == 0));
            Err(status)
        }
    }
}

impl Drop for Confirmation {
    fn drop(&mut self) {
        // SAFETY: a living handle, and a valid owner.
        let released = unsafe { kf_confirmation_release(&mut self.0) };
        assert!(std::thread::panicking() || released == KF_OK && self.0.is_null());
    }
}

/// Everything about writing and reading the key.
const REQUEST: u32 = KF_GRANT_INSPECT | KF_GRANT_WRITE | KF_GRANT_GET_KEY;
const ACCESS: u32 =
    KF_ACCESS_PUBLIC | KF_ACCESS_PAIR | KF_ACCESS_INSPECT | KF_ACCESS_WRITE_KEY | KF_ACCESS_GET_KEY;

fn request(capabilities: u32) -> kf_grant_request_t {
    kf_grant_request_t {
        size: size_of::<kf_grant_request_t>() as u32,
        version: KF_STRUCT_VERSION,
        capabilities,
        has_owner: 1,
        has_binding: 1,
        reserved: [0; 2],
        ttl_ms: 600_000,
        owner_id: kf_id16_t { bytes: [3; 16] },
        auth_scheme: KF_AUTH_BEARER,
        tls_boundary: KF_TLS_DIRECT,
        audience: view(b"api.example.invalid"),
        scope: NO_VIEW,
        dialect: text("openai"),
        api_version: text(""),
        reserved_tail: [0; 6],
    }
}

fn base64url(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let mut group = [0; 4];
        group[1..=chunk.len()].copy_from_slice(chunk);
        let group = u32::from_be_bytes(group);
        for nth in 0..=chunk.len() {
            text.push(DIGITS[(group >> (18 - 6 * nth)) as usize & 63].into());
        }
    }
    text
}

/// What a controller would send. Nobody connects with this certificate.
fn offer(info: &kf_control_info_t, seed: u8) -> String {
    format!(
        r#"{{"version":0,"offerId":"{}","instanceId":"{}","epoch":"{}","clientCaDer":"{}","clientLeafSha256":"{}"}}"#,
        base64url(&[seed; 16]),
        base64url(&info.instance_id.bytes),
        base64url(&info.epoch.bytes),
        base64url(&[0x30, 0x82, 0x01, 0x0a]),
        format!("{seed:02x}").repeat(32),
    )
}

fn set_access(host: &Host, if_rev: u64, access: u32) -> (u32, u64) {
    let mut rev = 77;
    // SAFETY: living handle and valid pointers.
    let status = unsafe { kf_local_set_access(host.admins[0], if_rev, access, &mut rev) };
    (status, rev)
}

fn grants(host: &Host) -> Vec<kf_grant_t> {
    let mut items: [kf_grant_t; KF_MAX_SLOT_GRANTS as usize] = garbage();
    let mut count = 77;
    // SAFETY: living handle and valid pointers.
    let status = unsafe {
        kf_local_list_grants(host.admins[0], items.as_mut_ptr(), items.len(), &mut count)
    };
    assert_eq!(status, KF_OK);
    items[..count].to_vec()
}

fn remove(host: &Host, grant: &kf_id16_t) -> u32 {
    // SAFETY: living handle and valid pointers.
    unsafe { kf_local_remove_grant(host.admins[0], grant, null_mut()) }
}

#[test]
#[cfg_attr(target_os = "linux", ignore = "run by in_a_run_directory_of_its_own")]
fn an_epoch_opens_waits_stops_and_opens_again() {
    let (clock, host) = (Clock::default(), Host::ready());
    let mut control = Control::open(&host, &clock);
    let first = control.info();
    assert_eq!((first.state, first.clock_failed), (KF_CONTROL_SERVING, 0));
    // Every slot is private, so there is nothing to list.
    assert_eq!((first.connections, first.published), (0, 0));
    let target = String::from_utf8(control.target().unwrap()).unwrap();
    assert!(target.contains(&base64url(&first.instance_id.bytes)));

    assert_eq!(control.serve(0), KF_TIMED_OUT);
    assert_eq!(control.serve(60), KF_TIMED_OUT);
    assert_eq!(
        Control::try_open(&host, &options(&clock)).err(),
        Some(KF_BUSY)
    );
    assert_eq!(control.release(), KF_BUSY, "not stopped yet");

    assert_eq!(control.stop(1_000), KF_OK);
    assert_eq!(control.stop(0), KF_OK, "again changes nothing");
    assert_eq!(control.info().state, KF_CONTROL_STOPPED);
    assert_eq!(control.serve(1_000), KF_STOPPED);
    assert_eq!(control.target(), Err(KF_STOPPED));
    assert_eq!(
        Control::try_open(&host, &options(&clock)).err(),
        Some(KF_BUSY),
        "the old handle is still there"
    );
    assert_eq!(control.release(), KF_OK);
    assert!(control.0.is_null());
    assert_eq!(control.release(), KF_OK, "null is fine");

    // Local requests never noticed.
    assert_eq!(host.prepare().unwrap().send().0, KF_OK);

    let again = Control::open(&host, &clock);
    let second = again.info();
    assert_ne!(second.instance_id, first.instance_id);
    assert_ne!(second.epoch, first.epoch);
}

#[test]
#[cfg_attr(target_os = "linux", ignore = "run by in_a_run_directory_of_its_own")]
fn a_stop_wakes_everyone_who_waits() {
    let (clock, host) = (Clock::default(), Host::ready());
    let control = Control::open(&host, &clock);
    let begin = Instant::now();
    std::thread::scope(|scope| {
        let waiting = [0; 3].map(|_| scope.spawn(|| control.serve(60_000)));
        std::thread::sleep(Duration::from_millis(120));
        let mut same = control.0;
        // SAFETY: a living handle; nothing is freed while a call is running.
        assert_eq!(unsafe { kf_control_release(&mut same) }, KF_BUSY);
        // Too short, but new work is refused from now on.
        assert_eq!(control.stop(0), KF_BUSY);
        assert_eq!(control.info().state, KF_CONTROL_DRAINING);
        assert_eq!(control.target(), Err(KF_STOPPED));
        assert_eq!(control.stop(5_000), KF_OK);
        for thread in waiting {
            assert_eq!(thread.join().unwrap(), KF_STOPPED);
        }
    });
    assert!(begin.elapsed() < Duration::from_secs(5));
}

#[test]
#[cfg_attr(target_os = "linux", ignore = "run by in_a_run_directory_of_its_own")]
fn stopping_the_runtime_stops_the_epoch_as_well() {
    let (clock, host) = (Clock::default(), Host::ready());
    let mut control = Control::open(&host, &clock);
    let attempt = host.prepare().unwrap();
    std::thread::scope(|scope| {
        let waiting = scope.spawn(|| control.serve(60_000));
        std::thread::sleep(Duration::from_millis(60));
        // Too short for the endpoint, but no new request is taken from now on.
        assert_eq!(host.stop(0), KF_BUSY);
        assert_eq!(host.prepare().err(), Some(KF_STOPPED));
        // The attempt keeps the runtime, but not the endpoint.
        assert_eq!(host.stop(300), KF_BUSY);
        assert_eq!(waiting.join().unwrap(), KF_STOPPED);
    });
    assert_eq!(host.prepare().err(), Some(KF_STOPPED));
    drop(attempt);
    assert_eq!(host.stop(5_000), KF_OK);
    let mut nexus = host.nexus;
    // SAFETY: a living handle; the epoch is one of its children.
    assert_eq!(unsafe { kf_nexus_destroy(&mut nexus) }, KF_BUSY);
    assert_eq!(control.info().state, KF_CONTROL_STOPPED);
    assert_eq!(control.release(), KF_OK);
    assert_eq!(
        Control::try_open(&host, &options(&clock)).err(),
        Some(KF_STOPPED)
    );
}

/// Without any request, only the endpoint is in the way.
#[test]
#[cfg_attr(target_os = "linux", ignore = "run by in_a_run_directory_of_its_own")]
fn a_stopped_runtime_has_closed_its_endpoint() {
    let (clock, host) = (Clock::default(), Host::ready());
    let control = Control::open(&host, &clock);
    std::thread::scope(|scope| {
        let waiting = [0; 3].map(|_| scope.spawn(|| control.serve(60_000)));
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(host.stop(0), KF_BUSY);
        assert_eq!(host.stop(5_000), KF_OK);
        for thread in waiting {
            assert_eq!(thread.join().unwrap(), KF_STOPPED);
        }
    });
}

#[test]
#[cfg_attr(target_os = "linux", ignore = "run by in_a_run_directory_of_its_own")]
fn an_approval_needs_the_same_epoch_slot_and_minute() {
    let (clock, host) = (Clock::default(), Host::ready());
    let control = Control::open(&host, &clock);
    let (all, info) = (request(REQUEST), control.info());
    assert_eq!(set_access(&host, 0, ACCESS), (KF_CONFLICT, 0));
    assert_eq!(set_access(&host, 1, ACCESS), (KF_OK, 2));

    // Importing grants nothing, and tells what the user has to know.
    let open = control
        .import(&host, offer(&info, 1).as_bytes(), &all)
        .unwrap();
    let shown = open.info();
    assert_eq!((shown.capabilities, shown.approved), (REQUEST, 0));
    assert_eq!((shown.ttl_ms, shown.observed_rev), (600_000, 2));
    assert_eq!(shown.deadline_ms, 60_000);
    assert_eq!(
        (shown.instance_id, shown.epoch),
        (info.instance_id, info.epoch)
    );
    assert_eq!(shown.slot_id, host.settings[0].slot);
    assert_eq!(shown.offer_id.bytes, [1; 16]);
    assert_eq!(shown.client_leaf_sha256, [1; 32]);
    assert_eq!(shown.profile_id, text("main"));
    assert_eq!(open.material(KF_MATERIAL_APPROVAL), Err(KF_NOT_FOUND));
    assert!(grants(&host).is_empty());

    // One at a time. Releasing it cancels it.
    let second = offer(&info, 2);
    let refused = control.import(&host, second.as_bytes(), &all);
    assert_eq!(refused.err(), Some(KF_BUSY));
    drop(open);
    let open = control.import(&host, second.as_bytes(), &all).unwrap();
    let (status, grant, rev) = open.approve();
    assert_eq!((status, rev), (KF_OK, 3));
    assert_eq!(open.info().approved, 1);
    assert_eq!(open.approve(), (KF_CONFLICT, kf_id16_t::default(), 0));
    let approval = open.material(KF_MATERIAL_APPROVAL).unwrap();
    assert!(approval.contains(&base64url(&grant.bytes)));
    let binding = open.material(KF_MATERIAL_BINDING).unwrap();
    assert!(binding.contains("api.example.invalid"));
    assert_eq!(open.material(3), Err(KF_INVALID_ARGUMENT));
    drop(open);
    let list = grants(&host);
    assert_eq!((list.len(), list[0].grant_id), (1, grant));
    assert_eq!((list[0].capabilities, list[0].holds_lease), (REQUEST, 0));
    assert!((599_000..=600_000).contains(&list[0].remaining_ms));

    // The offer is used up, also for a new confirmation.
    let open = control.import(&host, second.as_bytes(), &all).unwrap();
    assert_eq!(open.approve().0, KF_FORBIDDEN);
    drop(open);

    // Too late.
    let open = control
        .import(&host, offer(&info, 3).as_bytes(), &all)
        .unwrap();
    clock.now.store(60_000, Ordering::SeqCst);
    assert_eq!(open.approve(), (KF_FORBIDDEN, kf_id16_t::default(), 0));
    drop(open);

    // The slot has changed in between.
    let open = control
        .import(&host, offer(&info, 4).as_bytes(), &all)
        .unwrap();
    assert_eq!(
        set_access(&host, 3, KF_ACCESS_PAIR | KF_ACCESS_INSPECT),
        (KF_OK, 4)
    );
    assert_eq!(open.approve().0, KF_FORBIDDEN);
    drop(open);
    // And no longer allows as much.
    let open = control
        .import(&host, offer(&info, 5).as_bytes(), &all)
        .unwrap();
    assert_eq!(open.approve().0, KF_FORBIDDEN);
    drop(open);

    // An offer from before the epoch was opened again.
    drop(control);
    let control = Control::open(&host, &clock);
    let old = control.import(&host, offer(&info, 6).as_bytes(), &all);
    assert_eq!(old.err(), Some(KF_FORBIDDEN));
    assert!(grants(&host).is_empty(), "grants end with their epoch");
}

#[test]
#[cfg_attr(target_os = "linux", ignore = "run by in_a_run_directory_of_its_own")]
fn a_confirmation_does_not_outlive_its_epoch() {
    let (clock, host) = (Clock::default(), Host::ready());
    let mut control = Control::open(&host, &clock);
    assert_eq!(set_access(&host, 1, ACCESS).0, KF_OK);
    let offer = offer(&control.info(), 1);
    let old = control
        .import(&host, offer.as_bytes(), &request(REQUEST))
        .unwrap();
    assert_eq!(control.stop(1_000), KF_OK);
    assert_eq!(control.release(), KF_OK);
    let calls = clock.calls.load(Ordering::SeqCst);
    assert_eq!(old.approve().0, KF_STOPPED);
    assert_eq!(old.info().approved, 0);

    let other = Clock::default();
    let _again = Control::open(&host, &other);
    assert_eq!(old.approve().0, KF_STOPPED);
    drop(old);
    assert!(grants(&host).is_empty());
    assert_eq!(clock.calls.load(Ordering::SeqCst), calls, "released");
}

#[test]
#[cfg_attr(target_os = "linux", ignore = "run by in_a_run_directory_of_its_own")]
fn a_read_is_approved_once_and_revoked_with_its_grant() {
    let (clock, host) = (Clock::default(), Host::ready());
    let control = Control::open(&host, &clock);
    assert_eq!(set_access(&host, 1, ACCESS).0, KF_OK);
    let nobody = kf_id16_t { bytes: [9; 16] };
    assert_eq!(
        control.approve_read(&host, &nobody),
        (KF_FORBIDDEN, kf_id16_t::default())
    );

    let offer = offer(&control.info(), 1);
    let open = control
        .import(&host, offer.as_bytes(), &request(REQUEST))
        .unwrap();
    let grant = open.approve().1;
    let (status, read) = control.approve_read(&host, &grant);
    assert_eq!(status, KF_OK);
    assert_eq!(grants(&host)[0].pending_key_read, 1);
    assert_eq!(control.approve_read(&host, &grant).0, KF_BUSY);
    let cancel = || {
        let mut cancelled = 9;
        // SAFETY: living handle and valid pointers.
        let status = unsafe {
            let slot = &host.settings[0].slot;
            kf_control_cancel_key_read(
                control.0,
                &text("main"),
                slot,
                &grant,
                &read,
                &mut cancelled,
            )
        };
        (status, cancelled)
    };
    assert_eq!(cancel(), (KF_OK, 1));
    assert_eq!(cancel(), (KF_OK, 0));

    // Writes by controllers are a switch of their own.
    let (rev, mut next) = (host.slot(0).rev, 0);
    // SAFETY: living handle and valid pointers.
    unsafe {
        let admin = host.admins[0];
        assert_eq!(
            kf_local_allow_external(admin, rev - 1, &mut next),
            KF_CONFLICT
        );
        assert_eq!(kf_local_allow_external(admin, rev, &mut next), KF_OK);
        assert_eq!(host.slot(0).external_writes_allowed, 1);
        assert_eq!(kf_local_pause_external(admin, next, &mut next), KF_OK);
        assert_eq!(host.slot(0).external_writes_allowed, 0);
    }

    let mut count = 0;
    // SAFETY: living handle and valid pointers.
    let few = unsafe { kf_local_list_grants(host.admins[0], null_mut(), 0, &mut count) };
    assert_eq!((few, count), (KF_BUFFER_TOO_SMALL, 1));
    // Revoking works without the clock.
    clock.broken.store(true, Ordering::SeqCst);
    assert_eq!(remove(&host, &grant), KF_OK);
    assert_eq!(remove(&host, &grant), KF_NOT_FOUND);
}

#[test]
#[cfg_attr(target_os = "linux", ignore = "run by in_a_run_directory_of_its_own")]
fn a_failed_clock_ends_only_external_management() {
    let (clock, host) = (Clock::default(), Host::ready());
    let mut control = Control::open(&host, &clock);
    assert_eq!(set_access(&host, 1, ACCESS).0, KF_OK);
    let offer = offer(&control.info(), 1);
    clock.broken.store(true, Ordering::SeqCst);
    let refused = control.import(&host, offer.as_bytes(), &request(REQUEST));
    assert_eq!(refused.err(), Some(KF_CLOCK_UNAVAILABLE));
    clock.broken.store(false, Ordering::SeqCst);
    assert_eq!(control.serve(60_000), KF_CLOCK_UNAVAILABLE, "for good");
    assert_eq!(control.info().clock_failed, 1);
    assert_eq!(host.prepare().unwrap().send().0, KF_OK);
    assert_eq!(control.stop(1_000), KF_OK);
    assert_eq!(control.release(), KF_OK);
    let _again = Control::open(&host, &clock);
}

#[test]
#[cfg_attr(target_os = "linux", ignore = "run by in_a_run_directory_of_its_own")]
fn a_clock_that_fails_at_once_is_never_asked_again() {
    let (clock, host) = (Clock::default(), Host::ready());
    clock.broken.store(true, Ordering::SeqCst);
    let refused = Control::try_open(&host, &options(&clock));
    assert_eq!(refused.err(), Some(KF_CLOCK_UNAVAILABLE));
    let calls = clock.calls.load(Ordering::SeqCst);
    assert!(grants(&host).is_empty());
    assert_eq!(clock.calls.load(Ordering::SeqCst), calls);
    clock.broken.store(false, Ordering::SeqCst);
    let _control = Control::open(&host, &clock);
}

/// The header forbids it, but the answer must not be a wait without end.
#[test]
#[cfg_attr(target_os = "linux", ignore = "run by in_a_run_directory_of_its_own")]
fn a_stop_from_inside_the_clock_is_refused() {
    let (clock, host) = (Clock::default(), Host::ready());
    let control = Control::open(&host, &clock);
    let (own, nexus) = (control.0 as usize, host.nexus as usize);
    for stop in [0, 1] {
        *clock.inside.lock().unwrap() = Some(Box::new(move || {
            // SAFETY: living handles.
            unsafe {
                if stop == 0 {
                    kf_control_stop(own as *mut _, 60_000)
                } else {
                    kf_nexus_stop(nexus as *mut _, 60_000)
                }
            }
        }));
        let begin = Instant::now();
        assert!(grants(&host).is_empty());
        assert_eq!(clock.returned.lock().unwrap().take(), Some(KF_BUSY));
        assert!(begin.elapsed() < Duration::from_secs(5));
        assert_eq!(
            control.info().state,
            KF_CONTROL_SERVING,
            "nothing has begun"
        );
    }
}

#[test]
#[cfg_attr(target_os = "linux", ignore = "run by in_a_run_directory_of_its_own")]
fn mistakes_are_refused() {
    let (clock, host) = (Clock::default(), Host::ready());
    let mut bad = [options(&clock); 4];
    bad[0].clock_sample = None;
    bad[1].reserved_tail[6] = 1;
    bad[2].label.len = 65;
    bad[3].size -= 1;
    for options in &bad {
        let refused = Control::try_open(&host, options);
        assert_eq!(refused.err(), Some(KF_INVALID_ARGUMENT));
    }
    let mut control = null_mut();
    // SAFETY: null is checked.
    unsafe {
        let status = kf_control_open(host.nexus, null(), &mut control);
        assert_eq!(status, KF_INVALID_ARGUMENT);
        let status = kf_control_open(host.nexus, &options(&clock), null_mut());
        assert_eq!(status, KF_INVALID_ARGUMENT);
        assert_eq!(
            kf_control_serve(null_mut(), 0, null_mut()),
            KF_INVALID_ARGUMENT
        );
    }
    assert_eq!(clock.calls.load(Ordering::SeqCst), 0);

    let control = Control::open(&host, &clock);
    // SAFETY: a living handle; the end is optional.
    let status = unsafe { kf_control_serve(control.0, 0, null_mut()) };
    assert_eq!(status, KF_TIMED_OUT);
    let offer = offer(&control.info(), 1);
    let good = request(REQUEST);
    let mut bad = [good; 12];
    bad[0].capabilities = 64;
    bad[1].capabilities = KF_GRANT_RENEW;
    bad[2].ttl_ms = 999;
    bad[3].has_owner = 2;
    bad[4].has_owner = 0;
    bad[5].has_binding = 0;
    bad[6].auth_scheme = 4;
    bad[7].tls_boundary = 0;
    bad[8].audience = NO_VIEW;
    bad[9].reserved[1] = 1;
    bad[10].reserved_tail[5] = 1;
    bad[11].dialect = text("");
    for (nth, request) in bad.iter().enumerate() {
        let refused = control.import(&host, offer.as_bytes(), request);
        assert_eq!(refused.err(), Some(KF_INVALID_ARGUMENT), "{nth}");
    }
    for bytes in [&b""[..], b"{}", &offer.as_bytes()[1..]] {
        let refused = control.import(&host, bytes, &good);
        assert_eq!(refused.err(), Some(KF_INVALID_ARGUMENT));
    }
    // None of them is in the way of a good one.
    control.import(&host, offer.as_bytes(), &good).unwrap();

    for access in [256, KF_ACCESS_GET_KEY, KF_ACCESS_WRITE_KEY] {
        assert_eq!(set_access(&host, 1, access), (KF_INVALID_ARGUMENT, 0));
    }
    let mut len = 77;
    // SAFETY: living handle and valid pointers.
    let status = unsafe { kf_control_target(control.0, null_mut(), 0, &mut len) };
    assert_eq!(
        (status, len),
        (KF_BUFFER_TOO_SMALL, control.target().unwrap().len())
    );
}

/// Publishing touches the real run directory of this user. Only the own file is looked at.
#[test]
#[cfg_attr(target_os = "linux", ignore = "run by in_a_run_directory_of_its_own")]
fn the_instance_is_listed_only_while_a_slot_may_be_discovered() {
    let (clock, host) = (Clock::default(), Host::ready());
    let control = Control::open(&host, &clock);
    let public = ACCESS | KF_ACCESS_DISCOVER;
    assert_eq!(set_access(&host, 1, public), (KF_OK, 2));
    assert_eq!(control.info().published, 1);
    assert_eq!(set_access(&host, 2, ACCESS), (KF_OK, 3));
    assert_eq!(control.info().published, 0);
    assert_eq!(set_access(&host, 3, public), (KF_OK, 4));
    assert_eq!(control.stop(1_000), KF_OK);
    assert_eq!(control.info().published, 0);
    drop(control);
    // From the start this time.
    let control = Control::open(&host, &clock);
    assert_eq!(control.info().published, 1);
}

/// The endpoint and the list are below `$XDG_RUNTIME_DIR`, which a build machine may not have.
/// Another process runs the tests in a new one, so that this one keeps its environment.
#[cfg(target_os = "linux")]
#[test]
fn in_a_run_directory_of_its_own() {
    use std::os::unix::fs::DirBuilderExt;
    let dir = std::env::temp_dir().join(format!("kfffi-{}", std::process::id()));
    std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("--ignored")
        .env("XDG_RUNTIME_DIR", &dir)
        .status();
    let left = ["sock", "registry"].map(|name| {
        let entries = std::fs::read_dir(dir.join("keyfabric").join(name));
        entries.map(Iterator::count).ok()
    });
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(status.unwrap().success());
    assert_eq!(left, [Some(0); 2], "something was left behind");
}
