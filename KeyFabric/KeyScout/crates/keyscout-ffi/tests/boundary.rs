//! The boundary without a host: arguments, buffers, handles and their order of release.

#![cfg(any(windows, target_os = "linux"))]

use core::mem::{size_of, zeroed};
use core::ptr::{null, null_mut};

use keyscout_ffi::*;

fn id(byte: u8) -> kf_id16_t {
    kf_id16_t { bytes: [byte; 16] }
}

/// The wire form of `id(byte)`: base64url without padding.
fn wire(byte: u8) -> &'static str {
    match byte {
        1 => "AQEBAQEBAQEBAQEBAQEBAQ",
        2 => "AgICAgICAgICAgICAgICAg",
        3 => "AwMDAwMDAwMDAwMDAwMDAw",
        4 => "BAQEBAQEBAQEBAQEBAQEBA",
        9 => "CQkJCQkJCQkJCQkJCQkJCQ",
        _ => unreachable!(),
    }
}

fn text(value: &str) -> kf_text64_t {
    let mut bytes = [0; 64];
    bytes[..value.len()].copy_from_slice(value.as_bytes());
    kf_text64_t {
        len: value.len() as u8,
        bytes,
    }
}

fn target(slot: u8) -> kf_trusted_target_t {
    kf_trusted_target_t {
        instance_id: id(1),
        epoch: id(2),
        slot_id: id(slot),
        profile_id: text("prod.main"),
    }
}

fn view(bytes: &[u8]) -> kf_bytes_view_t {
    kf_bytes_view_t {
        ptr: bytes.as_ptr(),
        len: bytes.len(),
    }
}

/// Only for the structures of the ABI: integers and byte arrays.
fn garbage<T: Copy>() -> T {
    let mut value = core::mem::MaybeUninit::<T>::uninit();
    // SAFETY: every bit pattern is valid, see above.
    unsafe {
        value.as_mut_ptr().write_bytes(0xaa, 1);
        value.assume_init()
    }
}

/// A structure with its header filled in and garbage behind it.
macro_rules! sized {
    ($type:ident) => {{
        let mut value: $type = garbage();
        value.size = size_of::<$type>() as u32;
        value.version = KF_STRUCT_VERSION;
        value
    }};
}

/// Stops and frees everything at the end, also after a failed assertion.
struct Bench {
    scout: *mut kf_scout_t,
    pairing: *mut kf_pairing_t,
    session: *mut kf_target_session_t,
}

impl Bench {
    fn new() -> Self {
        let mut scout = null_mut();
        // SAFETY: valid owner.
        assert_eq!(unsafe { kf_scout_create(null(), &mut scout) }, KF_OK);
        Self {
            scout,
            pairing: null_mut(),
            session: null_mut(),
        }
    }

    fn begin(&mut self, slot: u8) -> kf_status_t {
        // SAFETY: living handle and valid pointers.
        unsafe { kf_pairing_begin(self.scout, &target(slot), &mut self.pairing) }
    }

    fn offer(&self) -> Vec<u8> {
        let mut offer = vec![0; KF_MAX_MATERIAL_BYTES as usize];
        let mut len = 0;
        // SAFETY: living handle and valid pointers.
        let status =
            unsafe { kf_pairing_offer(self.pairing, offer.as_mut_ptr(), offer.len(), &mut len) };
        assert_eq!(status, KF_OK);
        offer.truncate(len);
        offer
    }

    fn complete(&mut self, approval: &[u8], binding: Option<&[u8]>) -> kf_status_t {
        let binding = binding.map(view);
        let binding = binding.as_ref().map_or(null(), core::ptr::from_ref);
        // SAFETY: living handle and valid pointers.
        unsafe { kf_pairing_complete(self.pairing, view(approval), binding, &mut self.session) }
    }

    fn paired() -> Self {
        let mut bench = Self::new();
        assert_eq!(bench.begin(3), KF_OK);
        let approval = approval(&bench.offer(), 3);
        assert_eq!(bench.complete(&approval, None), KF_OK);
        bench
    }
}

impl Drop for Bench {
    fn drop(&mut self) {
        // SAFETY: living handles or null, and valid owners.
        unsafe {
            kf_target_session_release(&mut self.session);
            kf_pairing_release(&mut self.pairing);
            kf_scout_stop(self.scout, 1_000);
            let destroyed = kf_scout_destroy(&mut self.scout);
            assert!(std::thread::panicking() || destroyed == KF_OK);
        }
    }
}

/// The host's answer to `offer`, as the contract writes it.
fn approval(offer: &[u8], slot: u8) -> Vec<u8> {
    let offer = std::str::from_utf8(offer).unwrap();
    let offer_id = offer.split_once(r#""offerId":""#).unwrap().1;
    let offer_id = offer_id.split('"').next().unwrap();
    format!(
        concat!(
            r#"{{"version":0,"offerId":"{}","instanceId":"{}","epoch":"{}","#,
            r#""profileId":"prod.main","slotId":"{}","grantId":"{}","capabilities":["inspect"],"#,
            r#""grantTtlMs":600000,"serverCaDer":"MIIB","serverLeafSha256":"{}"}}"#
        ),
        offer_id,
        wire(1),
        wire(2),
        wire(slot),
        wire(9),
        "ab".repeat(32),
    )
    .into_bytes()
}

#[test]
fn null_and_misaligned_pointers_are_refused() {
    let bench = Bench::paired();
    let mut none = null_mut();
    let (scout, session) = (bench.scout, bench.session);
    let (mut len, mut flag) = (0_usize, 0_u8);
    let mut report = sized!(kf_write_report_t);
    let key = view(b"kf-synthetic");
    let lease = id(7);
    // SAFETY: every pointer is null, misaligned but in bounds, or valid.
    let refused = unsafe {
        let mut bytes = [0_u64; 100];
        let odd = bytes.as_mut_ptr().cast::<u8>().add(1);
        [
            kf_scout_create(null(), null_mut()),
            kf_scout_discover(null_mut(), null_mut(), 0, &mut len, &mut flag),
            kf_scout_discover(scout, null_mut(), 0, null_mut(), &mut flag),
            kf_scout_discover(scout, null_mut(), 0, &mut len, null_mut()),
            kf_scout_discover(scout, null_mut(), 1, &mut len, &mut flag),
            kf_scout_tidy(null_mut()),
            kf_scout_stop(null_mut(), 1),
            kf_scout_destroy(null_mut()),
            kf_directed_target_decode(view(b"{}"), null_mut(), null_mut()),
            kf_pairing_begin(scout, &target(4), null_mut()),
            kf_pairing_begin(scout, null(), &mut none),
            kf_pairing_begin(null_mut(), &target(4), &mut none),
            kf_pairing_begin_new_slot(scout, &lease, &lease, null_mut()),
            kf_pairing_begin_new_slot(scout, null(), &lease, &mut none),
            kf_pairing_begin_new_slot(scout, &lease, null(), &mut none),
            kf_pairing_begin_new_slot(null_mut(), &lease, &lease, &mut none),
            kf_pairing_complete_new_slot(null_mut(), &target(4), key, null(), &mut null_mut()),
            kf_pairing_offer(null_mut(), null_mut(), 0, &mut len),
            kf_pairing_complete(null_mut(), key, null(), &mut null_mut()),
            kf_pairing_release(null_mut()),
            kf_target_session_info(session, null_mut()),
            kf_target_session_info(session, odd.cast()),
            kf_target_session_info(null_mut(), &mut sized!(kf_session_info_t)),
            kf_scout_get_slot(session, null_mut()),
            kf_scout_acquire(session, 1, KF_ACQUIRE_UNLEASED, 60_000, key, null_mut()),
            kf_scout_acquire(null_mut(), 1, KF_ACQUIRE_UNLEASED, 60_000, key, &mut report),
            kf_scout_rotate(session, 1, null(), key, &mut report),
            kf_scout_renew(session, 1, null(), 60_000, &mut report),
            kf_scout_release_lease(session, 1, null(), &mut report),
            kf_scout_release_lease(session, 1, &lease, odd.cast()),
            kf_scout_recover(session, 0, null_mut()),
            kf_target_session_state(session, null_mut()),
            kf_scout_confirm_new_intent(session, null_mut()),
            kf_target_session_close(null_mut()),
            kf_target_session_release(null_mut()),
            kf_key_read_approval_create(null(), 1, 1, &mut null_mut()),
            kf_key_read_approval_create(&lease, 1, 1, null_mut()),
            kf_key_read_approval_cancel(null(), &mut flag),
            kf_key_read_approval_release(null_mut()),
            kf_scout_get_key_into(session, null(), null_mut()),
        ]
    };
    for (nth, status) in refused.into_iter().enumerate() {
        assert_eq!(status, KF_INVALID_ARGUMENT, "{nth}");
    }
    // SAFETY: null is allowed.
    unsafe { kf_reveal_buffer_clear(null_mut()) };
}

#[test]
fn a_structure_tells_its_size_and_version() {
    let bench = Bench::paired();
    let read = |change: fn(&mut kf_session_info_t)| {
        let mut info = sized!(kf_session_info_t);
        change(&mut info);
        // SAFETY: valid pointers.
        let status = unsafe { kf_target_session_info(bench.session, &mut info) };
        (status, info)
    };
    assert_eq!(read(|i| i.size -= 1).0, KF_INVALID_ARGUMENT);
    assert_eq!(read(|i| i.size = 0).0, KF_INVALID_ARGUMENT);
    assert_eq!(read(|i| i.version += 1).0, KF_INVALID_ARGUMENT);
    let (status, info) = read(|_| {});
    assert_eq!(status, KF_OK);
    assert_eq!(info.capabilities, KF_CAP_INSPECT);
    assert_eq!((info.has_binding, info.has_setting), (0, 0));
    assert_eq!((info.instance_id, info.epoch), (id(1), id(2)));
    assert_eq!((info.slot_id, info.grant_id), (id(3), id(9)));
    assert_eq!((info.binding_id, info.setting_id), (id(0), id(0)));
    assert_eq!(info.profile_id, text("prod.main"));
    assert_eq!((info.reserved, info.reserved_tail), ([0; 2], [0; 3]));

    // A caller with a newer, longer structure: its size stays, its tail is not touched.
    #[repr(C)]
    struct Newer {
        known: kf_session_state_t,
        tail: u64,
    }
    let mut newer = Newer {
        known: sized!(kf_session_state_t),
        tail: 0x55,
    };
    newer.known.size = size_of::<Newer>() as u32;
    // SAFETY: valid pointers.
    let status = unsafe { kf_target_session_state(bench.session, (&raw mut newer).cast()) };
    assert_eq!(status, KF_OK);
    assert_eq!((newer.known.size, newer.tail), (40, 0x55));
    assert_eq!((newer.known.state, newer.known.seq), (KF_STATE_READY, 1));
    assert_eq!(newer.known.has_recovery, 0);

    let create = |change: fn(&mut kf_scout_limits_t)| {
        let mut limits = kf_scout_limits_t {
            size: size_of::<kf_scout_limits_t>() as u32,
            version: KF_STRUCT_VERSION,
            pending_offers: 1,
            sessions: 1,
            offer_ttl_ms: 1_000,
            exchange_timeout_ms: 1_000,
        };
        change(&mut limits);
        let mut scout = null_mut();
        // SAFETY: valid pointers.
        unsafe {
            let status = kf_scout_create(&limits, &mut scout);
            assert_eq!(scout.is_null(), status != KF_OK);
            if status == KF_OK {
                assert_eq!(kf_scout_stop(scout, 0), KF_OK);
                assert_eq!(kf_scout_destroy(&mut scout), KF_OK);
            }
            status
        }
    };
    assert_eq!(create(|_| {}), KF_OK);
    assert_eq!(create(|l| l.version = 0), KF_INVALID_ARGUMENT);
    assert_eq!(create(|l| l.sessions = 0), KF_INVALID_ARGUMENT);
    assert_eq!(
        create(|l| l.exchange_timeout_ms = 10_001),
        KF_INVALID_ARGUMENT
    );
}

#[test]
fn a_short_buffer_learns_the_length() {
    let mut bench = Bench::new();
    assert_eq!(bench.begin(3), KF_OK);
    let offer = bench.offer();
    let mut short = vec![0x5a; offer.len()];
    let mut len = 0;
    // SAFETY: valid pointers, and a capacity within the buffer.
    unsafe {
        let mut read = |ptr, capacity| kf_pairing_offer(bench.pairing, ptr, capacity, &mut len);
        assert_eq!(read(null_mut(), 0), KF_BUFFER_TOO_SMALL);
        assert_eq!(
            read(short.as_mut_ptr(), offer.len() - 1),
            KF_BUFFER_TOO_SMALL
        );
        assert_eq!(len, offer.len());
        assert_eq!((short.pop(), short.iter().max()), (Some(0x5a), Some(&0)));
        short.push(0);
        let mut read = |ptr, capacity| kf_pairing_offer(bench.pairing, ptr, capacity, &mut len);
        assert_eq!(read(short.as_mut_ptr(), offer.len()), KF_OK);
    }
    assert_eq!(short, offer);
}

#[test]
fn pairing_keeps_its_offer_until_it_is_used() {
    let mut bench = Bench::new();
    // Text that is no profile: too long, not UTF-8, empty.
    for profile_id in [
        kf_text64_t {
            len: 65,
            ..text("a")
        },
        kf_text64_t {
            len: 1,
            bytes: [0xff; 64],
        },
        text(""),
    ] {
        let target = kf_trusted_target_t {
            profile_id,
            ..target(3)
        };
        // SAFETY: valid pointers.
        let status = unsafe { kf_pairing_begin(bench.scout, &target, &mut bench.pairing) };
        assert_eq!(status, KF_INVALID_ARGUMENT);
        assert!(bench.pairing.is_null());
    }

    assert_eq!(bench.begin(3), KF_OK);
    let mut second = null_mut();
    // SAFETY: valid pointers.
    let again = unsafe { kf_pairing_begin(bench.scout, &target(3), &mut second) };
    assert_eq!((again, second.is_null()), (KF_BUSY, true));

    let offer = bench.offer();
    assert_eq!(bench.complete(b"{}", None), KF_INVALID_ARGUMENT);
    assert_eq!(bench.complete(b"", None), KF_INVALID_ARGUMENT);
    assert_eq!(bench.complete(&approval(&offer, 4), None), KF_FORBIDDEN);
    assert!(bench.session.is_null());
    assert_eq!(bench.offer(), offer);
    assert_eq!(bench.complete(&approval(&offer, 3), None), KF_OK);
    let session = bench.session;
    assert_eq!(bench.complete(&approval(&offer, 3), None), KF_EXPIRED);
    // The failed call has emptied the owner; the session itself lives on.
    assert!(bench.session.is_null());
    bench.session = session;

    let mut len = 0;
    // SAFETY: valid pointers.
    let binding = unsafe {
        kf_target_session_binding_text(session, KF_BINDING_BASE_URL, null_mut(), 0, &mut len)
    };
    assert_eq!(binding, KF_NOT_FOUND);
}

#[test]
fn a_new_slot_is_named_after_the_approval() {
    let mut bench = Bench::new();
    let known = target(3);
    // SAFETY: living handle and valid pointers.
    let begin = |pairing: &mut *mut kf_pairing_t| unsafe {
        kf_pairing_begin_new_slot(bench.scout, &known.instance_id, &known.epoch, pairing)
    };
    let mut second = null_mut();
    let mut first = null_mut();
    assert_eq!((begin(&mut first), begin(&mut second)), (KF_OK, KF_OK));
    // SAFETY: a living handle nobody else uses.
    assert_eq!(unsafe { kf_pairing_release(&mut second) }, KF_OK);
    bench.pairing = first;
    let paper = approval(&bench.offer(), 3);
    assert_eq!(bench.complete(&paper, None), KF_FORBIDDEN);

    let complete = |target: *const kf_trusted_target_t| {
        let mut session = core::ptr::dangling_mut();
        // SAFETY: living handle and valid pointers, or null.
        let status = unsafe {
            kf_pairing_complete_new_slot(first, target, view(&paper), null(), &mut session)
        };
        assert_eq!(session.is_null(), status != KF_OK);
        (status, session)
    };
    let mut elsewhere = known;
    elsewhere.epoch.bytes[0] ^= 1;
    let nameless = kf_trusted_target_t {
        profile_id: text(""),
        ..known
    };
    assert_eq!(complete(null()).0, KF_INVALID_ARGUMENT);
    assert_eq!(complete(&nameless).0, KF_INVALID_ARGUMENT);
    assert_eq!(complete(&target(4)).0, KF_FORBIDDEN);
    assert_eq!(complete(&elsewhere).0, KF_FORBIDDEN);
    let (status, session) = complete(&known);
    assert_eq!(status, KF_OK);
    bench.session = session;
    let mut info = sized!(kf_session_info_t);
    // SAFETY: living handle and valid pointer.
    assert_eq!(unsafe { kf_target_session_info(session, &mut info) }, KF_OK);
    assert_eq!((info.slot_id, info.epoch), (known.slot_id, known.epoch));
    assert_eq!(complete(&known).0, KF_EXPIRED);
}

#[test]
fn handles_are_released_before_their_runtime() {
    let mut bench = Bench::paired();
    // SAFETY: living handles or null, and valid owners.
    unsafe {
        assert_eq!(kf_scout_destroy(&mut bench.scout), KF_BUSY);
        assert_eq!(kf_scout_stop(bench.scout, 1_000), KF_OK);
        assert_eq!(kf_scout_stop(bench.scout, 0), KF_OK);
        assert_eq!(kf_scout_destroy(&mut bench.scout), KF_BUSY);

        let mut slot = sized!(kf_slot_snapshot_t);
        assert_eq!(kf_scout_get_slot(bench.session, &mut slot), KF_STOPPED);
        assert_eq!((slot.size, slot.rev, slot.state), (648, 0, 0));
        let mut report = sized!(kf_write_report_t);
        let key = view(b"kf-synthetic");
        let acquire = kf_scout_acquire(
            bench.session,
            1,
            KF_ACQUIRE_UNLEASED,
            60_000,
            key,
            &mut report,
        );
        assert_eq!((acquire, report.kind), (KF_STOPPED, KF_WRITE_NOT_SENT));
        let mut state = sized!(kf_session_state_t);
        assert_eq!(kf_target_session_state(bench.session, &mut state), KF_OK);
        assert_eq!(state.state, KF_STATE_READY);
        assert_eq!(kf_target_session_close(bench.session), KF_OK);
        let mut late = null_mut();
        let begin = kf_pairing_begin(bench.scout, &target(5), &mut late);
        assert_eq!((begin, late.is_null()), (KF_STOPPED, true));

        for _ in 0..2 {
            assert_eq!(kf_target_session_release(&mut bench.session), KF_OK);
            assert_eq!(kf_pairing_release(&mut bench.pairing), KF_OK);
        }
        assert_eq!(kf_scout_destroy(&mut bench.scout), KF_OK);
        assert!(bench.scout.is_null());
    }
    // Without children, but not stopped either.
    bench = Bench::new();
    // SAFETY: living handle and valid owner.
    let destroyed = unsafe { kf_scout_destroy(&mut bench.scout) };
    assert_eq!((destroyed, bench.scout.is_null()), (KF_BUSY, false));
}

#[test]
fn a_write_checks_its_input_before_it_is_sent() {
    let bench = Bench::paired();
    let long = [b'k'; 4_097];
    let good = view(b"kf-synthetic");
    let acquire = |mode, ttl_ms, key| {
        let mut report = sized!(kf_write_report_t);
        // SAFETY: valid pointers.
        let status = unsafe { kf_scout_acquire(bench.session, 1, mode, ttl_ms, key, &mut report) };
        assert_eq!(report.kind, KF_WRITE_NOT_SENT);
        assert_eq!((report.seq, report.reserved), (0, 0));
        status
    };
    let null_view = |len| kf_bytes_view_t { ptr: null(), len };
    for (mode, ttl_ms, key) in [
        (0, 60_000, good),
        (3, 60_000, good),
        (KF_ACQUIRE_UNLEASED, 999, good),
        (KF_ACQUIRE_UNLEASED, 900_001, good),
        (KF_ACQUIRE_UNLEASED, 60_000, view(b"")),
        (KF_ACQUIRE_UNLEASED, 60_000, null_view(0)),
        (KF_ACQUIRE_UNLEASED, 60_000, null_view(5)),
        (KF_ACQUIRE_UNLEASED, 60_000, view(&long)),
        (KF_ACQUIRE_UNLEASED, 60_000, view(b"with space")),
    ] {
        assert_eq!(acquire(mode, ttl_ms, key), KF_INVALID_ARGUMENT);
    }
    let mut report = sized!(kf_write_report_t);
    // SAFETY: valid pointers.
    unsafe {
        let recover = kf_scout_recover(bench.session, 1, &mut report);
        assert_eq!((recover, report.kind), (KF_NOT_FOUND, KF_WRITE_NOT_SENT));
        let recover = kf_scout_recover(bench.session, 2, &mut report);
        assert_eq!(recover, KF_INVALID_ARGUMENT);
        let mut confirmed = 9;
        let confirm = kf_scout_confirm_new_intent(bench.session, &mut confirmed);
        assert_eq!((confirm, confirmed), (KF_OK, 0));
    }
}

#[test]
fn an_error_leaves_no_key_behind() {
    let bench = Bench::paired();
    let mut memory = [0x5a_u8; KF_MAX_KEY_BYTES as usize];
    let ptr = memory.as_mut_ptr();
    let mut approval = null_mut();
    // SAFETY: valid pointers and living handles throughout.
    unsafe {
        let create = |rev, ttl, out| kf_key_read_approval_create(&id(8), rev, ttl, out);
        assert_eq!(create(0, 1_000, &mut approval), KF_INVALID_ARGUMENT);
        assert_eq!(create(1, 0, &mut approval), KF_INVALID_ARGUMENT);
        assert!(approval.is_null());
        assert_eq!(create(1, 1_000, &mut approval), KF_OK);

        let look = |capacity, session, approval| {
            ptr.write_bytes(0x5a, KF_MAX_KEY_BYTES as usize);
            let mut buffer = kf_reveal_buffer_t {
                ptr,
                capacity,
                len: 12,
            };
            let status = kf_scout_get_key_into(session, approval, &mut buffer);
            assert_eq!(buffer.len, 0);
            assert!((0..capacity).all(|at| ptr.add(at).read() == 0));
            assert!((capacity..4_096).all(|at| ptr.add(at).read() == 0x5a));
            status
        };
        assert_eq!(look(4_095, bench.session, approval), KF_BUFFER_TOO_SMALL);
        assert_eq!(look(0, bench.session, approval), KF_BUFFER_TOO_SMALL);
        assert_eq!(look(4_096, null_mut(), approval), KF_INVALID_ARGUMENT);
        assert_eq!(look(4_096, bench.session, null()), KF_INVALID_ARGUMENT);

        let mut cancelled = 0;
        assert_eq!(kf_key_read_approval_cancel(approval, &mut cancelled), KF_OK);
        assert_eq!(cancelled, 1);
        assert_eq!(look(4_096, bench.session, approval), KF_CANCELLED);
        assert_eq!(kf_key_read_approval_release(&mut approval), KF_OK);
        assert_eq!(kf_key_read_approval_release(&mut approval), KF_OK);

        ptr.write_bytes(0x5a, KF_MAX_KEY_BYTES as usize);
        let mut buffer = kf_reveal_buffer_t {
            ptr,
            capacity: 100,
            len: 12,
        };
        kf_reveal_buffer_clear(&mut buffer);
        assert_eq!(buffer.len, 0);
        assert!((0..100).all(|at| ptr.add(at).read() == 0));
        assert_eq!(ptr.add(100).read(), 0x5a);
    }
}

#[test]
fn a_directed_target_is_decoded() {
    let locator = format!(
        r#"{{"versions":[0],"instanceId":"{}","epoch":"{}"}}"#,
        wire(1),
        wire(2)
    );
    // SAFETY: valid pointers; the type is plain bytes.
    unsafe {
        let (mut instance, mut epoch) = (zeroed(), zeroed());
        let mut decode = |bytes| kf_directed_target_decode(view(bytes), &mut instance, &mut epoch);
        assert_eq!(decode(b"{}"), KF_INVALID_ARGUMENT);
        assert_eq!(decode(locator.as_bytes()), KF_OK);
        assert_eq!((instance, epoch), (id(1), id(2)));
    }
    assert_eq!(kf_scout_abi_version(), KF_SCOUT_ABI_VERSION);
}

#[test]
fn settings_check_their_input_before_anything_is_sent() {
    let bench = Bench::paired();
    let session = bench.session;
    let (setting, entry) = (id(5), id(6));
    let good = view(b"Label");
    let long = [b'a'; 257];
    let all = KF_OP_OPENAI_RESPONSES
        | KF_OP_OPENAI_CHAT_COMPLETIONS
        | KF_OP_ANTHROPIC_MESSAGES
        | KF_OP_GEMINI_GENERATE_CONTENT
        | KF_OP_GEMINI_EMBED_CONTENT;
    let mut report = sized!(kf_write_report_t);
    let out = &raw mut report;
    let (none, top) = (null(), u64::MAX);
    // SAFETY: valid pointers or null throughout.
    let refused = unsafe {
        [
            kf_scout_create_setting(session, 1, view(b""), out),
            kf_scout_create_setting(session, 1, view(&long[..65]), out),
            kf_scout_create_setting(session, 1, view(b"\xff"), out),
            kf_scout_create_setting(session, 1, view(b"a\nb"), out),
            kf_scout_create_setting(session, 1, good, null_mut()),
            kf_scout_create_setting(null_mut(), 1, good, out),
            kf_scout_copy_setting(session, 1, none, 0, good, out),
            kf_scout_copy_setting(session, 1, &setting, top, good, out),
            kf_scout_rename_setting(session, 1, none, 0, good, out),
            kf_scout_rename_setting(session, 1, &setting, 0, view(b""), out),
            kf_scout_add_model(session, 1, &setting, 0, view(b""), good, all, out),
            kf_scout_add_model(session, 1, &setting, 0, view(&long), good, all, out),
            kf_scout_add_model(session, 1, &setting, 0, good, view(b""), all, out),
            kf_scout_add_model(session, 1, &setting, 0, good, good, 0, out),
            kf_scout_add_model(session, 1, &setting, 0, good, good, 32, out),
            kf_scout_add_model(session, 1, &setting, 0, good, good, all | 32, out),
            kf_scout_rename_model(session, 1, &setting, 0, none, good, out),
            kf_scout_set_model_enabled(session, 1, &setting, 0, &entry, 2, out),
            kf_scout_set_model_enabled(session, 1, &setting, 0, none, 1, out),
            kf_scout_remove_model(session, 1, &setting, 0, none, out),
        ]
    };
    for (nth, status) in refused.into_iter().enumerate() {
        assert_eq!(status, KF_INVALID_ARGUMENT, "{nth}");
    }
    assert_eq!((report.kind, report.seq), (KF_WRITE_NOT_SENT, 0));

    let mut items = [garbage::<kf_setting_view_t>(); 2];
    let mut models = [garbage::<kf_model_view_t>(); 2];
    let mut next = garbage::<kf_text256_t>();
    let mut bad = garbage::<kf_text256_t>();
    // Longer than the text can be, then not visible ASCII.
    bad.len = 257;
    let mut space = bad;
    space.len = 1;
    space.bytes[0] = b' ';
    let mut count = 9;
    // SAFETY: valid pointers or null, and a capacity within the arrays.
    unsafe {
        let mut list = |cursor, items, capacity| {
            kf_scout_list_settings(session, cursor, items, capacity, &mut count, &mut next)
        };
        let first = items.as_mut_ptr();
        assert_eq!(list(null(), first, 0), KF_INVALID_ARGUMENT);
        assert_eq!(list(null(), null_mut(), 2), KF_INVALID_ARGUMENT);
        assert_eq!(list(&bad, first, 2), KF_INVALID_ARGUMENT);
        assert_eq!(list(&space, first, 2), KF_INVALID_ARGUMENT);
        assert_eq!((count, next.len), (0, 0));
        assert!(
            items
                .iter()
                .all(|item| item.setting_rev == 0 && item.owner == 0)
        );
        let models = kf_scout_list_setting_models(
            session,
            null(),
            null(),
            models.as_mut_ptr(),
            2,
            &mut count,
            &mut next,
        );
        assert_eq!(models, KF_INVALID_ARGUMENT);
        let preview = kf_scout_preview_config(session, null(), &mut items[0]);
        assert_eq!(preview, KF_INVALID_ARGUMENT);
        let preview = kf_scout_preview_config(session, &setting, null_mut());
        assert_eq!(preview, KF_INVALID_ARGUMENT);
    }
}

/// An item of the kind `write` whose members are all usable.
fn item(session: *mut kf_target_session_t, write: u32) -> kf_batch_item_t {
    kf_batch_item_t {
        session,
        if_rev: 1,
        if_setting_rev: 0,
        write,
        mode: KF_ACQUIRE_UNLEASED,
        ttl_ms: 60_000,
        operation_bits: KF_OP_OPENAI_RESPONSES,
        key: view(b"kf-synthetic"),
        provider_model_id: view(b"vendor/model"),
        new_label: view(b"Label"),
        lease_id: id(5),
        setting_id: id(6),
        model_entry_id: id(7),
        enabled: 1,
        reserved: [0; 7],
    }
}

/// The status of the call and that of each item. Nothing may have been sent.
fn unsent(
    scout: *mut kf_scout_t,
    batch: *const kf_batch_t,
    items: &[kf_batch_item_t],
    width: u32,
) -> (kf_status_t, Vec<kf_status_t>) {
    let mut results = vec![garbage::<kf_batch_result_t>(); items.len()];
    // SAFETY: valid pointers, and both arrays have the same length.
    let status = unsafe {
        let results = results.as_mut_ptr();
        kf_scout_run_batch(scout, batch, items.as_ptr(), items.len(), width, results)
    };
    for result in &results {
        let report = &result.report;
        assert_eq!(report.size as usize, size_of::<kf_write_report_t>());
        assert_eq!(report.version, KF_STRUCT_VERSION);
        assert_eq!((report.kind, report.outcome), (KF_WRITE_NOT_SENT, 0));
        assert_eq!((report.seq, report.host_error, result.reserved), (0, 0, 0));
    }
    (status, results.iter().map(|result| result.status).collect())
}

/// Each write with a change that makes one of its members unusable.
type Broken = (u32, fn(&mut kf_batch_item_t));

#[test]
fn a_batch_checks_every_item_before_it_starts() {
    let mut bench = Bench::paired();
    let first = std::mem::replace(&mut bench.session, null_mut());
    // SAFETY: valid owner.
    assert_eq!(unsafe { kf_pairing_release(&mut bench.pairing) }, KF_OK);
    assert_eq!(bench.begin(4), KF_OK);
    let material = approval(&bench.offer(), 4);
    assert_eq!(bench.complete(&material, None), KF_OK);
    let second = bench.session;
    let run = |items: &[_], width| unsent(bench.scout, null(), items, width);

    // Without a host each item ends for itself, whatever it asks for.
    for write in KF_BATCH_ACQUIRE..=KF_BATCH_REMOVE_MODEL {
        assert_eq!(
            run(&[item(first, write), item(second, write)], 2),
            (KF_OK, vec![KF_NOT_FOUND; 2]),
            "{write}"
        );
    }

    let broken: [Broken; 26] = [
        (0, |_| {}),
        (12, |_| {}),
        (KF_BATCH_ACQUIRE, |item| item.session = null_mut()),
        (KF_BATCH_ACQUIRE, |item| {
            item.session = item.session.wrapping_byte_add(1);
        }),
        (KF_BATCH_ACQUIRE, |item| item.mode = 0),
        (KF_BATCH_ACQUIRE, |item| item.ttl_ms = 999),
        (KF_BATCH_ACQUIRE, |item| item.key = view(b"")),
        (KF_BATCH_ACQUIRE, |item| item.key.ptr = null()),
        (KF_BATCH_ROTATE, |item| item.key = view(b"with space")),
        (KF_BATCH_RENEW, |item| item.ttl_ms = 900_001),
        (KF_BATCH_CREATE_SETTING, |item| item.new_label = view(b"")),
        (KF_BATCH_COPY_SETTING, |item| item.new_label = view(b"\xff")),
        (KF_BATCH_COPY_SETTING, |item| item.if_setting_rev = u64::MAX),
        (KF_BATCH_RENAME_SETTING, |item| item.new_label = view(b"")),
        (KF_BATCH_RENAME_SETTING, |item| {
            item.if_setting_rev = u64::MAX;
        }),
        (KF_BATCH_ADD_MODEL, |item| {
            item.provider_model_id = view(b"");
        }),
        (KF_BATCH_ADD_MODEL, |item| {
            item.provider_model_id = view(b"\xff");
        }),
        (KF_BATCH_ADD_MODEL, |item| item.new_label = view(b"")),
        (KF_BATCH_ADD_MODEL, |item| item.operation_bits = 0),
        (KF_BATCH_ADD_MODEL, |item| item.operation_bits = 32),
        (KF_BATCH_ADD_MODEL, |item| item.if_setting_rev = u64::MAX),
        (KF_BATCH_RENAME_MODEL, |item| item.new_label = view(b"")),
        (KF_BATCH_RENAME_MODEL, |item| item.if_setting_rev = u64::MAX),
        (KF_BATCH_SET_MODEL_ENABLED, |item| item.enabled = 2),
        (KF_BATCH_SET_MODEL_ENABLED, |item| {
            item.if_setting_rev = u64::MAX;
        }),
        (KF_BATCH_REMOVE_MODEL, |item| item.if_setting_rev = u64::MAX),
    ];
    for (nth, (write, spoil)) in broken.into_iter().enumerate() {
        let mut bad = item(second, write);
        spoil(&mut bad);
        let good = item(first, KF_BATCH_RELEASE_LEASE);
        assert_eq!(
            run(&[good, bad], 1),
            (KF_INVALID_ARGUMENT, vec![KF_INVALID_ARGUMENT; 2]),
            "{nth}"
        );
    }

    // Members that a write does not use are not looked at.
    let mut lean = garbage::<kf_batch_item_t>();
    (lean.session, lean.if_rev) = (first, 1);
    for write in [
        KF_BATCH_RELEASE_LEASE,
        KF_BATCH_RENEW,
        KF_BATCH_REMOVE_MODEL,
    ] {
        lean.write = write;
        lean.ttl_ms = if write == KF_BATCH_RENEW { 60_000 } else { 0 };
        lean.if_setting_rev = if write == KF_BATCH_REMOVE_MODEL {
            0
        } else {
            u64::MAX
        };
        assert_eq!(run(&[lean], 1), (KF_OK, vec![KF_NOT_FOUND]), "{write}");
    }

    // The batch as a whole.
    let one = item(first, KF_BATCH_RELEASE_LEASE);
    let two = item(second, KF_BATCH_RELEASE_LEASE);
    let refused = |count| (KF_INVALID_ARGUMENT, vec![KF_INVALID_ARGUMENT; count]);
    assert_eq!(run(&[one, two], 0), refused(2));
    assert_eq!(run(&[one, two], KF_MAX_BATCH_WIDTH + 1), refused(2));
    assert_eq!(run(&[one, two], KF_MAX_BATCH_WIDTH).0, KF_OK);
    assert_eq!(run(&[one, one], 1), refused(2), "the slot appears twice");
    let other = Bench::paired();
    let foreign = item(other.session, KF_BATCH_RELEASE_LEASE);
    assert_eq!(run(&[two, foreign], 1), refused(2), "another runtime");

    // A count out of range touches neither array.
    let mut untouched = garbage::<kf_batch_result_t>();
    let out = &raw mut untouched;
    let items = &raw const one;
    let (scout, none) = (bench.scout, null());
    // SAFETY: valid pointers or null; the arrays are not read or written with these counts.
    unsafe {
        for count in [0, KF_MAX_BATCH_ITEMS as usize + 1, usize::MAX] {
            let status = kf_scout_run_batch(scout, none, items, count, 1, out);
            assert_eq!(status, KF_INVALID_ARGUMENT);
        }
        for status in [
            kf_scout_run_batch(null_mut(), none, items, 1, 1, out),
            kf_scout_run_batch(scout, none, items, 1, 1, null_mut()),
            kf_scout_run_batch(scout, none, items, 1, 1, out.wrapping_byte_add(1)),
        ] {
            assert_eq!(status, KF_INVALID_ARGUMENT);
        }
        assert_eq!((*out).status, 0xaaaa_aaaa);
        for status in [
            kf_scout_run_batch(scout, none, null(), 1, 1, out),
            kf_scout_run_batch(scout, none, items.wrapping_byte_add(1), 1, 1, out),
            kf_scout_run_batch(
                scout,
                items.cast::<u8>().wrapping_add(1).cast(),
                items,
                1,
                1,
                out,
            ),
        ] {
            assert_eq!((status, (*out).status), (KF_INVALID_ARGUMENT, status));
        }
        // No write was started: both sessions still have their first number.
        for session in [first, second] {
            let mut state = sized!(kf_session_state_t);
            assert_eq!(kf_target_session_state(session, &mut state), KF_OK);
            assert_eq!((state.state, state.seq), (KF_STATE_READY, 1));
        }
        assert_eq!(kf_target_session_release(&mut { first }), KF_OK);
    }
}

#[test]
fn a_cancelled_or_stopped_batch_starts_nothing() {
    let bench = Bench::paired();
    let one = [item(bench.session, KF_BATCH_ACQUIRE)];
    let mut batch = null_mut();
    // SAFETY: valid pointers and living handles throughout.
    unsafe {
        assert_eq!(kf_batch_create(null_mut()), KF_INVALID_ARGUMENT);
        assert_eq!(kf_batch_cancel(null()), KF_INVALID_ARGUMENT);
        assert_eq!(kf_batch_create(&mut batch), KF_OK);
        assert_eq!(
            unsent(bench.scout, batch, &one, 1),
            (KF_OK, vec![KF_NOT_FOUND])
        );
        assert_eq!(kf_batch_cancel(batch), KF_OK);
        assert_eq!(kf_batch_cancel(batch), KF_OK);
        for _ in 0..2 {
            assert_eq!(
                unsent(bench.scout, batch, &one, 1),
                (KF_OK, vec![KF_CANCELLED])
            );
        }
        assert_eq!(kf_batch_release(&mut batch), KF_OK);
        assert!(batch.is_null());
        assert_eq!(kf_batch_release(&mut batch), KF_OK);

        assert_eq!(kf_target_session_close(bench.session), KF_OK);
        let closed = unsent(bench.scout, null(), &one, 1);
        assert_eq!(closed, (KF_OK, vec![KF_STOPPED]));
        assert_eq!(kf_scout_stop(bench.scout, 1_000), KF_OK);
        let stopped = unsent(bench.scout, null(), &one, 1);
        assert_eq!(stopped, (KF_OK, vec![KF_STOPPED]));
    }
}
