//! Arguments, buffers, handles, configuration and local administration.

mod support;

use core::mem::size_of;
use core::ptr::{null, null_mut};

use keynexus_ffi::*;
use support::*;

/// What is wrong, and how to make it so.
type Mistake<T> = (&'static str, fn(&mut T));

#[test]
fn null_and_misaligned_pointers_are_refused() {
    let host = Host::ready();
    let attempt = host.prepare().unwrap();
    let mut spare = builder();
    let (nexus, admin) = (host.nexus, host.admins[0]);
    let (name, ids) = (text("main"), host.settings[0]);
    let (mut a, mut b) = (kf_id16_t::default(), kf_id16_t::default());
    let (mut rev, mut len) = (0_u64, 0_usize);
    let new = setting(URLS[0], 9);
    let one = model("fast", true);
    let (seen, policy) = (connection(), public());
    let mut memory = Memory::dirty();
    let mut auth = memory.auth();
    let mut admission = kf_admission_t::default();
    let op = KF_OP_OPENAI_RESPONSES;
    // SAFETY: every pointer is null, misaligned but in bounds, or valid.
    let refused = unsafe {
        let mut bytes = [0_u64; 100];
        let odd = bytes.as_mut_ptr().cast::<u8>().add(1);
        [
            kf_nexus_builder_create(null(), &mut null_mut()),
            kf_nexus_builder_create(&name, null_mut()),
            kf_nexus_builder_add_profile(null_mut(), &name, &name),
            kf_nexus_builder_add_profile(spare, null(), &name),
            kf_nexus_builder_add_profile(spare, &name, null()),
            kf_nexus_builder_add_setting(
                null_mut(),
                &name,
                &new,
                null(),
                0,
                &mut a,
                &mut b,
                null_mut(),
            ),
            kf_nexus_builder_add_setting(
                spare,
                null(),
                &new,
                null(),
                0,
                &mut a,
                &mut b,
                null_mut(),
            ),
            kf_nexus_builder_add_setting(
                spare,
                &name,
                null(),
                null(),
                0,
                &mut a,
                &mut b,
                null_mut(),
            ),
            kf_nexus_builder_add_setting(
                spare,
                &name,
                odd.cast(),
                null(),
                0,
                &mut a,
                &mut b,
                null_mut(),
            ),
            kf_nexus_builder_add_setting(
                spare,
                &name,
                &new,
                null(),
                0,
                null_mut(),
                &mut b,
                null_mut(),
            ),
            kf_nexus_builder_add_setting(
                spare,
                &name,
                &new,
                null(),
                0,
                &mut a,
                null_mut(),
                null_mut(),
            ),
            kf_nexus_builder_add_setting(
                spare,
                &name,
                &new,
                null(),
                1,
                &mut a,
                &mut b,
                &mut kf_id16_t::default(),
            ),
            kf_nexus_builder_add_setting(spare, &name, &new, &one, 1, &mut a, &mut b, null_mut()),
            kf_nexus_start(null_mut(), &mut null_mut()),
            kf_nexus_start(spare, null_mut()),
            kf_nexus_builder_release(null_mut()),
            kf_nexus_stop(null_mut(), 0),
            kf_nexus_destroy(null_mut()),
            kf_nexus_select(null_mut(), &name, 1, &a, &a, op, &mut rev),
            kf_nexus_select(nexus, null(), 1, &a, &a, op, &mut rev),
            kf_nexus_select(nexus, &name, 1, null(), &a, op, &mut rev),
            kf_nexus_select(nexus, &name, 1, &a, null(), op, &mut rev),
            kf_nexus_select(nexus, &name, 1, &a, &a, op, null_mut()),
            kf_nexus_selection(null_mut(), &name, &mut sized!(kf_selection_t)),
            kf_nexus_selection(nexus, null(), &mut sized!(kf_selection_t)),
            kf_nexus_selection(nexus, &name, null_mut()),
            kf_nexus_selection(nexus, &name, odd.cast()),
            kf_local_admin_open(null_mut(), &ids.slot, &mut null_mut()),
            kf_local_admin_open(nexus, null(), &mut null_mut()),
            kf_local_admin_open(nexus, &ids.slot, null_mut()),
            kf_local_admin_release(null_mut()),
            kf_local_slot_snapshot(null_mut(), &mut sized!(kf_local_slot_t)),
            kf_local_slot_snapshot(admin, null_mut()),
            kf_local_slot_snapshot(admin, odd.cast()),
            kf_local_set_key(null_mut(), 1, view(KEY), &mut rev),
            kf_local_set_key(admin, 1, view(KEY), null_mut()),
            kf_local_set_key(admin, 1, view(KEY), odd.cast()),
            kf_local_clear_key(null_mut(), 1, &mut rev),
            kf_local_clear_key(admin, 1, null_mut()),
            kf_local_block_and_disarm(null_mut(), &mut rev),
            kf_local_get_key_into(admin, 1, null_mut()),
            kf_local_get_key_into(admin, 1, odd.cast()),
            kf_local_get_key_into(null_mut(), 1, &mut Memory::dirty().reveal()),
            kf_attempt_prepare(null_mut(), &name, &mut null_mut()),
            kf_attempt_prepare(nexus, null(), &mut null_mut()),
            kf_attempt_prepare(nexus, &name, null_mut()),
            kf_attempt_info(null_mut(), &mut sized!(kf_attempt_info_t)),
            kf_attempt_info(attempt.0, null_mut()),
            kf_attempt_base_url(null_mut(), null_mut(), 0, &mut len),
            kf_attempt_base_url(attempt.0, null_mut(), 0, null_mut()),
            kf_attempt_base_url(attempt.0, null_mut(), 1, &mut len),
            kf_attempt_admit_auth(null_mut(), &seen, &policy, &mut auth, &mut admission),
            kf_attempt_admit_auth(attempt.0, null(), &policy, &mut auth, &mut admission),
            kf_attempt_admit_auth(attempt.0, &seen, null(), &mut auth, &mut admission),
            kf_attempt_admit_auth(attempt.0, &seen, &policy, null_mut(), &mut admission),
            kf_attempt_admit_auth(attempt.0, &seen, &policy, &mut auth, null_mut()),
            kf_attempt_admit_auth(attempt.0, odd.cast(), &policy, &mut auth, &mut admission),
            kf_attempt_cancel(null_mut()),
            kf_attempt_finish(null_mut()),
        ]
    };
    for (nth, status) in refused.into_iter().enumerate() {
        assert_eq!(status, KF_INVALID_ARGUMENT, "{nth}");
    }
    // SAFETY: null is allowed, and the last handle is alive.
    unsafe {
        kf_auth_buffer_clear(null_mut());
        kf_reveal_buffer_clear(null_mut());
        assert_eq!(kf_nexus_builder_release(&mut spare), KF_OK);
        assert_eq!(kf_nexus_builder_release(&mut spare), KF_OK);
    }
    // Nothing above has changed the host or used the attempt up.
    assert_eq!(host.slot(0).rev, 1);
    assert_eq!(attempt.send(), (KF_OK, 1, KEY.to_vec()));
}

#[test]
fn a_structure_tells_its_size_and_version() {
    let host = Host::new();
    let read = |change: fn(&mut kf_local_slot_t)| {
        let mut slot = sized!(kf_local_slot_t);
        change(&mut slot);
        // SAFETY: living handle and valid pointers.
        let status = unsafe { kf_local_slot_snapshot(host.admins[0], &mut slot) };
        (status, slot)
    };
    assert_eq!(read(|s| s.size -= 1).0, KF_INVALID_ARGUMENT);
    assert_eq!(read(|s| s.size = 0).0, KF_INVALID_ARGUMENT);
    assert_eq!(read(|s| s.version += 1).0, KF_INVALID_ARGUMENT);
    let (status, slot) = read(|_| {});
    assert_eq!(status, KF_OK);
    assert_eq!((slot.rev, slot.credential_rev), (0, 0));
    assert_eq!(
        (slot.state, slot.external_writes_allowed),
        (KF_SLOT_BLOCKED, 0)
    );
    assert_eq!(slot.slot_id, host.settings[0].slot);
    assert_eq!(slot.binding_id.bytes, [1; 16]);
    assert_eq!(slot.profile_id, text("main"));
    assert_eq!(slot.provider_id, text("openai"));
    assert_eq!(slot.endpoint_id, text("primary"));
    assert_eq!((slot.reserved, slot.reserved_tail), ([0; 3], [0; 5]));

    // A caller with a newer, longer structure: its size stays, its tail is not touched.
    #[repr(C)]
    struct Newer {
        known: kf_selection_t,
        tail: u64,
    }
    let mut newer = Newer {
        known: sized!(kf_selection_t),
        tail: 0x55,
    };
    newer.known.size = size_of::<Newer>() as u32;
    let read = |newer: &mut Newer| {
        // SAFETY: living handle and valid pointers.
        unsafe { kf_nexus_selection(host.nexus, &text("main"), (&raw mut *newer).cast()) }
    };
    assert_eq!(read(&mut newer), KF_OK);
    assert_eq!((newer.known.size, newer.tail), (64, 0x55));
    assert_eq!(
        (newer.known.selection_rev, newer.known.has_selection),
        (0, 0)
    );
    assert_eq!(
        (newer.known.operation, newer.known.setting_id.bytes),
        (0, [0; 16])
    );
    let ids = host.settings[1];
    assert_eq!(host.select(1, 0, 0, KF_OP_OPENAI_RESPONSES), (KF_OK, 1));
    assert_eq!(read(&mut newer), KF_OK);
    assert_eq!(
        (newer.known.selection_rev, newer.known.has_selection),
        (1, 1)
    );
    assert_eq!(newer.known.operation, KF_OP_OPENAI_RESPONSES);
    assert_eq!(newer.known.setting_id, ids.setting);
    assert_eq!(newer.known.model_entry_id, ids.models[0]);
    assert_eq!(kf_nexus_abi_version(), KF_NEXUS_ABI_VERSION);
}

#[test]
fn a_selection_names_its_predecessor_and_an_allowed_operation() {
    let host = Host::ready();
    let op = KF_OP_OPENAI_RESPONSES;
    assert_eq!(host.select(1, 0, 0, op), (KF_CONFLICT, 0));
    assert_eq!(host.select(1, 0, 2, op), (KF_CONFLICT, 0));
    for bits in [0, 3, 32, u32::MAX] {
        assert_eq!(host.select(0, 0, 1, bits), (KF_INVALID_ARGUMENT, 0));
    }
    // Neither the model nor, for the second one, the setting offers it.
    for bits in [KF_OP_OPENAI_CHAT_COMPLETIONS, KF_OP_ANTHROPIC_MESSAGES] {
        assert_eq!(host.select(0, 0, 1, bits), (KF_FORBIDDEN, 0));
    }
    let mut rev = 77;
    let unknown = kf_id16_t { bytes: [7; 16] };
    let ids = host.settings[0];
    // SAFETY: living handle and valid pointers.
    unsafe {
        let name = text("main");
        let status = kf_nexus_select(host.nexus, &name, 1, &unknown, &ids.models[0], op, &mut rev);
        assert_eq!((status, rev), (KF_NOT_FOUND, 0));
        let mut admin = null_mut();
        let status = kf_local_admin_open(host.nexus, &unknown, &mut admin);
        assert_eq!((status, admin.is_null()), (KF_NOT_FOUND, true));
    }
    assert_eq!(host.select(1, 0, 1, op), (KF_OK, 2));
}

#[test]
fn a_configuration_is_checked_before_it_is_used() {
    let mut builder = builder();
    let (status, _) = add_setting(builder, &setting(URLS[0], 1));
    assert_eq!(status, KF_OK);
    let long = format!("https://a.example.invalid/{}", "a".repeat(2_048));
    let wrong: [Mistake<kf_local_setting_t>; 14] = [
        ("size", |s| s.size = 0),
        ("version", |s| s.version = 0),
        ("no operation", |s| s.operations = 0),
        ("unknown operation", |s| s.operations |= 32),
        ("reserved", |s| s.reserved = 1),
        ("reserved tail", |s| s.reserved_tail[4] = 1),
        ("no url", |s| s.base_url = NO_VIEW),
        ("null url", |s| s.base_url.ptr = null()),
        ("plain http", |s| {
            s.base_url = view(b"http://a.example.invalid/v1")
        }),
        ("url not UTF-8", |s| {
            s.base_url = view(b"https://a.example.invalid/\xff")
        }),
        ("userinfo", |s| {
            s.base_url = view(b"https://u@a.example.invalid/v1")
        }),
        ("provider", |s| s.provider_id = text("open ai")),
        ("endpoint", |s| s.endpoint_id = text("")),
        ("label", |s| s.label = text("a\nb")),
    ];
    for (what, change) in wrong {
        let mut new = setting(URLS[0], 2);
        change(&mut new);
        let (status, ids) = add_setting(builder, &new);
        assert_eq!(status, KF_INVALID_ARGUMENT, "{what}");
        assert_eq!(ids.setting, kf_id16_t::default(), "{what}");
    }
    let (status, _) = add_setting(builder, &setting(&long, 2));
    assert_eq!(status, KF_INVALID_ARGUMENT);

    let add = |builder, profile: &str, models: &[kf_model_spec_t]| {
        let (mut setting_id, mut slot_id) = Default::default();
        let mut entries = [kf_id16_t::default(); 2];
        // SAFETY: valid pointers, and room for every identifier.
        let status = unsafe {
            kf_nexus_builder_add_setting(
                builder,
                &text(profile),
                &setting(URLS[0], 3),
                models.as_ptr(),
                models.len(),
                &mut setting_id,
                &mut slot_id,
                entries.as_mut_ptr(),
            )
        };
        assert_eq!(status == KF_OK, setting_id != kf_id16_t::default());
        status
    };
    let models: [Mistake<kf_model_spec_t>; 8] = [
        ("no operation", |m| m.operations = 0),
        ("unknown operation", |m| m.operations = 64),
        ("flag", |m| m.enabled = 2),
        ("reserved", |m| m.reserved = 1),
        ("reserved tail", |m| m.reserved_tail[0] = 1),
        ("no id", |m| m.provider_model_id.len = 0),
        ("long id", |m| m.provider_model_id.len = 257),
        ("label", |m| m.label.len = 65),
    ];
    for (what, change) in models {
        let mut bad = model("other", true);
        change(&mut bad);
        let status = add(builder, "main", &[model("fast", true), bad]);
        assert_eq!(status, KF_INVALID_ARGUMENT, "{what}");
    }
    let mut more = model("fast", true);
    more.operations = KF_OP_ANTHROPIC_MESSAGES;
    assert_eq!(add(builder, "main", &[more]), KF_FORBIDDEN);
    assert_eq!(add(builder, "other", &[]), KF_NOT_FOUND);
    assert_eq!(add(builder, "main", &[]), KF_OK);

    // SAFETY: valid pointers and living handles.
    unsafe {
        let mut none = null_mut();
        let bad = kf_nexus_builder_create(&text("a b"), &mut none);
        assert_eq!((bad, none.is_null()), (KF_INVALID_ARGUMENT, true));
        let again = kf_nexus_builder_add_profile(builder, &text("main"), &text("Main"));
        assert_eq!(again, KF_CONFLICT);

        // One start for each builder.
        let mut nexus = null_mut();
        assert_eq!(kf_nexus_start(builder, &mut nexus), KF_OK);
        let mut second = null_mut();
        assert_eq!(kf_nexus_start(builder, &mut second), KF_CONFLICT);
        assert!(second.is_null());
        assert_eq!(add(builder, "main", &[]), KF_CONFLICT);
        assert_eq!(kf_nexus_builder_release(&mut builder), KF_OK);
        assert_eq!(kf_nexus_destroy(&mut nexus), KF_BUSY);
        assert!(!nexus.is_null());
        assert_eq!(kf_nexus_stop(nexus, 1_000), KF_OK);
        assert_eq!(kf_nexus_destroy(&mut nexus), KF_OK);
    }
}

#[test]
fn a_key_is_set_looked_at_and_cleared() {
    let host = Host::new();
    let look = |rev, capacity| {
        let mut memory = Memory::dirty();
        let mut buffer = memory.reveal();
        buffer.capacity = capacity;
        // SAFETY: living handle and valid pointers.
        let status = unsafe { kf_local_get_key_into(host.admins[0], rev, &mut buffer) };
        assert!(memory.0[capacity..].iter().all(|&byte| byte == 0x5a));
        assert!(memory.0[buffer.len..capacity].iter().all(|&byte| byte == 0));
        (status, memory.0[..buffer.len].to_vec())
    };
    let all = KF_MAX_KEY_BYTES as usize;
    assert_eq!(look(0, all), (KF_NOT_FOUND, vec![]));

    let long = vec![b'k'; all + 1];
    let null_view = |len| kf_bytes_view_t { ptr: null(), len };
    for key in [
        view(b""),
        null_view(0),
        null_view(5),
        view(&long),
        view(b"with space"),
        view(b"line\n"),
    ] {
        let mut rev = 77;
        // SAFETY: living handle and valid pointers.
        let status = unsafe { kf_local_set_key(host.admins[0], 0, key, &mut rev) };
        assert_eq!((status, rev), (KF_INVALID_ARGUMENT, 0));
    }
    assert_eq!(host.set_key(0, 0, &long[..all]), (KF_OK, 1));
    assert_eq!(host.slot(0).state, KF_SLOT_BASELINE);
    assert_eq!(look(1, all), (KF_OK, long[..all].to_vec()));
    assert_eq!(host.set_key(0, 0, KEY), (KF_CONFLICT, 0));
    assert_eq!(host.set_key(0, 1, KEY), (KF_OK, 2));
    assert_eq!(look(1, all), (KF_CONFLICT, vec![]));
    assert_eq!(look(2, all - 1), (KF_BUFFER_TOO_SMALL, vec![]));
    assert_eq!(look(2, 0), (KF_BUFFER_TOO_SMALL, vec![]));
    assert_eq!(look(2, all), (KF_OK, KEY.to_vec()));
    // The other slot has its own.
    assert_eq!((host.slot(1).rev, host.slot(1).state), (0, KF_SLOT_BLOCKED));

    let clear = |if_rev| {
        let mut rev = 77;
        // SAFETY: living handle and valid pointers.
        let status = unsafe { kf_local_clear_key(host.admins[0], if_rev, &mut rev) };
        (status, rev)
    };
    assert_eq!(clear(1), (KF_CONFLICT, 0));
    assert_eq!(clear(2), (KF_OK, 3));
    assert_eq!(look(2, all).0, KF_NOT_FOUND);
    assert_eq!(host.set_key(0, 3, KEY), (KF_OK, 4));

    // The emergency stop needs neither a rev nor an output.
    // SAFETY: living handle; null is allowed.
    let blocked = unsafe { kf_local_block_and_disarm(host.admins[0], null_mut()) };
    assert_eq!((blocked, host.slot(0).state), (KF_OK, KF_SLOT_BLOCKED));
    assert_eq!(look(4, all), (KF_NOT_FOUND, vec![]));
    assert_eq!(host.slot(0).credential_rev, 0);

    // Stopping wipes what is left.
    let rev = host.slot(0).rev;
    assert_eq!(host.set_key(0, rev, KEY).0, KF_OK);
    assert_eq!(host.stop(1_000), KF_OK);
    assert_eq!(look(rev + 1, all), (KF_STOPPED, vec![]));
    assert_eq!(host.block(0), (KF_STOPPED, 0));
    assert_eq!(host.slot(0).credential_rev, 0);
}

#[test]
fn a_buffer_is_wiped_over_its_whole_capacity() {
    let mut memory = Memory::dirty();
    let mut auth = memory.auth();
    auth.capacity = 100;
    // SAFETY: valid pointers.
    unsafe { kf_auth_buffer_clear(&mut auth) };
    assert_eq!(auth.len, 0);
    let mut reveal = memory.reveal();
    reveal.capacity = 50;
    // SAFETY: valid pointers.
    unsafe { kf_reveal_buffer_clear(&mut reveal) };
    assert_eq!(reveal.len, 0);
    assert!(memory.0[..100].iter().all(|&byte| byte == 0));
    assert!(memory.0[100..].iter().all(|&byte| byte == 0x5a));
}
