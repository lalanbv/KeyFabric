//! Managed requests on a real local host, through the C functions only. No connection is opened:
//! the evidence is made up here, and all names, addresses and keys are synthetic.

mod support;

use core::ptr::null_mut;
use std::sync::Barrier;

use keynexus_ffi::*;
use support::*;

fn refused(status: u32) -> (u32, u64, Vec<u8>) {
    (status, 0, Vec::new())
}

#[test]
fn a_request_gets_the_key_of_the_selected_setting_once() {
    let host = Host::ready();
    assert_eq!(host.set_key(1, 0, b"kf-synthetic-b"), (KF_OK, 1));
    let attempt = host.prepare().unwrap();

    let info = attempt.info();
    let ids = &host.settings[0];
    assert_eq!((info.credential_rev, info.selection_rev), (1, 1));
    assert_eq!(info.operation, KF_OP_OPENAI_RESPONSES);
    assert_eq!((info.setting_id, info.slot_id), (ids.setting, ids.slot));
    assert_eq!(info.model_entry_id, ids.models[0]);
    assert_eq!(info.binding_id.bytes, [1; 16]);
    assert_eq!(info.provider_model_id, long_text("fast"));
    assert_eq!((info.reserved, info.reserved_tail), (0, [0; 6]));

    let mut url = [0x5a; 64];
    let mut len = 0;
    // SAFETY: living handle, valid pointers, and capacities within the buffer.
    unsafe {
        let mut read = |capacity| {
            let status = kf_attempt_base_url(attempt.0, url.as_mut_ptr(), capacity, &mut len);
            (status, url[..len.min(64)].to_vec())
        };
        let needed = URLS[0].len();
        assert_eq!(read(needed - 1), {
            let mut left = vec![0; needed - 1];
            left.push(0x5a);
            (KF_BUFFER_TOO_SMALL, left)
        });
        assert_eq!(read(64), (KF_OK, URLS[0].as_bytes().to_vec()));
    }

    assert_eq!(attempt.send(), (KF_OK, 1, KEY.to_vec()));
    assert_eq!(attempt.send(), refused(KF_CONFLICT));
    assert_eq!(host.slot(0).last_admitted_credential_rev, 1);
    assert_eq!(host.slot(1).last_admitted_credential_rev, 0);

    // The other setting needs its own connection.
    drop(attempt);
    assert_eq!(host.select(1, 0, 1, KF_OP_OPENAI_RESPONSES), (KF_OK, 2));
    let attempt = host.prepare().unwrap();
    assert_eq!(attempt.send(), refused(KF_NOT_VERIFIED));
    let mut other = connection();
    other.dialed_base_url = view(URLS[1].as_bytes());
    other.tls_server_name = view(b"b.example.invalid");
    let admitted = attempt.admit(&other, &public());
    assert_eq!(admitted, (KF_OK, 1, b"kf-synthetic-b".to_vec()));
}

#[test]
fn an_unverified_connection_gets_no_key() {
    let host = Host::ready();
    let attempt = host.prepare().unwrap();
    let ip = |bytes: &[u8]| {
        let mut out = connection();
        out.peer_ip = [0; 16];
        out.peer_ip[..bytes.len()].copy_from_slice(bytes);
        out.peer_ip_len = bytes.len() as u8;
        out
    };
    let with = |change: fn(&mut kf_connection_evidence_t)| {
        let mut out = connection();
        change(&mut out);
        out
    };
    let unverified = [
        with(|c| c.tls_chain_verified = 0),
        with(|c| c.followed_redirect = 1),
        with(|c| c.dialed_base_url = view(b"https://a.example.invalid/v2")),
        with(|c| c.dialed_base_url = view(b"https://a.example.invalid:8443/v1")),
        with(|c| c.dialed_base_url = view(b"https://b.example.invalid/v1")),
        with(|c| c.tls_server_name = view(b"b.example.invalid")),
        with(|c| c.tls_server_name = NO_VIEW),
        with(|c| c.tls_boundary = KF_TLS_PROXY_TUNNEL),
        with(|c| c.proxy_authority = view(b"proxy.example.invalid:8443")),
        with(|c| {
            c.reused_from_pool = 1;
            c.current_policy_epoch = 1;
        }),
        ip(&[127, 0, 0, 1]),
        ip(&[10, 0, 0, 1]),
        ip(&[169, 254, 0, 1]),
        ip(&[100, 64, 0, 1]),
        ip(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1]),
        ip(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
    ];
    for (nth, connection) in unverified.iter().enumerate() {
        let got = attempt.admit(connection, &public());
        assert_eq!(got, refused(KF_NOT_VERIFIED), "{nth}");
    }

    let malformed = [
        with(|c| c.size -= 1),
        with(|c| c.version = 0),
        with(|c| c.tls_boundary = 0),
        with(|c| c.tls_boundary = 4),
        with(|c| c.tls_chain_verified = 2),
        with(|c| c.followed_redirect = 2),
        with(|c| c.reused_from_pool = 2),
        with(|c| c.peer_ip_len = 0),
        with(|c| c.peer_ip_len = 5),
        with(|c| c.peer_ip[4] = 1),
        with(|c| c.dialed_base_url = NO_VIEW),
        with(|c| c.dialed_base_url = view(b"http://a.example.invalid/v1")),
        with(|c| c.dialed_base_url = view(b"\xff")),
        with(|c| c.tls_server_name.ptr = core::ptr::null()),
    ];
    for (nth, connection) in malformed.iter().enumerate() {
        let got = attempt.admit(connection, &public());
        assert_eq!(got, refused(KF_INVALID_ARGUMENT), "{nth}");
    }

    let policy = |change: fn(&mut kf_egress_policy_t)| {
        let mut out = public();
        change(&mut out);
        out
    };
    let wrong = [
        policy(|p| p.size = 0),
        policy(|p| p.version = 2),
        policy(|p| p.tls_boundary = 0),
        policy(|p| p.allow_loopback = 2),
        policy(|p| p.allow_private_network = 2),
        policy(|p| p.allow_link_local = 2),
        policy(|p| p.allow_cgnat = 2),
        policy(|p| p.tls_boundary = KF_TLS_PROXY_TUNNEL),
        policy(|p| p.approved_proxy_authority = view(b"proxy.example.invalid:8443")),
    ];
    for (nth, policy) in wrong.iter().enumerate() {
        let got = attempt.admit(&connection(), policy);
        assert_eq!(got, refused(KF_INVALID_ARGUMENT), "{nth}");
    }

    // None of this has used the attempt up.
    assert_eq!(attempt.send(), (KF_OK, 1, KEY.to_vec()));
}

/// Each flag of the policy opens its own kind of address, and nothing else.
#[test]
fn the_policy_decides_about_other_networks_and_proxies() {
    let host = Host::ready();
    let peers: [[u8; 4]; 4] = [
        [127, 0, 0, 1],
        [192, 168, 0, 1],
        [169, 254, 0, 1],
        [100, 64, 0, 1],
    ];
    for allowed in 0..peers.len() {
        let mut policy = public();
        *[
            &mut policy.allow_loopback,
            &mut policy.allow_private_network,
            &mut policy.allow_link_local,
            &mut policy.allow_cgnat,
        ][allowed] = 1;
        for (nth, peer) in peers.iter().enumerate() {
            let mut connection = connection();
            connection.peer_ip[..4].copy_from_slice(peer);
            let status = host.prepare().unwrap().admit(&connection, &policy).0;
            let expected = if nth == allowed {
                KF_OK
            } else {
                KF_NOT_VERIFIED
            };
            assert_eq!(status, expected, "{allowed} {nth}");
        }
    }

    let proxy = b"proxy.example.invalid:8443";
    let kinds = [KF_TLS_PROXY_TUNNEL, KF_TLS_APPROVED_TERMINATION];
    for (boundary, other) in [(kinds[0], kinds[1]), (kinds[1], kinds[0])] {
        let mut policy = public();
        policy.tls_boundary = boundary;
        policy.approved_proxy_authority = view(proxy);
        let mut connection = connection();
        connection.tls_boundary = boundary;
        let attempt = host.prepare().unwrap();
        let direct = attempt.admit(&connection, &policy);
        assert_eq!(direct, refused(KF_NOT_VERIFIED));
        connection.proxy_authority = view(proxy);
        connection.tls_boundary = other;
        let mixed_up = attempt.admit(&connection, &policy);
        assert_eq!(mixed_up, refused(KF_NOT_VERIFIED));
        connection.tls_boundary = boundary;
        assert_eq!(attempt.admit(&connection, &policy).0, KF_OK);
    }

    // An IPv6 peer, and a pooled connection from the current policy.
    let mut connection = connection();
    connection.peer_ip = [0x26, 6, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11];
    connection.peer_ip_len = 16;
    connection.reused_from_pool = 1;
    let admitted = host.prepare().unwrap().admit(&connection, &public());
    assert_eq!(admitted.0, KF_OK);
}

#[test]
fn an_old_attempt_never_gets_a_newer_key() {
    let host = Host::ready();
    let old = host.prepare().unwrap();
    assert_eq!(host.set_key(0, 1, b"kf-synthetic-new"), (KF_OK, 2));
    assert_eq!(old.send(), refused(KF_CONFLICT));
    let new = host.prepare().unwrap();
    assert_eq!(new.send(), (KF_OK, 2, b"kf-synthetic-new".to_vec()));

    // The same key again is still another version.
    let old = host.prepare().unwrap();
    assert_eq!(host.set_key(0, 2, b"kf-synthetic-new"), (KF_OK, 3));
    assert_eq!(old.send(), refused(KF_CONFLICT));

    // Selected away and back.
    let old = host.prepare().unwrap();
    assert_eq!(host.select(1, 0, 1, KF_OP_OPENAI_RESPONSES), (KF_OK, 2));
    assert_eq!(old.send(), refused(KF_CONFLICT));
    assert_eq!(host.select(0, 0, 2, KF_OP_OPENAI_RESPONSES), (KF_OK, 3));
    assert_eq!(old.send(), refused(KF_CONFLICT));

    let cancelled = host.prepare().unwrap();
    cancelled.cancel();
    cancelled.cancel();
    assert_eq!(cancelled.send(), refused(KF_CANCELLED));

    let old = host.prepare().unwrap();
    let (status, rev) = host.block(0);
    assert_eq!(status, KF_OK);
    assert_eq!(old.send(), refused(KF_NOT_FOUND));
    // A new key does not bring the old attempt back.
    assert_eq!(host.set_key(0, rev, KEY).0, KF_OK);
    assert_eq!(old.send(), refused(KF_CONFLICT));
    assert_eq!(host.prepare().unwrap().send().0, KF_OK);
}

#[test]
fn a_short_buffer_does_not_use_the_attempt_up() {
    let host = Host::ready();
    let attempt = host.prepare().unwrap();
    let (connection, policy) = (connection(), public());
    for capacity in [0, KEY.len(), KF_MAX_KEY_BYTES as usize - 1] {
        let mut memory = Memory::dirty();
        let mut buffer = memory.auth();
        buffer.capacity = capacity;
        let mut admission = kf_admission_t { credential_rev: 77 };
        // SAFETY: living handle and valid pointers.
        let status = unsafe {
            kf_attempt_admit_auth(attempt.0, &connection, &policy, &mut buffer, &mut admission)
        };
        assert_eq!((status, buffer.len), (KF_BUFFER_TOO_SMALL, 0));
        assert_eq!(admission.credential_rev, 0);
        assert!(memory.0[..capacity].iter().all(|&byte| byte == 0));
        assert!(memory.0[capacity..].iter().all(|&byte| byte == 0x5a));
    }
    assert_eq!(attempt.send(), (KF_OK, 1, KEY.to_vec()));
}

#[test]
fn the_runtime_waits_for_unfinished_attempts() {
    let mut host = Host::ready();
    let mut admitted = host.prepare().unwrap();
    assert_eq!(admitted.send().0, KF_OK);
    let mut waiting = host.prepare().unwrap();
    assert_eq!(host.stop(0), KF_BUSY);
    assert_eq!(host.stop(10), KF_BUSY);

    // Stopping, not stopped: nothing new, but everything can still be cleaned up.
    assert_eq!(waiting.send(), refused(KF_STOPPED));
    assert_eq!(host.prepare().err(), Some(KF_STOPPED));
    assert_eq!(host.set_key(0, 1, KEY), (KF_STOPPED, 0));
    assert_eq!(
        host.select(1, 0, 1, KF_OP_OPENAI_RESPONSES),
        (KF_STOPPED, 0)
    );
    assert_eq!(host.block(0).0, KF_OK);
    // SAFETY: living handles and valid owners.
    unsafe {
        assert_eq!(kf_attempt_finish(&mut admitted.0), KF_OK);
        assert!(admitted.0.is_null());
        assert_eq!(kf_attempt_finish(&mut admitted.0), KF_OK);
        assert_eq!(host.stop(0), KF_BUSY);
        waiting.cancel();
        assert_eq!(host.stop(0), KF_BUSY);
        assert_eq!(kf_attempt_finish(&mut waiting.0), KF_OK);
        assert_eq!(host.stop(1_000), KF_OK);
        assert_eq!(host.stop(0), KF_OK);

        // Stopped, but the administration handles are left.
        assert_eq!(kf_nexus_destroy(&mut host.nexus), KF_BUSY);
        let mut memory = Memory::dirty();
        let mut buffer = memory.reveal();
        let look = kf_local_get_key_into(host.admins[0], 1, &mut buffer);
        assert_ne!(look, KF_OK);
        assert!(memory.key(buffer.len).is_empty());
        for admin in &mut host.admins {
            assert_eq!(kf_local_admin_release(admin), KF_OK);
        }
        assert_eq!(kf_nexus_destroy(&mut host.nexus), KF_OK);
    }
    assert!(host.nexus.is_null());
}

#[test]
fn unfinished_attempts_are_limited() {
    let host = Host::ready();
    let attempts: Vec<_> = core::iter::repeat_with(|| host.prepare())
        .take(1_000)
        .take_while(Result::is_ok)
        .collect();
    assert!((1..1_000).contains(&attempts.len()));
    assert_eq!(host.prepare().err(), Some(KF_LIMIT_EXCEEDED));
    drop(attempts);
    assert_eq!(host.prepare().unwrap().send().0, KF_OK);
}

/// A key that was changed, or a slot that was blocked, before the request began is never
/// delivered; whatever is delivered belongs to the version that is reported.
#[test]
fn changes_race_with_requests() {
    let host = Host::ready();
    let rounds = 200;
    let start = Barrier::new(3);
    std::thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                start.wait();
                for _ in 0..rounds {
                    let Ok(attempt) = host.prepare() else {
                        continue;
                    };
                    let prepared_for = attempt.info().credential_rev;
                    let (status, rev, key) = attempt.send();
                    if status == KF_OK {
                        assert_eq!(rev, prepared_for);
                        let expected = if rev == 1 {
                            KEY.to_vec()
                        } else {
                            format!("kf-synthetic-{rev}").into_bytes()
                        };
                        assert_eq!(key, expected);
                    }
                }
            });
        }
        scope.spawn(|| {
            start.wait();
            for rev in 1..=rounds {
                let key = format!("kf-synthetic-{}", rev + 1);
                assert_eq!(host.set_key(0, rev, key.as_bytes()), (KF_OK, rev + 1));
            }
        });
    });
    assert_eq!(host.prepare().unwrap().send().1, rounds + 1);
}

#[test]
fn cancel_races_with_the_admission() {
    let host = Host::ready();
    for _ in 0..200 {
        let attempt = host.prepare().unwrap();
        let start = Barrier::new(2);
        let (status, _, key) = std::thread::scope(|scope| {
            scope.spawn(|| {
                start.wait();
                attempt.cancel();
            });
            start.wait();
            attempt.send()
        });
        assert!([KF_OK, KF_CANCELLED].contains(&status), "{status}");
        assert_eq!(key.is_empty(), status != KF_OK);
        let again = attempt.send().0;
        assert!([KF_CONFLICT, KF_CANCELLED].contains(&again), "{again}");
    }
}

#[test]
fn a_missing_key_or_selection_is_reported() {
    let host = Host::new();
    assert_eq!(host.prepare().err(), Some(KF_NOT_FOUND));
    assert_eq!(host.select(0, 0, 0, KF_OP_OPENAI_RESPONSES), (KF_OK, 1));
    assert_eq!(host.prepare().unwrap().send(), refused(KF_NOT_FOUND));

    // A disabled model can be selected, but not used.
    assert_eq!(host.set_key(0, 0, KEY), (KF_OK, 1));
    assert_eq!(host.select(0, 1, 1, KF_OP_OPENAI_RESPONSES), (KF_OK, 2));
    let status = host.prepare().map(|attempt| attempt.send().0);
    assert_eq!(status.unwrap_or_else(|status| status), KF_FORBIDDEN);

    let mut attempt = null_mut();
    // SAFETY: living handle and valid pointers.
    let unknown = unsafe { kf_attempt_prepare(host.nexus, &text("other"), &mut attempt) };
    assert_eq!((unknown, attempt.is_null()), (KF_NOT_FOUND, true));
}
