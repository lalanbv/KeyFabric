//! Which settings there are, and whether requests may use them. Drafts need a controller, see
//! `Tests/ffi-control` of the main repository.

use super::*;

pub fn list(host: &Host) -> Vec<kf_setting_t> {
    let mut items = [garbage::<kf_setting_t>(); 16];
    let mut count = 77;
    // SAFETY: living handle and valid pointers.
    let status = unsafe {
        kf_nexus_list_settings(
            host.nexus,
            &text("main"),
            items.as_mut_ptr(),
            items.len(),
            &mut count,
        )
    };
    assert_eq!(status, KF_OK);
    items[..count].to_vec()
}

pub fn models(host: &Host, setting: &kf_id16_t) -> Result<Vec<kf_setting_model_t>, u32> {
    let mut items = [garbage::<kf_setting_model_t>(); 4];
    let mut count = 77;
    // SAFETY: living handle and valid pointers.
    let status = unsafe {
        kf_nexus_list_setting_models(
            host.nexus,
            &text("main"),
            setting,
            items.as_mut_ptr(),
            items.len(),
            &mut count,
        )
    };
    if status == KF_OK {
        Ok(items[..count].to_vec())
    } else {
        assert_eq!(count, 0);
        Err(status)
    }
}

fn first(host: &Host) -> kf_setting_t {
    let id = host.settings[0].setting;
    let all = list(host);
    *all.iter().find(|item| item.setting_id == id).unwrap()
}

/// The first setting with the key of the slot `nth`.
fn approve(
    host: &Host,
    nth: usize,
    endpoint: &kf_local_setting_t,
    grant: *const kf_id16_t,
) -> (u32, u64) {
    let mut rev = 77;
    // SAFETY: living handle and valid pointers, or null where that is allowed.
    let status = unsafe {
        kf_nexus_approve_use(
            host.nexus,
            &text("main"),
            &host.settings[0].setting,
            &host.settings[nth].slot,
            endpoint,
            grant,
            &mut rev,
        )
    };
    (status, rev)
}

fn revoke(host: &Host) -> u32 {
    // SAFETY: living handle and valid pointers.
    unsafe { kf_nexus_revoke_use(host.nexus, &text("main"), &host.settings[0].setting) }
}

#[test]
fn settings_and_their_models_are_listed() {
    let host = Host::ready();
    let all = list(&host);
    assert_eq!(all.len(), 2);
    for (nth, ids) in host.settings.iter().enumerate() {
        let item = all
            .iter()
            .find(|item| item.setting_id == ids.setting)
            .unwrap();
        assert_eq!((item.use_kind, item.model_count), (KF_USE_LOCAL, 2));
        assert_eq!((item.has_owner, item.has_slot, item.disabled), (0, 1, 0));
        assert_eq!((item.slot_id, item.scope_slot_id), (ids.slot, ids.slot));
        assert_eq!(item.binding_id.bytes, [nth as u8 + 1; 16]);
        assert_eq!(item.operations, setting(URLS[nth], 1).operations);
        assert_eq!(item.label, text("Synthetic"));
        assert_eq!(item.owner_id, kf_id16_t::default());
        assert_eq!(item.grant_id, kf_id16_t::default());
        assert_eq!((item.reserved, item.reserved_tail), (0, [0; 7]));

        let models = models(&host, &ids.setting).unwrap();
        assert_eq!(models.len(), 2);
        for (id, name, enabled) in [(ids.models[0], "fast", 1), (ids.models[1], "slow", 0)] {
            let model = models
                .iter()
                .find(|model| model.model_entry_id == id)
                .unwrap();
            assert_eq!(model.provider_model_id, long_text(name));
            assert_eq!(model.label, text("Model"));
            assert_eq!(model.enabled, enabled);
            assert_eq!(model.operations, KF_OP_OPENAI_RESPONSES);
            assert_eq!((model.reserved, model.reserved_tail), ([0; 3], 0));
        }
    }

    // Too little room lists nothing.
    let mut items = [garbage::<kf_setting_t>(); 2];
    let mut count = 77;
    // SAFETY: living handle, valid pointers, and every bad pointer is null.
    unsafe {
        let list = kf_nexus_list_settings;
        let (nexus, profile) = (host.nexus, text("main"));
        let status = list(nexus, &profile, items.as_mut_ptr(), 1, &mut count);
        assert_eq!((status, count), (KF_BUFFER_TOO_SMALL, 2));
        assert_eq!(items[0].setting_id, kf_id16_t::default());
        assert_eq!(items[1].model_count, 0xaaaa_aaaa, "beyond the room");
        let status = list(nexus, &profile, null_mut(), 0, &mut count);
        assert_eq!((status, count), (KF_BUFFER_TOO_SMALL, 2));
        let status = list(nexus, &text("other"), items.as_mut_ptr(), 2, &mut count);
        assert_eq!((status, count), (KF_NOT_FOUND, 0));
        for status in [
            list(null_mut(), &profile, items.as_mut_ptr(), 2, &mut count),
            list(nexus, null(), items.as_mut_ptr(), 2, &mut count),
            list(nexus, &profile, null_mut(), 2, &mut count),
            list(nexus, &profile, items.as_mut_ptr(), 2, null_mut()),
        ] {
            assert_eq!(status, KF_INVALID_ARGUMENT);
        }
    }
    assert_eq!(
        models(&host, &kf_id16_t::default()).err(),
        Some(KF_NOT_FOUND)
    );
}

#[test]
fn only_an_approved_setting_gets_a_key() {
    let host = Host::ready();
    let before = first(&host);
    let early = host.prepare().unwrap();
    assert_eq!(revoke(&host), KF_OK);
    assert_eq!(early.send().0, KF_FORBIDDEN, "prepared before");
    drop(early);
    let now = first(&host);
    assert_eq!((now.use_kind, now.has_slot), (KF_USE_NONE, 1));
    assert!(now.dispatch_rev > before.dispatch_rev);
    assert_eq!(host.prepare().err(), Some(KF_FORBIDDEN));

    // The user has seen another endpoint than the slot has.
    let good = setting(URLS[0], 1);
    let mut bad = [good; 5];
    bad[0].base_url = view(URLS[1].as_bytes());
    bad[1].operations = KF_OP_OPENAI_RESPONSES;
    bad[2].provider_id = text("other");
    bad[3].endpoint_id = text("other");
    for (nth, endpoint) in bad[..4].iter().enumerate() {
        assert_eq!(
            approve(&host, 0, endpoint, null()),
            (KF_NOT_VERIFIED, 0),
            "{nth}"
        );
    }
    bad[4].binding_id.bytes = [9; 16];
    assert_eq!(approve(&host, 0, &bad[4], null()), (KF_FORBIDDEN, 0));
    let mut mistakes = [good; 4];
    mistakes[0].size -= 1;
    mistakes[1].reserved = 1;
    mistakes[2].operations = 0;
    mistakes[3].base_url = NO_VIEW;
    for endpoint in &mistakes {
        assert_eq!(
            approve(&host, 0, endpoint, null()),
            (KF_INVALID_ARGUMENT, 0)
        );
    }
    assert_eq!(host.prepare().err(), Some(KF_FORBIDDEN));

    // The label is not part of the endpoint.
    let mut good = good;
    good.label = text("");
    let (status, rev) = approve(&host, 0, &good, null());
    assert_eq!((status, rev), (KF_OK, now.dispatch_rev + 1));
    let now = first(&host);
    assert_eq!((now.use_kind, now.dispatch_rev), (KF_USE_LOCAL, rev));
    assert_eq!(host.prepare().unwrap().send().2, KEY);
}

#[test]
#[cfg_attr(target_os = "linux", ignore = "run by in_a_run_directory_of_its_own")]
fn a_use_can_end_with_its_grant() {
    let (clock, host) = (Clock::default(), Host::ready());
    let good = setting(URLS[0], 1);
    let nobody = kf_id16_t { bytes: [5; 16] };
    assert_eq!(
        approve(&host, 0, &good, &nobody),
        (KF_STOPPED, 0),
        "no epoch"
    );
    let control = Control::open(&host, &clock);
    assert_eq!(set_access(&host, 1, ACCESS), (KF_OK, 2));
    assert_eq!(approve(&host, 0, &good, &nobody), (KF_FORBIDDEN, 0));

    let offer = offer(&control.info(), 1);
    let open = control
        .import(&host, offer.as_bytes(), &request(REQUEST))
        .unwrap();
    let (status, grant, _) = open.approve();
    assert_eq!(status, KF_OK);
    // Refusals have left the earlier approval alone.
    assert_eq!(first(&host).use_kind, KF_USE_LOCAL);
    assert_eq!(approve(&host, 0, &good, &grant).0, KF_OK);
    let now = first(&host);
    assert_eq!((now.use_kind, now.grant_id), (KF_USE_GRANT, grant));
    assert_eq!(host.prepare().unwrap().send().2, KEY);

    let early = host.prepare().unwrap();
    assert_eq!(remove(&host, &grant), KF_OK);
    assert_eq!(early.send().0, KF_FORBIDDEN);
    drop(early);
    // The other kind does not care.
    assert_eq!(approve(&host, 0, &good, null()).0, KF_OK);
    assert_eq!(host.prepare().unwrap().send().2, KEY);
    assert_eq!(control.stop(1_000), KF_OK);
    assert_eq!(approve(&host, 0, &good, &grant), (KF_STOPPED, 0));
    assert_eq!(host.prepare().unwrap().send().2, KEY);
}

#[test]
fn a_deleted_setting_leaves_the_slot_and_the_others() {
    let host = Host::ready();
    let ids = host.settings[0];
    let delete = |setting: *const kf_id16_t| {
        // SAFETY: living handle, and valid pointers or null.
        unsafe { kf_nexus_delete_setting(host.nexus, &text("main"), setting) }
    };
    let early = host.prepare().unwrap();
    assert_eq!(delete(&ids.setting), KF_OK);
    assert_ne!(early.send().0, KF_OK);
    drop(early);
    assert_eq!(delete(&ids.setting), KF_NOT_FOUND);
    assert_eq!(revoke(&host), KF_NOT_FOUND);
    assert_eq!(
        approve(&host, 0, &setting(URLS[0], 1), null()).0,
        KF_NOT_FOUND
    );
    assert_eq!(delete(null()), KF_INVALID_ARGUMENT);

    let left = list(&host);
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].setting_id, host.settings[1].setting);
    assert_eq!(host.slot(0).state, KF_SLOT_BASELINE);
    assert!(host.prepare().is_err(), "nothing was selected instead");
    assert_eq!(host.select(1, 0, 1, KF_OP_OPENAI_RESPONSES).0, KF_OK);

    assert_eq!(host.stop(5_000), KF_OK);
    assert_eq!(delete(&host.settings[1].setting), KF_STOPPED);
}
