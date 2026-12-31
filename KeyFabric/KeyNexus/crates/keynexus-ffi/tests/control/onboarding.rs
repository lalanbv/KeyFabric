//! Several offers at once. Nobody connects with them here.

use super::settings::{list, models};
use super::*;

const SHARE: u32 = KF_ACCESS_PAIR | KF_ACCESS_INSPECT | KF_ACCESS_WRITE_KEY;
const WANTED: u32 = KF_GRANT_INSPECT | KF_GRANT_WRITE;
const URL: &str = "https://c.example.invalid/v1";

/// Released on drop.
struct Onboarding(*mut kf_onboarding_t);

impl Onboarding {
    fn run(control: &Control, rows: &[kf_onboarding_row_t]) -> Result<Self, u32> {
        let mut onboarding = core::ptr::dangling_mut();
        // SAFETY: living handle and valid pointers.
        let status =
            unsafe { kf_onboarding_run(control.0, rows.as_ptr(), rows.len(), &mut onboarding) };
        assert_eq!(onboarding.is_null(), status != KF_OK);
        if status == KF_OK {
            Ok(Self(onboarding))
        } else {
            Err(status)
        }
    }

    fn result(&self, row: usize) -> kf_onboarding_result_t {
        let mut result = sized!(kf_onboarding_result_t);
        // SAFETY: living handle and valid pointers.
        let status = unsafe { kf_onboarding_result(self.0, row, &mut result) };
        assert_eq!(status, KF_OK);
        assert_eq!(result.reserved, 0);
        if result.status != KF_OK {
            assert_eq!((result.rev, result.setting_id), (0, kf_id16_t::default()));
        }
        result
    }

    fn material(&self, row: usize, kind: u32) -> Result<String, u32> {
        let mut buffer = [0x5a; KF_CONTROL_MAX_MATERIAL_BYTES as usize];
        let mut len = 77;
        // SAFETY: living handle and valid pointers.
        let status = unsafe {
            kf_onboarding_material(
                self.0,
                row,
                kind,
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut len,
            )
        };
        assert!(buffer[len..].iter().all(|&byte| byte == 0));
        if status == KF_OK {
            Ok(String::from_utf8(buffer[..len].to_vec()).unwrap())
        } else {
            assert_eq!(len, 0);
            Err(status)
        }
    }
}

impl Drop for Onboarding {
    fn drop(&mut self) {
        // SAFETY: a living handle, and a valid owner.
        let released = unsafe { kf_onboarding_release(&mut self.0) };
        assert!(std::thread::panicking() || released == KF_OK && self.0.is_null());
    }
}

fn row(
    setting: &kf_local_setting_t,
    models: &[kf_model_spec_t],
    request: &kf_grant_request_t,
    offer: &str,
) -> kf_onboarding_row_t {
    kf_onboarding_row_t {
        new_setting: setting,
        models: models.as_ptr(),
        model_count: models.len(),
        request,
        offer: view(offer.as_bytes()),
        access: SHARE,
        profile_id: text("main"),
        reserved_tail: [0; 3],
    }
}

#[test]
#[cfg_attr(target_os = "linux", ignore = "run by in_a_run_directory_of_its_own")]
fn every_row_stands_or_falls_alone() {
    let (clock, host) = (Clock::default(), Host::ready());
    let control = Control::open(&host, &clock);
    let info = control.info();
    let offers: Vec<_> = (1..=4).map(|seed| offer(&info, seed)).collect();
    let (new, wanted) = (setting(URL, 7), request(WANTED));
    let specs = [model("fast", true), model("slow", false)];
    let good = row(&new, &specs, &wanted, &offers[0]);
    let mut other_epoch = info;
    other_epoch.epoch.bytes[0] ^= 1;
    let stale = offer(&other_epoch, 5);
    let mut rows = [good; 8];
    rows[1].offer = view(b"{}");
    // Used up by the first row.
    rows[2].access |= KF_ACCESS_DISCOVER | KF_ACCESS_PUBLIC;
    rows[3].offer = view(offers[1].as_bytes());
    rows[3].access = KF_ACCESS_PAIR | KF_ACCESS_INSPECT;
    rows[4].offer = view(offers[1].as_bytes());
    rows[4].profile_id = text("other");
    rows[5].offer = view(stale.as_bytes());
    rows[6].offer = view(offers[1].as_bytes());
    rows[6].access = KF_ACCESS_WRITE_KEY;
    // Without any model, and to be found by everybody.
    rows[7].offer = view(offers[1].as_bytes());
    rows[7].model_count = 0;
    rows[7].models = null();
    rows[7].access |= KF_ACCESS_DISCOVER | KF_ACCESS_PUBLIC;
    assert_eq!(control.info().published, 0);
    let done = Onboarding::run(&control, &rows).unwrap();
    let status: Vec<_> = (0..8).map(|nth| done.result(nth).status).collect();
    assert_eq!(
        status,
        [
            KF_OK,
            KF_INVALID_ARGUMENT,
            KF_FORBIDDEN,
            KF_FORBIDDEN,
            KF_NOT_FOUND,
            KF_FORBIDDEN,
            KF_INVALID_ARGUMENT,
            KF_OK,
        ]
    );
    assert_eq!(control.info().published, 1);
    assert_eq!(list(&host).len(), 4, "nothing is left of a failed row");

    let made = done.result(0);
    assert_eq!(made.rev, 1);
    let all = list(&host);
    let item = all
        .iter()
        .find(|item| item.setting_id == made.setting_id)
        .unwrap();
    assert_eq!((item.slot_id, item.use_kind), (made.slot_id, KF_USE_LOCAL));
    assert_eq!((item.has_owner, item.owner_id), (1, wanted.owner_id));
    assert_eq!((item.label, item.binding_id), (new.label, new.binding_id));
    assert_eq!(models(&host, &made.setting_id).unwrap().len(), 2);
    assert_eq!(models(&host, &done.result(7).setting_id).unwrap().len(), 0);

    let approval = done.material(0, KF_MATERIAL_APPROVAL).unwrap();
    for id in [made.slot_id, made.grant_id] {
        assert!(approval.contains(&base64url(&id.bytes)));
    }
    let binding = done.material(0, KF_MATERIAL_BINDING).unwrap();
    assert!(binding.contains(&base64url(&made.setting_id.bytes)));
    assert!(binding.contains(URL));
    assert_ne!(done.material(7, KF_MATERIAL_APPROVAL).unwrap(), approval);
    assert_eq!(done.material(1, KF_MATERIAL_APPROVAL), Err(KF_NOT_FOUND));
    assert_eq!(done.material(0, 3), Err(KF_INVALID_ARGUMENT));
    assert_eq!(
        done.material(8, KF_MATERIAL_APPROVAL),
        Err(KF_INVALID_ARGUMENT)
    );
    let mut result = sized!(kf_onboarding_result_t);
    // SAFETY: living handle and valid pointers.
    let status = unsafe { kf_onboarding_result(done.0, 8, &mut result) };
    assert_eq!((status, result.status), (KF_INVALID_ARGUMENT, 0));

    // The new slot is one like any other, and the user's selection is still the old one.
    assert_eq!(host.prepare().unwrap().send().2, KEY);
    let mut admin = null_mut();
    // SAFETY: living handles and valid pointers.
    unsafe {
        assert_eq!(
            kf_local_admin_open(host.nexus, &made.slot_id, &mut admin),
            KF_OK
        );
        let mut rev = 0;
        let key = view(b"kf-synthetic-c");
        assert_eq!(kf_local_set_key(admin, made.rev, key, &mut rev), KF_OK);
        let fast = models(&host, &made.setting_id).unwrap();
        let fast = fast.iter().find(|model| model.enabled == 1).unwrap();
        let status = kf_nexus_select(
            host.nexus,
            &text("main"),
            1,
            &made.setting_id,
            &fast.model_entry_id,
            KF_OP_OPENAI_RESPONSES,
            &mut rev,
        );
        assert_eq!(status, KF_OK);
        let mut there = connection();
        there.dialed_base_url = view(URL.as_bytes());
        there.tls_server_name = view(b"c.example.invalid");
        let (status, _, sent) = host.prepare().unwrap().admit(&there, &public());
        assert_eq!((status, sent), (KF_OK, b"kf-synthetic-c".to_vec()));
        assert_eq!(kf_local_admin_release(&mut admin), KF_OK);
    }
}

#[test]
#[cfg_attr(target_os = "linux", ignore = "run by in_a_run_directory_of_its_own")]
fn a_mistake_in_any_row_makes_nothing() {
    let (clock, host) = (Clock::default(), Host::ready());
    let control = Control::open(&host, &clock);
    let offers = [offer(&control.info(), 1), offer(&control.info(), 2)];
    let (new, wanted) = (setting(URL, 7), request(WANTED));
    let specs = [model("fast", true)];
    let good = row(&new, &specs, &wanted, &offers[0]);

    let mut settings = [new; 3];
    settings[0].version = 2;
    settings[1].label = text("");
    settings[2].operations = 32;
    let mut requests = [wanted; 3];
    requests[0].has_binding = 2;
    requests[1].capabilities = 64;
    requests[2].owner_id.bytes = [4; 16];
    let mut bad_model = specs;
    bad_model[0].enabled = 2;
    let mut bad = [good; 12];
    for (nth, setting) in settings.iter().enumerate() {
        bad[nth].new_setting = setting;
    }
    for (nth, request) in requests.iter().enumerate() {
        bad[3 + nth].request = request;
    }
    bad[6].models = bad_model.as_ptr();
    bad[7].models = null();
    bad[8].new_setting = null();
    bad[9].request = null();
    bad[10].access = 256;
    bad[11].reserved_tail[2] = 1;
    for (nth, bad) in bad.iter().enumerate() {
        let mut second = *bad;
        second.offer = view(offers[1].as_bytes());
        let refused = Onboarding::run(&control, &[good, second]);
        assert_eq!(refused.err(), Some(KF_INVALID_ARGUMENT), "{nth}");
    }
    assert_eq!(
        Onboarding::run(&control, &[]).err(),
        Some(KF_INVALID_ARGUMENT)
    );
    assert_eq!(
        Onboarding::run(&control, &[good; 9]).err(),
        Some(KF_LIMIT_EXCEEDED)
    );
    assert_eq!(list(&host).len(), 2);

    // Only unreadable offers: there is nothing to ask the host.
    let mut unreadable = good;
    unreadable.offer = NO_VIEW;
    let refused = Onboarding::run(&control, &[unreadable; 9]);
    assert_eq!(refused.err(), Some(KF_LIMIT_EXCEEDED));
    let done = Onboarding::run(&control, &[unreadable]).unwrap();
    assert_eq!(done.result(0).status, KF_INVALID_ARGUMENT);
    drop(done);

    // The offers were not used up. An owner is not needed.
    let mut nobody = wanted;
    nobody.has_owner = 0;
    nobody.owner_id = kf_id16_t::default();
    let done = Onboarding::run(&control, &[row(&new, &specs, &nobody, &offers[0])]).unwrap();
    let made = done.result(0);
    assert_eq!(made.status, KF_OK);
    let all = list(&host);
    let item = all.iter().find(|item| item.setting_id == made.setting_id);
    assert_eq!(item.unwrap().has_owner, 0);

    assert_eq!(control.stop(1_000), KF_OK);
    let late = Onboarding::run(&control, &[row(&new, &specs, &wanted, &offers[1])]);
    assert_eq!(late.err(), Some(KF_STOPPED));
    // The material outlives the epoch, though nobody can use it any more.
    assert!(done.material(0, KF_MATERIAL_APPROVAL).is_ok());
}

#[test]
fn an_offer_is_read_for_the_page() {
    let mut info = sized!(kf_control_info_t);
    info.instance_id.bytes = [8; 16];
    info.epoch.bytes = [9; 16];
    let offer = offer(&info, 1);
    let read = |offer: &[u8]| {
        let mut out = sized!(kf_offer_info_t);
        // SAFETY: valid pointers.
        let status = unsafe { kf_offer_read(view(offer), &mut out) };
        (status, out)
    };
    let (status, out) = read(offer.as_bytes());
    assert_eq!(status, KF_OK);
    assert_eq!((out.instance_id, out.epoch), (info.instance_id, info.epoch));
    assert_eq!(
        (out.offer_id.bytes, out.client_leaf_sha256),
        ([1; 16], [1; 32])
    );
    for bad in [&b""[..], b"{}", &offer.as_bytes()[1..]] {
        let (status, out) = read(bad);
        assert_eq!((status, out.offer_id.bytes), (KF_INVALID_ARGUMENT, [0; 16]));
    }
    // SAFETY: null is checked.
    let status = unsafe { kf_offer_read(view(offer.as_bytes()), null_mut()) };
    assert_eq!(status, KF_INVALID_ARGUMENT);
}
