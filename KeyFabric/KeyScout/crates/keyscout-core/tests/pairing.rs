//! `pairing-materials-1` on the controller side, from `Docs/Contracts/0/pairing.md`.
//!
//! Every material here is written by hand from the contract tables; the public vectors
//! are checked in `KeyFabric/Tests/interop` (outside this mirror). Synthetic IDs only.

use keyscout_core::{
    AuthScheme, CertificatePin, MAX_CA_DER_BYTES, MAX_MATERIAL_BYTES, MAX_REGISTRY_BYTES,
    NewSlotOffer, PairingError, PendingOffer, RuntimeId, TlsBoundary, TrustedTarget,
    decode_approval, decode_binding, decode_directed_target, decode_offer, decode_registry,
};
use keyscout_types::{Capability, Id16, ProfileId};

const INSTANCE: &str = "AQEBAQEBAQEBAQEBAQEBAQ"; // 0x01 × 16
const EPOCH: &str = "AgICAgICAgICAgICAgICAg"; // 0x02 × 16
const OTHER_EPOCH: &str = "CAgICAgICAgICAgICAgICA"; // 0x08 × 16
const OFFER: &str = "AwMDAwMDAwMDAwMDAwMDAw"; // 0x03 × 16
const SLOT: &str = "BAQEBAQEBAQEBAQEBAQEBA"; // 0x04 × 16
const GRANT: &str = "BQUFBQUFBQUFBQUFBQUFBQ"; // 0x05 × 16
const BINDING: &str = "BgYGBgYGBgYGBgYGBgYGBg"; // 0x06 × 16
const LEAF: &str = "0707070707070707070707070707070707070707070707070707070707070707";
const REGISTRY_NAME: &str = "01010101010101010101010101010101.json";

fn id(text: &str) -> Id16 {
    Id16::parse_wire(text).unwrap()
}

fn runtime() -> RuntimeId {
    RuntimeId {
        instance_id: id(INSTANCE),
        epoch: id(EPOCH),
    }
}

fn target() -> TrustedTarget {
    TrustedTarget {
        runtime: runtime(),
        profile_id: ProfileId::new("dev").unwrap(),
        slot_id: id(SLOT),
    }
}

fn pending() -> PendingOffer {
    let pin = CertificatePin::new(&[0x30, 0x82, 0x01], [0x07; 32]).unwrap();
    PendingOffer::new(target(), id(OFFER), pin)
}

/// One JSON object with members in the given order; values are raw JSON text.
fn object(members: &[(&str, String)]) -> Vec<u8> {
    let inner: Vec<String> = members
        .iter()
        .map(|(k, v)| format!("\"{k}\":{v}"))
        .collect();
    format!("{{{}}}", inner.join(",")).into_bytes()
}

fn s(text: &str) -> String {
    format!("\"{text}\"")
}

/// A valid approval for `pending()`; `edit` changes or removes members before encoding.
fn approval(edit: impl FnOnce(&mut Vec<(&'static str, String)>)) -> Vec<u8> {
    let mut m = vec![
        ("version", "0".to_owned()),
        ("offerId", s(OFFER)),
        ("instanceId", s(INSTANCE)),
        ("epoch", s(EPOCH)),
        ("profileId", s("dev")),
        ("slotId", s(SLOT)),
        ("grantId", s(GRANT)),
        (
            "capabilities",
            r#"["inspect","write","get_key"]"#.to_owned(),
        ),
        ("grantTtlMs", "600000".to_owned()),
        ("serverCaDer", s("MIIB")),
        ("serverLeafSha256", s(LEAF)),
    ];
    edit(&mut m);
    object(&m)
}

/// A valid binding confirmation matching `approval(|_| {})`.
fn binding(edit: impl FnOnce(&mut Vec<(&'static str, String)>)) -> Vec<u8> {
    let mut m = vec![
        ("version", "0".to_owned()),
        ("offerId", s(OFFER)),
        ("instanceId", s(INSTANCE)),
        ("epoch", s(EPOCH)),
        ("profileId", s("dev")),
        ("slotId", s(SLOT)),
        ("grantId", s(GRANT)),
        ("bindingId", s(BINDING)),
        ("audience", s("api.example.invalid")),
        ("baseUrl", s("https://api.example.invalid/v1")),
        ("dialect", s("openai")),
        ("apiVersion", "null".to_owned()),
        ("authScheme", s("bearer")),
        ("scope", "null".to_owned()),
        ("tlsBoundary", s("direct")),
    ];
    edit(&mut m);
    object(&m)
}

fn set(m: &mut [(&'static str, String)], key: &str, value: String) {
    m.iter_mut().find(|(k, _)| *k == key).unwrap().1 = value;
}

fn remove(m: &mut Vec<(&'static str, String)>, key: &str) {
    m.retain(|(k, _)| *k != key);
}

#[test]
fn offer_is_written_in_the_contract_shape_and_reloads() {
    let offer = pending();
    let bytes = offer.encode();
    let expected = format!(
        r#"{{"version":0,"offerId":"{OFFER}","instanceId":"{INSTANCE}","epoch":"{EPOCH}","clientCaDer":"MIIB","clientLeafSha256":"{LEAF}"}}"#
    );
    assert_eq!(bytes, expected.as_bytes());
    let decoded = decode_offer(&bytes).unwrap();
    assert_eq!(&decoded, offer.offer());
    assert_eq!(PendingOffer::restore(target(), &bytes).unwrap(), offer);
}

#[test]
fn largest_root_fits_the_material_limit() {
    let ca = vec![0xA5; MAX_CA_DER_BYTES];
    let offer = PendingOffer::new(
        target(),
        id(OFFER),
        CertificatePin::new(&ca, [7; 32]).unwrap(),
    );
    let bytes = offer.encode();
    assert!(bytes.len() <= MAX_MATERIAL_BYTES);
    assert_eq!(decode_offer(&bytes).unwrap().client.ca_der(), &ca[..]);
    for bad in [&[][..], &vec![0u8; MAX_CA_DER_BYTES + 1][..]] {
        assert_eq!(
            CertificatePin::new(bad, [7; 32]),
            Err(PairingError::BadRequest)
        );
    }
}

#[test]
fn an_offer_for_a_new_slot_gets_its_target_later() {
    let pin = CertificatePin::new(&[0x30, 0x82, 0x01], [0x07; 32]).unwrap();
    let open = NewSlotOffer::new(runtime(), id(OFFER), pin);
    // On the wire it is an offer like any other.
    assert_eq!(open.encode(), pending().encode());
    assert_eq!(open.offer(), pending().offer());
    let placed = open.at(target()).unwrap();
    assert_eq!(placed, pending());
    let (approval, binding) = (approval(|_| {}), binding(|_| {}));
    let grant = placed.import(&approval, Some(&binding)).unwrap();
    assert_eq!(grant.target.slot_id, id(SLOT));

    let mut elsewhere = target();
    elsewhere.runtime.epoch = id(OTHER_EPOCH);
    assert_eq!(open.at(elsewhere), Err(PairingError::Forbidden));
    // The approval still has to name the slot the user was told.
    let mut other = target();
    other.slot_id = id(GRANT);
    assert_eq!(
        open.at(other).unwrap().import(&approval, Some(&binding)),
        Err(PairingError::Forbidden)
    );
}

#[test]
fn offer_for_another_epoch_does_not_reload() {
    let mut other = target();
    other.runtime.epoch = id(OTHER_EPOCH);
    let bytes = pending().encode();
    assert_eq!(
        PendingOffer::restore(other, &bytes),
        Err(PairingError::Forbidden)
    );
}

#[test]
fn registry_is_checked_against_its_file_name() {
    let body = |label: &str| {
        format!(r#"{{"versions":[0],"instanceId":"{INSTANCE}","epoch":"{EPOCH}"{label}}}"#)
            .into_bytes()
    };
    let got = decode_registry(REGISTRY_NAME, &body("")).unwrap();
    assert_eq!((got.runtime, got.label), (runtime(), None));
    let got = decode_registry(REGISTRY_NAME, &body(r#","label":"""#)).unwrap();
    assert_eq!(got.label.map(|l| l.as_str().len()), Some(0));
    assert!(decode_registry(REGISTRY_NAME, &body(r#","label":"Host \u200d""#)).is_ok());
    for (name, label) in [
        ("01010101010101010101010101010101.JSON", ""),
        ("0101010101010101010101010101010A.json", ""),
        ("01010101010101010101010101010101", ""),
        ("x/01010101010101010101010101010101.json", ""),
        (REGISTRY_NAME, r#","label":"a\u202eb""#),
        (REGISTRY_NAME, r#","label":"a\nb""#),
        (REGISTRY_NAME, r#","label":null"#),
        (
            REGISTRY_NAME,
            r#","label":"界界界界界界界界界界界界界界界界界界界界界界""#,
        ),
        (REGISTRY_NAME, r#","extra":1"#),
    ] {
        assert_eq!(
            decode_registry(name, &body(label)),
            Err(PairingError::BadRequest),
            "{name} {label}"
        );
    }
    let mut big = body("");
    big.splice(1..1, vec![b' '; MAX_REGISTRY_BYTES + 1 - big.len()]);
    assert_eq!(
        decode_registry(REGISTRY_NAME, &big),
        Err(PairingError::LimitExceeded)
    );
}

#[test]
fn locator_has_exactly_three_members_and_version_zero() {
    let ok = format!(r#"{{"versions":[0],"instanceId":"{INSTANCE}","epoch":"{EPOCH}"}}"#);
    assert_eq!(decode_directed_target(ok.as_bytes()), Ok(runtime()));
    assert_eq!(target().check_locator(runtime()), Ok(()));
    let mut moved = runtime();
    moved.epoch = id(OTHER_EPOCH);
    assert_eq!(target().check_locator(moved), Err(PairingError::Forbidden));
    for versions in ["[]", "[0,0]", "[1]", "0", "[0.0]", "[-0]", "[\"0\"]"] {
        let body =
            format!(r#"{{"versions":{versions},"instanceId":"{INSTANCE}","epoch":"{EPOCH}"}}"#);
        assert_eq!(
            decode_directed_target(body.as_bytes()),
            Err(PairingError::BadRequest),
            "{versions}"
        );
    }
    for body in [
        format!(r#"{{"versions":[0],"instanceId":"{INSTANCE}"}}"#),
        format!(r#"{{"versions":[0],"instanceId":"{INSTANCE}","epoch":"{EPOCH}","label":"x"}}"#),
        format!(
            r#"{{"versions":[0],"instanceId":"{INSTANCE}","epoch":"{EPOCH}","epoch":"{EPOCH}"}}"#
        ),
        format!(r#"{{"versions":[0],"instanceId":"{INSTANCE}","epoch":"AgICAgICAgICAgICAgICAh"}}"#),
        format!("\u{feff}{{\"versions\":[0],\"instanceId\":\"{INSTANCE}\",\"epoch\":\"{EPOCH}\"}}"),
    ] {
        assert_eq!(
            decode_directed_target(body.as_bytes()),
            Err(PairingError::BadRequest)
        );
    }
}

#[test]
fn approval_values_follow_the_contract() {
    let ok = decode_approval(&approval(|_| {})).unwrap();
    assert_eq!(ok.grant_ttl_ms, 600_000);
    assert_eq!(
        ok.capabilities.iter().collect::<Vec<_>>(),
        [Capability::Inspect, Capability::Write, Capability::GetKey]
    );
    assert_eq!(ok.server.ca_der(), &[0x30, 0x82, 0x01][..]);
    for (key, value) in [
        ("capabilities", "[]"),
        ("capabilities", r#"["get_key"]"#),
        (
            "capabilities",
            r#"["preview_config","inspect","edit_own_settings"]"#,
        ),
        ("grantTtlMs", "1000"),
        ("grantTtlMs", "3600000"),
    ] {
        assert!(
            decode_approval(&approval(|m| set(m, key, value.to_owned()))).is_ok(),
            "{key} {value}"
        );
    }
    for (key, value) in [
        ("version", "1"),
        ("capabilities", r#"["write"]"#),
        ("capabilities", r#"["inspect","renew"]"#),
        ("capabilities", r#"["inspect","inspect"]"#),
        ("capabilities", r#"["inspect","admin"]"#),
        ("capabilities", r#"["Inspect"]"#),
        ("capabilities", r#""inspect""#),
        ("grantTtlMs", "999"),
        ("grantTtlMs", "3600001"),
        ("grantTtlMs", "6e5"),
        ("profileId", r#""dev env""#),
        ("profileId", r#""""#),
        ("serverCaDer", r#""""#),
        ("serverCaDer", r#""MIIB=""#),
        ("serverCaDer", r#""MIK""#),
        ("serverCaDer", r#""MI+B""#),
        (
            "serverLeafSha256",
            &format!("\"{}\"", LEAF.to_uppercase().replace('0', "A")),
        ),
        ("serverLeafSha256", &format!("\"{}\"", &LEAF[1..])),
    ] {
        assert_eq!(
            decode_approval(&approval(|m| set(m, key, value.to_owned()))),
            Err(PairingError::BadRequest),
            "{key} {value}"
        );
    }
    assert_eq!(
        decode_approval(&approval(|m| remove(m, "grantId"))),
        Err(PairingError::BadRequest)
    );
    let seven =
        r#"["inspect","write","renew","get_key","preview_config","edit_own_settings","inspect"]"#;
    assert_eq!(
        decode_approval(&approval(|m| set(m, "capabilities", seven.to_owned()))),
        Err(PairingError::BadRequest)
    );
}

#[test]
fn binding_values_follow_the_contract() {
    let ok = decode_binding(&binding(|_| {})).unwrap();
    assert_eq!(
        (
            ok.auth_scheme,
            ok.tls_boundary,
            ok.api_version,
            ok.scope,
            ok.setting_id
        ),
        (AuthScheme::Bearer, TlsBoundary::Direct, None, None, None)
    );
    for (key, value) in [
        ("baseUrl", r#""https://a""#),
        ("baseUrl", r#""https://h:8443/a/b;c""#),
        ("apiVersion", r#""2024-06-01+beta.1_x""#),
        ("scope", r#""tenant 7""#),
        ("authScheme", r#""x-goog-api-key""#),
        ("tlsBoundary", r#""approved-termination""#),
        ("audience", r#""界""#),
    ] {
        assert!(
            decode_binding(&binding(|m| set(m, key, value.to_owned()))).is_ok(),
            "{key} {value}"
        );
    }
    let long_url = format!("\"https://{}\"", "a".repeat(1_016));
    let too_long_url = format!("\"https://{}\"", "a".repeat(1_017));
    assert!(decode_binding(&binding(|m| set(m, "baseUrl", long_url))).is_ok());
    for (key, value) in [
        ("baseUrl", too_long_url.as_str()),
        ("baseUrl", r#""https://""#),
        ("baseUrl", r#""https:///x""#),
        ("baseUrl", r#""http://api.example.invalid""#),
        ("baseUrl", r#""https://api.example.invalid/?a=1""#),
        ("baseUrl", r##""https://api.example.invalid/#f""##),
        ("baseUrl", r#""https://user@api.example.invalid""#),
        ("baseUrl", r#""https://api.example.invalid\\x""#),
        ("baseUrl", r#""https://api example""#),
        ("apiVersion", r#""""#),
        ("apiVersion", r#""v 1""#),
        ("scope", r#""""#),
        ("scope", r#""a\u2066b""#),
        ("audience", r#""""#),
        ("audience", &format!("\"{}\"", "a".repeat(129))),
        ("dialect", r#""open/ai""#),
        ("authScheme", r#""Bearer""#),
        ("tlsBoundary", r#""proxy""#),
    ] {
        assert_eq!(
            decode_binding(&binding(|m| set(m, key, value.to_owned()))),
            Err(PairingError::BadRequest),
            "{key} {value}"
        );
    }
    for key in ["apiVersion", "scope", "bindingId"] {
        assert_eq!(
            decode_binding(&binding(|m| remove(m, key))),
            Err(PairingError::BadRequest),
            "{key}"
        );
    }
    let with_setting = binding(|m| m.push(("settingId", s(BINDING))));
    assert_eq!(
        decode_binding(&with_setting).unwrap().setting_id,
        Some(id(BINDING))
    );
    assert_eq!(
        decode_binding(&binding(|m| m.push(("settingId", "null".to_owned())))),
        Err(PairingError::BadRequest)
    );
}

#[test]
fn import_yields_the_session_target_and_the_server_pin() {
    let paired = pending()
        .import(&approval(|_| {}), Some(&binding(|_| {})))
        .unwrap();
    assert_eq!(paired.target.instance_id, id(INSTANCE));
    assert_eq!(paired.target.epoch, id(EPOCH));
    assert_eq!(paired.target.profile_id.as_str(), "dev");
    assert_eq!(paired.target.slot_id, id(SLOT));
    assert_eq!(paired.target.grant_id, id(GRANT));
    assert_eq!(paired.grant_ttl_ms, 600_000);
    assert_eq!(paired.server.leaf_sha256(), &[0x07; 32]);
    assert_eq!(paired.binding.unwrap().binding_id, id(BINDING));
}

#[test]
fn write_or_get_key_needs_a_binding_confirmation() {
    for caps in [r#"["inspect","write"]"#, r#"["get_key"]"#] {
        let a = approval(|m| set(m, "capabilities", caps.to_owned()));
        assert_eq!(
            pending().import(&a, None),
            Err(PairingError::Forbidden),
            "{caps}"
        );
        assert!(
            pending().import(&a, Some(&binding(|_| {}))).is_ok(),
            "{caps}"
        );
    }
    for caps in ["[]", r#"["inspect","preview_config"]"#] {
        let a = approval(|m| set(m, "capabilities", caps.to_owned()));
        assert!(
            pending().import(&a, None).unwrap().binding.is_none(),
            "{caps}"
        );
        // A disclosed confirmation is still checked and kept.
        assert!(
            pending()
                .import(&a, Some(&binding(|_| {})))
                .unwrap()
                .binding
                .is_some()
        );
    }
}

#[test]
fn approval_for_another_offer_or_target_is_forbidden() {
    for (key, value) in [
        ("offerId", s(GRANT)),
        ("instanceId", s(GRANT)),
        ("epoch", s(OTHER_EPOCH)),
        ("profileId", s("prod")),
        ("slotId", s(GRANT)),
    ] {
        let a = approval(|m| set(m, key, value.clone()));
        let b = binding(|m| set(m, key, value.clone()));
        assert_eq!(
            pending().import(&a, Some(&b)),
            Err(PairingError::Forbidden),
            "{key}"
        );
    }
}

#[test]
fn binding_for_another_approval_is_forbidden() {
    for (key, value) in [
        ("offerId", s(GRANT)),
        ("instanceId", s(GRANT)),
        ("epoch", s(OTHER_EPOCH)),
        ("profileId", s("prod")),
        ("slotId", s(GRANT)),
        ("grantId", s(SLOT)),
    ] {
        let b = binding(|m| set(m, key, value));
        assert_eq!(
            pending().import(&approval(|_| {}), Some(&b)),
            Err(PairingError::Forbidden),
            "{key}"
        );
    }
}

#[test]
fn a_broken_material_is_bad_request_before_any_association() {
    let foreign = approval(|m| set(m, "epoch", s(OTHER_EPOCH)));
    let broken = binding(|m| set(m, "authScheme", s("basic")));
    assert_eq!(
        pending().import(&foreign, Some(&broken)),
        Err(PairingError::BadRequest)
    );
    let mut big = approval(|_| {});
    big.splice(1..1, vec![b' '; MAX_MATERIAL_BYTES + 1 - big.len()]);
    assert_eq!(
        pending().import(&big, None),
        Err(PairingError::LimitExceeded)
    );
    let mut fits = approval(|_| {});
    fits.splice(1..1, vec![b' '; MAX_MATERIAL_BYTES - fits.len()]);
    assert!(pending().import(&fits, Some(&binding(|_| {}))).is_ok());
}

#[test]
fn debug_output_shows_no_certificate_bytes() {
    let pin = CertificatePin::new(&[0xDE, 0xAD, 0xBE, 0xEF], [0x07; 32]).unwrap();
    let text = format!("{pin:?}");
    assert_eq!(text, "CertificatePin(ca_der_len=4)");
}
