//! Exact frames written by hand from `Docs/Contracts/0/README.md` and `settings.md`.
//! All IDs and keys are synthetic.

use keyscout_core::{
    ApiKeyRef, FrameBuffer, MAX_BODY_BYTES, Request, SettingChange, encode_request,
};
use keyscout_types::{
    AcquireMode, CredentialRev, Id16, LeaseTtl, ModelOperation, ModelOperations, PageLimit,
    ProfileId, ProviderModelId, RequestId, Rev, Seq, SettingLabel, SettingRev, SettingsCursor,
    Target,
};

const TARGET_JSON: &str = concat!(
    r#""instanceId":"AQEBAQEBAQEBAQEBAQEBAQ","epoch":"AgICAgICAgICAgICAgICAg","#,
    r#""profileId":"default","slotId":"AwMDAwMDAwMDAwMDAwMDAw","grantId":"BAQEBAQEBAQEBAQEBAQEBA""#
);

fn target() -> Target {
    Target {
        instance_id: Id16::from_bytes([1; 16]),
        epoch: Id16::from_bytes([2; 16]),
        profile_id: ProfileId::new("default").unwrap(),
        slot_id: Id16::from_bytes([3; 16]),
        grant_id: Id16::from_bytes([4; 16]),
    }
}

fn encode(id: u64, request: &Request<'_>) -> String {
    let mut out = FrameBuffer::new();
    encode_request(RequestId::new(id).unwrap(), &target(), request, &mut out).unwrap();
    let frame = out.as_bytes();
    let declared = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
    assert_eq!(declared, frame.len() - 4, "length prefix");
    String::from_utf8(frame[4..].to_vec()).unwrap()
}

fn expect(id: u64, method: &str, params: &str) -> String {
    format!(r#"{{"id":"{id}","method":"{method}",{TARGET_JSON},"params":{{{params}}}}}"#)
}

#[test]
fn reads_and_bind_have_the_contract_shape() {
    assert_eq!(encode(1, &Request::BindTarget), expect(1, "BindTarget", ""));
    assert_eq!(
        encode(u64::MAX, &Request::GetSlot),
        expect(u64::MAX, "GetSlot", "")
    );
    assert_eq!(
        encode(
            7,
            &Request::GetKey {
                read_id: Id16::from_bytes([5; 16]),
                expected_credential_rev: CredentialRev::new(u64::MAX - 1).unwrap(),
            }
        ),
        expect(
            7,
            "GetKey",
            r#""readId":"BQUFBQUFBQUFBQUFBQUFBQ","expectedCredentialRev":"18446744073709551614""#
        )
    );
    assert_eq!(
        encode(
            8,
            &Request::GetOperation {
                seq: Seq::new(3).unwrap()
            }
        ),
        expect(8, "GetOperation", r#""seq":"3""#)
    );
}

#[test]
fn credential_writes_escape_the_key_and_use_bare_integers_for_ttl() {
    let key = br#"kf-scout-"quoted"\back"#;
    let api_key = ApiKeyRef::new(key).unwrap();
    assert_eq!(
        encode(
            2,
            &Request::Acquire {
                seq: Seq::new(1).unwrap(),
                if_rev: Rev(0),
                mode: AcquireMode::Replace,
                ttl: LeaseTtl::from_millis(60_000).unwrap(),
                api_key,
            }
        ),
        expect(
            2,
            "Acquire",
            r#""seq":"1","ifRev":"0","mode":"replace","ttlMs":60000,"apiKey":"kf-scout-\"quoted\"\\back""#
        )
    );
    let lease_id = Id16::from_bytes([6; 16]);
    assert_eq!(
        encode(
            3,
            &Request::Rotate {
                seq: Seq::new(u64::MAX).unwrap(),
                if_rev: Rev(u64::MAX),
                lease_id,
                api_key,
            }
        ),
        expect(
            3,
            "Rotate",
            concat!(
                r#""seq":"18446744073709551615","ifRev":"18446744073709551615","#,
                r#""leaseId":"BgYGBgYGBgYGBgYGBgYGBg","apiKey":"kf-scout-\"quoted\"\\back""#
            )
        )
    );
    assert_eq!(
        encode(
            4,
            &Request::Renew {
                seq: Seq::new(2).unwrap(),
                if_rev: Rev(9),
                lease_id,
                ttl: LeaseTtl::from_millis(1_000).unwrap(),
            }
        ),
        expect(
            4,
            "Renew",
            r#""seq":"2","ifRev":"9","leaseId":"BgYGBgYGBgYGBgYGBgYGBg","ttlMs":1000"#
        )
    );
    assert_eq!(
        encode(
            5,
            &Request::Release {
                seq: Seq::new(3).unwrap(),
                if_rev: Rev(10),
                lease_id,
            }
        ),
        expect(
            5,
            "Release",
            r#""seq":"3","ifRev":"10","leaseId":"BgYGBgYGBgYGBgYGBgYGBg""#
        )
    );
}

#[test]
fn settings_reads_write_null_or_cursor_and_a_bare_limit() {
    let limit = PageLimit::new(16).unwrap();
    assert_eq!(
        encode(
            1,
            &Request::ListSettings {
                cursor: None,
                limit
            }
        ),
        expect(1, "ListSettings", r#""cursor":null,"limit":16"#)
    );
    let cursor = SettingsCursor::new(r#"c"\~"#).unwrap();
    let setting_id = Id16::from_bytes([7; 16]);
    assert_eq!(
        encode(
            2,
            &Request::ListSettingModels {
                setting_id,
                cursor: Some(&cursor),
                limit: PageLimit::new(1).unwrap(),
            }
        ),
        expect(
            2,
            "ListSettingModels",
            r#""settingId":"BwcHBwcHBwcHBwcHBwcHBw","cursor":"c\"\\~","limit":1"#
        )
    );
    assert_eq!(
        encode(3, &Request::PreviewConfig { setting_id }),
        expect(
            3,
            "PreviewConfig",
            r#""settingId":"BwcHBwcHBwcHBwcHBwcHBw""#
        )
    );
}

#[test]
fn settings_writes_keep_utf8_and_list_operations_in_tag_order() {
    let label = SettingLabel::new("工作 \u{200D}\u{2028} \"A\"").unwrap();
    let setting_id = Id16::from_bytes([7; 16]);
    let head = r#""seq":"4","ifRev":"2","settingId":"BwcHBwcHBwcHBwcHBwcHBw","ifSettingRev":"0""#;
    let common = |change| Request::UpdateOwnSetting {
        seq: Seq::new(4).unwrap(),
        if_rev: Rev(2),
        setting_id,
        if_setting_rev: SettingRev::new(0).unwrap(),
        change,
    };
    assert_eq!(
        encode(
            1,
            &Request::CreateSetting {
                seq: Seq::new(1).unwrap(),
                if_rev: Rev(0),
                label: &label
            }
        ),
        expect(
            1,
            "CreateSetting",
            "\"seq\":\"1\",\"ifRev\":\"0\",\"label\":\"工作 \u{200D}\u{2028} \\\"A\\\"\""
        )
    );
    assert_eq!(
        encode(
            2,
            &Request::CopySetting {
                seq: Seq::new(4).unwrap(),
                if_rev: Rev(2),
                setting_id,
                if_setting_rev: SettingRev::new(0).unwrap(),
                label: &label,
            }
        ),
        expect(
            2,
            "CopySetting",
            &format!("{head},\"label\":\"工作 \u{200D}\u{2028} \\\"A\\\"\"")
        )
    );
    let model = ProviderModelId::new("gpt-x/2026").unwrap();
    let plain = SettingLabel::new("Fast").unwrap();
    let ops = ModelOperations::new(&[
        ModelOperation::GeminiEmbedContent,
        ModelOperation::OpenAiChatCompletions,
    ])
    .unwrap();
    let entry = Id16::from_bytes([8; 16]);
    let cases = [
        (
            SettingChange::Rename { label: &plain },
            r#"{"kind":"rename","label":"Fast"}"#,
        ),
        (
            SettingChange::AddModel {
                provider_model_id: &model,
                label: &plain,
                operations: ops,
            },
            r#"{"kind":"addModel","providerModelId":"gpt-x/2026","label":"Fast","operations":["openai.chat_completions","gemini.embed_content"]}"#,
        ),
        (
            SettingChange::RenameModel {
                model_entry_id: entry,
                label: &plain,
            },
            r#"{"kind":"renameModel","modelEntryId":"CAgICAgICAgICAgICAgICA","label":"Fast"}"#,
        ),
        (
            SettingChange::SetModelEnabled {
                model_entry_id: entry,
                enabled: false,
            },
            r#"{"kind":"setModelEnabled","modelEntryId":"CAgICAgICAgICAgICAgICA","enabled":false}"#,
        ),
        (
            SettingChange::RemoveModel {
                model_entry_id: entry,
            },
            r#"{"kind":"removeModel","modelEntryId":"CAgICAgICAgICAgICAgICA"}"#,
        ),
    ];
    for (change, json) in cases {
        assert_eq!(
            encode(9, &common(change)),
            expect(9, "UpdateOwnSetting", &format!("{head},\"change\":{json}"))
        );
    }
}

#[test]
fn the_largest_write_fits_and_reencoding_wipes_the_old_frame() {
    // Worst case: a 4 096-byte key made only of quotes doubles when escaped.
    let key = vec![b'"'; ApiKeyRef::MAX_BYTES];
    let request = Request::Acquire {
        seq: Seq::new(u64::MAX).unwrap(),
        if_rev: Rev(u64::MAX),
        mode: AcquireMode::Unleased,
        ttl: LeaseTtl::from_millis(900_000).unwrap(),
        api_key: ApiKeyRef::new(&key).unwrap(),
    };
    let mut out = FrameBuffer::new();
    encode_request(
        RequestId::new(u64::MAX).unwrap(),
        &target(),
        &request,
        &mut out,
    )
    .unwrap();
    let long = out.as_bytes().len();
    assert!(long - 4 > 2 * ApiKeyRef::MAX_BYTES && long - 4 <= MAX_BODY_BYTES);

    encode_request(
        RequestId::new(1).unwrap(),
        &target(),
        &Request::GetSlot,
        &mut out,
    )
    .unwrap();
    assert!(out.as_bytes().len() < long);
    assert!(!out.as_bytes().contains(&b'\\'));
    out.clear();
    assert!(out.is_empty());
    assert_eq!(format!("{out:?}"), "FrameBuffer(..)");
}

#[test]
fn api_keys_are_visible_ascii_and_hidden_from_debug() {
    assert!(ApiKeyRef::new(b"").is_err());
    assert!(ApiKeyRef::new(b"a b").is_err());
    assert!(ApiKeyRef::new("é".as_bytes()).is_err());
    assert!(ApiKeyRef::new(&vec![b'k'; ApiKeyRef::MAX_BYTES + 1]).is_err());
    let key = ApiKeyRef::new(b"kf-scout-synthetic").unwrap();
    assert_eq!(format!("{key:?}"), "ApiKeyRef(..)");
    let request = Request::Acquire {
        seq: Seq::new(1).unwrap(),
        if_rev: Rev(0),
        mode: AcquireMode::Unleased,
        ttl: LeaseTtl::from_millis(1_000).unwrap(),
        api_key: key,
    };
    assert!(!format!("{request:?}").contains("synthetic"));
}
