//! Replies written by hand from `Docs/Contracts/0/credential-responses.md`,
//! `slot-snapshot.md`, `settings.md` and `get-key.md`. All IDs and keys are synthetic.

use keyscout_core::{
    ApiKeyRef, DecodeError, LeaseView, Outcome, Pending, PendingError, Request, Response,
    ResponseDecoder, RevealBuffer, SettingChange, WriteStatus,
};
use keyscout_types::{
    AcquireMode, Capability, CredentialRelation, CredentialRev, ErrorCode, Id16, LeaseTtl,
    ModelOperation, ModelOperations, OwnerRelation, PageLimit, ProfileId, ProviderModelId,
    RequestId, Rev, Seq, SettingLabel, SettingRev, SettingsCursor, SlotState, Target,
};

const A: &str = "AQEBAQEBAQEBAQEBAQEBAQ"; // [1; 16]
const B: &str = "AgICAgICAgICAgICAgICAg"; // [2; 16]
const C: &str = "AwMDAwMDAwMDAwMDAwMDAw"; // [3; 16]

fn target() -> Target {
    Target {
        instance_id: Id16::from_bytes([1; 16]),
        epoch: Id16::from_bytes([2; 16]),
        profile_id: ProfileId::new("prod.main").unwrap(),
        slot_id: Id16::from_bytes([3; 16]),
        grant_id: Id16::from_bytes([4; 16]),
    }
}

fn frame(body: &str) -> Vec<u8> {
    let mut f = (body.len() as u32).to_be_bytes().to_vec();
    f.extend_from_slice(body.as_bytes());
    f
}

fn id(n: u64) -> RequestId {
    RequestId::new(n).unwrap()
}

fn seq(n: u64) -> Seq {
    Seq::new(n).unwrap()
}

fn decode(body: &str, pending: &Pending) -> Result<Response, DecodeError> {
    ResponseDecoder::new().decode(&frame(body), pending, &mut RevealBuffer::new())
}

fn pending(n: u64, request: &Request<'_>) -> Pending {
    Pending::new(id(n), &target(), request).unwrap()
}

fn release(s: u64) -> Request<'static> {
    Request::Release {
        seq: seq(s),
        if_rev: Rev(1),
        lease_id: Id16::from_bytes([9; 16]),
    }
}

fn slot_body(overrides: &[(&str, &str)]) -> String {
    let mut fields = vec![
        ("instanceId", format!("\"{A}\"")),
        ("epoch", format!("\"{B}\"")),
        ("profileId", "\"prod.main\"".into()),
        ("slotId", format!("\"{C}\"")),
        ("applicationId", "\"app\"".into()),
        ("displayName", "\"\"".into()),
        ("applicationVersion", "\"1.0+b\"".into()),
        ("keynexusSdkVersion", "null".into()),
        ("slotLabel", "null".into()),
        ("providerId", "\"openai\"".into()),
        ("endpointId", "\"primary\"".into()),
        ("authMode", "\"api-key\"".into()),
        ("state", "\"leased\"".into()),
        ("rev", "\"7\"".into()),
        ("policyRev", "\"7\"".into()),
        ("credentialRev", "\"6\"".into()),
        ("lastAdmittedCredentialRev", "\"5\"".into()),
        ("capabilities", "[\"write\",\"inspect\",\"renew\"]".into()),
        ("externalWritesAllowed", "true".into()),
        (
            "lease",
            format!("{{\"relation\":\"self\",\"leaseId\":\"{A}\",\"remainingMs\":900000}}"),
        ),
    ];
    for (k, v) in overrides {
        let slot = fields.iter_mut().find(|(n, _)| n == k).unwrap();
        slot.1 = (*v).to_owned();
    }
    let members: Vec<_> = fields.iter().map(|(k, v)| format!("\"{k}\":{v}")).collect();
    format!("{{\"id\":\"2\",\"result\":{{{}}}}}", members.join(","))
}

#[test]
fn bind_and_envelope_rules() {
    let p = pending(1, &Request::BindTarget);
    assert_eq!(decode(r#"{"id":"1","result":{}}"#, &p), Ok(Response::Bound));
    assert_eq!(
        decode("{ \"result\" : {} , \"\\u0069d\" : \"1\" }", &p),
        Ok(Response::Bound)
    );
    for bad in [
        r#"{"id":"2","result":{}}"#,
        r#"{"id":"01","result":{}}"#,
        r#"{"id":1,"result":{}}"#,
        r#"{"id":"1"}"#,
        r#"{"id":"1","result":{},"error":{"code":"BUSY"}}"#,
        r#"{"id":"1","result":null}"#,
        r#"{"id":"1","result":[]}"#,
        r#"{"id":"1","result":{"x":1}}"#,
        r#"{"id":"1","id":"1","result":{}}"#,
        r#"{"id":"1","result":{},"extra":0}"#,
        r#"{"id":"1","error":{"code":"CONFLICT"}}"#,
        r#"{"id":"1","error":{"code":"SEQ_GAP"}}"#,
        r#"{"id":"1","error":{"code":"busy"}}"#,
        r#"{"id":"1","error":{"code":"BUSY","detail":"x"}}"#,
    ] {
        assert_eq!(decode(bad, &p), Err(DecodeError::Invalid), "{bad}");
    }
    for code in [
        ErrorCode::BadRequest,
        ErrorCode::Forbidden,
        ErrorCode::Busy,
        ErrorCode::LimitExceeded,
        ErrorCode::Unavailable,
    ] {
        let body = format!(r#"{{"id":"1","error":{{"code":"{}"}}}}"#, code.wire_name());
        assert_eq!(decode(&body, &p), Ok(Response::Error(code)));
    }
}

#[test]
fn frame_length_prefix() {
    let p = pending(1, &Request::BindTarget);
    let mut decoder = ResponseDecoder::new();
    let mut reveal = RevealBuffer::new();
    let mut f = frame(r#"{"id":"1","result":{}}"#);
    f[3] += 1;
    assert_eq!(
        decoder.decode(&f, &p, &mut reveal),
        Err(DecodeError::Invalid)
    );
    let too_large = [0, 0, 0x40, 0x01];
    assert_eq!(
        decoder.decode(&too_large, &p, &mut reveal),
        Err(DecodeError::TooLarge)
    );
    assert_eq!(
        decoder.decode(&[0, 0], &p, &mut reveal),
        Err(DecodeError::Invalid)
    );
    // Nesting depth is checked by the parser itself (json.rs unit tests); no valid reply
    // shape goes deeper than five levels.
}

#[test]
fn slot_snapshot_matches_the_target_and_keeps_revision_order() {
    let p = pending(2, &Request::GetSlot);
    let Ok(Response::Slot(s)) = decode(&slot_body(&[]), &p) else {
        panic!("valid snapshot refused");
    };
    assert_eq!(s.state, SlotState::Leased);
    assert_eq!(s.rev, 7);
    assert_eq!(s.display_name.map(|d| d.as_str().len()), Some(0));
    assert!(s.capabilities.contains(Capability::Renew));
    assert!(!s.capabilities.contains(Capability::GetKey));
    assert_eq!(
        s.lease,
        Some(LeaseView::Own {
            lease_id: Id16::from_bytes([1; 16]),
            remaining_ms: 900_000
        })
    );
    let other = r#"{"relation":"other","remainingMs":0}"#;
    assert!(matches!(
        decode(&slot_body(&[("lease", other)]), &p),
        Ok(Response::Slot(s)) if s.lease == Some(LeaseView::Other { remaining_ms: 0 })
    ));
    let blocked = [
        ("state", "\"blocked\""),
        ("credentialRev", "null"),
        ("lease", "null"),
    ];
    assert!(matches!(
        decode(&slot_body(&blocked), &p),
        Ok(Response::Slot(_))
    ));

    let bad: &[&[(&str, &str)]] = &[
        &[("slotId", &format!("\"{A}\""))],
        &[("profileId", "\"prod.other\"")],
        &[("authMode", "\"oauth\"")],
        &[("policyRev", "\"8\"")],
        &[("credentialRev", "\"8\"")],
        &[("lastAdmittedCredentialRev", "\"7\"")],
        &[("rev", "\"18446744073709551615\"")],
        &[("credentialRev", "\"0\"")],
        &[("state", "\"blocked\"")],
        &[("lease", "null")],
        &[("state", "\"baseline\"")],
        &[("capabilities", "[\"write\"]")],
        &[("capabilities", "[\"inspect\",\"renew\"]")],
        &[("capabilities", "[\"inspect\",\"inspect\"]")],
        &[("capabilities", "[\"inspect\",\"edit_own_settings\"]")],
        &[("capabilities", "[\"inspect\",\"admin\"]")],
        &[("externalWritesAllowed", "\"true\"")],
        &[("displayName", "\"a\\u202eb\"")],
        &[("applicationVersion", "\"\"")],
        &[(
            "lease",
            r#"{"relation":"other","leaseId":"AQEBAQEBAQEBAQEBAQEBAQ","remainingMs":1}"#,
        )],
        &[(
            "lease",
            r#"{"relation":"other","leaseId":null,"remainingMs":1}"#,
        )],
        &[("lease", r#"{"relation":"self","remainingMs":1}"#)],
        &[("lease", r#"{"relation":"other","remainingMs":900001}"#)],
        &[("lease", r#"{"relation":"other","remainingMs":1.0}"#)],
    ];
    for overrides in bad {
        assert_eq!(
            decode(&slot_body(overrides), &p),
            Err(DecodeError::Invalid),
            "{overrides:?}"
        );
    }
}

#[test]
fn key_read_fills_the_reveal_buffer_only_when_valid() {
    let rev = CredentialRev::new(7).unwrap();
    let p = pending(
        2,
        &Request::GetKey {
            read_id: Id16::from_bytes([8; 16]),
            expected_credential_rev: rev,
        },
    );
    let mut decoder = ResponseDecoder::new();
    let mut reveal = RevealBuffer::new();
    let ok = frame(r#"{"id":"2","result":{"credentialRev":"7","apiKey":"kf-\u0021\"x"}}"#);
    assert_eq!(
        decoder.decode(&ok, &p, &mut reveal),
        Ok(Response::KeyRead {
            credential_rev: rev
        })
    );
    assert_eq!(reveal.as_bytes(), b"kf-!\"x");
    assert_eq!(format!("{reveal:?}"), "RevealBuffer(..)");

    for bad in [
        r#"{"id":"2","result":{"credentialRev":"8","apiKey":"kf-x"}}"#,
        r#"{"id":"2","result":{"credentialRev":"7","apiKey":""}}"#,
        r#"{"id":"2","result":{"credentialRev":"7","apiKey":"kf x"}}"#,
        r#"{"id":"2","result":{"credentialRev":"7","apiKey":"kf-\u00e9"}}"#,
        r#"{"id":"2","result":{"credentialRev":"7","apiKey":"kf-x","extra":1}}"#,
        r#"{"id":"3","result":{"credentialRev":"7","apiKey":"kf-x"}}"#,
    ] {
        decoder.decode(&ok, &p, &mut reveal).unwrap();
        assert_eq!(
            decoder.decode(&frame(bad), &p, &mut reveal),
            Err(DecodeError::Invalid),
            "{bad}"
        );
        assert!(reveal.is_empty(), "{bad}");
    }
    let long = format!(
        r#"{{"id":"2","result":{{"credentialRev":"7","apiKey":"{}"}}}}"#,
        "k".repeat(4097)
    );
    assert_eq!(
        decoder.decode(&frame(&long), &p, &mut reveal),
        Err(DecodeError::Invalid)
    );
    decoder.decode(&ok, &p, &mut reveal).unwrap();
    assert_eq!(
        decoder.decode(
            &frame(r#"{"id":"2","error":{"code":"BUSY"}}"#),
            &p,
            &mut reveal
        ),
        Ok(Response::Error(ErrorCode::Busy))
    );
    assert!(reveal.is_empty());
}

#[test]
fn credential_writes_correlate_seq_and_read_the_original_method() {
    let key = ApiKeyRef::new(b"kf-x").unwrap();
    let acquire = Request::Acquire {
        seq: seq(1),
        if_rev: Rev(0),
        mode: AcquireMode::Unleased,
        ttl: LeaseTtl::from_millis(60_000).unwrap(),
        api_key: key,
    };
    let p = pending(2, &acquire);
    let body = format!(
        r#"{{"id":"2","result":{{"status":"complete","seq":"1","outcome":{{"result":{{"rev":"1","leaseId":"{A}"}}}}}}}}"#
    );
    assert_eq!(
        decode(&body, &p),
        Ok(Response::Write(WriteStatus::Complete(Outcome::Acquired {
            rev: 1,
            lease_id: Id16::from_bytes([1; 16])
        })))
    );
    let conflict = r#"{"id":"2","result":{"status":"complete","seq":"1","outcome":{"error":{"code":"CONFLICT"}}}}"#;
    assert_eq!(
        decode(conflict, &p),
        Ok(Response::Write(WriteStatus::Complete(Outcome::Conflict)))
    );
    for code in [
        ErrorCode::SeqGap,
        ErrorCode::SeqReuse,
        ErrorCode::OutcomeExpired,
    ] {
        let body = format!(r#"{{"id":"2","error":{{"code":"{}"}}}}"#, code.wire_name());
        assert_eq!(decode(&body, &p), Ok(Response::Error(code)));
    }
    for bad in [
        // seq of another write
        r#"{"id":"2","result":{"status":"complete","seq":"2","outcome":{"error":{"code":"CONFLICT"}}}}"#,
        // Rotate-shaped receipt for Acquire
        r#"{"id":"2","result":{"status":"complete","seq":"1","outcome":{"result":{"rev":"1"}}}}"#,
        r#"{"id":"2","result":{"status":"notSeen","seq":"1"}}"#,
        r#"{"id":"2","result":{"status":"complete","seq":"1"}}"#,
        r#"{"id":"2","result":{"status":"complete","seq":"1","outcome":{"error":{"code":"BUSY"}}}}"#,
        r#"{"id":"2","result":{"status":"complete","seq":"1","outcome":{}}}"#,
        r#"{"id":"2","error":{"code":"CURSOR_STALE"}}"#,
    ] {
        assert_eq!(decode(bad, &p), Err(DecodeError::Invalid), "{bad}");
    }

    let p = pending(5, &release(4));
    let at = |rev: &str| {
        format!(
            r#"{{"id":"5","result":{{"status":"complete","seq":"4","outcome":{{"result":{{"rev":"{rev}"}}}}}}}}"#
        )
    };
    assert_eq!(
        decode(&at("18446744073709551614"), &p),
        Ok(Response::Write(WriteStatus::Complete(Outcome::Revised {
            rev: u64::MAX - 1
        })))
    );
    for rev in ["0", "18446744073709551615", "007"] {
        assert_eq!(decode(&at(rev), &p), Err(DecodeError::Invalid), "{rev}");
    }
}

#[test]
fn get_operation_reads_status_through_the_original_write() {
    assert_eq!(
        Pending::new(id(3), &target(), &Request::GetOperation { seq: seq(4) }).unwrap_err(),
        PendingError::NeedsOriginalWrite
    );
    assert_eq!(
        Pending::for_query(id(3), &Request::GetSlot).unwrap_err(),
        PendingError::NotAWrite
    );
    let p = Pending::for_query(id(3), &release(4)).unwrap();
    assert_eq!(
        decode(r#"{"id":"3","result":{"status":"notSeen","seq":"4"}}"#, &p),
        Ok(Response::Write(WriteStatus::NotSeen))
    );
    assert_eq!(
        decode(
            r#"{"id":"3","result":{"status":"outcomeExpired","seq":"4"}}"#,
            &p
        ),
        Ok(Response::Write(WriteStatus::OutcomeExpired))
    );
    assert_eq!(
        decode(r#"{"id":"3","error":{"code":"SEQ_GAP"}}"#, &p),
        Ok(Response::Error(ErrorCode::SeqGap))
    );
    for bad in [
        r#"{"id":"3","error":{"code":"SEQ_REUSE"}}"#,
        r#"{"id":"3","error":{"code":"OUTCOME_EXPIRED"}}"#,
        r#"{"id":"3","result":{"status":"notSeen","seq":"5"}}"#,
        r#"{"id":"3","result":{"status":"notSeen","seq":"4","outcome":{"result":{"rev":"1"}}}}"#,
        r#"{"id":"3","result":{"status":"pending","seq":"4"}}"#,
    ] {
        assert_eq!(decode(bad, &p), Err(DecodeError::Invalid), "{bad}");
    }
}

#[test]
fn settings_receipts_follow_the_original_change() {
    let label = SettingLabel::new("Mine").unwrap();
    let source = Id16::from_bytes([1; 16]);
    let copy = Request::CopySetting {
        seq: seq(2),
        if_rev: Rev(0),
        setting_id: source,
        if_setting_rev: SettingRev::new(0).unwrap(),
        label: &label,
    };
    let p = pending(4, &copy);
    let receipt = |id: &str, rev: &str| {
        format!(
            r#"{{"id":"4","result":{{"status":"complete","seq":"2","outcome":{{"result":{{"settingId":"{id}","settingRev":"{rev}"}}}}}}}}"#
        )
    };
    assert_eq!(
        decode(&receipt(B, "0"), &p),
        Ok(Response::Write(WriteStatus::Complete(
            Outcome::SettingCreated {
                setting_id: Id16::from_bytes([2; 16])
            }
        )))
    );
    assert_eq!(decode(&receipt(A, "0"), &p), Err(DecodeError::Invalid));
    assert_eq!(decode(&receipt(B, "1"), &p), Err(DecodeError::Invalid));

    let model = ProviderModelId::new("m").unwrap();
    let ops = ModelOperations::new(&[ModelOperation::AnthropicMessages]).unwrap();
    let update = |change| Request::UpdateOwnSetting {
        seq: seq(3),
        if_rev: Rev(0),
        setting_id: source,
        if_setting_rev: SettingRev::new(0).unwrap(),
        change,
    };
    let add = Pending::for_query(
        id(5),
        &update(SettingChange::AddModel {
            provider_model_id: &model,
            label: &label,
            operations: ops,
        }),
    )
    .unwrap();
    let rename =
        Pending::for_query(id(5), &update(SettingChange::Rename { label: &label })).unwrap();
    let with_entry = format!(
        r#"{{"id":"5","result":{{"status":"complete","seq":"3","outcome":{{"result":{{"settingId":"{A}","settingRev":"2","modelEntryId":"{C}"}}}}}}}}"#
    );
    let without = format!(
        r#"{{"id":"5","result":{{"status":"complete","seq":"3","outcome":{{"result":{{"settingId":"{A}","settingRev":"2"}}}}}}}}"#
    );
    assert_eq!(
        decode(&with_entry, &add),
        Ok(Response::Write(WriteStatus::Complete(
            Outcome::UpdatedSetting {
                setting_id: source,
                setting_rev: 2,
                model_entry_id: Some(Id16::from_bytes([3; 16]))
            }
        )))
    );
    assert!(matches!(
        decode(&without, &rename),
        Ok(Response::Write(WriteStatus::Complete(
            Outcome::UpdatedSetting {
                model_entry_id: None,
                ..
            }
        )))
    ));
    assert_eq!(decode(&without, &add), Err(DecodeError::Invalid));
    assert_eq!(decode(&with_entry, &rename), Err(DecodeError::Invalid));
    assert_eq!(
        decode(&without.replace("\"2\"", "\"0\""), &rename),
        Err(DecodeError::Invalid)
    );
}

fn setting(id: &str, extra: &str) -> String {
    let base = format!(
        r#""settingId":"{id}","settingRev":"0","ownerRelation":"self","bindingId":"{C}","credentialRelation":"target","label":"L","providerId":"openai","endpointId":"primary""#
    );
    let mut fields: Vec<String> = base.split(',').map(str::to_owned).collect();
    for (k, v) in extra
        .split(';')
        .filter(|e| !e.is_empty())
        .map(|e| e.split_once('=').unwrap())
    {
        let f = fields
            .iter_mut()
            .find(|f| f.starts_with(&format!("\"{k}\"")))
            .unwrap();
        *f = format!("\"{k}\":{v}");
    }
    format!("{{{}}}", fields.join(","))
}

#[test]
fn settings_pages_are_bounded_sorted_and_return_new_cursors() {
    let limit = PageLimit::new(2).unwrap();
    let first = pending(
        6,
        &Request::ListSettings {
            cursor: None,
            limit,
        },
    );
    let page = |items: &[String], next: &str| {
        format!(
            r#"{{"id":"6","result":{{"items":[{}],"nextCursor":{next}}}}}"#,
            items.join(",")
        )
    };
    let Ok(Response::SettingsPage(p)) =
        decode(&page(&[setting(A, ""), setting(B, "")], "\"c1\""), &first)
    else {
        panic!("valid page refused");
    };
    assert_eq!(p.items.len(), 2);
    assert_eq!(p.items[0].owner, OwnerRelation::Own);
    assert_eq!(p.items[0].credential_relation, CredentialRelation::Target);
    assert_eq!(p.next_cursor, Some(SettingsCursor::new("c1").unwrap()));
    assert!(matches!(
        decode(&page(&[], "null"), &first),
        Ok(Response::SettingsPage(_))
    ));
    let draft = setting(
        A,
        "bindingId=null;providerId=null;endpointId=null;credentialRelation=\"none\";ownerRelation=\"shared\"",
    );
    assert!(matches!(
        decode(&page(&[draft], "null"), &first),
        Ok(Response::SettingsPage(_))
    ));

    for (items, next) in [
        (vec![setting(B, ""), setting(A, "")], "null"),
        (vec![setting(A, ""), setting(A, "")], "null"),
        (vec![setting(A, ""), setting(B, ""), setting(C, "")], "null"),
        (vec![], "\"c1\""),
        (vec![setting(A, "bindingId=null")], "null"),
        (vec![setting(A, "providerId=null")], "null"),
        (
            vec![setting(A, "bindingId=null;providerId=null;endpointId=null")],
            "null",
        ),
        (vec![setting(A, "ownerRelation=\"other\"")], "null"),
        (
            vec![setting(A, "settingRev=\"18446744073709551615\"")],
            "null",
        ),
        (vec![setting(A, "label=\"\"")], "null"),
        (vec![setting(A, "")], "\"c 1\""),
    ] {
        assert_eq!(
            decode(&page(&items, next), &first),
            Err(DecodeError::Invalid),
            "{items:?} {next}"
        );
    }
    assert_eq!(
        decode(r#"{"id":"6","error":{"code":"CURSOR_STALE"}}"#, &first),
        Err(DecodeError::Invalid)
    );

    let cursor = SettingsCursor::new("c1").unwrap();
    let next = pending(
        6,
        &Request::ListSettings {
            cursor: Some(&cursor),
            limit,
        },
    );
    assert_eq!(
        decode(&page(&[setting(A, "")], "\"c1\""), &next),
        Err(DecodeError::Invalid)
    );
    assert_eq!(
        decode(r#"{"id":"6","error":{"code":"CURSOR_STALE"}}"#, &next),
        Ok(Response::Error(ErrorCode::CursorStale))
    );

    // The result object's JSON text is limited to 12 288 bytes, whitespace included.
    let padded = format!(
        r#"{{"id":"6","result":{{"items":[],"nextCursor":null{}}}}}"#,
        " ".repeat(12_288 - r#"{"items":[],"nextCursor":null}"#.len() + 1)
    );
    assert_eq!(decode(&padded, &first), Err(DecodeError::Invalid));
    let fits = padded.replacen(' ', "", 1);
    assert!(matches!(
        decode(&fits, &first),
        Ok(Response::SettingsPage(_))
    ));
}

#[test]
fn preview_and_model_pages_match_the_requested_setting() {
    let wanted = Id16::from_bytes([1; 16]);
    let preview = pending(7, &Request::PreviewConfig { setting_id: wanted });
    assert!(matches!(
        decode(&format!(r#"{{"id":"7","result":{}}}"#, setting(A, "")), &preview),
        Ok(Response::Setting(s)) if s.setting_id == wanted
    ));
    assert_eq!(
        decode(
            &format!(r#"{{"id":"7","result":{}}}"#, setting(B, "")),
            &preview
        ),
        Err(DecodeError::Invalid)
    );

    let models = pending(
        8,
        &Request::ListSettingModels {
            setting_id: wanted,
            cursor: None,
            limit: PageLimit::new(16).unwrap(),
        },
    );
    let model = |ops: &str, evidence: &str| {
        format!(
            r#"{{"modelEntryId":"{B}","providerModelId":"gpt-x","label":"Fast","operations":{ops},"enabled":false,"catalogEvidence":"{evidence}"}}"#
        )
    };
    let body = |setting: &str, item: String| {
        format!(
            r#"{{"id":"8","result":{{"settingId":"{setting}","items":[{item}],"nextCursor":null}}}}"#
        )
    };
    let ok = body(
        A,
        model(
            r#"["gemini.embed_content","openai.responses"]"#,
            "publicCatalog",
        ),
    );
    assert!(
        matches!(decode(&ok, &models), Ok(Response::ModelsPage(p)) if p.items.len() == 1 && !p.items[0].enabled)
    );
    for bad in [
        body(B, model(r#"["openai.responses"]"#, "unverified")),
        body(A, model("[]", "unverified")),
        body(
            A,
            model(r#"["openai.responses","openai.responses"]"#, "unverified"),
        ),
        body(A, model(r#"["openai.embeddings"]"#, "unverified")),
        body(A, model(r#"["openai.responses"]"#, "verified")),
    ] {
        assert_eq!(decode(&bad, &models), Err(DecodeError::Invalid), "{bad}");
    }
}
