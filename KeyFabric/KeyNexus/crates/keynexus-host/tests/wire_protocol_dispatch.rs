//! End-to-end verification of `keynexus-host::wire` (`04-protocol.md`, `Contracts/0/*`):
//! - Incremental `FrameReadAccumulator` split/coalesced reads & pre-body `LimitExceeded` rejection.
//! - All 14 `keyfabric/0` wire methods dispatched through `ControlRuntime::dispatch_wire_frame`.
//! - Dedicated zeroizable `SecretWireFrameBuffer` for `GetKey` double-fence (with `"` and `\`
//!   escaping and failure buffer zeroization + connection close).
//! - All 5 pairing material JSON codecs (`Registry`, `DirectedTarget`, `PairingOffer`,
//!   `PairingApproval`, `BindingConfirmation`) + `DirectedTarget` availability on private slots.
//! - Connection timeouts (2 s prebind, 30 s idle, 60 s bound max) + `reap_expired_connections`
//!   without revoking grants/leases, plus monotonic per-connection request `id` & `u64::MAX` close.
//! - `ControlFairScheduler` + `dispatch_wire_request_with_guard` integration.
//! - `HostResourceWatermarks` & `ControlResourceWatermarks` peak/rejection tracking and zero
//!   secret sentinel leakage.

use std::sync::Arc;

#[path = "wire_protocol_dispatch/connection.rs"]
mod connection;

use keynexus_core::{ManualClock, RevealBuffer, SecretInput};
use keynexus_host::{
    BindingDisclosureSpec, ControlFairScheduler, ControlRuntime, ControlStartConfig,
    FrameReadAccumulator, LocalNexusRuntime, LocalSettingSpec, ModelSpec, NexusBuilder,
    SecretWireFrameBuffer, WireDispatchAction, WireErrorCode, decode_binding_confirmation_json,
    decode_directed_target_json, decode_frame_length, decode_pairing_approval_json,
    decode_pairing_offer_json, decode_registry_candidate_json, decode_wire_request_frame,
    encode_binding_confirmation_json, encode_directed_target_json, encode_frame_bytes,
    encode_pairing_approval_json, encode_pairing_offer_json, encode_registry_candidate_json,
};
use keynexus_types::limits::{
    CONTROL_BOUND_IDLE_TIMEOUT_MS, CONTROL_BOUND_MAX_LIFETIME_MS, CONTROL_PREBIND_TIMEOUT_MS,
    MAX_API_KEY_LEN, MAX_FRAME_BODY_BYTES, OPERATION_RETENTION_MS,
};
use keynexus_types::{
    AllowedOperations, ApplicationId, AuthMode, AuthScheme, BindingId, CanonicalDestination,
    CertFingerprint, DisplayLabel, EndpointId, GrantCapabilities, GrantId, LeaseId, OfferId,
    OperationKind, OwnerId, PairingOffer, ProfileId, ProviderBinding, ProviderId, ProviderModelId,
    ShutdownDeadline, SlotAccessPolicy, SlotId, SlotLabel, SlotVisibility, TargetAddress,
    TlsBoundary, VerifiedPeerIdentity, VersionLabel,
};

fn make_host_and_control(
    policy: SlotAccessPolicy,
) -> (
    LocalNexusRuntime,
    ControlRuntime,
    Arc<ManualClock>,
    ProfileId,
    SlotId,
    TargetAddress,
) {
    let profile_id = ProfileId::new("wire-profile").unwrap();
    let mut builder = NexusBuilder::new(ApplicationId::new("wire-host-app").unwrap())
        .display_name(DisplayLabel::new("Wire Host").unwrap())
        .application_version(VersionLabel::new("1.2.3+build1").unwrap())
        .keynexus_sdk_version(VersionLabel::new("0.1.0").unwrap());
    builder
        .register_profile(profile_id.clone(), DisplayLabel::new("Main").unwrap())
        .unwrap();

    let binding = ProviderBinding {
        binding_id: BindingId::from_bytes([0x22; 16]),
        provider_id: ProviderId::new("openai").unwrap(),
        endpoint_id: EndpointId::new("primary").unwrap(),
        destination: CanonicalDestination::parse_https("https://api.example.test/v1").unwrap(),
        auth_mode: AuthMode::ApiKey,
        allowed_operations: AllowedOperations::from_slice(&[
            OperationKind::OpenAiResponses,
            OperationKind::OpenAiChatCompletions,
        ]),
    };
    builder
        .register_local_setting(
            &profile_id,
            LocalSettingSpec {
                label: DisplayLabel::new("Primary Setting").unwrap(),
                slot_label: Some(SlotLabel::new("Primary Slot").unwrap()),
                binding,
                access_policy: policy,
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("gpt-wire-1").unwrap(),
                    label: DisplayLabel::new("Wire Model").unwrap(),
                    operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                    enabled: true,
                }],
            },
        )
        .unwrap();

    let started = builder.start_local().unwrap();
    let runtime = started.runtime;
    let slot_id = started.registered_settings[0].slot_id;
    let clock = ManualClock::new(10_000);
    let control = runtime
        .start_control(ControlStartConfig {
            clock: Arc::clone(&clock) as Arc<dyn keynexus_core::MonotonicClock>,
            server_ca_der: vec![0x30, 0x82, 0x01, 0x0a],
            server_leaf_sha256: CertFingerprint::from_bytes([0xaa; 32]),
            registry_label: Some(DisplayLabel::new("Wire Host Label").unwrap()),
        })
        .unwrap();
    let ctrl_id = control.control_runtime_id();
    control.mark_listener_ready(ctrl_id).unwrap();
    let target = TargetAddress {
        instance_id: ctrl_id.instance_id,
        epoch: ctrl_id.epoch,
        profile_id: profile_id.clone(),
        slot_id,
    };
    (runtime, control, clock, profile_id, slot_id, target)
}

fn approve_full_grant(
    control: &ControlRuntime,
    profile_id: &ProfileId,
    slot_id: SlotId,
    offer_seed: u8,
    leaf_seed: u8,
    owner_seed: u8,
    allow_get_key: bool,
) -> (
    GrantId,
    VerifiedPeerIdentity,
    keynexus_types::ApprovedGrantMaterial,
) {
    let ctrl_id = control.control_runtime_id();
    let offer = PairingOffer {
        offer_id: OfferId::from_bytes([offer_seed; 16]),
        instance_id: ctrl_id.instance_id,
        epoch: ctrl_id.epoch,
        client_ca_der: vec![0x30, 0x45, offer_seed],
        client_leaf_sha256: CertFingerprint::from_bytes([leaf_seed; 32]),
    };
    // Round-trip PairingOffer JSON before importing into host.
    let offer_json = encode_pairing_offer_json(&offer).unwrap();
    let decoded_offer = decode_pairing_offer_json(&offer_json).unwrap();
    assert_eq!(decoded_offer, offer);

    let caps = GrantCapabilities {
        inspect: true,
        write: true,
        renew: true,
        get_key: allow_get_key,
        preview_config: true,
        edit_own_settings: true,
    };
    let disclosure = BindingDisclosureSpec {
        audience: "openai.example.test".to_string(),
        dialect: ProviderId::new("openai").unwrap(),
        api_version: Some(VersionLabel::new("2026-01").unwrap()),
        auth_scheme: AuthScheme::Bearer,
        scope: Some("inference".to_string()),
        tls_boundary: TlsBoundary::Direct,
    };
    let pending = control
        .import_pairing_offer(
            profile_id,
            slot_id,
            decoded_offer,
            caps,
            600_000,
            Some(disclosure),
        )
        .unwrap();
    let (_rev, material) = control
        .approve_grant_with_owner(&pending, Some(OwnerId::from_bytes([owner_seed; 16])))
        .unwrap();
    let grant_id = material.approval.grant_id;
    let peer = VerifiedPeerIdentity {
        instance_id: ctrl_id.instance_id,
        epoch: ctrl_id.epoch,
        client_leaf_sha256: CertFingerprint::from_bytes([leaf_seed; 32]),
    };
    (grant_id, peer, material)
}

fn build_request_frame(
    id: u64,
    method: &str,
    target: &TargetAddress,
    grant_id: GrantId,
    params_json: &str,
) -> Vec<u8> {
    let body = format!(
        r#"{{"id":"{id}","method":"{method}","instanceId":"{}","epoch":"{}","profileId":"{}","slotId":"{}","grantId":"{}","params":{params_json}}}"#,
        target.instance_id.to_base64url(),
        target.epoch.to_base64url(),
        target.profile_id.as_str(),
        target.slot_id.to_base64url(),
        grant_id.to_base64url(),
    );
    encode_frame_bytes(body.as_bytes()).unwrap()
}

fn unwrap_frame_body(frame: &[u8]) -> &str {
    assert!(frame.len() >= 4);
    let len = decode_frame_length([frame[0], frame[1], frame[2], frame[3]]).unwrap();
    assert_eq!(frame.len(), 4 + len);
    std::str::from_utf8(&frame[4..]).unwrap()
}

fn extract_json_string_field<'a>(body: &'a str, key: &str) -> &'a str {
    let needle = format!(r#""{key}":""#);
    let start = body.find(&needle).unwrap() + needle.len();
    let end = body[start..].find('"').unwrap() + start;
    &body[start..end]
}

#[test]
fn frame_accumulator_handles_split_coalesced_and_pre_body_oversize_rejection() {
    let mut acc = FrameReadAccumulator::new();

    // Declared length > 16384 rejected immediately upon receiving the 4-byte prefix.
    let bad_prefix = ((MAX_FRAME_BODY_BYTES as u32) + 1).to_be_bytes();
    assert_eq!(
        acc.push_bytes(&bad_prefix),
        Err(WireErrorCode::LimitExceeded)
    );
    assert_eq!(acc.buffered_len(), 0);

    // Zero length rejected as BadRequest.
    assert_eq!(
        acc.push_bytes(&0u32.to_be_bytes()),
        Err(WireErrorCode::BadRequest)
    );

    // Coalesced + 1-byte split stream yields exact frames in order.
    let f1 = encode_frame_bytes(br#"{"a":1}"#).unwrap();
    let f2 = encode_frame_bytes(br#"{"b":2}"#).unwrap();
    let mut stream = Vec::new();
    stream.extend_from_slice(&f1);
    stream.extend_from_slice(&f2);

    let mut popped = Vec::new();
    for chunk in stream.chunks(1) {
        acc.push_bytes(chunk).unwrap();
        while let Some(frame) = acc.try_pop_frame().unwrap() {
            popped.push(frame);
        }
    }
    assert_eq!(popped.len(), 2);
    assert_eq!(popped[0], f1);
    assert_eq!(popped[1], f2);
    assert_eq!(acc.buffered_len(), 0);
}

/// <summary>在环形缓冲末端分别拆开前缀和正文，交替使用新旧取帧接口。</summary>
#[test]
fn reusable_frame_buffer_preserves_wrapped_frames_and_clears_on_failure() {
    let mut acc = FrameReadAccumulator::new();
    let mut out = SecretWireFrameBuffer::new();
    let max = encode_frame_bytes(&[b'a'; MAX_FRAME_BODY_BYTES]).unwrap();
    let next = encode_frame_bytes(br#"{"next":true}"#).unwrap();
    for split in 1..next.len() {
        // Fill exactly two frame slots, leaving the next frame split across the ring boundary.
        let short = encode_frame_bytes(&max[4 + split..]).unwrap();
        acc.push_bytes(&max).unwrap();
        acc.push_bytes(&short).unwrap();
        acc.push_bytes(&next[..split]).unwrap();
        assert_eq!(acc.buffered_len(), 2 * max.len());
        assert_eq!(acc.try_pop_frame_into(&mut out).unwrap(), Some(max.len()));
        assert_eq!(out.as_bytes(), max);
        assert_eq!(acc.try_pop_frame().unwrap(), Some(short));
        assert_eq!(acc.try_pop_frame_into(&mut out).unwrap(), None);
        assert!(out.is_empty());
        assert_eq!(acc.buffered_len(), split);
        acc.push_bytes(&next[split..]).unwrap();
        assert_eq!(acc.try_pop_frame_into(&mut out).unwrap(), Some(next.len()));
        assert_eq!(out.as_bytes(), next);
        assert_eq!(acc.buffered_len(), 0);
        acc = FrameReadAccumulator::new();
    }

    // A bad successor must not discard an earlier valid frame, or leave its output visible.
    for (len, err) in [
        (0u32, WireErrorCode::BadRequest),
        (u32::MAX, WireErrorCode::LimitExceeded),
    ] {
        acc.push_bytes(&next).unwrap();
        acc.push_bytes(&len.to_be_bytes()).unwrap();
        assert_eq!(acc.try_pop_frame_into(&mut out).unwrap(), Some(next.len()));
        assert_eq!(out.as_bytes(), next);
        assert_eq!(acc.try_pop_frame_into(&mut out), Err(err));
        assert!(out.is_empty());
        assert_eq!(acc.buffered_len(), 0);
    }
    acc.push_bytes(&max).unwrap();
    acc.push_bytes(&max).unwrap();
    assert_eq!(acc.push_bytes(&[1]), Err(WireErrorCode::LimitExceeded));
    assert_eq!(acc.buffered_len(), 0);
    acc.push_bytes(&next).unwrap();
    assert_eq!(acc.try_pop_frame().unwrap(), Some(next));
}

#[test]
fn five_pairing_materials_codec_and_private_directed_target() {
    // Private slot: discovery_candidate is None, but directed_target is Some!
    let private_policy = SlotAccessPolicy {
        visibility: SlotVisibility::Private,
        discover: false,
        pair: true,
        inspect: true,
        write_credential: true,
        get_key: false,
        preview_config: true,
        write_config: true,
    };
    let (runtime, control, _clock, profile_id, slot_id, _target) =
        make_host_and_control(private_policy);
    assert!(control.discovery_candidate().is_none());
    let directed = control
        .directed_target()
        .expect("directed target available");
    let directed_json = encode_directed_target_json(&directed).unwrap();
    assert_eq!(
        decode_directed_target_json(&directed_json).unwrap(),
        directed
    );

    // Flip to public + discover: RegistryCandidate now available with exact filename.
    let admin = runtime.local_admin(slot_id).unwrap();
    let public_policy = SlotAccessPolicy {
        visibility: SlotVisibility::Public,
        discover: true,
        pair: true,
        inspect: true,
        write_credential: true,
        get_key: true,
        preview_config: true,
        write_config: true,
    };
    let _rev = admin.set_access_policy(0, public_policy).unwrap();

    let reg_cand = control
        .discovery_candidate()
        .expect("public discoverable slot publishes registry");
    let fname = reg_cand.registry_filename();
    assert!(fname.ends_with(".json") && fname.len() == 37);
    let reg_json = encode_registry_candidate_json(&reg_cand).unwrap();
    let decoded_reg = decode_registry_candidate_json(&reg_json, Some(&fname)).unwrap();
    assert_eq!(decoded_reg.instance_id, reg_cand.instance_id);
    assert_eq!(decoded_reg.epoch, reg_cand.epoch);
    assert_eq!(
        decoded_reg.label.as_ref().map(|l| l.as_str()),
        Some("Wire Host Label")
    );
    // Mismatched filename rejected.
    assert_eq!(
        decode_registry_candidate_json(&reg_json, Some("00000000000000000000000000000000.json")),
        Err(WireErrorCode::BadRequest)
    );

    // Round-trip PairingApproval and BindingConfirmation.
    let (_grant_id, _peer, material) =
        approve_full_grant(&control, &profile_id, slot_id, 0x31, 0x41, 0x51, true);
    let approval_json = encode_pairing_approval_json(&material.approval).unwrap();
    assert_eq!(
        decode_pairing_approval_json(&approval_json).unwrap(),
        material.approval
    );
    let binding = material
        .binding_confirmation
        .as_ref()
        .expect("write/get_key requires binding confirmation");
    let binding_json = encode_binding_confirmation_json(binding).unwrap();
    assert_eq!(
        decode_binding_confirmation_json(&binding_json).unwrap(),
        *binding
    );

    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>两种写入都按解码后的字节数限长，拒绝无效值而不回显原帧。</summary>
#[test]
fn wire_secret_decode_validates_both_write_methods_at_the_same_boundaries() {
    let (runtime, _control, _clock, _profile, _slot, target) =
        make_host_and_control(SlotAccessPolicy::private());
    let grant = GrantId::from_bytes([0x31; 16]);
    let lease = LeaseId::from_bytes([0x32; 16]).to_base64url();
    let maximum = "A".repeat(MAX_API_KEY_LEN);
    let escaped_maximum = format!(r#"{}\u0041"#, &maximum[1..]);
    for (method, fields) in [
        ("Acquire", r#""mode":"unleased","ttlMs":60000"#.to_owned()),
        ("Rotate", format!(r#""leaseId":"{lease}""#)),
    ] {
        let decode = |encoded: &str| {
            let params = format!(r#"{{"seq":"1","apiKey":"{encoded}","ifRev":"2",{fields}}}"#);
            decode_wire_request_frame(&build_request_frame(1, method, &target, grant, &params))
        };
        for valid in ["!", "~", r#"\u0041"#, &maximum, &escaped_maximum] {
            assert!(decode(valid).is_ok(), "{method}: valid synthetic input");
        }
        for invalid in [
            "",
            "A B",
            "A\x7f",
            "非",
            r#"\u0020"#,
            r#"\u00ff"#,
            r#"A\x41"#,
            r#"A\u004"#,
            &format!("{maximum}A"),
            &format!(r#"{maximum}\u0041"#),
            &format!("{escaped_maximum}A"),
        ] {
            assert!(
                matches!(decode(invalid), Err(WireErrorCode::BadRequest)),
                "{method}: expected BAD_REQUEST"
            );
        }
    }
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>同一合成值分别以原文和转义形式经正式写入入口交付，逐次核对实际内容。</summary>
#[test]
fn wire_secret_decode_preserves_plain_and_escaped_values_through_dispatch() {
    let policy = SlotAccessPolicy {
        visibility: SlotVisibility::Public,
        pair: true,
        inspect: true,
        write_credential: true,
        preview_config: true,
        write_config: true,
        ..SlotAccessPolicy::private()
    };
    let (runtime, control, _clock, profile, slot, target) = make_host_and_control(policy);
    let (grant, peer, _material) =
        approve_full_grant(&control, &profile, slot, 0x41, 0x42, 0x43, false);
    let admin = runtime.local_admin(slot).unwrap();
    assert_eq!(admin.allow_external(1).unwrap(), 2);
    let connection = control.accept_connection().unwrap();
    control
        .bind_target(connection, Some(peer), target.clone(), grant)
        .unwrap();
    let mut reveal = RevealBuffer::<MAX_API_KEY_LEN>::new();
    let mut lease = String::new();
    for (seq, encoded) in [(1, "A/!~"), (2, r#"\u0041\/!~"#), (3, "B/!~")] {
        let (method, fields) = if seq == 1 {
            ("Acquire", r#""mode":"unleased","ttlMs":60000"#.to_owned())
        } else {
            ("Rotate", format!(r#""leaseId":"{lease}""#))
        };
        let rev = seq + 1;
        let params = format!(r#"{{"seq":"{seq}","ifRev":"{rev}",{fields},"apiKey":"{encoded}"}}"#);
        let frame = build_request_frame(seq + 1, method, &target, grant, &params);
        let WireDispatchAction::SendFrame(response) =
            control.dispatch_wire_frame(connection, Some(peer), &frame)
        else {
            panic!("{method}: missing receipt");
        };
        let body = unwrap_frame_body(&response);
        assert!(body.contains(r#""status":"complete""#));
        assert!(!body.contains("apiKey"));
        if seq == 1 {
            lease = extract_json_string_field(body, "leaseId").to_owned();
        }
        admin.get_key_into(rev + 1, &mut reveal).unwrap();
        let expected = if seq == 3 { b"B/!~" } else { b"A/!~" };
        assert!(
            reveal.as_bytes() == expected,
            "{method}: synthetic value mismatch"
        );
        reveal.clear();
    }
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

#[test]
fn all_14_wire_methods_get_key_double_fence_and_sentinel_non_leakage() {
    let public_policy = SlotAccessPolicy {
        visibility: SlotVisibility::Public,
        discover: true,
        pair: true,
        inspect: true,
        write_credential: true,
        get_key: true,
        preview_config: true,
        write_config: true,
    };
    let (runtime, control, clock, profile_id, slot_id, target) =
        make_host_and_control(public_policy);
    let admin = runtime.local_admin(slot_id).unwrap();

    let (grant_id, peer, _mat) =
        approve_full_grant(&control, &profile_id, slot_id, 0x10, 0x20, 0x30, true);
    let rev_after_allow = admin.allow_external(1).unwrap();
    assert_eq!(rev_after_allow, 2);

    // Prebind non-BindTarget first request closes connection & releases prebind slot.
    let bad_conn = control.accept_connection().unwrap();
    let get_slot_first = build_request_frame(1, "GetSlot", &target, grant_id, "{}");
    assert!(matches!(
        control.dispatch_wire_frame(bad_conn, Some(peer), &get_slot_first),
        WireDispatchAction::CloseConnection
    ));
    assert_eq!(control.prebind_connection_count(), 0);

    // 1. BindTarget
    let conn = control.accept_connection().unwrap();
    let bind_frame = build_request_frame(1, "BindTarget", &target, grant_id, "{}");
    let WireDispatchAction::SendFrame(bind_resp) =
        control.dispatch_wire_frame(conn, Some(peer), &bind_frame)
    else {
        panic!("expected SendFrame for BindTarget");
    };
    assert_eq!(unwrap_frame_body(&bind_resp), r#"{"id":"1","result":{}}"#);

    // 2. GetSlot
    let get_slot_frame = build_request_frame(2, "GetSlot", &target, grant_id, "{}");
    let WireDispatchAction::SendFrame(slot_resp) =
        control.dispatch_wire_frame(conn, Some(peer), &get_slot_frame)
    else {
        panic!("expected SendFrame for GetSlot");
    };
    let slot_body = unwrap_frame_body(&slot_resp);
    assert!(slot_body.contains(r#""state":"blocked""#));
    assert!(slot_body.contains(r#""externalWritesAllowed":true"#));
    assert!(slot_body.contains(r#""rev":"2""#));

    // 3. Acquire with sentinel containing `"` and `\` to verify secret-safe JSON escaping/decoding.
    let sentinel_a = r#"sk-wire-sentinel-A-\"quoted\""#;
    let acq_params = r#"{"seq":"1","ifRev":"2","mode":"unleased","ttlMs":60000,"apiKey":"sk-wire-sentinel-A-\\\"quoted\\\""}"#;
    let acq_frame = build_request_frame(3, "Acquire", &target, grant_id, acq_params);
    let WireDispatchAction::SendFrame(acq_resp) =
        control.dispatch_wire_frame(conn, Some(peer), &acq_frame)
    else {
        panic!("expected SendFrame for Acquire");
    };
    let acq_body = unwrap_frame_body(&acq_resp);
    assert!(acq_body.contains(r#""status":"complete""#));
    assert!(acq_body.contains(r#""rev":"3""#));
    assert!(!acq_body.contains("sk-wire-sentinel"));
    let lease_id_b64 = extract_json_string_field(acq_body, "leaseId").to_string();

    // 4. Rotate
    let rot_params = format!(
        r#"{{"seq":"2","ifRev":"3","leaseId":"{lease_id_b64}","apiKey":"sk-wire-sentinel-B-\"esc\"\\end"}}"#
    );
    let rot_frame = build_request_frame(4, "Rotate", &target, grant_id, &rot_params);
    let WireDispatchAction::SendFrame(rot_resp) =
        control.dispatch_wire_frame(conn, Some(peer), &rot_frame)
    else {
        panic!("expected SendFrame for Rotate");
    };
    let rot_body = unwrap_frame_body(&rot_resp);
    assert!(rot_body.contains(r#""rev":"4""#));
    assert!(!rot_body.contains("sk-wire-sentinel"));

    // 5. Renew
    let renew_params =
        format!(r#"{{"seq":"3","ifRev":"4","leaseId":"{lease_id_b64}","ttlMs":120000}}"#);
    let renew_frame = build_request_frame(5, "Renew", &target, grant_id, &renew_params);
    let WireDispatchAction::SendFrame(renew_resp) =
        control.dispatch_wire_frame(conn, Some(peer), &renew_frame)
    else {
        panic!("expected SendFrame for Renew");
    };
    assert!(unwrap_frame_body(&renew_resp).contains(r#""rev":"5""#));

    // 6. GetKey via PreparedGetKey + SecretWireFrameBuffer
    let read_token = control
        .approve_key_read(&profile_id, slot_id, grant_id, 0, 4)
        .unwrap();
    let get_key_params = format!(
        r#"{{"readId":"{}","expectedCredentialRev":"4"}}"#,
        read_token.read_id.to_base64url()
    );
    let get_key_frame = build_request_frame(6, "GetKey", &target, grant_id, &get_key_params);
    let WireDispatchAction::PreparedGetKey {
        request_id,
        target: gk_target,
        mut prepared,
        close_after_send,
    } = control.dispatch_wire_frame(conn, Some(peer), &get_key_frame)
    else {
        panic!("expected PreparedGetKey for GetKey");
    };
    assert_eq!(request_id, 6);
    assert!(!close_after_send);

    let mut secret_wire_buf = SecretWireFrameBuffer::new();
    let frame_len = control
        .handoff_get_key_wire_frame(request_id, &gk_target, &mut prepared, &mut secret_wire_buf)
        .unwrap();
    assert_eq!(frame_len, secret_wire_buf.len());
    let gk_body = unwrap_frame_body(secret_wire_buf.as_bytes());
    assert!(
        gk_body
            == r#"{"id":"6","result":{"credentialRev":"4","apiKey":"sk-wire-sentinel-B-\"esc\"\\end"}}"#,
        "GetKey: synthetic response mismatch"
    );
    secret_wire_buf.clear();
    assert!(secret_wire_buf.is_empty());
    drop(prepared);

    // Audit events contain zero secrets.
    let audits = control.drain_key_read_audit_events().unwrap();
    assert_eq!(audits.len(), 1);
    assert!(!format!("{audits:?}").contains("sk-wire-sentinel"));

    // Second GetKey where slot flips private BEFORE send-admission fence -> fails, clears buffer, closes conn!
    let read_token2 = control
        .approve_key_read(&profile_id, slot_id, grant_id, 0, 4)
        .unwrap();
    let gk_params2 = format!(
        r#"{{"readId":"{}","expectedCredentialRev":"4"}}"#,
        read_token2.read_id.to_base64url()
    );
    let gk_frame2 = build_request_frame(7, "GetKey", &target, grant_id, &gk_params2);
    let WireDispatchAction::PreparedGetKey {
        request_id: req_id2,
        target: gk_target2,
        prepared: mut prepared2,
        ..
    } = control.dispatch_wire_frame(conn, Some(peer), &gk_frame2)
    else {
        panic!("expected PreparedGetKey");
    };
    // Flip slot to private before second fence!
    let rev_priv = admin
        .set_access_policy(
            5,
            SlotAccessPolicy {
                visibility: SlotVisibility::Private,
                discover: false,
                pair: true,
                inspect: true,
                write_credential: true,
                get_key: false,
                preview_config: true,
                write_config: true,
            },
        )
        .unwrap();
    assert_eq!(rev_priv, 6);
    assert_eq!(
        control.handoff_get_key_wire_frame(
            req_id2,
            &gk_target2,
            &mut prepared2,
            &mut secret_wire_buf
        ),
        Err(keynexus_types::NexusError::ConnectionClosed)
    );
    assert!(secret_wire_buf.is_empty());
    drop(prepared2);
    assert_eq!(control.bound_connection_count(), 0);

    // Reconnect and exercise remaining methods: CreateSetting, PreviewConfig, ListSettings,
    // UpdateOwnSetting (all 5 variants), ListSettingModels, CopySetting, GetOperation, Release.
    let conn2 = control.accept_connection().unwrap();
    let bind2 = build_request_frame(1, "BindTarget", &target, grant_id, "{}");
    assert!(matches!(
        control.dispatch_wire_frame(conn2, Some(peer), &bind2),
        WireDispatchAction::SendFrame(_)
    ));

    // 7. CreateSetting
    let create_frame = build_request_frame(
        2,
        "CreateSetting",
        &target,
        grant_id,
        r#"{"seq":"4","ifRev":"6","label":"Draft One"}"#,
    );
    let WireDispatchAction::SendFrame(create_resp) =
        control.dispatch_wire_frame(conn2, Some(peer), &create_frame)
    else {
        panic!("expected SendFrame for CreateSetting");
    };
    let create_body = unwrap_frame_body(&create_resp);
    assert!(create_body.contains(r#""settingRev":"0""#));
    let draft_id_b64 = extract_json_string_field(create_body, "settingId").to_string();

    // 8. PreviewConfig
    let prev_frame = build_request_frame(
        3,
        "PreviewConfig",
        &target,
        grant_id,
        &format!(r#"{{"settingId":"{draft_id_b64}"}}"#),
    );
    let WireDispatchAction::SendFrame(prev_resp) =
        control.dispatch_wire_frame(conn2, Some(peer), &prev_frame)
    else {
        panic!("expected SendFrame for PreviewConfig");
    };
    assert!(unwrap_frame_body(&prev_resp).contains(r#""label":"Draft One""#));

    // 9. UpdateOwnSetting: rename, addModel, renameModel, setModelEnabled, removeModel
    let upd1 = build_request_frame(
        4,
        "UpdateOwnSetting",
        &target,
        grant_id,
        &format!(
            r#"{{"seq":"5","ifRev":"6","settingId":"{draft_id_b64}","ifSettingRev":"0","change":{{"kind":"rename","label":"Draft Renamed"}}}}"#
        ),
    );
    let WireDispatchAction::SendFrame(r1) = control.dispatch_wire_frame(conn2, Some(peer), &upd1)
    else {
        panic!("expected SendFrame");
    };
    assert!(unwrap_frame_body(&r1).contains(r#""settingRev":"1""#));

    let upd2 = build_request_frame(
        5,
        "UpdateOwnSetting",
        &target,
        grant_id,
        &format!(
            r#"{{"seq":"6","ifRev":"6","settingId":"{draft_id_b64}","ifSettingRev":"1","change":{{"label":"M1","operations":["openai.responses"],"providerModelId":"gpt-m1","kind":"addModel"}}}}"#
        ),
    );
    let WireDispatchAction::SendFrame(r2) = control.dispatch_wire_frame(conn2, Some(peer), &upd2)
    else {
        panic!("expected SendFrame");
    };
    let r2_body = unwrap_frame_body(&r2);
    assert!(r2_body.contains(r#""settingRev":"2""#));
    let model_id_b64 = extract_json_string_field(r2_body, "modelEntryId").to_string();

    // 10. ListSettingModels
    let list_models = build_request_frame(
        6,
        "ListSettingModels",
        &target,
        grant_id,
        &format!(r#"{{"settingId":"{draft_id_b64}","cursor":null,"limit":16}}"#),
    );
    let WireDispatchAction::SendFrame(lm_resp) =
        control.dispatch_wire_frame(conn2, Some(peer), &list_models)
    else {
        panic!("expected SendFrame");
    };
    let lm_body = unwrap_frame_body(&lm_resp);
    assert!(lm_body.contains(&model_id_b64));
    assert!(lm_body.contains(r#""catalogEvidence":"unverified""#));

    // 11. CopySetting
    let copy_frame = build_request_frame(
        7,
        "CopySetting",
        &target,
        grant_id,
        &format!(
            r#"{{"seq":"7","ifRev":"6","settingId":"{draft_id_b64}","ifSettingRev":"2","label":"Draft Copy"}}"#
        ),
    );
    let WireDispatchAction::SendFrame(copy_resp) =
        control.dispatch_wire_frame(conn2, Some(peer), &copy_frame)
    else {
        panic!("expected SendFrame");
    };
    assert!(unwrap_frame_body(&copy_resp).contains(r#""settingRev":"0""#));

    // 12. ListSettings (with pagination limit=1 -> non-null cursor -> page 2)
    let list1 = build_request_frame(
        8,
        "ListSettings",
        &target,
        grant_id,
        r#"{"cursor":null,"limit":1}"#,
    );
    let WireDispatchAction::SendFrame(l1_resp) =
        control.dispatch_wire_frame(conn2, Some(peer), &list1)
    else {
        panic!("expected SendFrame");
    };
    let l1_body = unwrap_frame_body(&l1_resp);
    let next_cursor = extract_json_string_field(l1_body, "nextCursor").to_string();
    let list2 = build_request_frame(
        9,
        "ListSettings",
        &target,
        grant_id,
        &format!(r#"{{"cursor":"{next_cursor}","limit":1}}"#),
    );
    let WireDispatchAction::SendFrame(l2_resp) =
        control.dispatch_wire_frame(conn2, Some(peer), &list2)
    else {
        panic!("expected SendFrame");
    };
    assert!(unwrap_frame_body(&l2_resp).contains(r#""nextCursor":null"#));

    // 13. GetOperation (complete + notSeen + SEQ_GAP)
    let get_op_ok = build_request_frame(10, "GetOperation", &target, grant_id, r#"{"seq":"7"}"#);
    let WireDispatchAction::SendFrame(op_resp) =
        control.dispatch_wire_frame(conn2, Some(peer), &get_op_ok)
    else {
        panic!("expected SendFrame");
    };
    assert!(unwrap_frame_body(&op_resp).contains(r#""status":"complete""#));

    let get_op_next = build_request_frame(11, "GetOperation", &target, grant_id, r#"{"seq":"8"}"#);
    let WireDispatchAction::SendFrame(op_next_resp) =
        control.dispatch_wire_frame(conn2, Some(peer), &get_op_next)
    else {
        panic!("expected SendFrame");
    };
    assert!(unwrap_frame_body(&op_next_resp).contains(r#""status":"notSeen""#));

    let get_op_gap = build_request_frame(12, "GetOperation", &target, grant_id, r#"{"seq":"9"}"#);
    let WireDispatchAction::SendFrame(op_gap_resp) =
        control.dispatch_wire_frame(conn2, Some(peer), &get_op_gap)
    else {
        panic!("expected SendFrame");
    };
    assert!(unwrap_frame_body(&op_gap_resp).contains(r#""code":"SEQ_GAP""#));

    // 14. Exercise remaining UpdateOwnSetting variants, 8-slot receipt pool saturation (`BUSY`
    // preserving `seq`), 60s receipt expiry (`outcomeExpired`), and `Release`.
    let upd3 = build_request_frame(
        13,
        "UpdateOwnSetting",
        &target,
        grant_id,
        &format!(
            r#"{{"seq":"8","ifRev":"6","settingId":"{draft_id_b64}","ifSettingRev":"2","change":{{"kind":"renameModel","modelEntryId":"{model_id_b64}","label":"M1 Renamed"}}}}"#
        ),
    );
    let WireDispatchAction::SendFrame(r3) = control.dispatch_wire_frame(conn2, Some(peer), &upd3)
    else {
        panic!("expected SendFrame");
    };
    assert!(unwrap_frame_body(&r3).contains(r#""settingRev":"3""#));

    // 8 receipts (seq 1..=8) are now unexpired -> seq 9 returns top-level BUSY without consuming seq 9!
    let upd4 = build_request_frame(
        14,
        "UpdateOwnSetting",
        &target,
        grant_id,
        &format!(
            r#"{{"seq":"9","ifRev":"6","settingId":"{draft_id_b64}","ifSettingRev":"3","change":{{"kind":"setModelEnabled","modelEntryId":"{model_id_b64}","enabled":false}}}}"#
        ),
    );
    let WireDispatchAction::SendFrame(busy_resp) =
        control.dispatch_wire_frame(conn2, Some(peer), &upd4)
    else {
        panic!("expected SendFrame BUSY");
    };
    assert_eq!(
        unwrap_frame_body(&busy_resp),
        r#"{"id":"14","error":{"code":"BUSY"}}"#
    );

    // Advance 60s: receipts expire (freeing pool) AND bound connection hits 60s lifetime -> reconnect.
    clock.advance(OPERATION_RETENTION_MS);
    control.reap_expired_connections().unwrap();
    let conn3 = control.accept_connection().unwrap();
    let bind3 = build_request_frame(1, "BindTarget", &target, grant_id, "{}");
    assert!(matches!(
        control.dispatch_wire_frame(conn3, Some(peer), &bind3),
        WireDispatchAction::SendFrame(_)
    ));

    // Querying expired seq 1 returns `outcomeExpired`.
    let get_op_exp = build_request_frame(2, "GetOperation", &target, grant_id, r#"{"seq":"1"}"#);
    let WireDispatchAction::SendFrame(exp_resp) =
        control.dispatch_wire_frame(conn3, Some(peer), &get_op_exp)
    else {
        panic!("expected SendFrame outcomeExpired");
    };
    assert!(unwrap_frame_body(&exp_resp).contains(r#""status":"outcomeExpired""#));

    // Now seq 9 (preserved across BUSY!) succeeds.
    let upd4_retry = build_request_frame(
        3,
        "UpdateOwnSetting",
        &target,
        grant_id,
        &format!(
            r#"{{"seq":"9","ifRev":"6","settingId":"{draft_id_b64}","ifSettingRev":"3","change":{{"kind":"setModelEnabled","modelEntryId":"{model_id_b64}","enabled":false}}}}"#
        ),
    );
    let WireDispatchAction::SendFrame(r4) =
        control.dispatch_wire_frame(conn3, Some(peer), &upd4_retry)
    else {
        panic!("expected SendFrame");
    };
    assert!(unwrap_frame_body(&r4).contains(r#""settingRev":"4""#));

    let upd5 = build_request_frame(
        4,
        "UpdateOwnSetting",
        &target,
        grant_id,
        &format!(
            r#"{{"seq":"10","ifRev":"6","settingId":"{draft_id_b64}","ifSettingRev":"4","change":{{"kind":"removeModel","modelEntryId":"{model_id_b64}"}}}}"#
        ),
    );
    let WireDispatchAction::SendFrame(r5) = control.dispatch_wire_frame(conn3, Some(peer), &upd5)
    else {
        panic!("expected SendFrame");
    };
    assert!(unwrap_frame_body(&r5).contains(r#""settingRev":"5""#));

    let rel_frame = build_request_frame(
        5,
        "Release",
        &target,
        grant_id,
        &format!(r#"{{"seq":"11","ifRev":"6","leaseId":"{lease_id_b64}"}}"#),
    );
    let WireDispatchAction::SendFrame(rel_resp) =
        control.dispatch_wire_frame(conn3, Some(peer), &rel_frame)
    else {
        panic!("expected SendFrame");
    };
    assert!(unwrap_frame_body(&rel_resp).contains(r#""rev":"7""#));

    // Verify watermarks contain zero sentinel strings.
    let cwm = control.resource_watermarks().unwrap();
    assert!(cwm.bound_connections.peak_in_use >= 1);
    assert!(cwm.grants.in_use >= 1);
    assert!(!format!("{cwm:?}").contains("sk-wire-sentinel"));

    // Reference `sentinel_a` to silence unused warning and double-check it's absent from watermarks.
    assert!(!format!("{cwm:?}").contains(sentinel_a));

    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>预绑定无法核对时限时立即归还连接名额。</summary>
#[test]
fn prebind_clock_failure_releases_connection() {
    let (runtime, control, clock, _, _, _) = make_host_and_control(SlotAccessPolicy::private());
    let conn = control.accept_connection().unwrap();
    clock.set_faulted(true);
    assert!(matches!(
        control.dispatch_wire_frame(conn, None, &[]),
        WireDispatchAction::CloseConnection
    ));
    assert_eq!(control.prebind_connection_count(), 0);
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>以合成凭证建立一个允许取钥的已绑定连接。</summary>
struct ReadSession {
    runtime: LocalNexusRuntime,
    control: ControlRuntime,
    clock: Arc<ManualClock>,
    target: TargetAddress,
    grant: GrantId,
    peer: VerifiedPeerIdentity,
    conn: u64,
}

impl ReadSession {
    /// <summary>用本地基线避免租约到期掩盖连接本身的截止时间。</summary>
    fn new() -> Self {
        let (runtime, control, clock, profile, slot, target) =
            make_host_and_control(SlotAccessPolicy {
                visibility: SlotVisibility::Public,
                discover: true,
                pair: true,
                inspect: true,
                write_credential: true,
                get_key: true,
                preview_config: true,
                write_config: true,
            });
        runtime
            .local_admin(slot)
            .unwrap()
            .set_local(0, SecretInput::from_bytes(b"synthetic-wire-read").unwrap())
            .unwrap();
        let (grant, peer, _) = approve_full_grant(&control, &profile, slot, 3, 4, 5, true);
        let conn = control.accept_connection().unwrap();
        let bind = build_request_frame(1, "BindTarget", &target, grant, "{}");
        assert!(matches!(
            control.dispatch_wire_frame(conn, Some(peer), &bind),
            WireDispatchAction::SendFrame(_)
        ));
        Self {
            runtime,
            control,
            clock,
            target,
            grant,
            peer,
            conn,
        }
    }

    /// <summary>每次读取使用独立批准，固定凭证版本为一。</summary>
    fn read_frame(&self, id: u64) -> Vec<u8> {
        let token = self
            .control
            .approve_key_read(
                &self.target.profile_id,
                self.target.slot_id,
                self.grant,
                0,
                1,
            )
            .unwrap();
        let params = format!(
            r#"{{"readId":"{}","expectedCredentialRev":"1"}}"#,
            token.read_id.to_base64url()
        );
        build_request_frame(id, "GetKey", &self.target, self.grant, &params)
    }

    /// <summary>经原连接和已验证的对端身份派发。</summary>
    fn dispatch(&self, frame: &[u8]) -> WireDispatchAction {
        self.control
            .dispatch_wire_frame(self.conn, Some(self.peer), frame)
    }

    /// <summary>核对发送失败不留下可用的密钥、缓冲或连接。</summary>
    fn assert_rejected(&self, id: u64, prepared: &mut keynexus_core::PreparedExternalKeyRead) {
        let mut out = SecretWireFrameBuffer::new();
        let mut acc = FrameReadAccumulator::new();
        acc.push_bytes(&encode_frame_bytes(b"old").unwrap())
            .unwrap();
        acc.try_pop_frame_into(&mut out).unwrap();
        assert!(!out.is_empty());
        assert_eq!(
            self.control
                .handoff_get_key_wire_frame(id, &self.target, prepared, &mut out),
            Err(keynexus_types::NexusError::ConnectionClosed)
        );
        assert!(!prepared.is_available());
        assert!(out.is_empty());
        assert_eq!(self.control.bound_connection_count(), 0);
        assert_eq!(self.control.in_flight_bound_request_count(), 0);
    }
}

/// <summary>后续请求即使消耗了编号，也不能替换待交接的原请求。</summary>
#[test]
fn wire_read_holds_connection_through_output_cleanup() {
    let s = ReadSession::new();
    let WireDispatchAction::PreparedGetKey { mut prepared, .. } = s.dispatch(&s.read_frame(2))
    else {
        panic!("取钥准备失败");
    };
    let next = |id| build_request_frame(id, "GetSlot", &s.target, s.grant, "{}");
    assert_eq!(s.control.in_flight_bound_request_count(), 1);
    let WireDispatchAction::SendFrame(busy) = s.dispatch(&next(3)) else {
        panic!("未返回忙碌应答");
    };
    assert_eq!(
        unwrap_frame_body(&busy),
        r#"{"id":"3","error":{"code":"BUSY"}}"#
    );
    let mut out = SecretWireFrameBuffer::new();
    s.control
        .handoff_get_key_wire_frame(2, &s.target, &mut prepared, &mut out)
        .unwrap();
    assert_eq!(s.control.in_flight_bound_request_count(), 1);
    out.clear();
    drop(prepared);
    assert_eq!(s.control.in_flight_bound_request_count(), 0);
    assert!(matches!(
        s.dispatch(&next(4)),
        WireDispatchAction::SendFrame(_)
    ));
    s.runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>调度守卫先结束，读取仍占用名额，取消或直接丢弃只释放一次。</summary>
#[test]
fn wire_read_survives_guard_finish_and_releases_on_cancel_or_drop() {
    let s = ReadSession::new();
    let reserve = || {
        s.control
            .begin_bound_request(s.conn, s.target.clone(), s.grant, None)
    };
    let guard = reserve().unwrap();
    let req = decode_wire_request_frame(&s.read_frame(2)).unwrap();
    let WireDispatchAction::PreparedGetKey { mut prepared, .. } =
        s.control.dispatch_wire_request_with_guard(&guard, req)
    else {
        panic!("调度取钥准备失败");
    };
    guard.finish();
    assert!(matches!(reserve(), Err(keynexus_types::NexusError::Busy)));
    prepared.cancel_and_clear();
    let next = s.dispatch(&s.read_frame(3));
    assert!(matches!(next, WireDispatchAction::PreparedGetKey { .. }));
    drop(prepared);
    assert_eq!(s.control.in_flight_bound_request_count(), 1);
    drop(next);
    assert_eq!(s.control.in_flight_bound_request_count(), 0);
    reserve().unwrap().finish();
    s.runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>应答编号必须与取钥请求一致，错误编号和零都应关闭原连接。</summary>
#[test]
fn wire_read_rejects_mismatched_response_ids() {
    for id in [3, 0] {
        let s = ReadSession::new();
        let WireDispatchAction::PreparedGetKey { mut prepared, .. } = s.dispatch(&s.read_frame(2))
        else {
            panic!("取钥准备失败");
        };
        s.assert_rejected(id, &mut prepared);
        s.runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
    }
}

/// <summary>读取先丢弃时守卫继续占位，归还守卫才允许下一次派发。</summary>
#[test]
fn wire_read_cleanup_before_guard_keeps_one_in_flight_request() {
    let s = ReadSession::new();
    let guard = s
        .control
        .begin_bound_request(s.conn, s.target.clone(), s.grant, None)
        .unwrap();
    let req = decode_wire_request_frame(&s.read_frame(2)).unwrap();
    let action = s.control.dispatch_wire_request_with_guard(&guard, req);
    assert!(matches!(action, WireDispatchAction::PreparedGetKey { .. }));
    let before = s.control.resource_watermarks().unwrap();
    assert_eq!(before.in_flight_bound_requests, 1);
    assert_eq!(before.external_key_reads.in_use, 1);
    drop(action);
    let after = s.control.resource_watermarks().unwrap();
    assert_eq!(after.in_flight_bound_requests, 1);
    assert_eq!(after.external_key_reads.in_use, 0);
    guard.finish();
    assert_eq!(
        s.control
            .resource_watermarks()
            .unwrap()
            .in_flight_bound_requests,
        0
    );
    s.runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>类型化取钥与线协议共用同一连接，忙碌时不消费下一次批准。</summary>
#[test]
fn typed_and_wire_reads_share_one_dispatch_slot() {
    use keynexus_types::NexusError;
    let s = ReadSession::new();
    let guard = s
        .control
        .begin_bound_request(s.conn, s.target.clone(), s.grant, None)
        .unwrap();
    let next = |id| build_request_frame(id, "GetSlot", &s.target, s.grant, "{}");
    let req = decode_wire_request_frame(&next(2)).unwrap();
    assert!(matches!(
        s.control.dispatch_wire_request_with_guard(&guard, req),
        WireDispatchAction::SendFrame(_)
    ));
    let token = s
        .control
        .approve_key_read(&s.target.profile_id, s.target.slot_id, s.grant, 0, 1)
        .unwrap();
    let commit = || {
        s.control
            .commit_get_key(s.conn, &s.target, s.grant, token.read_id, 1)
    };
    assert!(matches!(commit(), Err(NexusError::Busy)));
    guard.finish();
    let guard = s
        .control
        .begin_bound_request(s.conn, s.target.clone(), s.grant, None)
        .unwrap();
    let prepared = commit().unwrap();
    let WireDispatchAction::SendFrame(busy) = s
        .control
        .dispatch_wire_request_with_guard(&guard, decode_wire_request_frame(&next(3)).unwrap())
    else {
        panic!("同一守卫不能重复使用");
    };
    assert_eq!(
        unwrap_frame_body(&busy),
        r#"{"id":"3","error":{"code":"BUSY"}}"#
    );
    guard.finish();
    assert_eq!(s.control.in_flight_bound_request_count(), 1);
    drop(prepared);
    assert_eq!(s.control.in_flight_bound_request_count(), 0);
    s.runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>在第一次准入时到期须回收旧连接，未消费的批准在重连后仍可使用。</summary>
#[test]
fn expired_connection_preserves_unconsumed_read_approval() {
    let s = ReadSession::new();
    s.clock.advance(CONTROL_BOUND_IDLE_TIMEOUT_MS - 1);
    let token = s
        .control
        .approve_key_read(&s.target.profile_id, s.target.slot_id, s.grant, 0, 1)
        .unwrap();
    let commit = |conn| {
        s.control
            .commit_get_key(conn, &s.target, s.grant, token.read_id, 1)
    };
    s.clock.advance(1);
    assert!(matches!(
        commit(s.conn),
        Err(keynexus_types::NexusError::ConnectionClosed)
    ));
    let stats = s.control.resource_watermarks().unwrap();
    assert_eq!(stats.bound_timeouts_reaped, 1);
    assert_eq!(stats.bound_connections.in_use, 0);
    assert_eq!(stats.external_key_reads.in_use, 0);
    assert_eq!(stats.key_read_audit_events.in_use, 0);
    let conn = s.control.accept_connection().unwrap();
    s.control
        .bind_target(conn, Some(s.peer), s.target.clone(), s.grant)
        .unwrap();
    drop(commit(conn).unwrap());
    assert_eq!(s.control.drain_key_read_audit_events().unwrap().len(), 1);
    s.runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>其他控制期拒绝错误应答时，不得关闭与来源连接同号的本地连接。</summary>
#[test]
fn wire_read_wrong_epoch_never_disconnects_local_connection() {
    let source = ReadSession::new();
    let other = ReadSession::new();
    assert_eq!(source.conn, other.conn);
    let WireDispatchAction::PreparedGetKey { mut prepared, .. } =
        source.dispatch(&source.read_frame(2))
    else {
        panic!("取钥准备失败");
    };
    let mut out = SecretWireFrameBuffer::new();
    assert_eq!(
        other
            .control
            .handoff_get_key_wire_frame(0, &source.target, &mut prepared, &mut out),
        Err(keynexus_types::NexusError::ConnectionClosed)
    );
    assert!(!prepared.is_available());
    assert!(out.is_empty());
    assert_eq!(source.control.in_flight_bound_request_count(), 0);
    assert_eq!(other.control.bound_connection_count(), 1);
    source
        .runtime
        .stop(ShutdownDeadline::from_millis(500))
        .unwrap();
    other
        .runtime
        .stop(ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>连接达到绝对截止时，即使没有触发扫描且批准仍有效，也须拒绝发送。</summary>
#[test]
fn wire_read_checks_connection_lifetime_at_handoff() {
    let s = ReadSession::new();
    for id in [2, 3] {
        s.clock.advance(25_000);
        let frame = build_request_frame(id, "GetSlot", &s.target, s.grant, "{}");
        assert!(matches!(
            s.dispatch(&frame),
            WireDispatchAction::SendFrame(_)
        ));
    }
    let WireDispatchAction::PreparedGetKey { mut prepared, .. } = s.dispatch(&s.read_frame(4))
    else {
        panic!("取钥准备失败");
    };
    s.clock.advance(CONTROL_BOUND_MAX_LIFETIME_MS - 50_000);
    s.assert_rejected(4, &mut prepared);
    s.runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>守卫与直接派发共享编号和终态，并在出队后复核时限。</summary>
#[test]
fn guarded_dispatch_observes_deadline_and_final_id() {
    let policy = SlotAccessPolicy {
        pair: true,
        inspect: true,
        write_credential: true,
        preview_config: true,
        write_config: true,
        ..SlotAccessPolicy::private()
    };
    let (runtime, control, clock, profile_id, slot_id, target) = make_host_and_control(policy);
    let (grant, peer, _) = approve_full_grant(&control, &profile_id, slot_id, 1, 2, 3, false);
    let bind = build_request_frame(1, "BindTarget", &target, grant, "{}");
    let request = |id| {
        decode_wire_request_frame(&build_request_frame(id, "GetSlot", &target, grant, "{}"))
            .unwrap()
    };
    let conn = control.accept_connection().unwrap();
    assert!(matches!(
        control.dispatch_wire_frame(conn, Some(peer), &bind),
        WireDispatchAction::SendFrame(_)
    ));
    let guard = control
        .begin_bound_request(conn, target.clone(), grant, Some(10_001))
        .unwrap();
    clock.advance(1);
    let WireDispatchAction::SendFrame(frame) =
        control.dispatch_wire_request_with_guard(&guard, request(2))
    else {
        panic!("expected deadline rejection");
    };
    assert_eq!(
        unwrap_frame_body(&frame),
        r#"{"id":"2","error":{"code":"BUSY"}}"#
    );
    guard.finish();
    // The failed request still consumed its id. A second reservation cannot reuse it.
    let guard = control
        .begin_bound_request(conn, target.clone(), grant, None)
        .unwrap();
    assert!(matches!(
        control.dispatch_wire_request_with_guard(&guard, request(2)),
        WireDispatchAction::CloseConnection
    ));
    guard.finish();
    assert_eq!(control.bound_connection_count(), 0);

    // A new connection can restart its sequence. Each reservation remains single-use.
    let conn = control.accept_connection().unwrap();
    assert!(matches!(
        control.dispatch_wire_frame(conn, Some(peer), &bind),
        WireDispatchAction::SendFrame(_)
    ));
    let guard = control
        .begin_bound_request(conn, target.clone(), grant, None)
        .unwrap();
    assert!(matches!(
        control.dispatch_wire_request_with_guard(&guard, request(2)),
        WireDispatchAction::SendFrame(_)
    ));
    let WireDispatchAction::SendFrame(frame) =
        control.dispatch_wire_request_with_guard(&guard, request(3))
    else {
        panic!("expected a single-use guard");
    };
    assert_eq!(
        unwrap_frame_body(&frame),
        r#"{"id":"3","error":{"code":"BUSY"}}"#
    );
    guard.finish();
    let guard = control
        .begin_bound_request(conn, target.clone(), grant, None)
        .unwrap();
    assert!(matches!(
        control.dispatch_wire_request_with_guard(&guard, request(u64::MAX)),
        WireDispatchAction::SendFrameAndClose(_)
    ));
    guard.finish();
    assert_eq!(control.bound_connection_count(), 0);
    assert_eq!(control.in_flight_bound_request_count(), 0);
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

#[test]
fn connection_timeouts_monotonic_request_ids_and_fair_scheduler_wire_dispatch() {
    let policy = SlotAccessPolicy {
        visibility: SlotVisibility::Private,
        discover: false,
        pair: true,
        inspect: true,
        write_credential: true,
        get_key: false,
        preview_config: true,
        write_config: true,
    };
    let (runtime, control, clock, profile_id, slot_id, target) = make_host_and_control(policy);
    let admin = runtime.local_admin(slot_id).unwrap();
    let (grant_a, peer_a, _) =
        approve_full_grant(&control, &profile_id, slot_id, 0x71, 0x81, 0x91, false);
    let _ = admin.allow_external(1).unwrap();
    // Seed a baseline key so grant stays active across timeout tests.
    let _ = admin
        .set_local(
            2,
            SecretInput::from_bytes(b"sk-timeout-check-0001").unwrap(),
        )
        .unwrap();

    // 1. Prebind 2s timeout reaps idle prebind connection cleanly.
    let stale_prebind = control.accept_connection().unwrap();
    assert_eq!(control.prebind_connection_count(), 1);
    clock.advance(CONTROL_PREBIND_TIMEOUT_MS);
    let (reaped_pre, reaped_bound) = control.reap_expired_connections().unwrap();
    assert_eq!((reaped_pre, reaped_bound), (1, 0));
    assert_eq!(control.prebind_connection_count(), 0);
    let bind_late = build_request_frame(1, "BindTarget", &target, grant_a, "{}");
    assert!(matches!(
        control.dispatch_wire_frame(stale_prebind, Some(peer_a), &bind_late),
        WireDispatchAction::CloseConnection
    ));

    // 2. Bound 30s idle timeout reaps connection WITHOUT revoking grant.
    let conn1 = control.accept_connection().unwrap();
    let bind1 = build_request_frame(1, "BindTarget", &target, grant_a, "{}");
    assert!(matches!(
        control.dispatch_wire_frame(conn1, Some(peer_a), &bind1),
        WireDispatchAction::SendFrame(_)
    ));
    assert!(control.bound_connection_deadlines(conn1).is_some());
    clock.advance(CONTROL_BOUND_IDLE_TIMEOUT_MS);
    let (_, reaped_idle) = control.reap_expired_connections().unwrap();
    assert_eq!(reaped_idle, 1);
    assert_eq!(control.bound_connection_count(), 0);
    assert_eq!(admin.list_grants().unwrap().len(), 1);

    // 3. Bound 60s absolute max lifetime cannot be extended by sliding activity past 60s.
    let conn2 = control.accept_connection().unwrap();
    assert!(matches!(
        control.dispatch_wire_frame(conn2, Some(peer_a), &bind1),
        WireDispatchAction::SendFrame(_)
    ));
    let (max_dl, _) = control.bound_connection_deadlines(conn2).unwrap();
    clock.advance(25_000);
    let slot_req2 = build_request_frame(2, "GetSlot", &target, grant_a, "{}");
    assert!(matches!(
        control.dispatch_wire_frame(conn2, Some(peer_a), &slot_req2),
        WireDispatchAction::SendFrame(_)
    ));
    clock.advance(25_000);
    let slot_req3 = build_request_frame(3, "GetSlot", &target, grant_a, "{}");
    assert!(matches!(
        control.dispatch_wire_frame(conn2, Some(peer_a), &slot_req3),
        WireDispatchAction::SendFrame(_)
    ));
    let (max_dl_after, idle_dl_after) = control.bound_connection_deadlines(conn2).unwrap();
    assert_eq!(max_dl_after, max_dl);
    assert_eq!(idle_dl_after, max_dl);
    // Advance remaining 10s to reach 60s total -> expires even though idle was only 10s.
    clock.advance(CONTROL_BOUND_MAX_LIFETIME_MS - 50_000);
    let slot_req4 = build_request_frame(4, "GetSlot", &target, grant_a, "{}");
    assert!(matches!(
        control.dispatch_wire_frame(conn2, Some(peer_a), &slot_req4),
        WireDispatchAction::CloseConnection
    ));
    assert_eq!(control.bound_connection_count(), 0);

    // 4. Non-monotonic request `id` closes connection; `u64::MAX` returns SendFrameAndClose.
    let conn3 = control.accept_connection().unwrap();
    let bind3 = build_request_frame(5, "BindTarget", &target, grant_a, "{}");
    assert!(matches!(
        control.dispatch_wire_frame(conn3, Some(peer_a), &bind3),
        WireDispatchAction::SendFrame(_)
    ));
    let dup_id = build_request_frame(5, "GetSlot", &target, grant_a, "{}");
    assert!(matches!(
        control.dispatch_wire_frame(conn3, Some(peer_a), &dup_id),
        WireDispatchAction::CloseConnection
    ));

    let conn4 = control.accept_connection().unwrap();
    assert!(matches!(
        control.dispatch_wire_frame(conn4, Some(peer_a), &bind1),
        WireDispatchAction::SendFrame(_)
    ));
    let max_id_req = build_request_frame(u64::MAX, "GetSlot", &target, grant_a, "{}");
    assert!(matches!(
        control.dispatch_wire_frame(conn4, Some(peer_a), &max_id_req),
        WireDispatchAction::SendFrameAndClose(_)
    ));
    assert_eq!(control.bound_connection_count(), 0);

    // 5. ControlFairScheduler + dispatch_wire_request_with_guard integration.
    let conn5 = control.accept_connection().unwrap();
    assert!(matches!(
        control.dispatch_wire_frame(conn5, Some(peer_a), &bind1),
        WireDispatchAction::SendFrame(_)
    ));
    let mut sched = ControlFairScheduler::new();
    let raw_req = build_request_frame(2, "GetSlot", &target, grant_a, "{}");
    let decoded = decode_wire_request_frame(&raw_req).unwrap();
    sched
        .enqueue(&control, conn5, target.clone(), grant_a, None, decoded)
        .unwrap();
    let (guard, req) = sched.dequeue_next(&control).unwrap().unwrap();
    let action = control.dispatch_wire_request_with_guard(&guard, req);
    guard.finish();
    assert!(matches!(action, WireDispatchAction::SendFrame(_)));

    // The scheduler already consumed id 2. Switching dispatch paths must not reset it.
    assert!(matches!(
        control.dispatch_wire_frame(conn5, Some(peer_a), &raw_req),
        WireDispatchAction::CloseConnection
    ));
    assert_eq!(control.bound_connection_count(), 0);

    let cwm = control.resource_watermarks().unwrap();
    assert!(cwm.prebind_timeouts_reaped >= 1);
    assert!(cwm.bound_timeouts_reaped >= 2);

    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

#[test]
fn policy_change_impact_preview_and_wire_response_budget_guards() {
    use keynexus_host::{
        encode_get_slot_response_frame, encode_setting_models_page_response_frame,
        encode_settings_page_response_frame,
    };
    use keynexus_types::limits::MAX_LEASE_TTL_MS;
    use keynexus_types::{
        CatalogEvidence, CredentialRelation, ExternalModelProjection, ExternalSettingModelsPage,
        ExternalSettingProjection, ExternalSlotSnapshot, LeaseId, LeaseProjection, ModelEntryId,
        OwnerRelation, SettingId, SlotStateKind,
    };

    let full_public = SlotAccessPolicy {
        visibility: SlotVisibility::Public,
        discover: true,
        pair: true,
        inspect: true,
        preview_config: true,
        get_key: true,
        write_credential: true,
        write_config: true,
    };
    let (runtime, control, _clock, profile_id, slot_id, _target) =
        make_host_and_control(full_public);
    let admin = runtime.local_admin(slot_id).unwrap();
    let rev = admin
        .set_local(0, SecretInput::from_bytes(b"sk-policy-preview").unwrap())
        .unwrap();

    // Approve two grants: grant_a WITH get_key, grant_b WITHOUT get_key.
    let (grant_a, _peer_a, _) =
        approve_full_grant(&control, &profile_id, slot_id, 0x71, 0x81, 0x91, true);
    let (grant_b, _peer_b, _) =
        approve_full_grant(&control, &profile_id, slot_id, 0x72, 0x82, 0x92, false);
    admin
        .set_grant_host_display_name(grant_a, Some("Scout Alpha".to_string()))
        .unwrap();
    let rev = admin.allow_external(rev + 2).unwrap();

    // 1. Preview switching Public -> Private (inspect=true, write_credential=false, get_key=false):
    //    MUST flag will_pause_external_writes and exact revoked capabilities per live grant!
    let private_readonly = SlotAccessPolicy {
        visibility: SlotVisibility::Private,
        discover: false,
        pair: false,
        inspect: true,
        preview_config: true,
        get_key: false,
        write_credential: false,
        write_config: false,
    };
    let tighten_impact = admin
        .preview_policy_change_impact(private_readonly)
        .unwrap();
    assert!(tighten_impact.will_pause_external_writes);
    assert!(tighten_impact.external_writes_stay_paused);
    assert_eq!(tighten_impact.affected_grants.len(), 2);
    let a_tighten = tighten_impact
        .affected_grants
        .iter()
        .find(|g| g.grant_id == grant_a)
        .unwrap();
    assert_eq!(a_tighten.host_display_name.as_deref(), Some("Scout Alpha"));
    assert!(a_tighten.revoked_capabilities.write);
    assert!(a_tighten.revoked_capabilities.renew);
    assert!(a_tighten.revoked_capabilities.get_key);
    assert!(a_tighten.revoked_capabilities.edit_own_settings);
    assert!(!a_tighten.regains_get_key_eligibility);
    let b_tighten = tighten_impact
        .affected_grants
        .iter()
        .find(|g| g.grant_id == grant_b)
        .unwrap();
    assert!(b_tighten.revoked_capabilities.write);
    assert!(!b_tighten.revoked_capabilities.get_key);

    // Apply tightening policy -> external writes are now paused!
    let _rev = admin.set_access_policy(rev, private_readonly).unwrap();
    assert!(!admin.snapshot().unwrap().external_writes_allowed);

    // 2. Preview reopening full Public policy:
    //    MUST report external_writes_stay_paused == true AND show which grants regain write/get_key!
    let reopen_impact = admin.preview_policy_change_impact(full_public).unwrap();
    assert!(!reopen_impact.will_pause_external_writes);
    assert!(reopen_impact.external_writes_stay_paused);
    assert_eq!(reopen_impact.affected_grants.len(), 2);
    let a_reopen = reopen_impact
        .affected_grants
        .iter()
        .find(|g| g.grant_id == grant_a)
        .unwrap();
    assert!(a_reopen.regained_capabilities.write);
    assert!(a_reopen.regained_capabilities.get_key);
    assert!(a_reopen.regains_get_key_eligibility);
    let b_reopen = reopen_impact
        .affected_grants
        .iter()
        .find(|g| g.grant_id == grant_b)
        .unwrap();
    assert!(b_reopen.regained_capabilities.write);
    assert!(!b_reopen.regained_capabilities.get_key);
    assert!(!b_reopen.regains_get_key_eligibility);

    // 3. Wire response budget guards (`response-schema.json`):
    //    (a) GetSlot remainingMs > 900_000 MUST be rejected (BadRequest).
    let ctrl_id = control.control_runtime_id();
    let bad_slot = ExternalSlotSnapshot {
        instance_id: ctrl_id.instance_id,
        epoch: ctrl_id.epoch,
        profile_id: profile_id.clone(),
        slot_id,
        application_id: ApplicationId::new("wire-host-app").unwrap(),
        display_name: None,
        application_version: None,
        keynexus_sdk_version: None,
        slot_label: None,
        provider_id: ProviderId::new("openai").unwrap(),
        endpoint_id: EndpointId::new("primary").unwrap(),
        auth_mode: AuthMode::ApiKey,
        state: SlotStateKind::Leased,
        rev: 1,
        policy_rev: 0,
        credential_rev: Some(1),
        last_admitted_credential_rev: None,
        capabilities: GrantCapabilities {
            inspect: true,
            write: false,
            renew: false,
            get_key: false,
            preview_config: false,
            edit_own_settings: false,
        },
        external_writes_allowed: false,
        lease: Some(LeaseProjection::SelfLease {
            lease_id: LeaseId::from_bytes([1; 16]),
            remaining_ms: MAX_LEASE_TTL_MS + 1,
        }),
    };
    assert_eq!(
        encode_get_slot_response_frame(1, &bad_slot),
        Err(WireErrorCode::BadRequest)
    );

    //    (b) Settings / models page result exceeding 12,288 bytes MUST be rejected (LimitExceeded).
    let long_label = DisplayLabel::new("a".repeat(64)).unwrap();
    let oversized_settings = keynexus_types::ExternalSettingsPage {
        items: (0u8..80)
            .map(|i| ExternalSettingProjection {
                setting_id: SettingId::from_bytes([i; 16]),
                setting_rev: 1,
                owner_relation: OwnerRelation::SelfOwned,
                binding_id: Some(BindingId::from_bytes([i; 16])),
                credential_relation: CredentialRelation::Target,
                label: long_label.clone(),
                provider_id: Some(ProviderId::new("openai").unwrap()),
                endpoint_id: Some(EndpointId::new("primary").unwrap()),
            })
            .collect(),
        next_cursor: None,
    };
    assert_eq!(
        encode_settings_page_response_frame(2, &oversized_settings),
        Err(WireErrorCode::LimitExceeded)
    );

    let long_model_id = ProviderModelId::new("m".repeat(250)).unwrap();
    let oversized_models = ExternalSettingModelsPage {
        setting_id: SettingId::from_bytes([0xaa; 16]),
        items: (0u8..50)
            .map(|i| ExternalModelProjection {
                model_entry_id: ModelEntryId::from_bytes([i; 16]),
                provider_model_id: long_model_id.clone(),
                label: long_label.clone(),
                operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                enabled: true,
                catalog_evidence: CatalogEvidence::Unverified,
            })
            .collect(),
        next_cursor: None,
    };
    assert_eq!(
        encode_setting_models_page_response_frame(3, &oversized_models),
        Err(WireErrorCode::LimitExceeded)
    );

    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}
