//! KeyNexus `keyfabric/0` 应答帧经 B 侧独立应答解码器的对照。
//!
//! 用 KeyNexus 的公开接口搭一个宿主与控制运行期，按脚本发出请求，把
//! `ControlRuntime::dispatch_wire_frame`（以及 `GetKey` 的
//! `handoff_get_key_wire_frame`）产生的每一帧应答，交给
//! `keyfabric_contract_check::response::evaluate` 按 `credential-responses-4` 判定。
//!
//! 每步的预期种类由契约文字推出（如成功写为 `complete`、业务 CAS 冲突为
//! `complete.outcome.error.code=CONFLICT`、同序号不同输入为 `SEQ_REUSE`），
//! 不取自 KeyNexus 的输出。只打印步骤名称，不打印帧。
//!
//! 同一帧另交 KeyScout 的 `ResponseDecoder` 按同一请求上下文判定，两者的判定种类须一致。

use std::cell::RefCell;
use std::sync::Arc;

#[path = "support/scout_context.rs"]
mod scout_context;

use keyfabric_contract_check::response::{Accepted, Context, ErrorCode, REVISION, evaluate};
use keynexus_core::{ManualClock, MonotonicClock};
use keynexus_host::{
    BindingDisclosureSpec, ControlRuntime, ControlStartConfig, LocalSettingSpec, ModelSpec,
    NexusBuilder, SecretWireFrameBuffer, WireDispatchAction, encode_frame_bytes,
};
use keynexus_types::limits::OPERATION_RETENTION_MS;
use keynexus_types::{
    AllowedOperations, ApplicationId, AuthMode, AuthScheme, BindingId, CanonicalDestination,
    CertFingerprint, DisplayLabel, EndpointId, GrantCapabilities, GrantId, OfferId, OperationKind,
    OwnerId, PairingOffer, ProfileId, ProviderBinding, ProviderId, ProviderModelId, ReadId,
    SlotAccessPolicy, SlotId, SlotLabel, SlotVisibility, TargetAddress, TlsBoundary,
    VerifiedPeerIdentity, VersionLabel,
};
use keyscout_core::{ResponseDecoder, RevealBuffer};
use serde_json::Value;
use serde_json::value::RawValue;

/// 合成 API key；只出现在 `Acquire` / `Rotate` 请求和 `GetKey` 应答里，从不打印。
const SYNTHETIC_KEY_A: &str = "kf-interop-synthetic-key-a";
const SYNTHETIC_KEY_B: &str = "kf-interop-synthetic-key-b";

struct Host {
    runtime: keynexus_host::LocalNexusRuntime,
    control: ControlRuntime,
    clock: Arc<ManualClock>,
    profile_id: ProfileId,
    slot_id: SlotId,
    target: TargetAddress,
    /// 允许外部写入之后的 slot `rev`。
    rev_after_allow: u64,
}

fn start_host() -> Host {
    let profile_id = ProfileId::new("interop.main").unwrap();
    let mut builder = NexusBuilder::new(ApplicationId::new("interop-host").unwrap())
        .display_name(DisplayLabel::new("Interop Host").unwrap())
        .application_version(VersionLabel::new("0.0.0").unwrap())
        .keynexus_sdk_version(VersionLabel::new("0.0.0").unwrap());
    builder
        .register_profile(profile_id.clone(), DisplayLabel::new("Main").unwrap())
        .unwrap();
    let binding = ProviderBinding {
        binding_id: BindingId::from_bytes([0x41; 16]),
        provider_id: ProviderId::new("openai").unwrap(),
        endpoint_id: EndpointId::new("primary").unwrap(),
        destination: CanonicalDestination::parse_https("https://api.example.invalid/v1").unwrap(),
        auth_mode: AuthMode::ApiKey,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
    };
    builder
        .register_local_setting(
            &profile_id,
            LocalSettingSpec {
                label: DisplayLabel::new("Synthetic Setting").unwrap(),
                slot_label: Some(SlotLabel::new("Synthetic Slot").unwrap()),
                binding,
                access_policy: SlotAccessPolicy {
                    visibility: SlotVisibility::Public,
                    discover: true,
                    pair: true,
                    inspect: true,
                    write_credential: true,
                    get_key: true,
                    preview_config: true,
                    write_config: true,
                },
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("synthetic-model").unwrap(),
                    label: DisplayLabel::new("Synthetic Model").unwrap(),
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
            clock: Arc::clone(&clock) as Arc<dyn MonotonicClock>,
            server_ca_der: vec![0x30, 0x82, 0x01, 0x0a],
            server_leaf_sha256: CertFingerprint::from_bytes([0x51; 32]),
            registry_label: Some(DisplayLabel::new("Interop Host").unwrap()),
        })
        .unwrap();
    let id = control.control_runtime_id();
    control.mark_listener_ready(id).unwrap();
    let target = TargetAddress {
        instance_id: id.instance_id,
        epoch: id.epoch,
        profile_id: profile_id.clone(),
        slot_id,
    };
    Host {
        runtime,
        control,
        clock,
        profile_id,
        slot_id,
        target,
        rev_after_allow: 0,
    }
}

/// 按配对流程批准一个全能力 grant，返回 grant 与对应的已验证对端身份。
fn approve_grant(host: &Host, seed: u8) -> (GrantId, VerifiedPeerIdentity) {
    let id = host.control.control_runtime_id();
    let offer = PairingOffer {
        offer_id: OfferId::from_bytes([seed; 16]),
        instance_id: id.instance_id,
        epoch: id.epoch,
        client_ca_der: vec![0x30, 0x45, seed],
        client_leaf_sha256: CertFingerprint::from_bytes([seed.wrapping_add(1); 32]),
    };
    let capabilities = GrantCapabilities {
        inspect: true,
        write: true,
        renew: true,
        get_key: true,
        preview_config: true,
        edit_own_settings: true,
    };
    let disclosure = BindingDisclosureSpec {
        audience: "api.example.invalid".to_owned(),
        dialect: ProviderId::new("openai").unwrap(),
        api_version: None,
        auth_scheme: AuthScheme::Bearer,
        scope: None,
        tls_boundary: TlsBoundary::Direct,
    };
    let pending = host
        .control
        .import_pairing_offer(
            &host.profile_id,
            host.slot_id,
            offer,
            capabilities,
            600_000,
            Some(disclosure),
        )
        .unwrap();
    let (_, material) = host
        .control
        .approve_grant_with_owner(&pending, Some(OwnerId::from_bytes([seed; 16])))
        .unwrap();
    let peer = VerifiedPeerIdentity {
        instance_id: id.instance_id,
        epoch: id.epoch,
        client_leaf_sha256: CertFingerprint::from_bytes([seed.wrapping_add(1); 32]),
    };
    (material.approval.grant_id, peer)
}

/// 响应解码所需的请求上下文（与 `response-vectors.json` 的 `context` 同构）。
#[derive(Default)]
struct Ctx<'a> {
    seq: Option<&'a str>,
    original_method: Option<&'a str>,
    target: bool,
    expected_credential_rev: Option<&'a str>,
    settings: Option<String>,
}

struct Session<'h> {
    host: &'h Host,
    conn: u64,
    grant: GrantId,
    peer: VerifiedPeerIdentity,
    next_id: u64,
    checked: Vec<&'static str>,
    failures: Vec<String>,
    scout: RefCell<ScoutJudge>,
}

/// KeyScout 解码器的第二份判定：比较过的帧数与不一致的帧。
#[derive(Default)]
struct ScoutJudge {
    decoder: ResponseDecoder,
    reveal: RevealBuffer,
    frames: usize,
    mismatches: Vec<String>,
}

/// 独立解码器判定的种类，与 `scout_context::scout_kind` 同一写法。
fn contract_kind(verdict: &Result<Accepted, &'static str>) -> String {
    match verdict {
        Err(code) => format!("invalid {code}"),
        Ok(Accepted::Bound) => "bound".into(),
        Ok(Accepted::Slot) => "slot".into(),
        Ok(Accepted::KeyRead) => "keyRead".into(),
        Ok(Accepted::SettingsPage) => "settingsPage".into(),
        Ok(Accepted::Setting) => "setting".into(),
        Ok(Accepted::SettingModelsPage) => "settingModelsPage".into(),
        Ok(Accepted::SettingComplete) => "settingComplete".into(),
        Ok(Accepted::Complete { rev, lease_id }) => {
            format!("complete rev={rev} lease={lease_id:?}")
        }
        Ok(Accepted::Conflict) => "conflict".into(),
        Ok(Accepted::NotSeen) => "notSeen".into(),
        Ok(Accepted::OutcomeExpired) => "outcomeExpired".into(),
        Ok(Accepted::Error(code)) => format!(
            "error {}",
            serde_json::to_value(code)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default()
        ),
    }
}

impl Totals {
    /// 打印两份判定的通过数，并在任一失败时让测试失败。
    fn report(&self, label: &str, extra: &str) {
        println!(
            "{label}: {}/{} frames{extra}",
            self.checked.len() - self.failures.len(),
            self.checked.len()
        );
        println!(
            "KeyScout decoder agrees with the independent decoder: {}/{} frames",
            self.scout_frames - self.scout_mismatches.len(),
            self.scout_frames
        );
        assert!(self.failures.is_empty(), "{}", self.failures.join("\n"));
        assert!(
            self.scout_mismatches.is_empty(),
            "{}",
            self.scout_mismatches.join("\n")
        );
    }
}

/// 汇总两份判定的结果。
#[derive(Default)]
struct Totals {
    checked: Vec<&'static str>,
    failures: Vec<String>,
    scout_frames: usize,
    scout_mismatches: Vec<String>,
}

/// 一次请求的应答：非秘密正文（供后续步骤取 ID、游标），以及独立解码器的判定。
struct Reply {
    body: Value,
    verdict: Result<Accepted, &'static str>,
}

impl<'h> Session<'h> {
    fn connect(host: &'h Host, grant: GrantId, peer: VerifiedPeerIdentity) -> Self {
        let conn = host.control.accept_connection().unwrap();
        let mut session = Self {
            host,
            conn,
            grant,
            peer,
            next_id: 1,
            checked: Vec::new(),
            failures: Vec::new(),
            scout: RefCell::default(),
        };
        session.expect(
            "BindTarget",
            "BindTarget",
            "{}",
            Ctx::default(),
            Accepted::Bound,
        );
        session
    }

    fn frame(&self, id: u64, method: &str, params: &str) -> Vec<u8> {
        let t = &self.host.target;
        let body = format!(
            r#"{{"id":"{id}","method":"{method}","instanceId":"{}","epoch":"{}","profileId":"{}","slotId":"{}","grantId":"{}","params":{params}}}"#,
            t.instance_id.to_base64url(),
            t.epoch.to_base64url(),
            t.profile_id.as_str(),
            t.slot_id.to_base64url(),
            self.grant.to_base64url(),
        );
        encode_frame_bytes(body.as_bytes()).unwrap()
    }

    /// 构造应答上下文；前序步骤缺字段导致上下文不合法时返回 `None`。
    fn context(&self, id: u64, method: &str, ctx: &Ctx<'_>) -> Option<Context> {
        let t = &self.host.target;
        let target = ctx
            .target
            .then(|| {
                RawValue::from_string(format!(
                    r#"{{"instanceId":"{}","epoch":"{}","profileId":"{}","slotId":"{}"}}"#,
                    t.instance_id.to_base64url(),
                    t.epoch.to_base64url(),
                    t.profile_id.as_str(),
                    t.slot_id.to_base64url(),
                ))
                .ok()
            })
            .flatten();
        let settings = ctx
            .settings
            .clone()
            .and_then(|text| RawValue::from_string(text).ok());
        Context::new(
            method,
            &id.to_string(),
            ctx.seq,
            ctx.original_method,
            target.as_deref(),
            ctx.expected_credential_rev,
            settings.as_deref(),
        )
    }

    /// 发出一条非 `GetKey` 请求，用独立解码器判定应答帧。
    fn call(&mut self, method: &str, params: &str, ctx: Ctx<'_>) -> Reply {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let frame = self.frame(id, method, params);
        let response =
            match self
                .host
                .control
                .dispatch_wire_frame(self.conn, Some(self.peer), &frame)
            {
                WireDispatchAction::SendFrame(bytes)
                | WireDispatchAction::SendFrameAndClose(bytes) => bytes,
                _ => {
                    return Reply {
                        body: Value::Null,
                        verdict: Err("（宿主未发应答帧）"),
                    };
                }
            };
        self.judge(id, method, &ctx, &response)
    }

    fn judge(&self, id: u64, method: &str, ctx: &Ctx<'_>, response: &[u8]) -> Reply {
        if response.len() < 4 {
            return Reply {
                body: Value::Null,
                verdict: Err("（应答帧短于帧头）"),
            };
        }
        let (prefix, body) = response.split_at(4);
        let verdict = match self.context(id, method, ctx) {
            Some(context) => {
                let verdict = evaluate(prefix, body, &context).map_err(|r| r.code());
                self.scout_judge(id, method, ctx, response, &verdict);
                verdict
            }
            None => Err("（前序步骤缺字段，无法构造应答上下文）"),
        };
        let body = serde_json::from_slice(body).unwrap_or(Value::Null);
        Reply { body, verdict }
    }

    /// 把同一帧交 KeyScout 按同一上下文判定，种类须与独立解码器一致。
    fn scout_judge(
        &self,
        id: u64,
        method: &str,
        ctx: &Ctx<'_>,
        response: &[u8],
        verdict: &Result<Accepted, &'static str>,
    ) {
        let t = &self.host.target;
        let mut context = serde_json::json!({"method": method, "id": id.to_string()});
        if let Some(seq) = ctx.seq {
            context["seq"] = seq.into();
        }
        if let Some(original) = ctx.original_method {
            context["originalMethod"] = original.into();
        }
        if let Some(rev) = ctx.expected_credential_rev {
            context["expectedCredentialRev"] = rev.into();
        }
        if ctx.target {
            context["target"] = serde_json::json!({
                "instanceId": t.instance_id.to_base64url(),
                "epoch": t.epoch.to_base64url(),
                "profileId": t.profile_id.as_str(),
                "slotId": t.slot_id.to_base64url(),
            });
        }
        if let Some(settings) = &ctx.settings {
            context["settings"] = serde_json::from_str(settings).unwrap_or(Value::Null);
        }
        let mut scout = self.scout.borrow_mut();
        let scout = &mut *scout;
        scout.frames += 1;
        let got = match scout_context::pending(&context) {
            Ok(pending) => {
                let got = scout.decoder.decode(response, &pending, &mut scout.reveal);
                scout_context::scout_kind(&got)
            }
            Err(problem) => format!("（无法构造 KeyScout 待答请求：{problem}）"),
        };
        scout.reveal.clear();
        let want = contract_kind(verdict);
        if got != want {
            scout.mismatches.push(format!(
                "{method} id={id}: 独立解码器 {want}，KeyScout {got}"
            ));
        }
    }

    fn record(
        &mut self,
        step: &'static str,
        verdict: &Result<Accepted, &'static str>,
        want: &Accepted,
    ) {
        self.checked.push(step);
        match verdict {
            Ok(got) if got == want => {}
            Ok(got) => self
                .failures
                .push(format!("{step}: 预期 {want:?}，独立解码器判为 {got:?}")),
            Err(code) => self
                .failures
                .push(format!("{step}: 预期 {want:?}，实际 {code}")),
        }
    }

    /// 契约允许多种结果时使用：判定须落在 `allowed` 之内。
    fn record_any(
        &mut self,
        step: &'static str,
        verdict: &Result<Accepted, &'static str>,
        allowed: &[Accepted],
    ) {
        self.checked.push(step);
        match verdict {
            Ok(got) if allowed.contains(got) => {}
            Ok(got) => self.failures.push(format!(
                "{step}: 预期 {allowed:?} 之一，独立解码器判为 {got:?}"
            )),
            Err(code) => self
                .failures
                .push(format!("{step}: 预期 {allowed:?} 之一，实际 {code}")),
        }
    }

    fn expect(
        &mut self,
        step: &'static str,
        method: &str,
        params: &str,
        ctx: Ctx<'_>,
        want: Accepted,
    ) -> Value {
        let reply = self.call(method, params, ctx);
        self.record(step, &reply.verdict, &want);
        reply.body
    }

    /// `GetKey`：先由宿主批准一次读取，经两道发送栅栏取得专用应答帧，再交独立解码器。
    fn get_key(&mut self, step: &'static str, credential_rev: u64) {
        if let Some(read_id) = self.approve_read(step, credential_rev) {
            self.get_key_with(step, read_id, credential_rev, Accepted::KeyRead);
        }
    }

    /// 由可信宿主批准一次读取；被拒时记为本步失败。
    fn approve_read(&mut self, step: &'static str, credential_rev: u64) -> Option<ReadId> {
        let host = self.host;
        match host.control.approve_key_read(
            &host.profile_id,
            host.slot_id,
            self.grant,
            0,
            credential_rev,
        ) {
            Ok(token) => Some(token.read_id),
            Err(_) => {
                self.record(step, &Err("（宿主拒绝批准本次读取）"), &Accepted::KeyRead);
                None
            }
        }
    }

    /// 以给定批准发出 `GetKey`。通过第一道栅栏时经发送栅栏写入专用缓冲再判定；
    /// 宿主直接回错误帧时按普通应答判定。
    fn get_key_with(
        &mut self,
        step: &'static str,
        read_id: ReadId,
        credential_rev: u64,
        want: Accepted,
    ) {
        let host = self.host;
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let params = format!(
            r#"{{"readId":"{}","expectedCredentialRev":"{credential_rev}"}}"#,
            read_id.to_base64url()
        );
        let frame = self.frame(id, "GetKey", &params);
        let rev = credential_rev.to_string();
        let ctx = Ctx {
            expected_credential_rev: Some(&rev),
            ..Ctx::default()
        };
        let verdict = match host
            .control
            .dispatch_wire_frame(self.conn, Some(self.peer), &frame)
        {
            WireDispatchAction::PreparedGetKey {
                request_id,
                target,
                mut prepared,
                ..
            } => {
                let mut buffer = SecretWireFrameBuffer::new();
                if host
                    .control
                    .handoff_get_key_wire_frame(request_id, &target, &mut prepared, &mut buffer)
                    .is_err()
                {
                    Err("（GetKey 未通过发送栅栏）")
                } else {
                    let verdict = self.judge(id, "GetKey", &ctx, buffer.as_bytes()).verdict;
                    buffer.clear();
                    verdict
                }
            }
            WireDispatchAction::SendFrame(bytes) | WireDispatchAction::SendFrameAndClose(bytes) => {
                self.judge(id, "GetKey", &ctx, &bytes).verdict
            }
            WireDispatchAction::CloseConnection => Err("（宿主未发应答帧）"),
        };
        self.record(step, &verdict, &want);
    }

    /// 从应答正文取后续步骤要用的非秘密字段；缺失时记为本步失败，返回空串让脚本继续。
    fn field(&mut self, step: &'static str, body: &Value, path: &[&str]) -> String {
        let mut value = body;
        for key in path {
            value = &value[*key];
        }
        value.as_str().map(str::to_owned).unwrap_or_else(|| {
            self.failures.push(format!("{step}: 应答缺少字段 {path:?}"));
            String::new()
        })
    }

    fn finish(self, totals: &mut Totals) {
        totals.checked.extend(self.checked);
        totals.failures.extend(self.failures);
        let scout = self.scout.into_inner();
        totals.scout_frames += scout.frames;
        totals.scout_mismatches.extend(scout.mismatches);
    }
}

fn complete(rev: u64, lease: Option<[u8; 16]>) -> Accepted {
    Accepted::Complete {
        rev,
        lease_id: lease,
    }
}

#[test]
fn every_scripted_response_frame_passes_the_independent_decoder() {
    // 本脚本的预期按 credential-responses-4 推出；解码器换修订号时须重新核对。
    assert_eq!(
        REVISION, "credential-responses-4",
        "独立应答解码器的修订号已变化"
    );
    let mut host = start_host();
    let (grant_a, peer_a) = approve_grant(&host, 0x60);
    let (grant_b, peer_b) = approve_grant(&host, 0x70);
    let admin = host.runtime.local_admin(host.slot_id).unwrap();
    // 新 slot 的 rev 为 0；每次成功批准推进一次 rev（27 §1、配对合同），两次批准后为 2。
    host.rev_after_allow = admin.allow_external(2).unwrap();
    let host = host;
    let mut totals = Totals::default();

    let mut a = Session::connect(&host, grant_a, peer_a);
    let slot = || Ctx {
        target: true,
        ..Ctx::default()
    };
    a.expect("GetSlot 基线", "GetSlot", "{}", slot(), Accepted::Slot);

    // 凭证写：成功推进 rev；Acquire 结果带 leaseId。
    let mut rev = host.rev_after_allow;
    let body = a.call(
        "Acquire",
        &format!(r#"{{"seq":"1","ifRev":"{rev}","mode":"unleased","ttlMs":60000,"apiKey":"{SYNTHETIC_KEY_A}"}}"#),
        Ctx { seq: Some("1"), ..Ctx::default() },
    );
    // 租约 ID 取自独立解码器的判定结果，供后续 Rotate / Renew / Release 使用。
    let lease = match &body.verdict {
        Ok(Accepted::Complete {
            lease_id: Some(id), ..
        }) => *id,
        _ => [0; 16],
    };
    a.record(
        "Acquire 成功",
        &body.verdict,
        &complete(rev + 1, Some(lease)),
    );
    let lease_b64 = keynexus_types::LeaseId::from_bytes(lease).to_base64url();
    rev += 1;

    a.expect("GetSlot 自有租约", "GetSlot", "{}", slot(), Accepted::Slot);
    a.expect(
        "Rotate 成功",
        "Rotate",
        &format!(
            r#"{{"seq":"2","ifRev":"{rev}","leaseId":"{lease_b64}","apiKey":"{SYNTHETIC_KEY_B}"}}"#
        ),
        Ctx {
            seq: Some("2"),
            ..Ctx::default()
        },
        complete(rev + 1, None),
    );
    rev += 1;
    let credential_rev = rev;
    a.expect(
        "Renew 成功",
        "Renew",
        &format!(r#"{{"seq":"3","ifRev":"{rev}","leaseId":"{lease_b64}","ttlMs":120000}}"#),
        Ctx {
            seq: Some("3"),
            ..Ctx::default()
        },
        complete(rev + 1, None),
    );
    rev += 1;

    // 过期的 ifRev：已受理的业务冲突，记入 complete 并消耗序号。
    a.expect(
        "Renew 业务冲突",
        "Renew",
        &format!(
            r#"{{"seq":"4","ifRev":"{}","leaseId":"{lease_b64}","ttlMs":120000}}"#,
            rev - 1
        ),
        Ctx {
            seq: Some("4"),
            ..Ctx::default()
        },
        Accepted::Conflict,
    );
    // 同序号不同输入。
    a.expect(
        "Renew 序号重用",
        "Renew",
        &format!(r#"{{"seq":"4","ifRev":"{rev}","leaseId":"{lease_b64}","ttlMs":90000}}"#),
        Ctx {
            seq: Some("4"),
            ..Ctx::default()
        },
        Accepted::Error(ErrorCode::SeqReuse),
    );
    // 跳号写入。
    a.expect(
        "Renew 跳号",
        "Renew",
        &format!(r#"{{"seq":"6","ifRev":"{rev}","leaseId":"{lease_b64}","ttlMs":90000}}"#),
        Ctx {
            seq: Some("6"),
            ..Ctx::default()
        },
        Accepted::Error(ErrorCode::SeqGap),
    );
    let op = |seq: &'static str, original: &'static str| Ctx {
        seq: Some(seq),
        original_method: Some(original),
        ..Ctx::default()
    };
    a.expect(
        "GetOperation 原冲突",
        "GetOperation",
        r#"{"seq":"4"}"#,
        op("4", "Renew"),
        Accepted::Conflict,
    );
    a.expect(
        "GetOperation 未见",
        "GetOperation",
        r#"{"seq":"5"}"#,
        op("5", "Renew"),
        Accepted::NotSeen,
    );
    a.expect(
        "GetOperation 跳号",
        "GetOperation",
        r#"{"seq":"6"}"#,
        op("6", "Renew"),
        Accepted::Error(ErrorCode::SeqGap),
    );

    a.get_key("GetKey 读取", credential_rev);

    // 另一个 grant 看到他方租约。
    let mut b = Session::connect(&host, grant_b, peer_b);
    b.expect("GetSlot 他方租约", "GetSlot", "{}", slot(), Accepted::Slot);
    b.finish(&mut totals);

    // 设置管理。
    let created = a.expect(
        "CreateSetting 成功",
        "CreateSetting",
        &format!(r#"{{"seq":"5","ifRev":"{rev}","label":"Interop Draft"}}"#),
        Ctx {
            seq: Some("5"),
            ..Ctx::default()
        },
        Accepted::SettingComplete,
    );
    let setting = a.field(
        "CreateSetting 成功",
        &created,
        &["result", "outcome", "result", "settingId"],
    );
    let setting_ctx = |extra: &str| Some(format!(r#"{{"settingId":"{setting}"{extra}}}"#));
    a.expect(
        "PreviewConfig",
        "PreviewConfig",
        &format!(r#"{{"settingId":"{setting}"}}"#),
        Ctx {
            settings: setting_ctx(""),
            ..Ctx::default()
        },
        Accepted::Setting,
    );
    let added = a.expect(
        "UpdateOwnSetting addModel",
        "UpdateOwnSetting",
        &format!(
            r#"{{"seq":"6","ifRev":"{rev}","settingId":"{setting}","ifSettingRev":"0","change":{{"kind":"addModel","providerModelId":"synthetic-model-2","label":"M2","operations":["openai.responses"]}}}}"#
        ),
        Ctx { seq: Some("6"), settings: setting_ctx(r#","changeKind":"addModel""#), ..Ctx::default() },
        Accepted::SettingComplete,
    );
    a.field(
        "UpdateOwnSetting addModel",
        &added,
        &["result", "outcome", "result", "modelEntryId"],
    );
    a.expect(
        "UpdateOwnSetting 版本冲突",
        "UpdateOwnSetting",
        &format!(
            r#"{{"seq":"7","ifRev":"{rev}","settingId":"{setting}","ifSettingRev":"0","change":{{"kind":"rename","label":"Stale Rename"}}}}"#
        ),
        Ctx { seq: Some("7"), settings: setting_ctx(r#","changeKind":"rename""#), ..Ctx::default() },
        Accepted::Conflict,
    );
    a.expect(
        "ListSettingModels",
        "ListSettingModels",
        &format!(r#"{{"settingId":"{setting}","cursor":null,"limit":16}}"#),
        Ctx {
            settings: setting_ctx(r#","limit":16,"cursor":null"#),
            ..Ctx::default()
        },
        Accepted::SettingModelsPage,
    );
    a.expect(
        "CopySetting 成功",
        "CopySetting",
        &format!(r#"{{"seq":"8","ifRev":"{rev}","settingId":"{setting}","ifSettingRev":"1","label":"Interop Copy"}}"#),
        Ctx { seq: Some("8"), settings: setting_ctx(""), ..Ctx::default() },
        Accepted::SettingComplete,
    );
    a.expect(
        "GetOperation CopySetting",
        "GetOperation",
        r#"{"seq":"8"}"#,
        Ctx {
            seq: Some("8"),
            original_method: Some("CopySetting"),
            settings: setting_ctx(""),
            ..Ctx::default()
        },
        Accepted::SettingComplete,
    );
    let first = a.expect(
        "ListSettings 首页",
        "ListSettings",
        r#"{"cursor":null,"limit":1}"#,
        Ctx {
            settings: Some(r#"{"limit":1,"cursor":null}"#.to_owned()),
            ..Ctx::default()
        },
        Accepted::SettingsPage,
    );
    let cursor = a.field("ListSettings 首页", &first, &["result", "nextCursor"]);
    a.expect(
        "ListSettings 续页",
        "ListSettings",
        &format!(r#"{{"cursor":"{cursor}","limit":1}}"#),
        Ctx {
            settings: Some(format!(r#"{{"limit":1,"cursor":"{cursor}"}}"#)),
            ..Ctx::default()
        },
        Accepted::SettingsPage,
    );
    a.finish(&mut totals);

    // 回执保留期过后：原序号查询为 outcomeExpired，之后的写入仍可完成。
    host.clock.advance(OPERATION_RETENTION_MS);
    host.control.reap_expired_connections().unwrap();
    let mut c = Session::connect(&host, grant_a, peer_a);
    c.expect(
        "GetOperation 已过期",
        "GetOperation",
        r#"{"seq":"1"}"#,
        op("1", "Acquire"),
        Accepted::OutcomeExpired,
    );
    c.expect(
        "Release 成功",
        "Release",
        &format!(r#"{{"seq":"9","ifRev":"{rev}","leaseId":"{lease_b64}"}}"#),
        Ctx {
            seq: Some("9"),
            ..Ctx::default()
        },
        complete(rev + 1, None),
    );
    rev += 1;

    // 顶层错误分支，依据 credential-responses.md「服务端顺序」、settings.md 与 get-key.md。
    // 保留期内等价重发返回原回执；过期后仍获准的重发为顶层 OUTCOME_EXPIRED。
    c.expect(
        "Acquire 过期重发",
        "Acquire",
        &format!(
            r#"{{"seq":"1","ifRev":"{}","mode":"unleased","ttlMs":60000,"apiKey":"{SYNTHETIC_KEY_A}"}}"#,
            host.rev_after_allow
        ),
        Ctx { seq: Some("1"), ..Ctx::default() },
        Accepted::Error(ErrorCode::OutcomeExpired),
    );
    // 读取的当前对象不可见：统一 FORBIDDEN。
    const UNKNOWN_ID: &str = "_____________________w";
    c.expect(
        "PreviewConfig 未知设置",
        "PreviewConfig",
        &format!(r#"{{"settingId":"{UNKNOWN_ID}"}}"#),
        Ctx {
            settings: Some(format!(r#"{{"settingId":"{UNKNOWN_ID}"}}"#)),
            ..Ctx::default()
        },
        Accepted::Error(ErrorCode::Forbidden),
    );
    // 批准未知：统一 FORBIDDEN。
    let credential_rev_text = credential_rev.to_string();
    c.expect(
        "GetKey 未知批准",
        "GetKey",
        &format!(r#"{{"readId":"{UNKNOWN_ID}","expectedCredentialRev":"{credential_rev}"}}"#),
        Ctx {
            expected_credential_rev: Some(&credential_rev_text),
            ..Ctx::default()
        },
        Accepted::Error(ErrorCode::Forbidden),
    );
    // 有权的合法续页发现投影代际失效：CURSOR_STALE。新建自己的草稿会改变调用方可见的投影。
    let page = c.expect(
        "ListSettings 取游标",
        "ListSettings",
        r#"{"cursor":null,"limit":1}"#,
        Ctx {
            settings: Some(r#"{"limit":1,"cursor":null}"#.to_owned()),
            ..Ctx::default()
        },
        Accepted::SettingsPage,
    );
    let stale_cursor = c.field("ListSettings 取游标", &page, &["result", "nextCursor"]);
    let create = |seq: u64, label: &str| {
        (
            format!(r#"{{"seq":"{seq}","ifRev":"{rev}","label":"{label}"}}"#),
            seq.to_string(),
        )
    };
    let (params, seq) = create(10, "Interop Draft 3");
    c.expect(
        "CreateSetting 第 3 条草稿",
        "CreateSetting",
        &params,
        Ctx {
            seq: Some(&seq),
            ..Ctx::default()
        },
        Accepted::SettingComplete,
    );
    c.expect(
        "ListSettings 旧游标续页",
        "ListSettings",
        &format!(r#"{{"cursor":"{stale_cursor}","limit":1}}"#),
        Ctx {
            settings: Some(format!(r#"{{"limit":1,"cursor":"{stale_cursor}"}}"#)),
            ..Ctx::default()
        },
        Accepted::Error(ErrorCode::CursorStale),
    );
    // 每 grant 至多 8 条草稿（runtime-budgets.md）：已有 3 条，再建 5 条到上限。
    for (n, step) in [
        (11, "CreateSetting 第 4 条草稿"),
        (12, "CreateSetting 第 5 条草稿"),
        (13, "CreateSetting 第 6 条草稿"),
        (14, "CreateSetting 第 7 条草稿"),
        (15, "CreateSetting 第 8 条草稿"),
    ] {
        let (params, seq) = create(n, "Interop Draft N");
        c.expect(
            step,
            "CreateSetting",
            &params,
            Ctx {
                seq: Some(&seq),
                ..Ctx::default()
            },
            Accepted::SettingComplete,
        );
    }
    // 此时结果池用了 7 槽（seq 9–15），容量仍有余，第 9 条草稿触及硬配额：LIMIT_EXCEEDED，不消耗序号。
    let (params, seq) = create(16, "Interop Draft 9");
    c.expect(
        "CreateSetting 草稿硬配额",
        "CreateSetting",
        &params,
        Ctx {
            seq: Some(&seq),
            ..Ctx::default()
        },
        Accepted::Error(ErrorCode::LimitExceeded),
    );
    // seq 16 未被消耗，用于第 8 个结果槽。
    c.expect(
        "UpdateOwnSetting 占满结果池",
        "UpdateOwnSetting",
        &format!(
            r#"{{"seq":"16","ifRev":"{rev}","settingId":"{setting}","ifSettingRev":"1","change":{{"kind":"rename","label":"Interop Draft Renamed"}}}}"#
        ),
        Ctx { seq: Some("16"), settings: setting_ctx(r#","changeKind":"rename""#), ..Ctx::default() },
        Accepted::SettingComplete,
    );
    // 结果池满：BUSY，不消耗序号。
    c.expect(
        "UpdateOwnSetting 结果池满",
        "UpdateOwnSetting",
        &format!(
            r#"{{"seq":"17","ifRev":"{rev}","settingId":"{setting}","ifSettingRev":"2","change":{{"kind":"rename","label":"Interop Draft Again"}}}}"#
        ),
        Ctx { seq: Some("17"), settings: setting_ctx(r#","changeKind":"rename""#), ..Ctx::default() },
        Accepted::Error(ErrorCode::Busy),
    );
    // 暂停外写先于序号与结果容量检查：UNAVAILABLE。
    let paused_rev = admin.pause_external(rev).unwrap();
    c.expect(
        "Acquire 外写已暂停",
        "Acquire",
        &format!(
            r#"{{"seq":"17","ifRev":"{paused_rev}","mode":"unleased","ttlMs":60000,"apiKey":"{SYNTHETIC_KEY_A}"}}"#
        ),
        Ctx { seq: Some("17"), ..Ctx::default() },
        Accepted::Error(ErrorCode::Unavailable),
    );
    // 请求 id 取上限 u64::MAX 合法（request-vectors 的 kf04-envelope-id-u64-max），应答须照常可解。
    c.next_id = u64::MAX;
    c.expect(
        "GetSlot 请求 id 为 u64::MAX",
        "GetSlot",
        "{}",
        slot(),
        Accepted::Slot,
    );
    c.finish(&mut totals);

    totals.report("KeyNexus wire responses vs independent decoder", "");
}

/// 契约 `runtime-budgets.md`：参考配置 128 条准许返回审计事件。
const KEY_READ_AUDIT_EVENTS: usize = 128;
/// 契约 `settings.md`：游标链截止取首次签发后 30 秒（grant 截止更早时取后者）。
const CURSOR_CHAIN_MS: u64 = 30_000;

#[test]
fn capacity_deadline_and_clock_errors_follow_the_contract() {
    assert_eq!(
        REVISION, "credential-responses-4",
        "独立应答解码器的修订号已变化"
    );
    let mut host = start_host();
    let (grant, peer) = approve_grant(&host, 0x80);
    let admin = host.runtime.local_admin(host.slot_id).unwrap();
    // 新 slot 的 rev 为 0，一次成功批准后为 1。
    host.rev_after_allow = admin.allow_external(1).unwrap();
    let host = host;
    let mut totals = Totals::default();
    let mut a = Session::connect(&host, grant, peer);

    let rev = host.rev_after_allow;
    let reply = a.call(
        "Acquire",
        &format!(r#"{{"seq":"1","ifRev":"{rev}","mode":"unleased","ttlMs":60000,"apiKey":"{SYNTHETIC_KEY_A}"}}"#),
        Ctx { seq: Some("1"), ..Ctx::default() },
    );
    let lease = match &reply.verdict {
        Ok(Accepted::Complete {
            lease_id: Some(id), ..
        }) => *id,
        _ => [0; 16],
    };
    a.record(
        "Acquire 写入凭证",
        &reply.verdict,
        &complete(rev + 1, Some(lease)),
    );
    let rev = rev + 1;
    let credential_rev = rev;

    // 审计额度内的读取全部成功；额度用尽时 BUSY 且保留有效批准，排空后原批准仍可用（get-key.md 第 5 条）。
    for _ in 0..KEY_READ_AUDIT_EVENTS {
        a.get_key("GetKey 审计额度内", credential_rev);
    }
    if let Some(read_id) = a.approve_read("GetKey 审计额度用尽", credential_rev) {
        a.get_key_with(
            "GetKey 审计额度用尽",
            read_id,
            credential_rev,
            Accepted::Error(ErrorCode::Busy),
        );
        let drained = host.control.drain_key_read_audit_events().unwrap();
        assert_eq!(
            drained.len(),
            KEY_READ_AUDIT_EVENTS,
            "排空的审计事件数与成功读取次数不符"
        );
        a.get_key_with(
            "GetKey 排空后沿用原批准",
            read_id,
            credential_rev,
            Accepted::KeyRead,
        );
    }

    // 游标链截止：首次签发 30 秒后，旧游标续页按契约为 CURSOR_STALE（仍可辨认）
    // 或 FORBIDDEN（已清理，按未知游标处理），两者都允许。
    a.expect(
        "CreateSetting 第一个可见设置",
        "CreateSetting",
        &format!(r#"{{"seq":"2","ifRev":"{rev}","label":"Interop Cursor Draft"}}"#),
        Ctx {
            seq: Some("2"),
            ..Ctx::default()
        },
        Accepted::SettingComplete,
    );
    a.expect(
        "CreateSetting 第二个可见设置",
        "CreateSetting",
        &format!(r#"{{"seq":"3","ifRev":"{rev}","label":"Interop Cursor Draft 2"}}"#),
        Ctx {
            seq: Some("3"),
            ..Ctx::default()
        },
        Accepted::SettingComplete,
    );
    let page = a.expect(
        "ListSettings 取游标",
        "ListSettings",
        r#"{"cursor":null,"limit":1}"#,
        Ctx {
            settings: Some(r#"{"limit":1,"cursor":null}"#.to_owned()),
            ..Ctx::default()
        },
        Accepted::SettingsPage,
    );
    let cursor = a.field("ListSettings 取游标", &page, &["result", "nextCursor"]);
    a.finish(&mut totals);

    host.clock.advance(CURSOR_CHAIN_MS + 1);
    host.control.reap_expired_connections().unwrap();
    let mut b = Session::connect(&host, grant, peer);
    let reply = b.call(
        "ListSettings",
        &format!(r#"{{"cursor":"{cursor}","limit":1}}"#),
        Ctx {
            settings: Some(format!(r#"{{"limit":1,"cursor":"{cursor}"}}"#)),
            ..Ctx::default()
        },
    );
    b.record_any(
        "ListSettings 游标链过期",
        &reply.verdict,
        &[
            Accepted::Error(ErrorCode::CursorStale),
            Accepted::Error(ErrorCode::Forbidden),
        ],
    );
    let stale_outcome = format!("{:?}", reply.verdict);

    // 时钟故障：运行与时钟不可用时，能安全应答则返回 UNAVAILABLE（credential-responses.md 第 2 条、settings.md）。
    host.clock.set_faulted(true);
    b.expect(
        "GetSlot 时钟故障",
        "GetSlot",
        "{}",
        Ctx {
            target: true,
            ..Ctx::default()
        },
        Accepted::Error(ErrorCode::Unavailable),
    );
    b.finish(&mut totals);

    totals.report(
        "KeyNexus wire capacity/deadline/clock responses vs independent decoder",
        &format!("; expired cursor answered {stale_outcome}"),
    );
}
