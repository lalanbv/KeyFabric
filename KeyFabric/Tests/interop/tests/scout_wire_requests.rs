//! KeyScout 请求编码对 `credential-requests-4` 公共向量的对照。
//!
//! 对每条应接受的向量：从向量正文取出字段，经 KeyScout 的公开类型构造请求并编码，再核对
//! 1. 编码后的 JSON 与向量正文解析后的值完全相同（成员顺序、空白和转义除外）；
//! 2. B 侧独立请求解码器接受该帧，方法相同，写方法的规范字节等于向量的 `canonicalHex`；
//! 3. KeyNexus 的公开线协议解码接受该帧，方法相同。
//!
//! 预期全部取自向量。只打印向量名称，不打印帧、规范字节或 Key。

use keyfabric_interop_check::{REQUEST_REVISION, REQUEST_VECTORS, body_bytes, load_vectors, name};
use keynexus_host::wire::decode_wire_request_frame;
use keyscout_core::{ApiKeyRef, FrameBuffer, Request, SettingChange, encode_request};
use keyscout_types::{
    AcquireMode, CredentialRev, Id16, LeaseTtl, Method, ModelOperation, ModelOperations, PageLimit,
    ProfileId, ProviderModelId, RequestId, Rev, Seq, SettingLabel, SettingRev, SettingsCursor,
    Target,
};
use serde_json::Value;

type R<T> = Result<T, String>;

fn text<'v>(v: &'v Value, field: &str) -> R<&'v str> {
    v[field]
        .as_str()
        .ok_or_else(|| format!("{field} 不是字符串"))
}

fn id(v: &Value, field: &str) -> R<Id16> {
    Id16::parse_wire(text(v, field)?).map_err(|e| format!("{field}: {e}"))
}

fn decimal(v: &Value, field: &str) -> R<u64> {
    text(v, field)?
        .parse::<u64>()
        .map_err(|_| format!("{field} 不是 u64"))
}

fn seq(p: &Value) -> R<Seq> {
    Seq::new(decimal(p, "seq")?).map_err(|e| format!("seq: {e}"))
}

fn if_rev(p: &Value) -> R<Rev> {
    decimal(p, "ifRev").map(Rev)
}

fn setting_rev(p: &Value) -> R<SettingRev> {
    SettingRev::new(decimal(p, "ifSettingRev")?).map_err(|e| format!("ifSettingRev: {e}"))
}

fn ttl(p: &Value) -> R<LeaseTtl> {
    let ms = p["ttlMs"].as_u64().ok_or("ttlMs 不是整数")?;
    LeaseTtl::from_millis(u32::try_from(ms).map_err(|_| "ttlMs 越界")?)
        .map_err(|e| format!("ttlMs: {e}"))
}

fn limit(p: &Value) -> R<PageLimit> {
    let n = p["limit"].as_u64().ok_or("limit 不是整数")?;
    PageLimit::new(u8::try_from(n).map_err(|_| "limit 越界")?).map_err(|e| format!("limit: {e}"))
}

fn cursor(p: &Value) -> R<Option<SettingsCursor>> {
    match &p["cursor"] {
        Value::Null => Ok(None),
        Value::String(s) => SettingsCursor::new(s)
            .map(Some)
            .map_err(|e| format!("cursor: {e}")),
        _ => Err("cursor 须为 null 或字符串".into()),
    }
}

fn label(v: &Value) -> R<SettingLabel> {
    SettingLabel::new(text(v, "label")?).map_err(|e| format!("label: {e}"))
}

fn api_key(p: &Value) -> R<ApiKeyRef<'_>> {
    ApiKeyRef::new(text(p, "apiKey")?.as_bytes()).map_err(|e| format!("apiKey: {e}"))
}

fn operations(c: &Value) -> R<ModelOperations> {
    let names = c["operations"].as_array().ok_or("operations 不是数组")?;
    let mut ops = Vec::new();
    for n in names {
        let n = n.as_str().ok_or("operation 不是字符串")?;
        let op = ModelOperation::ALL
            .into_iter()
            .find(|op| op.wire_name() == n)
            .ok_or_else(|| format!("未知 operation {n}"))?;
        ops.push(op);
    }
    ModelOperations::new(&ops).map_err(|e| format!("operations: {e}"))
}

/// 用 KeyScout 的公开类型重建向量中的请求并编码。值被 KeyScout 拒绝也算失败。
fn encode_from_vector(body: &Value, out: &mut FrameBuffer) -> R<Method> {
    let request_id = RequestId::new(decimal(body, "id")?).map_err(|e| format!("id: {e}"))?;
    let target = Target {
        instance_id: id(body, "instanceId")?,
        epoch: id(body, "epoch")?,
        profile_id: ProfileId::new(text(body, "profileId")?)
            .map_err(|e| format!("profileId: {e}"))?,
        slot_id: id(body, "slotId")?,
        grant_id: id(body, "grantId")?,
    };
    let p = &body["params"];
    let mut emit = |request: &Request<'_>| {
        encode_request(request_id, &target, request, out)
            .map(|()| request.method())
            .map_err(|e| format!("编码失败: {e}"))
    };
    match text(body, "method")? {
        "BindTarget" => emit(&Request::BindTarget),
        "GetSlot" => emit(&Request::GetSlot),
        "GetKey" => emit(&Request::GetKey {
            read_id: id(p, "readId")?,
            expected_credential_rev: CredentialRev::new(decimal(p, "expectedCredentialRev")?)
                .map_err(|e| format!("expectedCredentialRev: {e}"))?,
        }),
        "Acquire" => emit(&Request::Acquire {
            seq: seq(p)?,
            if_rev: if_rev(p)?,
            mode: match text(p, "mode")? {
                "unleased" => AcquireMode::Unleased,
                "replace" => AcquireMode::Replace,
                other => return Err(format!("未知 mode {other}")),
            },
            ttl: ttl(p)?,
            api_key: api_key(p)?,
        }),
        "Rotate" => emit(&Request::Rotate {
            seq: seq(p)?,
            if_rev: if_rev(p)?,
            lease_id: id(p, "leaseId")?,
            api_key: api_key(p)?,
        }),
        "Renew" => emit(&Request::Renew {
            seq: seq(p)?,
            if_rev: if_rev(p)?,
            lease_id: id(p, "leaseId")?,
            ttl: ttl(p)?,
        }),
        "Release" => emit(&Request::Release {
            seq: seq(p)?,
            if_rev: if_rev(p)?,
            lease_id: id(p, "leaseId")?,
        }),
        "GetOperation" => emit(&Request::GetOperation { seq: seq(p)? }),
        "ListSettings" => {
            let c = cursor(p)?;
            emit(&Request::ListSettings {
                cursor: c.as_ref(),
                limit: limit(p)?,
            })
        }
        "PreviewConfig" => emit(&Request::PreviewConfig {
            setting_id: id(p, "settingId")?,
        }),
        "ListSettingModels" => {
            let c = cursor(p)?;
            emit(&Request::ListSettingModels {
                setting_id: id(p, "settingId")?,
                cursor: c.as_ref(),
                limit: limit(p)?,
            })
        }
        "CreateSetting" => {
            let l = label(p)?;
            emit(&Request::CreateSetting {
                seq: seq(p)?,
                if_rev: if_rev(p)?,
                label: &l,
            })
        }
        "CopySetting" => {
            let l = label(p)?;
            emit(&Request::CopySetting {
                seq: seq(p)?,
                if_rev: if_rev(p)?,
                setting_id: id(p, "settingId")?,
                if_setting_rev: setting_rev(p)?,
                label: &l,
            })
        }
        "UpdateOwnSetting" => {
            let c = &p["change"];
            let l = c.get("label").map(|_| label(c)).transpose()?;
            let model = c
                .get("providerModelId")
                .map(|m| {
                    ProviderModelId::new(m.as_str().ok_or("providerModelId 不是字符串")?)
                        .map_err(|e| format!("providerModelId: {e}"))
                })
                .transpose()?;
            let need_label = || l.as_ref().ok_or_else(|| "缺少 label".to_string());
            let change = match text(c, "kind")? {
                "rename" => SettingChange::Rename {
                    label: need_label()?,
                },
                "addModel" => SettingChange::AddModel {
                    provider_model_id: model.as_ref().ok_or("缺少 providerModelId")?,
                    label: need_label()?,
                    operations: operations(c)?,
                },
                "renameModel" => SettingChange::RenameModel {
                    model_entry_id: id(c, "modelEntryId")?,
                    label: need_label()?,
                },
                "setModelEnabled" => SettingChange::SetModelEnabled {
                    model_entry_id: id(c, "modelEntryId")?,
                    enabled: c["enabled"].as_bool().ok_or("enabled 不是布尔值")?,
                },
                "removeModel" => SettingChange::RemoveModel {
                    model_entry_id: id(c, "modelEntryId")?,
                },
                other => return Err(format!("未知 kind {other}")),
            };
            emit(&Request::UpdateOwnSetting {
                seq: seq(p)?,
                if_rev: if_rev(p)?,
                setting_id: id(p, "settingId")?,
                if_setting_rev: setting_rev(p)?,
                change,
            })
        }
        other => Err(format!("未知方法 {other}")),
    }
}

fn sort_operations(body: &mut Value) {
    if let Some(Value::Array(ops)) = body.pointer_mut("/params/change/operations") {
        ops.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
    }
}

fn check(vector: &Value, method: &str, out: &mut FrameBuffer) -> R<()> {
    let body: Value = serde_json::from_slice(&body_bytes(vector, name(vector)))
        .map_err(|_| "向量正文不是 JSON")?;
    let encoded = encode_from_vector(&body, out)?;
    if encoded.wire_name() != method {
        return Err(format!(
            "编码方法 {} 与预期 {method} 不符",
            encoded.wire_name()
        ));
    }
    let frame = out.as_bytes();
    let (prefix, scout_body) = frame.split_at(4);

    let mut ours: Value =
        serde_json::from_slice(scout_body).map_err(|_| "KeyScout 正文不是 JSON")?;
    let mut theirs = body;
    // `operations` 是集合，契约允许任意顺序；KeyScout 固定按 tag 顺序写出。
    sort_operations(&mut ours);
    sort_operations(&mut theirs);
    if ours != theirs {
        return Err("KeyScout 正文与向量正文的值不同".into());
    }

    let accepted = keyfabric_contract_check::evaluate(prefix, scout_body)
        .map_err(|r| format!("独立解码器拒绝 {}", r.code()))?;
    if accepted.method != method {
        return Err(format!("独立解码器读成 {}", accepted.method));
    }
    match (
        accepted.write.as_ref(),
        vector["expect"]["canonicalHex"].as_str(),
    ) {
        (Some(write), Some(want)) if hex::encode(write.as_bytes()) == want => {}
        (Some(_), Some(_)) => return Err("规范字节与向量不同".into()),
        (None, None) => {}
        _ => return Err("写方法与规范字节预期不一致".into()),
    }

    let nexus = decode_wire_request_frame(frame)
        .map_err(|code| format!("KeyNexus 拒绝 {}", code.as_wire_str()))?;
    if nexus.method.method_name() != method {
        return Err(format!("KeyNexus 读成 {}", nexus.method.method_name()));
    }
    Ok(())
}

#[test]
fn every_accepted_request_vector_is_reproduced_by_the_scout_encoder() {
    let vectors = load_vectors(REQUEST_VECTORS, REQUEST_REVISION);
    assert_eq!(keyscout_core::REQUEST_REVISION, REQUEST_REVISION);
    let mut out = FrameBuffer::new();
    let mut total = 0usize;
    let mut writes = 0usize;
    let mut methods = std::collections::BTreeSet::new();
    let mut failures = Vec::new();
    for vector in &vectors {
        let Some(method) = vector["expect"]["method"].as_str() else {
            continue;
        };
        total += 1;
        writes += usize::from(vector["expect"].get("canonicalHex").is_some());
        methods.insert(method.to_owned());
        if let Err(problem) = check(vector, method, &mut out) {
            failures.push(format!("{}: {problem}", name(vector)));
        }
    }
    out.clear();
    println!(
        "KeyScout request encode: {}/{total} accepted vectors ({writes} writes, {} methods)",
        total - failures.len(),
        methods.len()
    );
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert_eq!(methods.len(), Method::ALL.len(), "须覆盖全部 14 个方法");
}
