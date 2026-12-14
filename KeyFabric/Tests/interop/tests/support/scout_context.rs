//! 由 `context`（与 `response-vectors.json` 同构）构造 KeyScout 的待答请求，
//! 供公共向量对照和真实宿主应答对照共用。

use keyscout_core::{ApiKeyRef, Pending, Request, SettingChange};
use keyscout_types::{
    AcquireMode, CredentialRev, Id16, LeaseTtl, ModelOperation, ModelOperations, PageLimit,
    ProfileId, ProviderModelId, RequestId, Rev, Seq, SettingLabel, SettingRev, SettingsCursor,
    Target,
};
use serde_json::Value;

pub type R<T> = Result<T, String>;

pub fn text<'v>(v: &'v Value, field: &str) -> R<&'v str> {
    v[field]
        .as_str()
        .ok_or_else(|| format!("context.{field} 不是字符串"))
}

pub fn decimal(v: &Value, field: &str) -> R<u64> {
    text(v, field)?
        .parse()
        .map_err(|_| format!("context.{field} 不是 u64"))
}

pub fn id16(v: &Value, field: &str) -> R<Id16> {
    Id16::parse_wire(text(v, field)?).map_err(|e| format!("context.{field}: {e}"))
}

/// 与向量无关的占位取值，只用来构造待答请求的方法形状。
pub fn placeholder_id() -> Id16 {
    Id16::from_bytes([0x5c; 16])
}

/// 按向量 `context` 构造 KeyScout 的待答请求。`target` 只在 `GetSlot` 中使用。
pub fn pending(ctx: &Value) -> R<Pending> {
    let id = RequestId::new(decimal(ctx, "id")?).map_err(|e| format!("id: {e}"))?;
    let method = text(ctx, "method")?;
    let settings = &ctx["settings"];
    let target = match ctx.get("target") {
        Some(t) => Target {
            instance_id: id16(t, "instanceId")?,
            epoch: id16(t, "epoch")?,
            profile_id: ProfileId::new(text(t, "profileId")?).map_err(|e| e.to_string())?,
            slot_id: id16(t, "slotId")?,
            grant_id: placeholder_id(),
        },
        None => Target {
            instance_id: placeholder_id(),
            epoch: placeholder_id(),
            profile_id: ProfileId::new("placeholder").unwrap(),
            slot_id: placeholder_id(),
            grant_id: placeholder_id(),
        },
    };
    let seq = || -> R<Seq> { Seq::new(decimal(ctx, "seq")?).map_err(|e| e.to_string()) };
    let key = ApiKeyRef::new(b"kf-interop-placeholder").unwrap();
    let ttl = LeaseTtl::from_millis(60_000).unwrap();
    let label = SettingLabel::new("placeholder").unwrap();
    let model = ProviderModelId::new("placeholder").unwrap();
    let ops = ModelOperations::new(&[ModelOperation::OpenAiResponses]).unwrap();
    let limit = |s: &Value| -> R<PageLimit> {
        let n = s["limit"].as_u64().ok_or("settings.limit 不是整数")?;
        PageLimit::new(u8::try_from(n).map_err(|_| "limit 越界")?).map_err(|e| e.to_string())
    };
    let cursor = match &settings["cursor"] {
        Value::String(c) => Some(SettingsCursor::new(c).map_err(|e| e.to_string())?),
        _ => None,
    };

    // 写方法：GetOperation 也按原方法构造，再交给 `Pending::for_query`。
    let write_method = if method == "GetOperation" {
        text(ctx, "originalMethod")?
    } else {
        method
    };
    let write = |seq: Seq| -> R<Option<Request<'_>>> {
        let if_rev = Rev(0);
        Ok(Some(match write_method {
            "Acquire" => Request::Acquire {
                seq,
                if_rev,
                mode: AcquireMode::Unleased,
                ttl,
                api_key: key,
            },
            "Rotate" => Request::Rotate {
                seq,
                if_rev,
                lease_id: placeholder_id(),
                api_key: key,
            },
            "Renew" => Request::Renew {
                seq,
                if_rev,
                lease_id: placeholder_id(),
                ttl,
            },
            "Release" => Request::Release {
                seq,
                if_rev,
                lease_id: placeholder_id(),
            },
            "CreateSetting" => Request::CreateSetting {
                seq,
                if_rev,
                label: &label,
            },
            "CopySetting" => Request::CopySetting {
                seq,
                if_rev,
                setting_id: id16(settings, "settingId")?,
                if_setting_rev: SettingRev::new(0).unwrap(),
                label: &label,
            },
            "UpdateOwnSetting" => {
                let entry = placeholder_id();
                let change = match text(settings, "changeKind")? {
                    "addModel" => SettingChange::AddModel {
                        provider_model_id: &model,
                        label: &label,
                        operations: ops,
                    },
                    "rename" => SettingChange::Rename { label: &label },
                    "renameModel" => SettingChange::RenameModel {
                        model_entry_id: entry,
                        label: &label,
                    },
                    "setModelEnabled" => SettingChange::SetModelEnabled {
                        model_entry_id: entry,
                        enabled: true,
                    },
                    "removeModel" => SettingChange::RemoveModel {
                        model_entry_id: entry,
                    },
                    other => return Err(format!("未知 changeKind {other}")),
                };
                Request::UpdateOwnSetting {
                    seq,
                    if_rev,
                    setting_id: id16(settings, "settingId")?,
                    if_setting_rev: SettingRev::new(0).unwrap(),
                    change,
                }
            }
            _ => return Ok(None),
        }))
    };

    if method == "GetOperation" {
        let original = write(seq()?)?.ok_or("originalMethod 不是写方法")?;
        return Pending::for_query(id, &original).map_err(|e| format!("{e:?}"));
    }
    let request = match method {
        "BindTarget" => Request::BindTarget,
        "GetSlot" => Request::GetSlot,
        "GetKey" => Request::GetKey {
            read_id: placeholder_id(),
            expected_credential_rev: CredentialRev::new(decimal(ctx, "expectedCredentialRev")?)
                .map_err(|e| e.to_string())?,
        },
        "ListSettings" => Request::ListSettings {
            cursor: cursor.as_ref(),
            limit: limit(settings)?,
        },
        "PreviewConfig" => Request::PreviewConfig {
            setting_id: id16(settings, "settingId")?,
        },
        "ListSettingModels" => Request::ListSettingModels {
            setting_id: id16(settings, "settingId")?,
            cursor: cursor.as_ref(),
            limit: limit(settings)?,
        },
        _ => write(seq()?)?.ok_or_else(|| format!("未知方法 {method}"))?,
    };
    Pending::new(id, &target, &request).map_err(|e| format!("{e:?}"))
}

/// 只给出 KeyScout 判定的种类与关键版本，不输出 Key、标签或游标内容。
pub fn scout_kind(got: &Result<keyscout_core::Response, keyscout_core::DecodeError>) -> String {
    use keyscout_core::{DecodeError, Outcome, Response as S, WriteStatus as W};
    match got {
        Err(DecodeError::Invalid) => "invalid BAD_REQUEST".into(),
        Err(DecodeError::TooLarge) => "invalid LIMIT_EXCEEDED".into(),
        Ok(S::Error(c)) => format!("error {}", c.wire_name()),
        Ok(S::Bound) => "bound".into(),
        Ok(S::Slot(_)) => "slot".into(),
        Ok(S::KeyRead { .. }) => "keyRead".into(),
        Ok(S::SettingsPage(_)) => "settingsPage".into(),
        Ok(S::Setting(_)) => "setting".into(),
        Ok(S::ModelsPage(_)) => "settingModelsPage".into(),
        Ok(S::Write(W::NotSeen)) => "notSeen".into(),
        Ok(S::Write(W::OutcomeExpired)) => "outcomeExpired".into(),
        Ok(S::Write(W::Complete(o))) => match o {
            Outcome::Conflict => "conflict".into(),
            Outcome::Acquired { rev, lease_id } => {
                format!("complete rev={rev} lease={:?}", Some(*lease_id.as_bytes()))
            }
            Outcome::Revised { rev } => format!("complete rev={rev} lease=None"),
            Outcome::SettingCreated { .. } | Outcome::UpdatedSetting { .. } => {
                "settingComplete".into()
            }
        },
    }
}
