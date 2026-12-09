use serde::{Deserialize, Deserializer, de::Error as _};
use serde_json::value::RawValue;

use super::{
    Accepted, CanonicalWrite, Envelope, Id16, Positive, Rejection, Text, Version, append_sized,
    parse,
};

#[derive(Deserialize)]
#[serde(transparent)]
pub(crate) struct SettingRev(#[serde(deserialize_with = "read_setting_rev")] pub(crate) u64);

#[derive(Deserialize)]
#[serde(transparent)]
struct Label(#[serde(deserialize_with = "read_label")] String);

#[derive(Deserialize)]
#[serde(transparent)]
struct SettingsLimit(#[serde(deserialize_with = "read_limit")] ());

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListSettings {
    #[serde(rename = "cursor", deserialize_with = "read_cursor")]
    _cursor: (),
    #[serde(rename = "limit")]
    _limit: SettingsLimit,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PreviewConfig {
    #[serde(rename = "settingId")]
    _setting_id: Id16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListSettingModels {
    #[serde(rename = "settingId")]
    _setting_id: Id16,
    #[serde(rename = "cursor", deserialize_with = "read_cursor")]
    _cursor: (),
    #[serde(rename = "limit")]
    _limit: SettingsLimit,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct CreateSetting {
    seq: Positive,
    if_rev: Version,
    label: Label,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct CopySetting {
    seq: Positive,
    if_rev: Version,
    setting_id: Id16,
    if_setting_rev: SettingRev,
    label: Label,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct UpdateOwnSetting<'frame> {
    seq: Positive,
    if_rev: Version,
    setting_id: Id16,
    if_setting_rev: SettingRev,
    #[serde(borrow)]
    change: &'frame RawValue,
}

#[derive(Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum Change {
    Rename {
        label: Label,
    },
    AddModel {
        #[serde(deserialize_with = "read_model_id")]
        provider_model_id: String,
        label: Label,
        operations: Vec<String>,
    },
    RenameModel {
        model_entry_id: Id16,
        label: Label,
    },
    SetModelEnabled {
        model_entry_id: Id16,
        enabled: bool,
    },
    RemoveModel {
        model_entry_id: Id16,
    },
}

pub(super) fn evaluate(request: &Envelope<'_>) -> Result<Accepted, Rejection> {
    let params = request.params.get();
    let (method, write) = match request.method.0.as_ref() {
        "ListSettings" => {
            parse::<ListSettings>(params)?;
            ("ListSettings", None)
        }
        "PreviewConfig" => {
            parse::<PreviewConfig>(params)?;
            ("PreviewConfig", None)
        }
        "ListSettingModels" => {
            parse::<ListSettingModels>(params)?;
            ("ListSettingModels", None)
        }
        "CreateSetting" => {
            let params: CreateSetting = parse(params)?;
            let label = params.label.0.as_bytes();
            let mut bytes = request.write_header(params.seq, 5, params.if_rev, 2 + label.len());
            append_sized(&mut bytes, label);
            ("CreateSetting", Some(CanonicalWrite(bytes)))
        }
        "CopySetting" => {
            let params: CopySetting = parse(params)?;
            let label = params.label.0.as_bytes();
            let mut bytes = request.write_header(params.seq, 6, params.if_rev, 26 + label.len());
            bytes.extend_from_slice(&params.setting_id.0);
            bytes.extend_from_slice(&params.if_setting_rev.0.to_be_bytes());
            append_sized(&mut bytes, label);
            ("CopySetting", Some(CanonicalWrite(bytes)))
        }
        "UpdateOwnSetting" => {
            let params: UpdateOwnSetting<'_> = parse(params)?;
            if !params.change.get().starts_with('{') {
                return Err(Rejection::BadRequest);
            }
            let change: Change = parse(params.change.get())?;
            let mut bytes = request.write_header(params.seq, 7, params.if_rev, 24);
            bytes.extend_from_slice(&params.setting_id.0);
            bytes.extend_from_slice(&params.if_setting_rev.0.to_be_bytes());
            change.append(&mut bytes)?;
            ("UpdateOwnSetting", Some(CanonicalWrite(bytes)))
        }
        _ => return Err(Rejection::BadRequest),
    };
    Ok(Accepted { method, write })
}

impl Change {
    fn append(&self, bytes: &mut Vec<u8>) -> Result<(), Rejection> {
        match self {
            Self::Rename { label } => {
                bytes.push(1);
                append_sized(bytes, label.0.as_bytes());
            }
            Self::AddModel {
                provider_model_id,
                label,
                operations,
            } => {
                let operations = operation_set(operations)?;
                bytes.push(2);
                append_sized(bytes, provider_model_id.as_bytes());
                append_sized(bytes, label.0.as_bytes());
                bytes.push(operations.count_ones() as u8);
                bytes.extend((1..=5).filter(|tag| operations & (1 << tag) != 0));
            }
            Self::RenameModel {
                model_entry_id,
                label,
            } => {
                bytes.push(3);
                bytes.extend_from_slice(&model_entry_id.0);
                append_sized(bytes, label.0.as_bytes());
            }
            Self::SetModelEnabled {
                model_entry_id,
                enabled,
            } => {
                bytes.push(4);
                bytes.extend_from_slice(&model_entry_id.0);
                bytes.push(u8::from(*enabled));
            }
            Self::RemoveModel { model_entry_id } => {
                bytes.push(5);
                bytes.extend_from_slice(&model_entry_id.0);
            }
        }
        Ok(())
    }
}

pub(crate) fn operation_set(values: &[String]) -> Result<u8, Rejection> {
    if !(1..=5).contains(&values.len()) {
        return Err(Rejection::BadRequest);
    }
    let mut tags = 0;
    for value in values {
        let tag = match value.as_str() {
            "openai.responses" => 1,
            "openai.chat_completions" => 2,
            "anthropic.messages" => 3,
            "gemini.generate_content" => 4,
            "gemini.embed_content" => 5,
            _ => return Err(Rejection::BadRequest),
        };
        let bit = 1 << tag;
        if tags & bit != 0 {
            return Err(Rejection::BadRequest);
        }
        tags |= bit;
    }
    Ok(tags)
}

fn read_setting_rev<'frame, D: Deserializer<'frame>>(input: D) -> Result<u64, D::Error> {
    let Version(value) = Version::deserialize(input)?;
    if value == u64::MAX {
        return Err(D::Error::custom("settingRev out of range"));
    }
    Ok(value)
}

pub(crate) const MAX_PAGE_ITEMS: u8 = 16;

fn read_limit<'frame, D: Deserializer<'frame>>(input: D) -> Result<(), D::Error> {
    if !(1..=MAX_PAGE_ITEMS).contains(&u8::deserialize(input)?) {
        return Err(D::Error::custom("limit out of range"));
    }
    Ok(())
}

pub(crate) fn valid_cursor(value: Option<&str>) -> bool {
    value.is_none_or(|token| {
        (1..=256).contains(&token.len()) && token.bytes().all(|byte| byte.is_ascii_graphic())
    })
}

fn read_cursor<'frame, D: Deserializer<'frame>>(input: D) -> Result<(), D::Error> {
    let cursor = Option::<Text<'_>>::deserialize(input)?;
    if !valid_cursor(cursor.as_ref().map(|text| text.0.as_ref())) {
        return Err(D::Error::custom("invalid cursor"));
    }
    Ok(())
}

fn read_label<'frame, D: Deserializer<'frame>>(input: D) -> Result<String, D::Error> {
    read_bounded_text(input, 64)
}

fn read_model_id<'frame, D: Deserializer<'frame>>(input: D) -> Result<String, D::Error> {
    read_bounded_text(input, 256)
}

pub(crate) fn valid_settings_text(value: &str, maximum: usize) -> bool {
    (1..=maximum).contains(&value.len()) && !value.chars().any(|character| character.is_control() || matches!(character as u32, 0x061c | 0x200e..=0x200f | 0x202a..=0x202e | 0x2066..=0x2069))
}

fn read_bounded_text<'frame, D: Deserializer<'frame>>(
    input: D,
    maximum: usize,
) -> Result<String, D::Error> {
    let text = String::deserialize(input)?;
    if !valid_settings_text(&text, maximum) {
        return Err(D::Error::custom("invalid settings text"));
    }
    Ok(text)
}
