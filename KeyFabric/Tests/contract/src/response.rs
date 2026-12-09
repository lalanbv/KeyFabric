use std::num::NonZeroU64;

use serde::{Deserialize, Deserializer, Serialize, de::IntoDeserializer};
use serde_json::value::RawValue;

use crate::{
    Id16, Positive, Rejection, Text, Version, credential, decode_frame, parse, parse_decimal,
};

mod settings;
mod slot;

pub const REVISION: &str = "credential-responses-4";

#[derive(Clone, Copy)]
enum WriteMethod {
    Acquire,
    Rotate,
    Renew,
    Release,
    CreateSetting,
    CopySetting([u8; 16]),
    UpdateOwnSetting {
        setting_id: [u8; 16],
        adds_model: bool,
    },
}

impl WriteMethod {
    fn parse(method: &str, context: Option<&RawValue>) -> Option<Self> {
        match (method, context) {
            ("Acquire", None) => Some(Self::Acquire),
            ("Rotate", None) => Some(Self::Rotate),
            ("Renew", None) => Some(Self::Renew),
            ("Release", None) => Some(Self::Release),
            ("CreateSetting", None) => Some(Self::CreateSetting),
            ("CopySetting", Some(context)) => {
                Some(Self::CopySetting(settings::requested_id(context).ok()?))
            }
            ("UpdateOwnSetting", Some(context)) => {
                let (setting_id, adds_model) = settings::requested_update(context).ok()?;
                Some(Self::UpdateOwnSetting {
                    setting_id,
                    adds_model,
                })
            }
            _ => None,
        }
    }
}

enum Request {
    BindTarget,
    GetSlot(slot::Target),
    GetKey(NonZeroU64),
    ReadSettings(settings::Read),
    Write {
        method: WriteMethod,
        seq: NonZeroU64,
    },
    GetOperation {
        original_method: WriteMethod,
        seq: NonZeroU64,
    },
}

pub struct Context {
    id: NonZeroU64,
    request: Request,
}

impl Context {
    pub fn new(
        method: &str,
        id: &str,
        seq: Option<&str>,
        original_method: Option<&str>,
        target: Option<&RawValue>,
        expected_credential_rev: Option<&str>,
        settings: Option<&RawValue>,
    ) -> Option<Self> {
        let id = NonZeroU64::new(parse_decimal(id)?)?;
        let request = match (
            method,
            seq,
            original_method,
            target,
            expected_credential_rev,
            settings,
        ) {
            ("BindTarget", None, None, None, None, None) => Request::BindTarget,
            ("GetSlot", None, None, Some(target), None, None) => {
                Request::GetSlot(slot::Target::decode(target).ok()?)
            }
            ("GetKey", None, None, None, Some(expected_revision), None) => {
                let revision = NonZeroU64::new(parse_decimal(expected_revision)?)?;
                if revision.get() == u64::MAX {
                    return None;
                }
                Request::GetKey(revision)
            }
            ("GetOperation", Some(seq), Some(original_method), None, None, settings) => {
                Request::GetOperation {
                    original_method: WriteMethod::parse(original_method, settings)?,
                    seq: NonZeroU64::new(parse_decimal(seq)?)?,
                }
            }
            (method, Some(seq), None, None, None, settings) => Request::Write {
                method: WriteMethod::parse(method, settings)?,
                seq: NonZeroU64::new(parse_decimal(seq)?)?,
            },
            (method, None, None, None, None, Some(settings)) => {
                Request::ReadSettings(settings::Read::parse(method, settings)?)
            }
            _ => return None,
        };
        Some(Self { id, request })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    BadRequest,
    Forbidden,
    Busy,
    LimitExceeded,
    Unavailable,
    SeqGap,
    SeqReuse,
    OutcomeExpired,
    CursorStale,
    Conflict,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Accepted {
    Bound,
    Slot,
    KeyRead,
    SettingsPage,
    Setting,
    SettingModelsPage,
    SettingComplete,
    Complete {
        rev: u64,
        lease_id: Option<[u8; 16]>,
    },
    Conflict,
    NotSeen,
    OutcomeExpired,
    Error(ErrorCode),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ErrorObject {
    #[serde(deserialize_with = "string_enum")]
    code: ErrorCode,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum Status {
    Complete,
    NotSeen,
    OutcomeExpired,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Acquired {
    rev: Version,
    lease_id: Id16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Revision {
    rev: Version,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct KeyRead<'frame> {
    credential_rev: Positive,
    #[serde(borrow)]
    api_key: Text<'frame>,
}

pub fn evaluate(prefix: &[u8], body: &[u8], context: &Context) -> Result<Accepted, Rejection> {
    let text = decode_frame(prefix, body)?;
    let response: Envelope<'_> = parse(text)?;
    if response.id.0 != context.id {
        return Err(Rejection::BadRequest);
    }

    match (response.result.0, response.error.0) {
        (None, Some(error)) => decode_error(error, &context.request),
        (Some(result), None) => decode_result(result, &context.request),
        _ => Err(Rejection::BadRequest),
    }
}

// Each present value is captured literally, including null. A missing field
// alone gets the default. This also preserves Serde's duplicate-field checks.
#[derive(Default)]
struct Present<'frame>(Option<&'frame RawValue>);

impl<'frame: 'out, 'out> Deserialize<'frame> for Present<'out> {
    fn deserialize<D: Deserializer<'frame>>(deserializer: D) -> Result<Self, D::Error> {
        <&RawValue>::deserialize(deserializer).map(|value| Self(Some(value)))
    }
}

fn string_enum<'frame, D: Deserializer<'frame>, T: Deserialize<'frame>>(
    deserializer: D,
) -> Result<T, D::Error> {
    let Text(text) = Text::deserialize(deserializer)?;
    T::deserialize(text.as_ref().into_deserializer())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope<'frame> {
    id: Positive,
    #[serde(borrow, default)]
    result: Present<'frame>,
    #[serde(borrow, default)]
    error: Present<'frame>,
}

fn object<'frame, T: Deserialize<'frame>>(raw: &'frame RawValue) -> Result<T, Rejection> {
    if !raw.get().starts_with('{') {
        return Err(Rejection::BadRequest);
    }
    parse(raw.get())
}

fn decode_error(raw: &RawValue, request: &Request) -> Result<Accepted, Rejection> {
    use ErrorCode::*;

    let ErrorObject { code } = object(raw)?;
    let allowed = match code {
        BadRequest | Forbidden | Busy | LimitExceeded | Unavailable => true,
        SeqGap => matches!(
            request,
            Request::Write { .. } | Request::GetOperation { .. }
        ),
        SeqReuse | OutcomeExpired => matches!(request, Request::Write { .. }),
        CursorStale => matches!(request, Request::ReadSettings(settings) if settings.has_cursor()),
        Conflict => false,
    };
    if allowed {
        Ok(Accepted::Error(code))
    } else {
        Err(Rejection::BadRequest)
    }
}

fn decode_result(raw: &RawValue, request: &Request) -> Result<Accepted, Rejection> {
    let (method, expected_seq, is_query) = match *request {
        Request::BindTarget => {
            object::<Empty>(raw)?;
            return Ok(Accepted::Bound);
        }
        Request::GetSlot(ref target) => {
            slot::validate(raw, target)?;
            return Ok(Accepted::Slot);
        }
        Request::GetKey(expected_revision) => {
            let key_read: KeyRead<'_> = object(raw)?;
            if key_read.credential_rev.0 != expected_revision {
                return Err(Rejection::BadRequest);
            }
            credential(&key_read.api_key.0)?;
            return Ok(Accepted::KeyRead);
        }
        Request::ReadSettings(ref settings) => return settings.validate(raw),
        Request::Write { method, seq } => (method, seq, false),
        Request::GetOperation {
            original_method,
            seq,
        } => (original_method, seq, true),
    };

    let operation: OperationResult<'_> = object(raw)?;
    if operation.seq.0 != expected_seq {
        return Err(Rejection::BadRequest);
    }

    match (operation.status, operation.outcome.0) {
        (Status::Complete, Some(outcome)) => decode_outcome(outcome, method),
        (Status::NotSeen, None) if is_query => Ok(Accepted::NotSeen),
        (Status::OutcomeExpired, None) if is_query => Ok(Accepted::OutcomeExpired),
        _ => Err(Rejection::BadRequest),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OperationResult<'frame> {
    #[serde(deserialize_with = "string_enum")]
    status: Status,
    seq: Positive,
    #[serde(borrow, default)]
    outcome: Present<'frame>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OperationOutcome<'frame> {
    #[serde(borrow, default)]
    result: Present<'frame>,
    #[serde(borrow, default)]
    error: Present<'frame>,
}

fn decode_outcome(raw: &RawValue, method: WriteMethod) -> Result<Accepted, Rejection> {
    let outcome: OperationOutcome<'_> = object(raw)?;
    let result = match (outcome.result.0, outcome.error.0) {
        (Some(result), None) => result,
        (None, Some(error)) => {
            let ErrorObject { code } = object(error)?;
            return if code == ErrorCode::Conflict {
                Ok(Accepted::Conflict)
            } else {
                Err(Rejection::BadRequest)
            };
        }
        _ => return Err(Rejection::BadRequest),
    };

    let (revision_number, lease_id) = match method {
        WriteMethod::Acquire => {
            let Acquired { rev, lease_id } = object(result)?;
            (rev.0, Some(lease_id.0))
        }
        WriteMethod::Rotate | WriteMethod::Renew | WriteMethod::Release => {
            let Revision { rev } = object(result)?;
            (rev.0, None)
        }
        WriteMethod::CreateSetting
        | WriteMethod::CopySetting(_)
        | WriteMethod::UpdateOwnSetting { .. } => {
            settings::validate_receipt(result, method)?;
            return Ok(Accepted::SettingComplete);
        }
    };
    if !(1..u64::MAX).contains(&revision_number) {
        return Err(Rejection::BadRequest);
    }
    Ok(Accepted::Complete {
        rev: revision_number,
        lease_id,
    })
}
