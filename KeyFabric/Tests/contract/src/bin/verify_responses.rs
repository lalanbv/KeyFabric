#![forbid(unsafe_code)]

use std::process::ExitCode;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use keyfabric_contract_check::{
    MAX_BODY_BYTES, REVISION as REQUEST_REVISION,
    response::{Accepted, Context, REVISION, evaluate},
};
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json, value::RawValue};

const SCHEMA: &str = include_str!("../../../../Contracts/keyfabric/0/response-schema.json");
const VECTORS: &str = include_str!("../../../../Contracts/keyfabric/0/response-vectors.json");

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SchemaRevision {
    revision: String,
    request_revision: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixtures {
    revision: String,
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Vector {
    name: String,
    context: FixtureContext,
    prefix_hex: String,
    #[serde(default, deserialize_with = "optional_field")]
    body: Option<String>,
    #[serde(default, deserialize_with = "optional_field")]
    body_hex: Option<String>,
    #[serde(default)]
    pad_after_open: usize,
    expect: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct FixtureContext {
    method: String,
    id: String,
    #[serde(default, deserialize_with = "optional_field")]
    seq: Option<String>,
    #[serde(default, deserialize_with = "optional_field")]
    original_method: Option<String>,
    #[serde(default, deserialize_with = "optional_field")]
    target: Option<Box<RawValue>>,
    #[serde(default, deserialize_with = "optional_field")]
    expected_credential_rev: Option<String>,
    #[serde(default, deserialize_with = "optional_field")]
    settings: Option<Box<RawValue>>,
}

fn optional_field<'fixture, D: Deserializer<'fixture>, T: Deserialize<'fixture>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

impl Vector {
    fn body_bytes(&self) -> Option<Vec<u8>> {
        let mut body = match (&self.body, &self.body_hex) {
            (Some(text), None) => text.as_bytes().to_vec(),
            (None, Some(raw)) => hex::decode(raw).ok()?,
            _ => return None,
        };
        if self.pad_after_open > 0 {
            let length = body.len().checked_add(self.pad_after_open)?;
            if body.first() != Some(&b'{') || length > MAX_BODY_BYTES as usize + 1 {
                return None;
            }
            body.splice(1..1, std::iter::repeat_n(b' ', self.pad_after_open));
        }
        Some(body)
    }

    fn actual(&self) -> Option<Value> {
        let context = Context::new(
            &self.context.method,
            &self.context.id,
            self.context.seq.as_deref(),
            self.context.original_method.as_deref(),
            self.context.target.as_deref(),
            self.context.expected_credential_rev.as_deref(),
            self.context.settings.as_deref(),
        )?;
        let prefix = hex::decode(&self.prefix_hex).ok()?;
        let body = self.body_bytes()?;
        let actual = match evaluate(&prefix, &body, &context) {
            Ok(Accepted::Bound) => json!({"kind": "bound"}),
            Ok(Accepted::Slot) => json!({"kind": "slot"}),
            Ok(Accepted::KeyRead) => json!({"kind": "keyRead"}),
            Ok(Accepted::SettingsPage) => json!({"kind": "settingsPage"}),
            Ok(Accepted::Setting) => json!({"kind": "setting"}),
            Ok(Accepted::SettingModelsPage) => json!({"kind": "settingModelsPage"}),
            Ok(Accepted::SettingComplete) => json!({"kind": "settingComplete"}),
            Ok(Accepted::Complete { rev, lease_id }) => {
                let mut accepted = json!({"kind": "complete", "rev": rev.to_string()});
                if let Some(lease_id) = lease_id {
                    accepted["leaseId"] = json!(URL_SAFE_NO_PAD.encode(lease_id));
                }
                accepted
            }
            Ok(Accepted::Conflict) => json!({"kind": "complete", "code": "CONFLICT"}),
            Ok(Accepted::NotSeen) => json!({"kind": "notSeen"}),
            Ok(Accepted::OutcomeExpired) => json!({"kind": "outcomeExpired"}),
            Ok(Accepted::Error(code)) => json!({"kind": "error", "code": code}),
            Err(rejection) => json!({"kind": "invalid", "code": rejection.code()}),
        };
        Some(actual)
    }
}

fn load_fixtures() -> Option<Fixtures> {
    let schema: SchemaRevision = serde_json::from_str(SCHEMA).ok()?;
    let fixtures: Fixtures = serde_json::from_str(VECTORS).ok()?;
    if schema.revision != REVISION
        || schema.request_revision != REQUEST_REVISION
        || fixtures.revision != REVISION
        || fixtures.vectors.is_empty()
    {
        return None;
    }
    Some(fixtures)
}

fn main() -> ExitCode {
    let Some(fixtures) = load_fixtures() else {
        eprintln!("Rust: invalid or incompatible response fixture set");
        return ExitCode::FAILURE;
    };
    let mut passed = 0;
    for vector in &fixtures.vectors {
        if vector.actual().as_ref() == Some(&vector.expect) {
            passed += 1;
        } else {
            eprintln!("Rust: mismatch in {}", vector.name);
        }
    }
    let total = fixtures.vectors.len();
    println!("Rust: {passed}/{total} response vectors passed");
    if passed == total {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_fixed_vectors_match() {
        assert_eq!(main(), ExitCode::SUCCESS);
    }
}
