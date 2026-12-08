#![forbid(unsafe_code)]

use std::process::ExitCode;

use keyfabric_contract_check::pairing::{
    Documents, ExpectedTarget, MAX_MATERIAL_BYTES, REVISION, evaluate,
};
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};

const SCHEMA: &str = include_str!("../../../../Contracts/keyfabric/0/pairing-schema.json");
const VECTORS: &str = include_str!("../../../../Contracts/keyfabric/0/pairing-vectors.json");

#[derive(Deserialize)]
struct SchemaRevision {
    revision: String,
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
    #[serde(default, deserialize_with = "present")]
    registry_name: Option<String>,
    #[serde(default, deserialize_with = "present")]
    expected_target: Option<ExpectedTarget>,
    documents: VectorDocuments,
    expect: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VectorDocuments {
    #[serde(default, deserialize_with = "present")]
    registry: Option<Body>,
    #[serde(default, deserialize_with = "present")]
    locator: Option<Body>,
    #[serde(default, deserialize_with = "present")]
    offer: Option<Body>,
    #[serde(default, deserialize_with = "present")]
    approval: Option<Body>,
    #[serde(default, deserialize_with = "present")]
    binding: Option<Body>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Body {
    #[serde(default, deserialize_with = "present")]
    body: Option<String>,
    #[serde(default, deserialize_with = "present")]
    body_hex: Option<String>,
    #[serde(default)]
    pad_after_open: usize,
}

fn present<'input, D: Deserializer<'input>, T: Deserialize<'input>>(
    input: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(input).map(Some)
}

impl Body {
    fn bytes(&self) -> Option<Vec<u8>> {
        let mut body = match (&self.body, &self.body_hex) {
            (Some(text), None) => text.as_bytes().to_vec(),
            (None, Some(hex)) => hex::decode(hex).ok()?,
            _ => return None,
        };
        if self.pad_after_open > 0 {
            let length = body.len().checked_add(self.pad_after_open)?;
            if body.is_empty() || length > MAX_MATERIAL_BYTES + 1 {
                return None;
            }
            body.splice(1..1, std::iter::repeat_n(b' ', self.pad_after_open));
        }
        Some(body)
    }
}

fn optional_bytes(body: Option<&Body>) -> Option<Option<Vec<u8>>> {
    match body {
        Some(body) => body.bytes().map(Some),
        None => Some(None),
    }
}

impl Vector {
    fn actual(&self) -> Option<Value> {
        let registry = optional_bytes(self.documents.registry.as_ref())?;
        let locator = optional_bytes(self.documents.locator.as_ref())?;
        let offer = optional_bytes(self.documents.offer.as_ref())?;
        let approval = optional_bytes(self.documents.approval.as_ref())?;
        let binding = optional_bytes(self.documents.binding.as_ref())?;
        let documents = Documents {
            registry: registry.as_deref(),
            locator: locator.as_deref(),
            offer: offer.as_deref(),
            approval: approval.as_deref(),
            binding: binding.as_deref(),
        };
        let actual = match evaluate(
            documents,
            self.registry_name.as_deref(),
            self.expected_target.as_ref(),
        ) {
            Ok(()) => json!({"kind": "valid"}),
            Err(rejection) => json!({"kind": "invalid", "code": rejection.code()}),
        };
        Some(actual)
    }
}

fn load_fixtures() -> Option<Fixtures> {
    let schema: SchemaRevision = serde_json::from_str(SCHEMA).ok()?;
    let fixtures: Fixtures = serde_json::from_str(VECTORS).ok()?;
    if schema.revision != REVISION || fixtures.revision != REVISION || fixtures.vectors.is_empty() {
        return None;
    }
    Some(fixtures)
}

fn main() -> ExitCode {
    let Some(fixtures) = load_fixtures() else {
        eprintln!("Rust: invalid or incompatible pairing fixture set");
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
    println!("Rust: {passed}/{total} pairing vectors passed");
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
