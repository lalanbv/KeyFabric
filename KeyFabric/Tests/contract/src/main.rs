#![forbid(unsafe_code)]

use std::process::ExitCode;

use keyfabric_contract_check::{Accepted, MAX_BODY_BYTES, REVISION, evaluate};
use serde::Deserialize;

const SCHEMA: &str = include_str!("../../../Contracts/keyfabric/0/request-schema.json");
const VECTORS: &str = include_str!("../../../Contracts/keyfabric/0/request-vectors.json");

#[derive(Deserialize)]
struct SchemaRevision {
    revision: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Fixtures {
    revision: String,
    test_mac_key_hex: String,
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Vector {
    name: String,
    prefix_hex: String,
    body: Option<String>,
    body_hex: Option<String>,
    #[serde(default)]
    pad_after_open: usize,
    expect: Expected,
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields, rename_all_fields = "camelCase")]
enum Expected {
    Rejected {
        error: String,
    },
    MethodOnly {
        method: String,
    },
    Write {
        method: String,
        canonical_hex: String,
        mac_hex: String,
    },
}

impl Vector {
    fn body_bytes(&self) -> Option<Vec<u8>> {
        let body = match (&self.body, &self.body_hex) {
            (Some(text), None) => text.as_bytes().to_vec(),
            (None, Some(raw)) => hex::decode(raw).ok()?,
            _ => return None,
        };
        if self.pad_after_open == 0 {
            return Some(body);
        }
        let length = body.len().checked_add(self.pad_after_open)?;
        let [first, rest @ ..] = body.as_slice() else {
            return None;
        };
        if length > MAX_BODY_BYTES as usize + 1 {
            return None;
        }
        let mut padded = Vec::with_capacity(length);
        padded.push(*first);
        padded.resize(1 + self.pad_after_open, b' ');
        padded.extend_from_slice(rest);
        Some(padded)
    }

    fn matches(&self, fixture_key: &[u8]) -> bool {
        let (Ok(prefix), Some(body)) = (hex::decode(&self.prefix_hex), self.body_bytes()) else {
            return false;
        };
        match (&self.expect, evaluate(&prefix, &body)) {
            (Expected::Rejected { error }, Err(actual)) => error == actual.code(),
            (
                Expected::MethodOnly { method },
                Ok(Accepted {
                    method: actual,
                    write: None,
                }),
            ) => method == actual,
            (
                Expected::Write {
                    method,
                    canonical_hex,
                    mac_hex,
                },
                Ok(Accepted {
                    method: actual,
                    write: Some(write),
                }),
            ) => {
                let mut mac = [0; 32];
                method == actual
                    && hex::encode(write.as_bytes()) == *canonical_hex
                    && !mac_hex.bytes().any(|byte| byte.is_ascii_uppercase())
                    && hex::decode_to_slice(mac_hex, &mut mac).is_ok()
                    && write.verify_mac(fixture_key, &mac)
            }
            _ => false,
        }
    }
}

fn load_fixtures() -> Option<(Fixtures, Vec<u8>)> {
    let schema: SchemaRevision = serde_json::from_str(SCHEMA).ok()?;
    let fixtures: Fixtures = serde_json::from_str(VECTORS).ok()?;
    if schema.revision != REVISION || fixtures.revision != REVISION || fixtures.vectors.is_empty() {
        return None;
    }
    let fixture_key = hex::decode(&fixtures.test_mac_key_hex).ok()?;
    Some((fixtures, fixture_key))
}

fn check_vectors(fixtures: &Fixtures, fixture_key: &[u8]) -> ExitCode {
    let mut passed = 0;
    for vector in &fixtures.vectors {
        if vector.matches(fixture_key) {
            passed += 1;
        } else {
            eprintln!("Rust: mismatch in {}", vector.name);
        }
    }
    let total = fixtures.vectors.len();
    println!("Rust: {passed}/{total} request vectors passed");
    if passed == total {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn main() -> ExitCode {
    let Some((fixtures, fixture_key)) = load_fixtures() else {
        eprintln!("Rust: invalid or incompatible fixture set");
        return ExitCode::FAILURE;
    };
    check_vectors(&fixtures, &fixture_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_fixed_vectors_match() {
        assert_eq!(main(), ExitCode::SUCCESS);
    }

    #[test]
    fn wrong_golden_mac_fails_the_runner() {
        let (mut fixtures, fixture_key) = load_fixtures().unwrap();
        let mac_hex = fixtures
            .vectors
            .iter_mut()
            .find_map(|vector| match &mut vector.expect {
                Expected::Write { mac_hex, .. } => Some(mac_hex),
                _ => None,
            })
            .unwrap();
        let mut bad_mac = [0; 32];
        hex::decode_to_slice(mac_hex.as_bytes(), &mut bad_mac).unwrap();
        bad_mac[0] ^= 1;
        *mac_hex = hex::encode(bad_mac);
        assert_eq!(check_vectors(&fixtures, &fixture_key), ExitCode::FAILURE);
    }
}
