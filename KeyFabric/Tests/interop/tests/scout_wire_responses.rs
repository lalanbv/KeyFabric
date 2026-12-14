//! KeyScout 应答解码对 `credential-responses-4` 公共向量的对照。
//!
//! 每条向量的 `context` 先换成 KeyScout 的待答请求（`Pending`），再把帧交给
//! `ResponseDecoder`。判定种类、错误码、`rev` 与 `leaseId` 取自向量的 `expect`。
//! 只打印向量名称，不打印帧或 Key。

use keyfabric_interop_check::{body_bytes, load_vectors, name, unhex};
use keyscout_core::{DecodeError, Outcome, ResponseDecoder, RevealBuffer, WriteStatus};
use keyscout_types::{ErrorCode, Id16};
use serde_json::Value;

const RESPONSE_VECTORS: &str = include_str!("../../../Contracts/keyfabric/0/response-vectors.json");
const RESPONSE_REVISION: &str = "credential-responses-4";

#[path = "support/scout_context.rs"]
mod scout_context;

use scout_context::{R, pending, text};

fn error_code(name: &str) -> R<ErrorCode> {
    ErrorCode::ALL
        .into_iter()
        .find(|c| c.wire_name() == name)
        .ok_or_else(|| format!("未知错误码 {name}"))
}

/// 把向量的 `expect` 与 KeyScout 的判定对照。
fn compare(
    expect: &Value,
    got: &Result<keyscout_core::Response, DecodeError>,
    reveal: &RevealBuffer,
) -> R<()> {
    use keyscout_core::Response as S;
    let kind = text(expect, "kind")?;
    let ok = match (kind, got) {
        ("invalid", Err(e)) => {
            let want = text(expect, "code")?;
            match (want, e) {
                ("BAD_REQUEST", DecodeError::Invalid)
                | ("LIMIT_EXCEEDED", DecodeError::TooLarge) => true,
                _ => return Err(format!("预期拒绝 {want}，实际 {e:?}")),
            }
        }
        (_, Err(e)) => return Err(format!("预期 {kind}，实际拒绝 {e:?}")),
        ("error", Ok(S::Error(code))) => *code == error_code(text(expect, "code")?)?,
        ("bound", Ok(S::Bound)) => true,
        ("slot", Ok(S::Slot(_))) => true,
        ("keyRead", Ok(S::KeyRead { .. })) => !reveal.is_empty(),
        ("settingsPage", Ok(S::SettingsPage(_))) => true,
        ("setting", Ok(S::Setting(_))) => true,
        ("settingModelsPage", Ok(S::ModelsPage(_))) => true,
        ("notSeen", Ok(S::Write(WriteStatus::NotSeen))) => true,
        ("outcomeExpired", Ok(S::Write(WriteStatus::OutcomeExpired))) => true,
        (
            "settingComplete",
            Ok(S::Write(WriteStatus::Complete(
                Outcome::SettingCreated { .. } | Outcome::UpdatedSetting { .. },
            ))),
        ) => true,
        ("complete", Ok(S::Write(WriteStatus::Complete(outcome)))) => {
            match (expect.get("code").and_then(Value::as_str), outcome) {
                (Some("CONFLICT"), Outcome::Conflict) => true,
                (None, Outcome::Acquired { rev, lease_id }) => {
                    Some(*rev) == text(expect, "rev")?.parse().ok()
                        && expect["leaseId"].as_str() == Some(lease_wire(*lease_id).as_str())
                }
                (None, Outcome::Revised { rev }) => {
                    expect.get("leaseId").is_none()
                        && Some(*rev) == text(expect, "rev")?.parse().ok()
                }
                _ => false,
            }
        }
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err(format!(
            "预期 {expect}，实际 {}",
            scout_context::scout_kind(got)
        ))
    }
}

fn lease_wire(id: Id16) -> String {
    String::from_utf8(id.to_wire().to_vec()).unwrap()
}

fn frame(vector: &Value) -> Vec<u8> {
    let mut frame = unhex(vector["prefixHex"].as_str().expect("须有 prefixHex"));
    frame.extend_from_slice(&body_bytes(vector, name(vector)));
    frame
}

#[test]
fn every_response_vector_is_judged_like_the_contract() {
    assert_eq!(keyscout_core::RESPONSE_REVISION, RESPONSE_REVISION);
    let vectors = load_vectors(RESPONSE_VECTORS, RESPONSE_REVISION);
    let mut decoder = ResponseDecoder::new();
    let mut reveal = RevealBuffer::new();
    let mut failures = Vec::new();
    let mut accepted = 0usize;
    for vector in &vectors {
        let outcome = pending(&vector["context"]).and_then(|p| {
            let got = decoder.decode(&frame(vector), &p, &mut reveal);
            accepted += usize::from(got.is_ok());
            let checked = compare(&vector["expect"], &got, &reveal);
            if !matches!(got, Ok(keyscout_core::Response::KeyRead { .. })) && !reveal.is_empty() {
                return Err("非取钥判定后 RevealBuffer 仍有内容".into());
            }
            reveal.clear();
            checked
        });
        if let Err(problem) = outcome {
            failures.push(format!("{}: {problem}", name(vector)));
        }
    }
    println!(
        "KeyScout response decode: {}/{} vectors ({accepted} accepted)",
        vectors.len() - failures.len(),
        vectors.len()
    );
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
