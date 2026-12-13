//! KeyNexus 五类配对材料单文档解码对 `pairing-materials-1` 公共向量的对照。
//!
//! 被测入口只有 `keynexus_host::wire` 的公开解码函数。解码器逐份检查单个文档，
//! 因此对照范围按向量本身划分：
//!
//! - **单文档向量**（只含一份文档，且预期不是 `FORBIDDEN`）：有效则须解码成功，
//!   无效则须以同一错误码拒绝；
//! - **多文档有效向量**：整组有效意味着每份文档单独有效，逐份须解码成功；
//! - **其余向量**（`FORBIDDEN`，或多文档无效）取决于文档之间或与可信目标的关系，
//!   属于捆绑检查，不在单文档解码范围内，只计数。

use keyfabric_interop_check::{PAIRING_REVISION, PAIRING_VECTORS, body_bytes, load_vectors, name};
use keynexus_host::wire::{
    WireErrorCode, decode_binding_confirmation_json, decode_directed_target_json,
    decode_pairing_approval_json, decode_pairing_offer_json, decode_registry_candidate_json,
};
use serde_json::Value;

const DOCUMENT_KINDS: [&str; 5] = ["registry", "locator", "offer", "approval", "binding"];

/// 用 KeyNexus 解码一份文档。`registry` 附带向量的 `registryName` 一并核对文件名；
/// `locator` 在向量给出 `expectedTarget` 时核对解出的 `(instanceId, epoch)`。
fn decode(kind: &str, body: &[u8], vector: &Value) -> Result<(), String> {
    let code = |error: WireErrorCode| error.as_wire_str().to_owned();
    match kind {
        "registry" => {
            decode_registry_candidate_json(body, vector["registryName"].as_str()).map_err(code)?;
        }
        "locator" => {
            let target = decode_directed_target_json(body).map_err(code)?;
            let expected = &vector["expectedTarget"];
            if !expected.is_null()
                && vector["expect"]["kind"] == "valid"
                && (expected["instanceId"].as_str() != Some(&target.instance_id.to_base64url())
                    || expected["epoch"].as_str() != Some(&target.epoch.to_base64url()))
            {
                return Err("解出的目标与 expectedTarget 不同".to_owned());
            }
        }
        "offer" => {
            decode_pairing_offer_json(body).map_err(code)?;
        }
        "approval" => {
            decode_pairing_approval_json(body).map_err(code)?;
        }
        "binding" => {
            decode_binding_confirmation_json(body).map_err(code)?;
        }
        other => panic!("{}: 未知文档类型 {other}", name(vector)),
    }
    Ok(())
}

fn documents(vector: &Value) -> Vec<(&'static str, Vec<u8>)> {
    let docs = vector["documents"]
        .as_object()
        .expect("每条向量须有 documents");
    for key in docs.keys() {
        assert!(
            DOCUMENT_KINDS.contains(&key.as_str()),
            "{}: 未知文档类型 {key}",
            name(vector)
        );
    }
    DOCUMENT_KINDS
        .iter()
        .filter_map(|kind| {
            let doc = docs.get(*kind)?;
            Some((*kind, body_bytes(doc, name(vector))))
        })
        .collect()
}

#[test]
fn single_document_vectors_decode_like_the_contract() {
    let vectors = load_vectors(PAIRING_VECTORS, PAIRING_REVISION);
    let (mut single, mut bundle_valid, mut bundle_only) = (0usize, 0usize, 0usize);
    let mut bundles_passed = 0usize;
    let (mut single_failures, mut bundle_failures) = (Vec::new(), Vec::new());
    for vector in &vectors {
        let docs = documents(vector);
        assert!(!docs.is_empty(), "{}: 配对向量缺少文档", name(vector));
        let valid = match vector["expect"]["kind"].as_str() {
            Some("valid") => true,
            Some("invalid") => false,
            _ => panic!("{}: expect.kind 须为 valid 或 invalid", name(vector)),
        };
        let code = vector["expect"]["code"].as_str();
        if docs.len() == 1 && code != Some("FORBIDDEN") {
            single += 1;
            let (kind, body) = &docs[0];
            let outcome = decode(kind, body, vector);
            let problem = match (valid, outcome) {
                (true, Ok(())) => None,
                (true, Err(got)) => Some(format!("{kind} 预期有效，实际 {got}")),
                (false, Err(got)) if Some(got.as_str()) == code => None,
                (false, Err(got)) => Some(format!("{kind} 预期 {code:?}，实际 {got}")),
                (false, Ok(())) => Some(format!("{kind} 预期 {code:?}，实际解码成功")),
            };
            if let Some(problem) = problem {
                single_failures.push(format!("{}: {problem}", name(vector)));
            }
        } else if valid {
            bundle_valid += 1;
            let before = bundle_failures.len();
            for (kind, body) in &docs {
                if let Err(got) = decode(kind, body, vector) {
                    bundle_failures.push(format!(
                        "{}: 有效捆绑中的 {kind} 被拒绝 {got}",
                        name(vector)
                    ));
                }
            }
            // 一个捆绑可产生多条文档诊断，成功数按整组统计，避免重复扣减和下溢。
            if bundle_failures.len() == before {
                bundles_passed += 1;
            }
        } else {
            bundle_only += 1;
        }
    }
    println!(
        "KeyNexus pairing decode: single-document {}/{single}, valid bundles {}/{bundle_valid}, bundle-only (outside decoder scope) {bundle_only}",
        single - single_failures.len(),
        bundles_passed,
    );
    assert_eq!(single + bundle_valid + bundle_only, vectors.len());
    assert!(single > 0, "向量文件中没有单文档向量");
    single_failures.extend(bundle_failures);
    assert!(single_failures.is_empty(), "{}", single_failures.join("\n"));
}
