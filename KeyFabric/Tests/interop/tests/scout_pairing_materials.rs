//! KeyScout 配对材料对 `pairing-materials-1` 全部公共向量的对照（KF-11 第五部分）。
//!
//! 被测入口只有 `keyscout_core` 的公开函数，按控制方实际的使用顺序组合：
//!
//! 1. 每份文档先单独解码（登记连同 `registryName`）。任一份超限或不合规，即以该错误码作答，
//!    次序同材料表：登记、定向、提议、批准、绑定说明。
//! 2. 再用 `TrustedTarget`（可信渠道选定的目标）与 `PendingOffer`（控制方自己的提议）核对关联：
//!    定向材料须指向可信目标；提议文件按 `PendingOffer::restore` 载入；批准与绑定说明经
//!    `PendingOffer::import` 导入。登记只是候选，不参与关联。
//!
//! 向量只给出一部分文档时，缺的那部分按已有文档补齐，只取已有文档中的值，因此已有文档之间
//! 的任何不一致仍会被导入检查发现：
//!
//! - 可信目标：用向量的 `expectedTarget`；没有时取第一份带运行期的文档（定向、提议、批准、
//!   绑定说明）的 `(instanceId, epoch)`，以及批准或绑定说明的 `profileId`、`slotId`；
//! - 提议：没有提议文件时，按目标新建一份，`offerId` 取自批准或绑定说明；
//! - 批准：只有绑定说明时，按目标、提议与绑定说明的 `grantId` 合成一份不含能力的批准。
//!
//! 预期只取自向量本身。只打印向量名称，不打印材料。

use keyfabric_interop_check::{PAIRING_REVISION, PAIRING_VECTORS, body_bytes, load_vectors, name};
use keyscout_core::{
    CertificatePin, PAIRING_REVISION as SCOUT_PAIRING_REVISION, PairingError, PendingOffer,
    RuntimeId, TrustedTarget, decode_approval, decode_binding, decode_directed_target,
    decode_offer, decode_registry,
};
use keyscout_types::{Id16, ProfileId};
use serde_json::Value;

const DOCUMENT_KINDS: [&str; 5] = ["registry", "locator", "offer", "approval", "binding"];

struct Docs {
    registry: Option<Vec<u8>>,
    locator: Option<Vec<u8>>,
    offer: Option<Vec<u8>>,
    approval: Option<Vec<u8>>,
    binding: Option<Vec<u8>>,
}

fn documents(vector: &Value) -> Docs {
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
    let get = |kind: &str| docs.get(kind).map(|doc| body_bytes(doc, name(vector)));
    Docs {
        registry: get("registry"),
        locator: get("locator"),
        offer: get("offer"),
        approval: get("approval"),
        binding: get("binding"),
    }
}

fn wire_id(text: &str) -> Id16 {
    Id16::parse_wire(text).expect("expectedTarget 的 ID 须合规")
}

/// 按模块说明组合 KeyScout 的公开入口，返回第一个拒绝。
fn judge(vector: &Value, d: &Docs) -> Result<(), PairingError> {
    // 1. 每份文档单独解码。
    if let Some(body) = &d.registry {
        let file = vector["registryName"].as_str().unwrap_or_default();
        decode_registry(file, body)?;
    }
    let locator = d
        .locator
        .as_deref()
        .map(decode_directed_target)
        .transpose()?;
    let offer = d.offer.as_deref().map(decode_offer).transpose()?;
    let approval = d.approval.as_deref().map(decode_approval).transpose()?;
    let binding = d.binding.as_deref().map(decode_binding).transpose()?;

    // 2. 可信目标。
    let expected = &vector["expectedTarget"];
    let target = if expected.is_null() {
        let runtime = locator
            .or(offer.as_ref().map(|o| o.runtime))
            .or(approval.as_ref().map(|a| a.runtime))
            .or(binding.as_ref().map(|b| b.runtime))
            .unwrap_or(RuntimeId {
                instance_id: Id16::from_bytes([0xA1; 16]),
                epoch: Id16::from_bytes([0xA2; 16]),
            });
        let (profile_id, slot_id) = approval
            .as_ref()
            .map(|a| (a.profile_id, a.slot_id))
            .or(binding.as_ref().map(|b| (b.profile_id, b.slot_id)))
            .unwrap_or((ProfileId::new("dev").unwrap(), Id16::from_bytes([0xA3; 16])));
        TrustedTarget {
            runtime,
            profile_id,
            slot_id,
        }
    } else {
        TrustedTarget {
            runtime: RuntimeId {
                instance_id: wire_id(expected["instanceId"].as_str().unwrap()),
                epoch: wire_id(expected["epoch"].as_str().unwrap()),
            },
            profile_id: ProfileId::new(expected["profileId"].as_str().unwrap())
                .map_err(|_| PairingError::BadRequest)?,
            slot_id: wire_id(expected["slotId"].as_str().unwrap()),
        }
    };
    if let Some(locator) = locator {
        target.check_locator(locator)?;
    }

    // 3. 控制方的提议。
    let pending = match &d.offer {
        Some(body) => PendingOffer::restore(target, body)?,
        None => {
            let offer_id = approval
                .as_ref()
                .map(|a| a.offer_id)
                .or(binding.as_ref().map(|b| b.offer_id))
                .unwrap_or(Id16::from_bytes([0xA4; 16]));
            let pin = CertificatePin::new(&[0x30, 0x03, 0x01], [0xA5; 32]).unwrap();
            PendingOffer::new(target, offer_id, pin)
        }
    };

    // 4. 导入批准与绑定说明。
    match (&d.approval, &d.binding, &binding) {
        (Some(approval), binding_body, _) => {
            pending.import(approval, binding_body.as_deref())?;
        }
        (None, Some(binding_body), Some(binding)) => {
            let synthetic = synthetic_approval(&pending, binding.grant_id);
            pending.import(&synthetic, Some(binding_body))?;
        }
        _ => {}
    }
    Ok(())
}

/// 按目标、提议与 `grantId` 合成一份不含能力的批准，只用来让绑定说明经导入检查。
fn synthetic_approval(pending: &PendingOffer, grant_id: Id16) -> Vec<u8> {
    let t = pending.target();
    let wire = |id: Id16| String::from_utf8(id.to_wire().to_vec()).unwrap();
    format!(
        concat!(
            r#"{{"version":0,"offerId":"{}","instanceId":"{}","epoch":"{}","profileId":"{}","#,
            r#""slotId":"{}","grantId":"{}","capabilities":[],"grantTtlMs":60000,"#,
            r#""serverCaDer":"MAMB","serverLeafSha256":"{}"}}"#
        ),
        wire(pending.offer().offer_id),
        wire(t.runtime.instance_id),
        wire(t.runtime.epoch),
        t.profile_id.as_str(),
        wire(t.slot_id),
        wire(grant_id),
        "a5".repeat(32),
    )
    .into_bytes()
}

#[test]
fn every_pairing_vector_is_judged_like_the_contract() {
    assert_eq!(SCOUT_PAIRING_REVISION, PAIRING_REVISION);
    let vectors = load_vectors(PAIRING_VECTORS, PAIRING_REVISION);
    let mut failures = Vec::new();
    for vector in &vectors {
        let docs = documents(vector);
        let got = judge(vector, &docs).map_err(PairingError::as_wire_str);
        let want = match vector["expect"]["kind"].as_str() {
            Some("valid") => Ok(()),
            Some("invalid") => Err(vector["expect"]["code"]
                .as_str()
                .expect("无效向量须有 code")),
            _ => panic!("{}: expect.kind 须为 valid 或 invalid", name(vector)),
        };
        if got != want {
            failures.push(format!("{}: 预期 {want:?}，实际 {got:?}", name(vector)));
        }
    }
    println!(
        "KeyScout pairing materials: {}/{}",
        vectors.len() - failures.len(),
        vectors.len()
    );
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
