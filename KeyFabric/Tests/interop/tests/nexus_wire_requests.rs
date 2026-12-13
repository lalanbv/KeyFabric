//! KeyNexus `keyfabric/0` 请求解码与写入 MAC 对 `credential-requests-4` 公共向量的对照。
//!
//! 被测入口只有 KeyNexus 的公开接口：`keynexus_host::wire::decode_wire_request_frame`
//! 与 `keynexus_core::EpochMacKey` 的各写方法 MAC。预期取自向量文件。

use hmac::{Hmac, Mac};
use keyfabric_interop_check::{
    REQUEST_REVISION, REQUEST_VECTORS, load_vectors, name, request_frame, unhex,
};
use keynexus_core::EpochMacKey;
use keynexus_host::wire::{WireMethodRequest, WireRequest, decode_wire_request_frame};
use serde_json::Value;
use sha2::Sha256;

/// 对照用的合成 epoch 密钥（32 字节，非真实密钥）。
const COMPARISON_KEY: [u8; 32] = *b"kf-interop-synthetic-epoch-key!!";

fn reference_hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC 接受任意长度密钥");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// 用 KeyNexus 的公开 MAC 接口，按解码出的字段计算写入 MAC。非写方法返回 `None`。
fn nexus_write_mac(key: &EpochMacKey, request: &WireRequest) -> Option<[u8; 32]> {
    let target = &request.target;
    let grant = request.grant_id;
    let mac = match &request.method {
        WireMethodRequest::Acquire {
            seq,
            if_rev,
            mode,
            ttl_ms,
            api_key,
        } => {
            let input = api_key.as_secret_input().expect("已解码的 apiKey 须可读");
            key.mac_acquire(target, grant, *seq, *if_rev, *mode, *ttl_ms, &input)
        }
        WireMethodRequest::Rotate {
            seq,
            if_rev,
            lease_id,
            api_key,
        } => {
            let input = api_key.as_secret_input().expect("已解码的 apiKey 须可读");
            key.mac_rotate(target, grant, *seq, *if_rev, *lease_id, &input)
        }
        WireMethodRequest::Renew {
            seq,
            if_rev,
            lease_id,
            ttl_ms,
        } => key.mac_renew(target, grant, *seq, *if_rev, *lease_id, *ttl_ms),
        WireMethodRequest::Release {
            seq,
            if_rev,
            lease_id,
        } => key.mac_release(target, grant, *seq, *if_rev, *lease_id),
        WireMethodRequest::CreateSetting { seq, if_rev, label } => {
            key.mac_create_setting(target, grant, *seq, *if_rev, label)
        }
        WireMethodRequest::CopySetting {
            seq,
            if_rev,
            setting_id,
            if_setting_rev,
            label,
        } => key.mac_copy_setting(
            target,
            grant,
            *seq,
            *if_rev,
            *setting_id,
            *if_setting_rev,
            label,
        ),
        WireMethodRequest::UpdateOwnSetting {
            seq,
            if_rev,
            setting_id,
            if_setting_rev,
            change,
        } => key.mac_update_own_setting(
            target,
            grant,
            *seq,
            *if_rev,
            *setting_id,
            *if_setting_rev,
            change,
        ),
        _ => return None,
    };
    Some(mac.expect("已解码的写请求须能计算 MAC"))
}

/// 向量预期的结果：接受时的方法名，或拒绝时的错误码。
enum Expected<'v> {
    Method(&'v str),
    Error(&'v str),
}

fn expected(vector: &Value) -> Expected<'_> {
    let expect = &vector["expect"];
    match (expect["method"].as_str(), expect["error"].as_str()) {
        (Some(method), None) => Expected::Method(method),
        (None, Some(code)) => Expected::Error(code),
        _ => panic!("{}: expect 须恰有 method 或 error 之一", name(vector)),
    }
}

#[test]
fn every_request_vector_decodes_to_the_expected_method_or_error() {
    let vectors = load_vectors(REQUEST_VECTORS, REQUEST_REVISION);
    let mut failures = Vec::new();
    for vector in &vectors {
        let outcome = decode_wire_request_frame(&request_frame(vector));
        let problem = match (expected(vector), &outcome) {
            (Expected::Method(want), Ok(request)) if request.method.method_name() == want => None,
            (Expected::Method(want), Ok(request)) => Some(format!(
                "预期接受为 {want}，实际为 {}",
                request.method.method_name()
            )),
            (Expected::Method(want), Err(code)) => Some(format!(
                "预期接受为 {want}，实际拒绝 {}",
                code.as_wire_str()
            )),
            (Expected::Error(want), Err(code)) if code.as_wire_str() == want => None,
            (Expected::Error(want), Err(code)) => {
                Some(format!("预期拒绝 {want}，实际拒绝 {}", code.as_wire_str()))
            }
            (Expected::Error(want), Ok(request)) => Some(format!(
                "预期拒绝 {want}，实际接受为 {}",
                request.method.method_name()
            )),
        };
        if let Some(problem) = problem {
            failures.push(format!("{}: {problem}", name(vector)));
        }
    }
    println!(
        "KeyNexus wire request decode: {}/{} vectors",
        vectors.len() - failures.len(),
        vectors.len()
    );
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn every_write_vector_macs_over_the_contract_canonical_bytes() {
    let fixture_key = {
        let root: Value = serde_json::from_str(REQUEST_VECTORS).expect("向量文件须为合法 JSON");
        unhex(root["testMacKeyHex"].as_str().expect("须有 testMacKeyHex"))
    };
    let key = EpochMacKey::from_bytes(COMPARISON_KEY);
    let vectors = load_vectors(REQUEST_VECTORS, REQUEST_REVISION);
    let mut writes = 0usize;
    let mut failures = Vec::new();
    for vector in &vectors {
        let (Some(canonical), Some(mac)) = (
            vector["expect"]["canonicalHex"].as_str(),
            vector["expect"]["macHex"].as_str(),
        ) else {
            continue;
        };
        writes += 1;
        let canonical = unhex(canonical);
        // 先确认本对照读取向量的方式正确：契约 MAC = HMAC(测试密钥, 规范字节)。
        assert_eq!(
            reference_hmac(&fixture_key, &canonical).to_vec(),
            unhex(mac),
            "{}: 向量自身的规范字节与 MAC 不一致",
            name(vector)
        );
        let Ok(request) = decode_wire_request_frame(&request_frame(vector)) else {
            failures.push(format!("{}: 写向量未能解码", name(vector)));
            continue;
        };
        let Some(nexus_mac) = nexus_write_mac(&key, &request) else {
            failures.push(format!("{}: 解码结果不是写方法", name(vector)));
            continue;
        };
        // 同一把对照密钥下，KeyNexus 由解码字段算出的 MAC 须等于对契约规范字节的 HMAC，
        // 即 KeyNexus 的字段解码与规范字节构造都与契约一致。
        if nexus_mac != reference_hmac(&COMPARISON_KEY, &canonical) {
            failures.push(format!("{}: MAC 输入与契约规范字节不一致", name(vector)));
        }
    }
    println!(
        "KeyNexus write MAC vs contract canonical bytes: {}/{writes} vectors",
        writes - failures.len()
    );
    assert!(writes > 0, "向量文件中没有写向量");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
