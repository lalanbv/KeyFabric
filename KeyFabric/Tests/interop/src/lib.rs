//! 跨 SDK 对照的公共辅助：读取 `KeyFabric/Contracts/keyfabric/0/` 的公共向量，
//! 按向量字段组帧。预期一律取自向量本身，不从任何被测实现的输出反推。
//!
//! 只打印向量名称，不打印帧、规范字节或 MAC。

use serde_json::Value;

/// `credential-requests-4` 公共请求向量。
pub const REQUEST_VECTORS: &str =
    include_str!("../../../Contracts/keyfabric/0/request-vectors.json");
/// `pairing-materials-1` 公共配对材料向量。
pub const PAIRING_VECTORS: &str =
    include_str!("../../../Contracts/keyfabric/0/pairing-vectors.json");

/// 本对照所依据的请求契约修订号；向量文件修订号不同即失败，提示重新核对。
pub const REQUEST_REVISION: &str = "credential-requests-4";
/// 本对照所依据的配对材料契约修订号。
pub const PAIRING_REVISION: &str = "pairing-materials-1";

/// 解析向量文件，核对修订号，返回 `vectors` 数组。
///
/// # Panics
///
/// 文件不是合法 JSON、修订号不符、缺少 `vectors` 或向量集为空时失败。
#[must_use]
pub fn load_vectors(text: &str, revision: &str) -> Vec<Value> {
    let mut root: Value = serde_json::from_str(text).expect("向量文件须为合法 JSON");
    take_vectors(&mut root, revision)
}

/// <summary>校验修订号后移出非空向量数组，保留顶层元数据，避免深拷贝整份文档。</summary>
///
/// # Panics
///
/// 修订号不匹配或 `vectors` 不是非空数组时失败。
#[must_use]
pub fn take_vectors(root: &mut Value, revision: &str) -> Vec<Value> {
    assert_eq!(
        root["revision"].as_str(),
        Some(revision),
        "向量修订号与本对照依据的契约修订号不符"
    );
    let Value::Array(vectors) = std::mem::take(&mut root["vectors"]) else {
        panic!("向量文件须有 vectors 数组");
    };
    assert!(!vectors.is_empty(), "向量文件不可为空");
    vectors
}

/// 向量名称（只用于报告）。
#[must_use]
pub fn name(vector: &Value) -> &str {
    vector["name"].as_str().expect("每条向量须有 name")
}

/// 解码十六进制字符串。
///
/// # Panics
///
/// 字符串不是合法十六进制时失败。
#[must_use]
pub fn unhex(text: &str) -> Vec<u8> {
    hex::decode(text).expect("十六进制字段须合法")
}

/// 取出向量（或其中一份文档）的正文：`body` 的 UTF-8 字节或 `bodyHex`；有
/// `padAfterOpen` 时在正文首字节之后插入相应个数的空格（向量用它构造恰到上限或
/// 超限的正文）。`owner` 只用于报错。
///
/// # Panics
///
/// 缺少正文字段、两者同时出现或填充长度不可表示时失败。
#[must_use]
pub fn body_bytes(item: &Value, owner: &str) -> Vec<u8> {
    let body = match (item["body"].as_str(), item["bodyHex"].as_str()) {
        (Some(text), None) => text.as_bytes().to_vec(),
        (None, Some(hex)) => unhex(hex),
        _ => panic!("{owner}: 须恰有 body 或 bodyHex 之一"),
    };
    let pad = item["padAfterOpen"].as_u64().unwrap_or(0);
    let pad = usize::try_from(pad).expect("padAfterOpen 须可表示");
    match body.split_first() {
        Some((first, rest)) if pad > 0 => {
            let mut padded = Vec::with_capacity(body.len() + pad);
            padded.push(*first);
            padded.resize(1 + pad, b' ');
            padded.extend_from_slice(rest);
            padded
        }
        _ => body,
    }
}

/// 按请求向量组成完整帧：`prefixHex` 原样作为 4 字节前缀，后接 [`body_bytes`]。
///
/// # Panics
///
/// 向量缺少前缀或正文字段时失败。
#[must_use]
pub fn request_frame(vector: &Value) -> Vec<u8> {
    let mut frame = unhex(vector["prefixHex"].as_str().expect("须有 prefixHex"));
    frame.extend_from_slice(&body_bytes(vector, name(vector)));
    frame
}
