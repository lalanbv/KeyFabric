#![forbid(unsafe_code)]

use std::{borrow::Cow, num::NonZeroU64, str};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Deserializer, de::Error as _};
use serde_json::value::RawValue;
use sha2::Sha256;

pub mod pairing;
pub mod response;
mod settings_request;

pub const REVISION: &str = "credential-requests-4";
pub const MAX_BODY_BYTES: u32 = 16_384;
const MAX_JSON_DEPTH: usize = 6;
const MAX_KEY_BYTES: usize = 4_096;
const WRITE_DOMAIN: &[u8] = b"keyfabric/0/write\0";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rejection {
    BadRequest,
    LimitExceeded,
}

impl Rejection {
    pub fn code(self) -> &'static str {
        match self {
            Self::BadRequest => "BAD_REQUEST",
            Self::LimitExceeded => "LIMIT_EXCEEDED",
        }
    }
}

pub struct Accepted {
    pub method: &'static str,
    pub write: Option<CanonicalWrite>,
}

pub struct CanonicalWrite(Vec<u8>);

impl CanonicalWrite {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn verify_mac(&self, fixture_key: &[u8], expected: &[u8]) -> bool {
        let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(fixture_key) else {
            return false;
        };
        mac.update(self.as_bytes());
        mac.verify_slice(expected).is_ok()
    }
}

#[derive(Deserialize)]
#[serde(transparent)]
struct Text<'frame>(#[serde(borrow)] Cow<'frame, str>);

#[derive(Deserialize)]
#[serde(transparent)]
struct Id16(#[serde(deserialize_with = "read_id")] [u8; 16]);

#[derive(Deserialize)]
#[serde(transparent)]
struct Version(#[serde(deserialize_with = "read_version")] u64);

#[derive(Deserialize)]
#[serde(transparent)]
struct Positive(#[serde(deserialize_with = "read_positive")] NonZeroU64);

#[derive(Deserialize)]
#[serde(transparent)]
struct Ttl(#[serde(deserialize_with = "read_ttl")] u32);

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Envelope<'frame> {
    #[serde(rename = "id")]
    _id: Positive,
    #[serde(borrow)]
    method: Text<'frame>,
    instance_id: Id16,
    epoch: Id16,
    #[serde(borrow)]
    profile_id: Text<'frame>,
    slot_id: Id16,
    grant_id: Id16,
    #[serde(borrow)]
    params: &'frame RawValue,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyParams {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct GetKeyParams {
    #[serde(rename = "readId")]
    _read_id: Id16,
    expected_credential_rev: Positive,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QueryParams {
    #[serde(rename = "seq")]
    _seq: Positive,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct AcquireParams<'frame> {
    seq: Positive,
    if_rev: Version,
    #[serde(borrow)]
    mode: Text<'frame>,
    ttl_ms: Ttl,
    #[serde(borrow)]
    api_key: Text<'frame>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RotateParams<'frame> {
    seq: Positive,
    if_rev: Version,
    lease_id: Id16,
    #[serde(borrow)]
    api_key: Text<'frame>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RenewParams {
    seq: Positive,
    if_rev: Version,
    lease_id: Id16,
    ttl_ms: Ttl,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ReleaseParams {
    seq: Positive,
    if_rev: Version,
    lease_id: Id16,
}

pub fn evaluate(prefix: &[u8], body: &[u8]) -> Result<Accepted, Rejection> {
    let text = decode_frame(prefix, body)?;
    let request: Envelope<'_> = parse(text)?;
    let params = request.params.get();
    let profile = &request.profile_id.0;
    if !params.starts_with('{')
        || !(1..=64).contains(&profile.len())
        || !profile
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(Rejection::BadRequest);
    }

    let (method, write) = match request.method.0.as_ref() {
        "BindTarget" => {
            parse::<EmptyParams>(params)?;
            ("BindTarget", None)
        }
        "GetSlot" => {
            parse::<EmptyParams>(params)?;
            ("GetSlot", None)
        }
        "GetKey" => {
            let params: GetKeyParams = parse(params)?;
            if params.expected_credential_rev.0.get() == u64::MAX {
                return Err(Rejection::BadRequest);
            }
            ("GetKey", None)
        }
        "GetOperation" => {
            parse::<QueryParams>(params)?;
            ("GetOperation", None)
        }
        "Acquire" => {
            let params: AcquireParams<'_> = parse(params)?;
            let key = credential(&params.api_key.0)?;
            let mode = match params.mode.0.as_ref() {
                "unleased" => 0,
                "replace" => 1,
                _ => return Err(Rejection::BadRequest),
            };
            let mut bytes = request.write_header(params.seq, 1, params.if_rev, 7 + key.len());
            bytes.push(mode);
            bytes.extend_from_slice(&params.ttl_ms.0.to_be_bytes());
            append_sized(&mut bytes, key);
            ("Acquire", Some(CanonicalWrite(bytes)))
        }
        "Rotate" => {
            let params: RotateParams<'_> = parse(params)?;
            let key = credential(&params.api_key.0)?;
            let mut bytes = request.write_header(params.seq, 2, params.if_rev, 18 + key.len());
            bytes.extend_from_slice(&params.lease_id.0);
            append_sized(&mut bytes, key);
            ("Rotate", Some(CanonicalWrite(bytes)))
        }
        "Renew" => {
            let params: RenewParams = parse(params)?;
            let mut bytes = request.write_header(params.seq, 3, params.if_rev, 20);
            bytes.extend_from_slice(&params.lease_id.0);
            bytes.extend_from_slice(&params.ttl_ms.0.to_be_bytes());
            ("Renew", Some(CanonicalWrite(bytes)))
        }
        "Release" => {
            let params: ReleaseParams = parse(params)?;
            let mut bytes = request.write_header(params.seq, 4, params.if_rev, 16);
            bytes.extend_from_slice(&params.lease_id.0);
            ("Release", Some(CanonicalWrite(bytes)))
        }
        _ => return settings_request::evaluate(&request),
    };
    Ok(Accepted { method, write })
}

fn decode_frame<'frame>(prefix: &[u8], body: &'frame [u8]) -> Result<&'frame str, Rejection> {
    let declared = u32::from_be_bytes(prefix.try_into().map_err(|_| Rejection::BadRequest)?);
    if declared > MAX_BODY_BYTES {
        return Err(Rejection::LimitExceeded);
    }
    if usize::try_from(declared).ok() != Some(body.len()) {
        return Err(Rejection::BadRequest);
    }

    decode_json_object(body)
}

fn decode_json_object(body: &[u8]) -> Result<&str, Rejection> {
    if body.first() != Some(&b'{') || body.last() != Some(&b'}') {
        return Err(Rejection::BadRequest);
    }
    let text = str::from_utf8(body).map_err(|_| Rejection::BadRequest)?;
    check_depth(body)?;
    Ok(text)
}

impl Envelope<'_> {
    fn write_header(&self, seq: Positive, tag: u8, if_rev: Version, tail_len: usize) -> Vec<u8> {
        let profile = self.profile_id.0.as_bytes();
        let length = WRITE_DOMAIN.len() + 4 * 16 + 2 + profile.len() + 8 + 1 + 8 + tail_len;
        let mut bytes = Vec::with_capacity(length);
        bytes.extend_from_slice(WRITE_DOMAIN);
        bytes.extend_from_slice(&self.instance_id.0);
        bytes.extend_from_slice(&self.epoch.0);
        append_sized(&mut bytes, profile);
        bytes.extend_from_slice(&self.slot_id.0);
        bytes.extend_from_slice(&self.grant_id.0);
        bytes.extend_from_slice(&seq.0.get().to_be_bytes());
        bytes.push(tag);
        bytes.extend_from_slice(&if_rev.0.to_be_bytes());
        bytes
    }
}

fn parse<'frame, Value: Deserialize<'frame>>(text: &'frame str) -> Result<Value, Rejection> {
    serde_json::from_str(text).map_err(|_| Rejection::BadRequest)
}

fn check_depth(body: &[u8]) -> Result<(), Rejection> {
    let mut depth = 0_usize;
    let mut in_string = false;
    let mut escaped = false;
    for &byte in body {
        match byte {
            _ if escaped => escaped = false,
            b'\\' if in_string => escaped = true,
            b'"' => in_string = !in_string,
            _ if in_string => {}
            b'{' | b'[' => {
                depth += 1;
                if depth > MAX_JSON_DEPTH {
                    return Err(Rejection::BadRequest);
                }
            }
            b'}' | b']' => depth = depth.checked_sub(1).ok_or(Rejection::BadRequest)?,
            _ => {}
        }
    }
    if depth != 0 || in_string {
        return Err(Rejection::BadRequest);
    }
    Ok(())
}

fn read_id<'frame, Input: Deserializer<'frame>>(input: Input) -> Result<[u8; 16], Input::Error> {
    let Text(text) = Text::deserialize(input)?;
    let mut decoded = [0; 16];
    if text.len() != 22 || URL_SAFE_NO_PAD.decode_slice(text.as_bytes(), &mut decoded) != Ok(16) {
        return Err(Input::Error::custom("invalid id16"));
    }
    Ok(decoded)
}

fn read_version<'frame, Input: Deserializer<'frame>>(input: Input) -> Result<u64, Input::Error> {
    let Text(text) = Text::deserialize(input)?;
    parse_decimal(&text).ok_or_else(|| Input::Error::custom("invalid decimal u64"))
}

fn parse_decimal(text: &str) -> Option<u64> {
    if !(1..=20).contains(&text.len())
        || (text.len() > 1 && text.starts_with('0'))
        || !text.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    text.parse().ok()
}

fn read_positive<'frame, Input: Deserializer<'frame>>(
    input: Input,
) -> Result<NonZeroU64, Input::Error> {
    NonZeroU64::new(read_version(input)?).ok_or_else(|| Input::Error::custom("zero id or sequence"))
}

fn read_ttl<'frame, Input: Deserializer<'frame>>(input: Input) -> Result<u32, Input::Error> {
    let value = u32::deserialize(input)?;
    if !(1_000..=900_000).contains(&value) {
        return Err(Input::Error::custom("ttlMs out of range"));
    }
    Ok(value)
}

fn credential(text: &str) -> Result<&[u8], Rejection> {
    let bytes = text.as_bytes();
    if !(1..=MAX_KEY_BYTES).contains(&bytes.len()) || !bytes.iter().all(u8::is_ascii_graphic) {
        return Err(Rejection::BadRequest);
    }
    Ok(bytes)
}

fn append_sized(output: &mut Vec<u8>, bytes: &[u8]) {
    output.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    output.extend_from_slice(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(method: &str, params: &str) -> String {
        let id16 = "AAAAAAAAAAAAAAAAAAAAAA";
        format!(
            r#"{{"id":"1","method":"{method}","instanceId":"{id16}","epoch":"{id16}","profileId":"main","slotId":"{id16}","grantId":"{id16}","params":{params}}}"#
        )
    }

    fn decode_body(body: &[u8]) -> Result<Accepted, Rejection> {
        let length = u32::try_from(body.len()).unwrap();
        evaluate(&length.to_be_bytes(), body)
    }

    #[test]
    fn depth_counts_root_and_arrays_but_not_escaped_string_contents() {
        let leaf = r#"["slashes\\", "quote\" ]]]}}} [[[{{{"]"#;
        for (wrappers, expected) in [(4, Ok(())), (5, Err(Rejection::BadRequest))] {
            let body = format!(
                r#"{{"field":{}{leaf}{}}}"#,
                "[".repeat(wrappers),
                "]".repeat(wrappers)
            );
            assert_eq!(check_depth(body.as_bytes()), expected);
        }
    }

    #[test]
    fn frame_limit_is_checked_before_the_body() {
        let invalid_body = [0xff];
        assert_eq!(
            evaluate(&(MAX_BODY_BYTES + 1).to_be_bytes(), &invalid_body).err(),
            Some(Rejection::LimitExceeded)
        );
        assert_eq!(
            decode_body(&invalid_body).err(),
            Some(Rejection::BadRequest)
        );

        let mut maximum = request("BindTarget", "{}");
        maximum.insert_str(1, &" ".repeat(MAX_BODY_BYTES as usize - maximum.len()));
        assert!(decode_body(maximum.as_bytes()).is_ok());
        maximum.insert(1, ' ');
        assert_eq!(
            decode_body(maximum.as_bytes()).err(),
            Some(Rejection::LimitExceeded)
        );
    }

    #[test]
    fn object_fields_must_be_unique_strings_with_valid_encoding() {
        let valid = request("GetOperation", r#"{"seq":"1"}"#);
        for params in [
            r#"["1"]"#,
            r#"{"seq":"1","\u0073eq":"2"}"#,
            r#"{"seq":"\ud800"}"#,
            r#"{"\udc00":"1"}"#,
            r#"{"seq":"１"}"#,
        ] {
            let body = request("GetOperation", params);
            assert_eq!(
                decode_body(body.as_bytes()).err(),
                Some(Rejection::BadRequest)
            );
        }

        let duplicate = valid.replacen(r#""id":"1""#, r#""id":"1","\u0069d":"2""#, 1);
        let noncanonical_id = valid.replacen("AAAAAAAAAAAAAAAAAAAAAA", "AAAAAAAAAAAAAAAAAAAAAB", 1);
        for body in [duplicate, noncanonical_id] {
            assert_eq!(
                decode_body(body.as_bytes()).err(),
                Some(Rejection::BadRequest)
            );
        }

        let mut invalid_utf8 = valid.into_bytes();
        let offset = invalid_utf8.iter().position(|&byte| byte == b'm').unwrap();
        invalid_utf8[offset] = 0xff;
        assert_eq!(
            decode_body(&invalid_utf8).err(),
            Some(Rejection::BadRequest)
        );
    }

    #[test]
    fn ttl_requires_an_in_range_unsigned_integer_token() {
        for (token, accepted) in [
            ("1000", true),
            ("900000", true),
            ("999", false),
            ("900001", false),
            ("1000.0", false),
            ("1E3", false),
            ("+1000", false),
            ("01000", false),
            ("-1000", false),
            ("4294968296", false),
            (r#""1000""#, false),
        ] {
            let params = format!(
                r#"{{"seq":"1","ifRev":"0","leaseId":"AAAAAAAAAAAAAAAAAAAAAA","ttlMs":{token}}}"#
            );
            let body = request("Renew", &params);
            assert_eq!(decode_body(body.as_bytes()).is_ok(), accepted, "{token}");
        }
    }

    #[test]
    fn credential_limits_apply_to_decoded_bytes() {
        let params = |key: &str| {
            format!(
                r#"{{"seq":"1","ifRev":"0","leaseId":"AAAAAAAAAAAAAAAAAAAAAA","apiKey":"{key}"}}"#
            )
        };
        let decoded_length = MAX_KEY_BYTES;
        let maximum = format!(r"{}\u0021", "!".repeat(decoded_length - 1));
        let body = request("Rotate", &params(&maximum));
        let write = decode_body(body.as_bytes()).ok().unwrap().write.unwrap();
        let credential = &write.as_bytes()[write.as_bytes().len() - decoded_length - 2..];
        assert_eq!(&credential[..2], &4096_u16.to_be_bytes());
        assert!(credential[2..].iter().all(|&byte| byte == b'!'));

        for key in [&format!("{maximum}!"), "", r"\u0020", r"\u007f"] {
            let body = request("Rotate", &params(key));
            assert_eq!(
                decode_body(body.as_bytes()).err(),
                Some(Rejection::BadRequest)
            );
        }
    }
}
