//! Native Gemini dialect: `GET models`, `POST models/{model}:generateContent` and
//! `:embedContent`, relative to a base URL that ends in the version, as in
//! `https://generativelanguage.googleapis.com/v1beta`.
//!
//! Field names and limits follow the public reference as read on 2026-12-27.

use keynexus_types::{
    AllowedOperations, CanonicalDestination, OperationKind, ProbeResultCode, ProviderModelId,
    UpstreamPageToken,
};

use crate::dialect::{Dialect, ModelPage, push_query_value};
use crate::json::{self, Malformed, Reader, once};

/// Resource names of models start with this. The rest is what people know as the model ID.
const MODELS: &str = "models/";

pub(crate) struct Gemini;

impl Dialect for Gemini {
    /// Never `?key=`, which the vendor also shows: addresses end up in logs.
    fn auth_header(&self) -> (&'static str, &'static str) {
        ("x-goog-api-key", "")
    }

    fn headers(&self) -> &'static [(&'static str, &'static str)] {
        &[]
    }

    fn list_path(&self) -> &'static str {
        "models"
    }

    fn list_query(&self, limit: usize, after: Option<&UpstreamPageToken>) -> String {
        let mut query = format!("?pageSize={limit}");
        if let Some(after) = after {
            query.push_str("&pageToken=");
            push_query_value(&mut query, after.as_str());
        }
        query
    }

    fn list_requires_key(&self, destination: &CanonicalDestination) -> bool {
        destination.host() == "generativelanguage.googleapis.com"
            && destination.port() == 443
            && matches!(destination.path_prefix(), "/v1" | "/v1beta")
    }

    fn parse_models(&self, body: &[u8]) -> Result<ModelPage, Malformed> {
        let mut page = ModelPage::default();
        let mut models = None;
        let mut token = None;
        json::document(body, |r| {
            r.object(|r, name| match name {
                "models" => {
                    r.array(|r| parse_model(r, &mut page))?;
                    once(&mut models, ())
                }
                "nextPageToken" => once(&mut token, r.nullable(Reader::string)?),
                _ => r.skip(),
            })
        })?;
        // Empty is the same as missing for this vendor, so a page may consist of a token only.
        let token = token.flatten().filter(|token| !token.is_empty());
        if models.is_none() && token.is_none() {
            return Err(Malformed);
        }
        if token.is_some() {
            page.continue_after(token.as_deref());
        }
        Ok(page)
    }

    /// <summary>手动配置可省略一次资源前缀，余下部分与目录采用相同的单段规则。</summary>
    fn valid_model(&self, model: &ProviderModelId) -> bool {
        let raw = model.as_str();
        valid_segment(raw.strip_prefix(MODELS).unwrap_or(raw))
    }

    fn inference(&self, operation: OperationKind, model: &ProviderModelId) -> (String, String) {
        let id = model.as_str();
        let id = id.strip_prefix(MODELS).unwrap_or(id);
        // Encoded, so that an odd identifier cannot change the path. The host's own check of
        // the path refuses what is still ambiguous, such as an encoded slash.
        let mut path = String::from(MODELS);
        push_query_value(&mut path, id);
        if operation == OperationKind::GeminiEmbedContent {
            path.push_str(":embedContent");
            let mut body = String::from("{\"model\":");
            json::push_string(&mut body, &format!("{MODELS}{id}"));
            body.push_str(",\"content\":{\"parts\":[{\"text\":\"ping\"}]}}");
            (path, body)
        } else {
            path.push_str(":generateContent");
            let body = "{\"contents\":[{\"role\":\"user\",\"parts\":[{\"text\":\"ping\"}]}],\
                        \"generationConfig\":{\"maxOutputTokens\":16}}";
            (path, body.into())
        }
    }

    fn check_inference(&self, operation: OperationKind, body: &[u8]) -> Result<(), Malformed> {
        let finished = if operation == OperationKind::GeminiEmbedContent {
            has_embedding(body)?
        } else {
            has_finished_answer(body)?
        };
        finished.then_some(()).ok_or(Malformed)
    }

    /// The vendor answers a wrong key with `400`, not `401`. As for the model, an unknown path
    /// has the same status, but the path is fixed here.
    fn explain(&self, status: u16, body: &[u8]) -> Option<ProbeResultCode> {
        let mut code = None;
        // 状态和详情必须来自同一个错误对象，不能跨多个同名字段拼接。
        let mut error_seen = None;
        let mut details_seen = None;
        let mut bad_key = false;
        json::document(body, |r| {
            r.object(|r, name| match name {
                "error" => {
                    once(&mut error_seen, ())?;
                    r.object(|r, name| match name {
                        "status" => once(&mut code, r.string()?),
                        "details" => {
                            once(&mut details_seen, ())?;
                            r.array(|r| {
                                bad_key |= is_bad_key(r)?;
                                Ok(())
                            })
                        }
                        _ => r.skip(),
                    })
                }
                _ => r.skip(),
            })
        })
        .ok()?;
        match (status, code.as_deref()) {
            (400, Some("INVALID_ARGUMENT")) if bad_key => Some(ProbeResultCode::AuthRejected401),
            (404, Some("NOT_FOUND")) => Some(ProbeResultCode::ModelNotFound),
            _ => None,
        }
    }
}

/// <summary>模型名是单个非空路径段，拒绝再次解释为前缀、分隔符或编码序列的输入。</summary>
fn valid_segment(id: &str) -> bool {
    !id.is_empty() && !id.contains(['/', '\\', '?', '#', '%'])
}

fn parse_model(r: &mut Reader<'_>, page: &mut ModelPage) -> Result<(), Malformed> {
    let mut name = None;
    let mut label = None;
    let mut methods = None;
    r.object(|r, field| match field {
        "name" => once(&mut name, r.string()?),
        "displayName" => once(&mut label, r.string_or_skip()?),
        "supportedGenerationMethods" => {
            let mut operations = AllowedOperations::empty();
            r.array(|r| {
                operations = match r.string()?.as_ref() {
                    "generateContent" => operations.with(OperationKind::GeminiGenerateContent),
                    "embedContent" => operations.with(OperationKind::GeminiEmbedContent),
                    _ => operations,
                };
                Ok(())
            })?;
            once(&mut methods, operations)
        }
        _ => r.skip(),
    })?;
    let name = name.ok_or(Malformed)?;
    match name.strip_prefix(MODELS).filter(|id| valid_segment(id)) {
        Some(id) => page.push(
            id.to_string(),
            label.flatten().map(String::from),
            methods.unwrap_or(AllowedOperations::empty()),
        ),
        // Another kind of resource, which the inference paths here cannot address.
        None => page.truncated = true,
    }
    Ok(())
}

/// Whether there are candidates that all came to an end, or the prompt was blocked. Either way
/// the request went through. Any reason will do, also ones added later.
fn has_finished_answer(body: &[u8]) -> Result<bool, Malformed> {
    // 空数组或空反馈同样算一次声明，不能用元素个数替代字段是否出现。
    let mut candidates_seen = None;
    let mut feedback_seen = None;
    let mut candidates = 0_usize;
    let mut finished = 0_usize;
    let mut blocked = None;
    json::document(body, |r| {
        r.object(|r, name| match name {
            "candidates" => {
                once(&mut candidates_seen, ())?;
                r.array(|r| {
                    let mut reason = None;
                    r.object(|r, name| match name {
                        "finishReason" => once(&mut reason, r.string()?),
                        _ => r.skip(),
                    })?;
                    candidates += 1;
                    finished += usize::from(reason.is_some_and(|reason| !reason.is_empty()));
                    Ok(())
                })
            }
            "promptFeedback" => {
                once(&mut feedback_seen, ())?;
                r.object(|r, name| match name {
                    "blockReason" => once(&mut blocked, r.string()?),
                    _ => r.skip(),
                })
            }
            _ => r.skip(),
        })
    })?;
    Ok(match candidates {
        0 => blocked.is_some_and(|reason| !reason.is_empty()),
        _ => finished == candidates,
    })
}

/// <summary>只接纳一个嵌入对象和一个非空数值数组，不为分量创建中间集合。</summary>
fn has_embedding(body: &[u8]) -> Result<bool, Malformed> {
    let mut embedding = None;
    let mut values = None;
    let mut nonempty = false;
    json::document(body, |r| {
        r.object(|r, name| match name {
            "embedding" => {
                once(&mut embedding, ())?;
                r.object(|r, name| match name {
                    "values" => {
                        once(&mut values, ())?;
                        r.array(|r| {
                            r.finite_number()?;
                            nonempty = true;
                            Ok(())
                        })
                    }
                    _ => r.skip(),
                })
            }
            _ => r.skip(),
        })
    })?;
    Ok(nonempty)
}

/// Reads one entry of `error.details`.
fn is_bad_key(r: &mut Reader<'_>) -> Result<bool, Malformed> {
    let mut reason = None;
    r.object(|r, name| match name {
        "reason" => once(&mut reason, r.string_or_skip()?),
        _ => r.skip(),
    })?;
    Ok(reason.flatten().as_deref() == Some("API_KEY_INVALID"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GENERATE: OperationKind = OperationKind::GeminiGenerateContent;
    const EMBED: OperationKind = OperationKind::GeminiEmbedContent;

    /// <summary>目录只移除一次前缀，混合页保留可用模型并明确标注缺项。</summary>
    #[test]
    fn catalog_rejects_ambiguous_model_paths() {
        for id in ["a/b", "models/x", "a?key=b", "a#b", "a%2fb", "a\\b", ""] {
            let mut body = String::from(r#"{"models":[{"name":"models/m:x"},{"name":"#);
            json::push_string(&mut body, &format!("models/{id}"));
            body.push_str("}]}");
            let page = Gemini.parse_models(body.as_bytes()).unwrap();
            let name = ProviderModelId::new(format!("models/{id}")).unwrap();
            assert!(!Gemini.valid_model(&name));
            assert!(page.truncated, "{id}");
            assert_eq!(page.items.len(), 1);
            assert_eq!(page.items[0].provider_model_id.as_str(), "m:x");
        }
    }

    /// <summary>嵌入证据只接受非空的有限数字数组，拒绝重复字段。</summary>
    #[test]
    fn embedding_requires_numeric_components() {
        for values in ["null", "false", r#""1""#, "{}", "[]", "0,null", "1e5000"] {
            let body = format!(r#"{{"embedding":{{"values":[{values}]}}}}"#);
            assert!(
                Gemini.check_inference(EMBED, body.as_bytes()).is_err(),
                "{values}"
            );
        }
        for body in [
            r#"{"embedding":{"values":[1],"values":[2]}}"#,
            r#"{"embedding":{"values":[1]},"embedding":{}}"#,
        ] {
            assert!(Gemini.check_inference(EMBED, body.as_bytes()).is_err());
        }
        assert!(
            Gemini
                .check_inference(EMBED, br#"{"embedding":{"values":[0, -1, 0.1, 2e-3]}}"#)
                .is_ok()
        );
    }

    #[test]
    fn a_page_keeps_ids_names_and_known_operations() {
        let page = Gemini
            .parse_models(
                br#"{"models":[{"name":"models/a-001","baseModelId":"a","version":"1","displayName":"A","supportedGenerationMethods":["generateContent","countTokens"],"temperature":1.5},{"name":"models/e","supportedGenerationMethods":["embedContent"]},{"name":"models/x"}],"nextPageToken":"t=="}"#,
            )
            .unwrap();
        let items: Vec<_> = page
            .items
            .iter()
            .map(|m| {
                let label = m.display_label.as_ref().map(|label| label.as_str());
                let operations = m.candidate_operations;
                (m.provider_model_id.as_str(), label, operations)
            })
            .collect();
        assert_eq!(
            items,
            [
                ("a-001", Some("A"), AllowedOperations::single(GENERATE)),
                ("e", None, AllowedOperations::single(EMBED)),
                ("x", None, AllowedOperations::empty()),
            ]
        );
        assert_eq!(page.next.unwrap().as_str(), "t==");
        assert!(!page.truncated);
    }

    #[test]
    fn the_end_a_bare_token_and_a_lost_one_are_told_apart() {
        let parse = |body: &str| {
            let page = Gemini.parse_models(body.as_bytes()).unwrap();
            (page.next.is_some(), page.truncated)
        };
        assert_eq!(parse(r#"{"models":[]}"#), (false, false));
        assert_eq!(parse(r#"{"models":[],"nextPageToken":""}"#), (false, false));
        assert_eq!(
            parse(r#"{"models":[],"nextPageToken":null}"#),
            (false, false)
        );
        assert_eq!(parse(r#"{"nextPageToken":"t"}"#), (true, false));
        assert_eq!(parse(r#"{"nextPageToken":"a b"}"#), (false, true));
        assert_eq!(
            parse(r#"{"models":[{"name":"tunedModels/x"}]}"#),
            (false, true)
        );
    }

    #[test]
    fn other_shapes_are_not_a_model_list() {
        for body in [
            "{}",
            "[]",
            r#"{"object":"list","data":[]}"#,
            r#"{"data":[],"has_more":false}"#,
            r#"{"models":null}"#,
            r#"{"models":{}}"#,
            r#"{"models":[{}]}"#,
            r#"{"models":[{"name":null}]}"#,
            r#"{"models":[{"name":"models/a","supportedGenerationMethods":"x"}]}"#,
            r#"{"models":[],"models":[]}"#,
            r#"{"error":{"code":500,"status":"INTERNAL"}}"#,
        ] {
            let page = Gemini.parse_models(body.as_bytes());
            assert_eq!(page, Err(Malformed), "{body}");
        }
    }

    #[test]
    fn requests_are_fixed_apart_from_the_model_and_the_token() {
        let token = UpstreamPageToken::new("a+/=&b").unwrap();
        assert_eq!(Gemini.list_query(20, None), "?pageSize=20");
        assert_eq!(
            Gemini.list_query(256, Some(&token)),
            "?pageSize=256&pageToken=a%2B%2F%3D%26b"
        );
        for id in ["m-1.5", "models/m-1.5"] {
            let model = ProviderModelId::new(id).unwrap();
            assert_eq!(
                Gemini.inference(GENERATE, &model),
                (
                    "models/m-1.5:generateContent".to_string(),
                    r#"{"contents":[{"role":"user","parts":[{"text":"ping"}]}],"generationConfig":{"maxOutputTokens":16}}"#
                        .to_string()
                )
            );
            assert_eq!(
                Gemini.inference(EMBED, &model),
                (
                    "models/m-1.5:embedContent".to_string(),
                    r#"{"model":"models/m-1.5","content":{"parts":[{"text":"ping"}]}}"#.to_string()
                )
            );
        }
    }

    #[test]
    fn a_model_id_cannot_leave_its_place_in_the_path() {
        let base = CanonicalDestination::parse_https("https://example.test/v1beta").unwrap();
        for (id, joined) in [
            ("m:x", Some("/v1beta/models/m%3Ax:generateContent")),
            ("..", Some("/v1beta/models/..:generateContent")),
            ("a/../b", None),
            ("tunedModels/x", None),
            ("a?key=b", None),
            ("a#b", None),
            ("a%2fb", None),
        ] {
            let model = ProviderModelId::new(id).unwrap();
            assert_eq!(Gemini.valid_model(&model), joined.is_some(), "{id}");
            let path = Gemini.inference(GENERATE, &model).0;
            let path = base.join_operation_path(&path).ok();
            assert_eq!(path.as_deref(), joined, "{id}");
        }
    }

    #[test]
    fn a_finished_answer_is_recognised_whatever_ended_it() {
        let check = |operation, body: &str| Gemini.check_inference(operation, body.as_bytes());
        for body in [
            r#"{"candidates":[{"content":{"parts":[{"text":"x"}],"role":"model"},"finishReason":"STOP"}],"modelVersion":"m"}"#,
            r#"{"candidates":[{"content":{},"finishReason":"MAX_TOKENS","index":0}]}"#,
            r#"{"candidates":[{"finishReason":"SOMETHING_NEW"}]}"#,
            r#"{"promptFeedback":{"blockReason":"OTHER"}}"#,
        ] {
            assert_eq!(check(GENERATE, body), Ok(()), "{body}");
            assert!(check(EMBED, body).is_err(), "{body}");
        }
        for body in [
            "{}",
            "[]",
            r#"{"candidates":[]}"#,
            r#"{"candidates":[{"content":{}}]}"#,
            r#"{"candidates":[{"finishReason":""}]}"#,
            r#"{"candidates":[{"finishReason":"STOP"},{"content":{}}]}"#,
            r#"{"candidates":[{}],"promptFeedback":{"blockReason":"OTHER"}}"#,
            r#"{"promptFeedback":{}}"#,
            r#"{"embedding":{"values":[0.1]}}"#,
        ] {
            assert!(check(GENERATE, body).is_err(), "{body}");
        }
        assert_eq!(
            check(EMBED, r#"{"embedding":{"values":[0.1,-2e-3]}}"#),
            Ok(())
        );
        for body in [
            "{}",
            r#"{"embedding":{}}"#,
            r#"{"embedding":{"values":[]}}"#,
            r#"{"embedding":[0.1]}"#,
            r#"{"embeddings":[{"values":[0.1]}]}"#,
        ] {
            assert!(check(EMBED, body).is_err(), "{body}");
        }
    }

    #[test]
    fn a_wrong_key_and_a_missing_model_are_named_by_the_error() {
        let wrong_key = r#"{"error":{"code":400,"message":"x","status":"INVALID_ARGUMENT","details":[{"@type":"a","locale":"en-US"},{"@type":"b","reason":"API_KEY_INVALID","domain":"googleapis.com"}]}}"#;
        let missing = r#"{"error":{"code":404,"message":"x","status":"NOT_FOUND"}}"#;
        let explain = |status, body: &str| Gemini.explain(status, body.as_bytes());
        assert_eq!(
            explain(400, wrong_key),
            Some(ProbeResultCode::AuthRejected401)
        );
        assert_eq!(explain(404, missing), Some(ProbeResultCode::ModelNotFound));
        for (status, body) in [
            (404, wrong_key.to_string()),
            (400, missing.to_string()),
            (403, missing.to_string()),
            (400, wrong_key.replace("API_KEY_INVALID", "OTHER")),
            (
                400,
                wrong_key.replace("INVALID_ARGUMENT", "FAILED_PRECONDITION"),
            ),
            (400, wrong_key.replace("reason", "message")),
            (404, "<html></html>".to_string()),
        ] {
            assert_eq!(explain(status, &body), None, "{status} {body}");
        }
    }

    #[test]
    fn only_the_vendor_address_is_known_to_check_keys() {
        let vendor = "https://generativelanguage.googleapis.com";
        for (url, known) in [
            (format!("{vendor}/v1beta"), true),
            (format!("{vendor}/v1"), true),
            (vendor.to_string(), false),
            (format!("{vendor}/v1beta/openai"), false),
            (format!("{vendor}:8443/v1beta"), false),
            (format!("{vendor}.example.test/v1beta"), false),
        ] {
            let destination = CanonicalDestination::parse_https(&url).unwrap();
            assert_eq!(Gemini.list_requires_key(&destination), known, "{url}");
        }
    }
}
