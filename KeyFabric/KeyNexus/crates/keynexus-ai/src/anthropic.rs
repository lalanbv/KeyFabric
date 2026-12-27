//! Anthropic dialect: `GET v1/models` and `POST v1/messages`, relative to a base URL without
//! the version, as in `https://api.anthropic.com`.
//!
//! Field names and limits follow the public reference as read on 2026-12-27.

use keynexus_types::{
    AllowedOperations, CanonicalDestination, OperationKind, ProbeResultCode, ProviderModelId,
    UpstreamPageToken,
};

use crate::dialect::{Dialect, ModelPage, push_query_value};
use crate::json::{self, Malformed, Reader, once};

pub(crate) struct Anthropic;

impl Dialect for Anthropic {
    /// The vendor also takes `Authorization: Bearer` and wants only one of the two. This one is
    /// what services with an Anthropic interface have in common.
    fn auth_header(&self) -> (&'static str, &'static str) {
        ("x-api-key", "")
    }

    fn headers(&self) -> &'static [(&'static str, &'static str)] {
        &[("anthropic-version", "2026-10-21")]
    }

    fn list_path(&self) -> &'static str {
        "v1/models"
    }

    fn list_query(&self, limit: usize, after: Option<&UpstreamPageToken>) -> String {
        let mut query = format!("?limit={limit}");
        if let Some(after) = after {
            query.push_str("&after_id=");
            push_query_value(&mut query, after.as_str());
        }
        query
    }

    fn list_requires_key(&self, destination: &CanonicalDestination) -> bool {
        destination.host() == "api.anthropic.com"
            && destination.port() == 443
            && destination.path_prefix() == "/"
    }

    fn parse_models(&self, body: &[u8]) -> Result<ModelPage, Malformed> {
        let mut page = ModelPage::default();
        let mut object_seen = None;
        let mut data = None;
        let mut has_more = None;
        let mut last_id = None;
        json::document(body, |r| {
            r.object(|r, name| match name {
                // 空数组没有可辨认的模型字段，明确的外部列表标志优先于分页标志。
                "object" => {
                    once(&mut object_seen, ())?;
                    if r.string_or_skip()?.as_deref() == Some("list") {
                        return Err(Malformed);
                    }
                    Ok(())
                }
                "data" => {
                    r.array(|r| {
                        let (id, label) = parse_model(r)?;
                        page.push(id, label, AllowedOperations::empty());
                        Ok(())
                    })?;
                    once(&mut data, ())
                }
                "has_more" => once(&mut has_more, r.boolean()?),
                "last_id" => once(&mut last_id, r.nullable(Reader::string)?),
                _ => r.skip(),
            })
        })?;
        data.ok_or(Malformed)?;
        // Always documented, and what tells an empty list from one of another dialect.
        if has_more.ok_or(Malformed)? {
            page.continue_after(last_id.flatten().as_deref());
        }
        Ok(page)
    }

    fn inference(&self, _: OperationKind, model: &ProviderModelId) -> (String, String) {
        let mut body = String::from("{\"model\":");
        json::push_string(&mut body, model.as_str());
        body.push_str(
            ",\"max_tokens\":16,\"messages\":[{\"role\":\"user\",\"content\":\"ping\"}],\"stream\":false}",
        );
        ("v1/messages".into(), body)
    }

    fn check_inference(&self, _: OperationKind, body: &[u8]) -> Result<(), Malformed> {
        let mut kind = None;
        let mut role = None;
        let mut id = None;
        let mut content = None;
        let mut stop_reason = None;
        json::document(body, |r| {
            r.object(|r, name| match name {
                "type" => once(&mut kind, r.string()?),
                "role" => once(&mut role, r.string()?),
                "id" => once(&mut id, r.string()?),
                "content" => {
                    // May be empty: thinking can use up the tiny output limit.
                    r.array(|r| r.object(|r, _| r.skip()))?;
                    once(&mut content, ())
                }
                // Any reason will do, also `max_tokens`, `refusal` and ones added later.
                "stop_reason" => once(&mut stop_reason, r.string()?),
                _ => r.skip(),
            })
        })?;
        if kind.as_deref() == Some("message")
            && role.as_deref() == Some("assistant")
            && id.is_some_and(|id| !id.is_empty())
            && content.is_some()
            && stop_reason.is_some_and(|reason| !reason.is_empty())
        {
            Ok(())
        } else {
            Err(Malformed)
        }
    }

    /// The vendor uses one error type for an unknown path and an unknown model. The path is
    /// fixed here, so the model is the likely reason, unless the base URL has a wrong prefix.
    fn explain(&self, status: u16, body: &[u8]) -> Option<ProbeResultCode> {
        let mut kind = None;
        let mut error_seen = None;
        let mut error = None;
        json::document(body, |r| {
            r.object(|r, name| match name {
                "type" => once(&mut kind, r.string()?),
                "error" => {
                    once(&mut error_seen, ())?;
                    r.object(|r, name| match name {
                        "type" => once(&mut error, r.string()?),
                        _ => r.skip(),
                    })
                }
                _ => r.skip(),
            })
        })
        .ok()?;
        (status == 404
            && kind.as_deref() == Some("error")
            && error.as_deref() == Some("not_found_error"))
        .then_some(ProbeResultCode::ModelNotFound)
    }
}

fn parse_model(r: &mut Reader<'_>) -> Result<(String, Option<String>), Malformed> {
    let mut kind = None;
    let mut id = None;
    let mut label = None;
    r.object(|r, name| match name {
        "type" => once(&mut kind, r.string()?),
        "id" => once(&mut id, r.string()?.into_owned()),
        "display_name" => once(&mut label, r.string_or_skip()?),
        _ => r.skip(),
    })?;
    if kind.as_deref() != Some("model") {
        return Err(Malformed);
    }
    let label = label.flatten().map(String::from);
    Ok((id.ok_or(Malformed)?, label))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MESSAGES: OperationKind = OperationKind::AnthropicMessages;

    /// <summary>带有其他方言列表标志的空结果不能覆盖现有目录。</summary>
    #[test]
    fn foreign_list_marker_is_not_an_empty_anthropic_catalog() {
        let foreign = br#"{"object":"list","data":[],"has_more":false}"#;
        assert_eq!(Anthropic.parse_models(foreign), Err(Malformed));
        let valid = br#"{"data":[],"has_more":false,"extension":"new"}"#;
        assert_eq!(Anthropic.parse_models(valid), Ok(ModelPage::default()));
    }

    #[test]
    fn a_page_keeps_ids_and_names_and_continues_after_the_last() {
        let page = Anthropic
            .parse_models(
                br#"{"data":[{"type":"model","id":"m1","display_name":"Model 1","created_at":"2026-01-01T00:00:00Z","capabilities":{"batch":{"supported":true}},"max_tokens":0},{"type":"model","id":"m2","capabilities":null}],"first_id":"m1","has_more":true,"last_id":"m2"}"#,
            )
            .unwrap();
        let items: Vec<_> = page
            .items
            .iter()
            .map(|m| {
                let label = m.display_label.as_ref().map(|label| label.as_str());
                (m.provider_model_id.as_str(), label)
            })
            .collect();
        assert_eq!(items, [("m1", Some("Model 1")), ("m2", None)]);
        assert!(page.items.iter().all(|m| m.candidate_operations.is_empty()));
        assert_eq!(page.next.unwrap().as_str(), "m2");
        assert!(!page.truncated);

        let empty = r#"{"data":[],"has_more":false,"first_id":null,"last_id":null}"#;
        let page = Anthropic.parse_models(empty.as_bytes());
        assert_eq!(page, Ok(ModelPage::default()));
        let lost = r#"{"data":[],"has_more":true,"last_id":null}"#;
        let page = Anthropic.parse_models(lost.as_bytes()).unwrap();
        assert_eq!((page.next, page.truncated), (None, true));
    }

    #[test]
    fn other_shapes_are_not_a_model_list() {
        for body in [
            "{}",
            "[]",
            r#"{"object":"list","data":[]}"#,
            r#"{"object":"list","data":[{"id":"m","object":"model"}],"has_more":false}"#,
            r#"{"has_more":false}"#,
            r#"{"data":[],"has_more":null}"#,
            r#"{"data":[{"type":"model"}],"has_more":false}"#,
            r#"{"data":[{"type":"model","id":null}],"has_more":false}"#,
            r#"{"data":[{"type":"file","id":"m"}],"has_more":false}"#,
            r#"{"data":[],"has_more":false,"has_more":true}"#,
            r#"{"type":"error","error":{"type":"api_error","message":"x"}}"#,
        ] {
            let page = Anthropic.parse_models(body.as_bytes());
            assert_eq!(page, Err(Malformed), "{body}");
        }
    }

    #[test]
    fn requests_are_fixed_apart_from_the_model_and_the_token() {
        let token = UpstreamPageToken::new("m/1&x").unwrap();
        assert_eq!(Anthropic.list_query(20, None), "?limit=20");
        assert_eq!(
            Anthropic.list_query(256, Some(&token)),
            "?limit=256&after_id=m%2F1%26x"
        );
        let model = ProviderModelId::new("m\"x").unwrap();
        assert_eq!(
            Anthropic.inference(MESSAGES, &model),
            (
                "v1/messages".to_string(),
                r#"{"model":"m\"x","max_tokens":16,"messages":[{"role":"user","content":"ping"}],"stream":false}"#
                    .to_string()
            )
        );
    }

    #[test]
    fn a_finished_message_is_recognised_whatever_ended_it() {
        let answer = r#"{"id":"msg","type":"message","role":"assistant","model":"m","content":[{"type":"text","text":"x"}],"stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":1}}"#;
        let check = |body: &str| Anthropic.check_inference(MESSAGES, body.as_bytes());
        assert_eq!(check(answer), Ok(()));
        for reason in ["max_tokens", "refusal", "something_new"] {
            assert_eq!(check(&answer.replace("end_turn", reason)), Ok(()));
        }
        let content = r#"[{"type":"text","text":"x"}]"#;
        assert_eq!(check(&answer.replace(content, "[]")), Ok(()));
        for (from, to) in [
            (r#""type":"message""#, r#""type":"error""#),
            (r#""role":"assistant""#, r#""role":"user""#),
            (r#""id":"msg""#, r#""id":"""#),
            (r#""id":"msg","#, ""),
            (r#""end_turn""#, "null"),
            (r#""stop_reason":"end_turn","#, ""),
            (content, r#""x""#),
            (content, r#"["x"]"#),
        ] {
            let body = answer.replace(from, to);
            assert_ne!(body, answer);
            assert!(check(&body).is_err(), "{body}");
        }
    }

    #[test]
    fn only_a_404_in_the_error_shape_blames_the_model() {
        let missing =
            r#"{"type":"error","error":{"type":"not_found_error","message":"x"},"request_id":"r"}"#;
        let blames = |status, body: &str| Anthropic.explain(status, body.as_bytes());
        assert_eq!(blames(404, missing), Some(ProbeResultCode::ModelNotFound));
        assert_eq!(blames(403, missing), None);
        for body in [
            missing.replace("not_found_error", "permission_error"),
            missing.replace(r#""type":"error","#, ""),
            r#"{"type":"error","error":"not_found_error"}"#.into(),
            "<html></html>".into(),
        ] {
            assert_eq!(blames(404, &body), None, "{body}");
        }
    }

    #[test]
    fn only_the_vendor_address_is_known_to_check_keys() {
        for (url, known) in [
            ("https://api.anthropic.com", true),
            ("https://api.anthropic.com/", true),
            ("https://api.anthropic.com/v1", false),
            ("https://api.anthropic.com:8443", false),
            ("https://api.anthropic.com.example.test", false),
        ] {
            let destination = CanonicalDestination::parse_https(url).unwrap();
            assert_eq!(Anthropic.list_requires_key(&destination), known, "{url}");
        }
    }
}
