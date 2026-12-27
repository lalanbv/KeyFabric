//! OpenAI dialect: `GET models`, `POST responses` and `POST chat/completions`.
//!
//! Field names and limits follow the public reference as read on 2026-12-27. Compatible
//! services answer with a subset, so only the fields that carry the result are required.

use keynexus_types::{
    AllowedOperations, CanonicalDestination, OperationKind, ProbeResultCode, ProviderModelId,
    UpstreamPageToken,
};

use crate::dialect::{Dialect, ModelPage, push_query_value};
use crate::json::{self, Malformed, Reader, once};

pub(crate) struct OpenAi;

impl Dialect for OpenAi {
    fn auth_header(&self) -> (&'static str, &'static str) {
        ("Authorization", "Bearer ")
    }

    fn headers(&self) -> &'static [(&'static str, &'static str)] {
        &[]
    }

    fn list_path(&self) -> &'static str {
        "models"
    }

    fn list_query(&self, limit: usize, after: Option<&UpstreamPageToken>) -> String {
        let mut query = format!("?limit={limit}");
        if let Some(after) = after {
            query.push_str("&after=");
            push_query_value(&mut query, after.as_str());
        }
        query
    }

    fn list_requires_key(&self, destination: &CanonicalDestination) -> bool {
        destination.host() == "api.openai.com"
            && destination.port() == 443
            && destination.path_prefix() == "/v1"
    }

    fn parse_models(&self, body: &[u8]) -> Result<ModelPage, Malformed> {
        let mut page = ModelPage::default();
        let mut object = None;
        let mut data = None;
        let mut has_more = None;
        let mut last_id = None;
        json::document(body, |r| {
            r.object(|r, name| match name {
                "object" => once(&mut object, r.string()?),
                "data" => {
                    r.array(|r| {
                        page.push(parse_model_id(r)?, None, AllowedOperations::empty());
                        Ok(())
                    })?;
                    once(&mut data, ())
                }
                "has_more" => once(&mut has_more, r.nullable(Reader::boolean)?),
                "last_id" => once(&mut last_id, r.nullable(Reader::string)?),
                _ => r.skip(),
            })
        })?;
        if object.as_deref() != Some("list") {
            return Err(Malformed);
        }
        data.ok_or(Malformed)?;
        if has_more.flatten() == Some(true) {
            page.continue_after(last_id.flatten().as_deref());
        }
        Ok(page)
    }

    /// Asks not to be stored, which the vendor otherwise does for `responses`.
    fn inference(&self, operation: OperationKind, model: &ProviderModelId) -> (String, String) {
        let mut body = String::from("{\"model\":");
        json::push_string(&mut body, model.as_str());
        // 16 is the smallest limit `responses` accepts.
        let path = if operation == OperationKind::OpenAiResponses {
            body.push_str(",\"input\":\"ping\",\"max_output_tokens\":16");
            "responses"
        } else {
            body.push_str(
                ",\"messages\":[{\"role\":\"user\",\"content\":\"ping\"}],\"max_completion_tokens\":16",
            );
            "chat/completions"
        };
        body.push_str(",\"store\":false,\"stream\":false}");
        (path.into(), body)
    }

    fn check_inference(&self, operation: OperationKind, body: &[u8]) -> Result<(), Malformed> {
        check_inference(operation, body)
    }

    fn explain(&self, status: u16, body: &[u8]) -> Option<ProbeResultCode> {
        match status {
            404 if is_model_not_found(body) => Some(ProbeResultCode::ModelNotFound),
            403 if is_model_not_found(body) => Some(ProbeResultCode::ModelPermissionDenied),
            _ => None,
        }
    }
}

fn parse_model_id(r: &mut Reader<'_>) -> Result<String, Malformed> {
    let mut id = None;
    r.object(|r, name| match name {
        "id" => once(&mut id, r.string()?.into_owned()),
        _ => r.skip(),
    })?;
    id.ok_or(Malformed)
}

/// Checks that a `200` body is a finished answer to `operation`. The answer itself is dropped.
fn check_inference(operation: OperationKind, body: &[u8]) -> Result<(), Malformed> {
    let is_responses = operation == OperationKind::OpenAiResponses;
    let mut object = None;
    let mut id = None;
    let mut status = None;
    let mut answers = None;
    json::document(body, |r| {
        r.object(|r, name| match name {
            "object" => once(&mut object, r.string()?),
            "id" => once(&mut id, r.string()?),
            "status" if is_responses => once(&mut status, r.string()?),
            "output" if is_responses => {
                r.array(|r| r.object(|r, _| r.skip()))?;
                once(&mut answers, 1usize)
            }
            "choices" if !is_responses => {
                let mut count = 0;
                r.array(|r| {
                    count += 1;
                    parse_choice(r)
                })?;
                once(&mut answers, count)
            }
            _ => r.skip(),
        })
    })?;
    let expected = if is_responses {
        "response"
    } else {
        "chat.completion"
    };
    // Reaching the tiny output limit is `incomplete`, which still proves the round trip.
    let finished = !is_responses || matches!(status.as_deref(), Some("completed" | "incomplete"));
    if object.as_deref() == Some(expected)
        && id.is_some_and(|id| !id.is_empty())
        && answers.is_some_and(|count| count > 0)
        && finished
    {
        Ok(())
    } else {
        Err(Malformed)
    }
}

fn parse_choice(r: &mut Reader<'_>) -> Result<(), Malformed> {
    let mut message = None;
    r.object(|r, name| match name {
        "message" => {
            r.object(|r, _| r.skip())?;
            once(&mut message, ())
        }
        _ => r.skip(),
    })?;
    message.ok_or(Malformed)
}

/// Whether an error body names the model as the reason.
fn is_model_not_found(body: &[u8]) -> bool {
    let mut code = None;
    let mut error_seen = None;
    let read = json::document(body, |r| {
        r.object(|r, name| match name {
            "error" => {
                once(&mut error_seen, ())?;
                r.object(|r, name| match name {
                    // Some services send a number here.
                    "code" => {
                        let mark = r.string_or_skip()?;
                        once(&mut code, mark)
                    }
                    _ => r.skip(),
                })
            }
            _ => r.skip(),
        })
    });
    read.is_ok() && code.flatten().as_deref() == Some("model_not_found")
}

#[cfg(test)]
mod tests {
    use super::*;
    use keynexus_types::limits::MAX_CATALOG_PAGE_ITEMS;

    fn ids(page: &ModelPage) -> Vec<&str> {
        page.items
            .iter()
            .map(|item| item.provider_model_id.as_str())
            .collect()
    }

    #[test]
    fn a_page_keeps_ids_and_continues_only_when_told() {
        let page = OpenAi.parse_models(
            br#"{"object":"list","data":[{"id":"m/1","object":"model","created":1,"owned_by":"x","shutdown_date":null},{"id":"m2"}],"first_id":"m/1","last_id":"m2","has_more":true}"#,
        )
        .unwrap();
        assert_eq!(ids(&page), ["m/1", "m2"]);
        assert_eq!(page.next.as_ref().unwrap().as_str(), "m2");
        assert!(!page.truncated);
        assert!(page.items.iter().all(|m| m.candidate_operations.is_empty()));

        for tail in [
            "",
            r#","has_more":false,"last_id":"m""#,
            r#","has_more":null"#,
        ] {
            let body = format!(r#"{{"object":"list","data":[{{"id":"m"}}]{tail}}}"#);
            let page = OpenAi.parse_models(body.as_bytes()).unwrap();
            assert_eq!((page.next, page.truncated), (None, false), "{tail}");
        }
        // More exists but cannot be asked for: never reported as complete.
        for tail in [
            "",
            r#","last_id":null"#,
            r#","last_id":"https://x""#,
            r#","last_id":"""#,
        ] {
            let body = format!(r#"{{"object":"list","data":[],"has_more":true{tail}}}"#);
            let page = OpenAi.parse_models(body.as_bytes()).unwrap();
            assert_eq!((page.next, page.truncated), (None, true), "{tail}");
        }
    }

    #[test]
    fn what_does_not_fit_marks_the_page_partial() {
        let list = |count: usize| {
            let data: Vec<_> = (0..count).map(|i| format!(r#"{{"id":"m{i}"}}"#)).collect();
            format!(r#"{{"object":"list","data":[{}]}}"#, data.join(","))
        };
        let full = OpenAi
            .parse_models(list(MAX_CATALOG_PAGE_ITEMS).as_bytes())
            .unwrap();
        assert_eq!((full.items.len(), full.truncated), (256, false));
        let over = OpenAi
            .parse_models(list(MAX_CATALOG_PAGE_ITEMS + 1).as_bytes())
            .unwrap();
        assert_eq!((over.items.len(), over.truncated), (256, true));

        let long = "x".repeat(257);
        for id in ["", "a\\u0000b", long.as_str()] {
            let body = format!(r#"{{"object":"list","data":[{{"id":"{id}"}},{{"id":"ok"}}]}}"#);
            let page = OpenAi.parse_models(body.as_bytes()).unwrap();
            assert_eq!((ids(&page), page.truncated), (vec!["ok"], true));
        }
    }

    #[test]
    fn other_shapes_are_not_a_model_list() {
        for body in [
            "{}",
            "[]",
            r#"{"data":[]}"#,
            r#"{"object":"list"}"#,
            r#"{"object":"model","data":[]}"#,
            r#"{"object":"list","data":{}}"#,
            r#"{"object":"list","data":[{}]}"#,
            r#"{"object":"list","data":[{"id":1}]}"#,
            r#"{"object":"list","data":["m"]}"#,
            r#"{"object":"list","data":[],"data":[]}"#,
            r#"{"object":"list","data":[],"has_more":"yes"}"#,
            r#"{"object":"list","data":[]"#,
            "<!doctype html>",
        ] {
            assert_eq!(
                OpenAi.parse_models(body.as_bytes()),
                Err(Malformed),
                "{body}"
            );
        }
    }

    #[test]
    fn a_token_is_data_not_syntax() {
        let token = UpstreamPageToken::new("a&limit=1/ü#%2f").unwrap();
        assert_eq!(
            OpenAi.list_query(256, Some(&token)),
            "?limit=256&after=a%26limit%3D1%2F%C3%BC%23%252f"
        );
        assert_eq!(OpenAi.list_query(20, None), "?limit=20");
    }

    #[test]
    fn only_the_vendor_address_is_known_to_check_keys() {
        for (url, known) in [
            ("https://api.openai.com/v1", true),
            ("https://API.openai.com:443/v1/", true),
            ("https://api.openai.com", false),
            ("https://api.openai.com:8443/v1", false),
            ("https://api.openai.com.example.test/v1", false),
            ("https://localhost/v1", false),
        ] {
            let destination = CanonicalDestination::parse_https(url).unwrap();
            assert_eq!(OpenAi.list_requires_key(&destination), known, "{url}");
        }
    }

    #[test]
    fn inference_requests_are_fixed_apart_from_the_model() {
        let model = ProviderModelId::new("m\"x").unwrap();
        assert_eq!(
            OpenAi.inference(OperationKind::OpenAiResponses, &model),
            (
                "responses".to_string(),
                r#"{"model":"m\"x","input":"ping","max_output_tokens":16,"store":false,"stream":false}"#
                    .to_string()
            )
        );
        assert_eq!(
            OpenAi.inference(OperationKind::OpenAiChatCompletions, &model),
            (
                "chat/completions".to_string(),
                r#"{"model":"m\"x","messages":[{"role":"user","content":"ping"}],"max_completion_tokens":16,"store":false,"stream":false}"#
                    .to_string()
            )
        );
    }

    #[test]
    fn each_operation_accepts_only_its_own_finished_answer() {
        use OperationKind::{OpenAiChatCompletions as Chat, OpenAiResponses as Responses};
        let response =
            r#"{"id":"r","object":"response","status":"incomplete","error":null,"output":[]}"#;
        let chat = r#"{"id":"c","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":""},"finish_reason":"length"}]}"#;
        assert_eq!(check_inference(Responses, response.as_bytes()), Ok(()));
        assert_eq!(check_inference(Chat, chat.as_bytes()), Ok(()));
        assert!(check_inference(Chat, response.as_bytes()).is_err());
        assert!(check_inference(Responses, chat.as_bytes()).is_err());
        for (operation, body) in [
            (Responses, response.replace("incomplete", "failed")),
            (Responses, response.replace("incomplete", "in_progress")),
            (Responses, response.replace(r#""status":"incomplete","#, "")),
            (Responses, response.replace(r#","output":[]"#, "")),
            (Chat, chat.replace(r#""message""#, r#""delta""#)),
            (Chat, chat.replace(r#""id":"c""#, r#""id":"""#)),
            (
                Chat,
                r#"{"id":"c","object":"chat.completion","choices":[]}"#.into(),
            ),
        ] {
            assert!(
                check_inference(operation, body.as_bytes()).is_err(),
                "{body}"
            );
        }
    }

    #[test]
    fn only_the_exact_code_blames_the_model() {
        assert!(is_model_not_found(
            br#"{"error":{"message":"x","type":"y","param":null,"code":"model_not_found"}}"#
        ));
        for body in [
            r#"{"error":{"message":"model_not_found","code":null}}"#,
            r#"{"error":{"code":404}}"#,
            r#"{"error":"model_not_found"}"#,
            r#"{"code":"model_not_found"}"#,
            "",
        ] {
            assert!(!is_model_not_found(body.as_bytes()), "{body}");
        }
    }
}
