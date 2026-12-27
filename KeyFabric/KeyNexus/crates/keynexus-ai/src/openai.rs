//! OpenAI dialect: `GET models`, `POST responses` and `POST chat/completions`.
//!
//! Field names and limits follow the public reference as read on 2026-12-27. Compatible
//! services answer with a subset, so only the fields that carry the result are required.

use keynexus_types::limits::MAX_CATALOG_PAGE_ITEMS;
use keynexus_types::{
    AllowedOperations, CanonicalDestination, CatalogModelItem, OperationKind, ProviderModelId,
    UpstreamPageToken,
};

use crate::json::{self, Malformed, Reader, once};

pub(crate) const AUTH_HEADER: (&str, &str) = ("Authorization", "Bearer ");

/// Whether `GET models` at this address is known to refuse requests without a valid key.
///
/// Compatible services may serve the list to anyone, or accept any key, and then a `200`
/// proves nothing about the key.
pub(crate) fn list_requires_key(destination: &CanonicalDestination) -> bool {
    destination.host() == "api.openai.com"
        && destination.port() == 443
        && destination.path_prefix() == "/v1"
}

pub(crate) fn list_query(limit: usize, after: Option<&UpstreamPageToken>) -> String {
    let mut query = format!("?limit={limit}");
    if let Some(after) = after {
        query.push_str("&after=");
        for &byte in after.as_str().as_bytes() {
            if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                query.push(byte as char);
            } else {
                query.push_str(&format!("%{byte:02X}"));
            }
        }
    }
    query
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct ModelPage {
    pub(crate) items: Vec<CatalogModelItem>,
    pub(crate) next: Option<UpstreamPageToken>,
    /// Something of this page or after it is missing and cannot be fetched.
    pub(crate) truncated: bool,
}

/// Reads one page of the model list.
///
/// The list says nothing about which operations a model supports, so none is claimed.
pub(crate) fn parse_models(body: &[u8]) -> Result<ModelPage, Malformed> {
    let mut object = None;
    let mut data = None;
    let mut has_more = None;
    let mut last_id = None;
    let mut truncated = false;
    json::document(body, |r| {
        r.object(|r, name| match name {
            "object" => once(&mut object, r.string()?),
            "data" => {
                let mut items = Vec::new();
                r.array(|r| {
                    let id = parse_model_id(r)?;
                    match ProviderModelId::new(id) {
                        Ok(id) if items.len() < MAX_CATALOG_PAGE_ITEMS => {
                            items.push(CatalogModelItem::new(id, None, AllowedOperations::empty()));
                        }
                        // Over the page limit, or an identifier the host does not accept.
                        _ => truncated = true,
                    }
                    Ok(())
                })?;
                once(&mut data, items)
            }
            "has_more" => once(&mut has_more, r.nullable(Reader::boolean)?),
            "last_id" => once(&mut last_id, r.nullable(Reader::string)?),
            _ => r.skip(),
        })
    })?;
    if object.as_deref() != Some("list") {
        return Err(Malformed);
    }
    let items = data.ok_or(Malformed)?;
    let mut next = None;
    if has_more.flatten() == Some(true) {
        next = last_id
            .flatten()
            .and_then(|id| UpstreamPageToken::new(id).ok());
        truncated |= next.is_none();
    }
    Ok(ModelPage {
        items,
        next,
        truncated,
    })
}

fn parse_model_id(r: &mut Reader<'_>) -> Result<String, Malformed> {
    let mut id = None;
    r.object(|r, name| match name {
        "id" => once(&mut id, r.string()?.into_owned()),
        _ => r.skip(),
    })?;
    id.ok_or(Malformed)
}

/// Path and body of one minimal, fixed, non-streaming request that asks not to be stored.
///
/// `None` for an operation of another dialect.
pub(crate) fn inference(
    operation: OperationKind,
    model: &ProviderModelId,
) -> Option<(&'static str, String)> {
    let mut body = String::from("{\"model\":");
    json::push_string(&mut body, model.as_str());
    // 16 is the smallest limit `responses` accepts.
    let path = match operation {
        OperationKind::OpenAiResponses => {
            body.push_str(",\"input\":\"ping\",\"max_output_tokens\":16");
            "responses"
        }
        OperationKind::OpenAiChatCompletions => {
            body.push_str(
                ",\"messages\":[{\"role\":\"user\",\"content\":\"ping\"}],\"max_completion_tokens\":16",
            );
            "chat/completions"
        }
        _ => return None,
    };
    body.push_str(",\"store\":false,\"stream\":false}");
    Some((path, body))
}

/// Checks that a `200` body is a finished answer to `operation`. The answer itself is dropped.
pub(crate) fn check_inference(operation: OperationKind, body: &[u8]) -> Result<(), Malformed> {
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
pub(crate) fn is_model_not_found(body: &[u8]) -> bool {
    let mut code = None;
    let read = json::document(body, |r| {
        r.object(|r, name| match name {
            "error" => {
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

    fn ids(page: &ModelPage) -> Vec<&str> {
        page.items
            .iter()
            .map(|item| item.provider_model_id.as_str())
            .collect()
    }

    #[test]
    fn a_page_keeps_ids_and_continues_only_when_told() {
        let page = parse_models(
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
            let page = parse_models(body.as_bytes()).unwrap();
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
            let page = parse_models(body.as_bytes()).unwrap();
            assert_eq!((page.next, page.truncated), (None, true), "{tail}");
        }
    }

    #[test]
    fn what_does_not_fit_marks_the_page_partial() {
        let list = |count: usize| {
            let data: Vec<_> = (0..count).map(|i| format!(r#"{{"id":"m{i}"}}"#)).collect();
            format!(r#"{{"object":"list","data":[{}]}}"#, data.join(","))
        };
        let full = parse_models(list(MAX_CATALOG_PAGE_ITEMS).as_bytes()).unwrap();
        assert_eq!((full.items.len(), full.truncated), (256, false));
        let over = parse_models(list(MAX_CATALOG_PAGE_ITEMS + 1).as_bytes()).unwrap();
        assert_eq!((over.items.len(), over.truncated), (256, true));

        let long = "x".repeat(257);
        for id in ["", "a\\u0000b", long.as_str()] {
            let body = format!(r#"{{"object":"list","data":[{{"id":"{id}"}},{{"id":"ok"}}]}}"#);
            let page = parse_models(body.as_bytes()).unwrap();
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
            assert_eq!(parse_models(body.as_bytes()), Err(Malformed), "{body}");
        }
    }

    #[test]
    fn a_token_is_data_not_syntax() {
        let token = UpstreamPageToken::new("a&limit=1/ü#%2f").unwrap();
        assert_eq!(
            list_query(256, Some(&token)),
            "?limit=256&after=a%26limit%3D1%2F%C3%BC%23%252f"
        );
        assert_eq!(list_query(20, None), "?limit=20");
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
            assert_eq!(list_requires_key(&destination), known, "{url}");
        }
    }

    #[test]
    fn inference_requests_are_fixed_apart_from_the_model() {
        let model = ProviderModelId::new("m\"x").unwrap();
        assert_eq!(
            inference(OperationKind::OpenAiResponses, &model).unwrap(),
            (
                "responses",
                r#"{"model":"m\"x","input":"ping","max_output_tokens":16,"store":false,"stream":false}"#
                    .to_string()
            )
        );
        assert_eq!(
            inference(OperationKind::OpenAiChatCompletions, &model).unwrap(),
            (
                "chat/completions",
                r#"{"model":"m\"x","messages":[{"role":"user","content":"ping"}],"max_completion_tokens":16,"store":false,"stream":false}"#
                    .to_string()
            )
        );
        assert!(inference(OperationKind::AnthropicMessages, &model).is_none());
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
