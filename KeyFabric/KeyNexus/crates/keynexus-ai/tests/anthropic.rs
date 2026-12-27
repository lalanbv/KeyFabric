#![forbid(unsafe_code)]

//! The Anthropic dialect against synthetic loopback upstreams. What all dialects share, such as
//! the connection, limits and cancelling, is tested in `openai.rs`.

mod common;

use common::{Host, KEY, Reply, Upstream, assert_key_only_in, json, keep, response};
use keynexus_ai::FetchError;
use keynexus_types::{CatalogCompleteness, OperationKind, ProbeResultCode as Code};

const MESSAGES: OperationKind = OperationKind::AnthropicMessages;

const OPENAI_LIST: &str = r#"{"object":"list","data":[{"id":"m","object":"model"}]}"#;
const MODEL_LIST: &str =
    r#"{"data":[{"type":"model","id":"m"}],"first_id":"m","has_more":false,"last_id":"m"}"#;
const MESSAGE: &str =
    r#"{"id":"msg","type":"message","role":"assistant","content":[],"stop_reason":"max_tokens"}"#;

fn page(ids: &[&str], tail: &str) -> Reply {
    let data: Vec<_> = ids
        .iter()
        .map(|id| format!(r#"{{"type":"model","id":"{id}","display_name":"Name of {id}"}}"#))
        .collect();
    json(&format!(r#"{{"data":[{}],{tail}}}"#, data.join(",")))
}

/// Checks what every request of this dialect has in common.
fn assert_form(request: &str) {
    assert_key_only_in("x-api-key: ", request, KEY);
    assert!(request.contains("\r\nanthropic-version: 2026-10-21\r\n"));
    assert!(!request.to_lowercase().contains("\r\nauthorization:"));
}

#[test]
fn pages_follow_the_last_id_each_with_its_own_admission() {
    let upstream = Upstream::start(|n, _| match n {
        0 => page(
            &["a", "b"],
            r#""has_more":true,"first_id":"a","last_id":"b""#,
        ),
        _ => page(&["c"], r#""has_more":false,"first_id":"c","last_id":"c""#),
    });
    let host = Host::anthropic(&upstream);
    let snapshot = upstream
        .client()
        .fetch_models(host.target(0), MESSAGES, &keep())
        .unwrap();
    let models: Vec<_> = snapshot
        .items
        .iter()
        .map(|m| {
            assert!(m.candidate_operations.is_empty());
            let label = m.display_label.as_ref().unwrap();
            (m.provider_model_id.as_str(), label.as_str())
        })
        .collect();
    assert_eq!(
        models,
        [("a", "Name of a"), ("b", "Name of b"), ("c", "Name of c")]
    );
    assert_eq!(snapshot.completeness, CatalogCompleteness::CompleteNonEmpty);
    let requests = upstream.requests();
    let lines: Vec<_> = requests.iter().map(|r| r.lines().next().unwrap()).collect();
    assert_eq!(
        lines,
        [
            "GET /v1/models?limit=256 HTTP/1.1",
            "GET /v1/models?limit=256&after_id=b HTTP/1.1",
        ]
    );
    requests.iter().for_each(|request| assert_form(request));
    assert_eq!(upstream.accepted(), 2);
    host.assert_idle();
}

#[test]
fn an_empty_list_and_a_lost_continuation_are_told_apart() {
    for (tail, completeness) in [
        (
            r#""has_more":false,"last_id":null"#,
            CatalogCompleteness::CompleteEmpty,
        ),
        (
            r#""has_more":true,"last_id":null"#,
            CatalogCompleteness::PartialTruncated,
        ),
    ] {
        let upstream = Upstream::start(move |_, _| page(&[], tail));
        let host = Host::anthropic(&upstream);
        let snapshot = upstream
            .client()
            .fetch_models(host.target(0), MESSAGES, &keep())
            .unwrap();
        assert_eq!(snapshot.completeness, completeness);
    }
}

#[test]
fn list_answers_are_sorted_into_results() {
    let error = |kind: &str| {
        format!(r#"{{"type":"error","error":{{"type":"{kind}","message":"x"}},"request_id":"r"}}"#)
    };
    let cases = [
        ("200 OK", MODEL_LIST.to_string(), Code::AuthUnverified),
        (
            "200 OK",
            OPENAI_LIST.to_string(),
            Code::ProtocolIncompatible,
        ),
        ("200 OK", error("api_error"), Code::ProtocolIncompatible),
        (
            "401 X",
            error("authentication_error"),
            Code::AuthRejected401,
        ),
        ("402 X", error("billing_error"), Code::RateLimited),
        ("403 X", error("permission_error"), Code::AuthRejected403),
        (
            "404 X",
            error("not_found_error"),
            Code::ProtocolIncompatible,
        ),
        ("429 X", error("rate_limit_error"), Code::RateLimited),
        ("529 X", error("overloaded_error"), Code::TransportFailed),
    ];
    for (status, body, expected) in cases {
        let upstream = Upstream::start({
            let body = body.clone();
            move |_, _| response(status, "application/json", &body)
        });
        let host = Host::anthropic(&upstream);
        let evidence = upstream
            .client()
            .test_authentication(host.target(0), MESSAGES, &keep())
            .unwrap();
        assert_eq!(evidence.result_code, expected, "{status} {body}");
        let requests = upstream.requests();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].starts_with("GET /v1/models?limit=20 HTTP/1.1\r\n"));
        assert_form(&requests[0]);
        host.assert_idle();
    }
}

#[test]
fn one_dialect_does_not_accept_the_list_of_the_other() {
    let upstream = Upstream::start(|_, request| {
        json(if request.contains("x-api-key") {
            OPENAI_LIST
        } else {
            MODEL_LIST
        })
    });
    let openai = Host::with_key(&upstream);
    let anthropic = Host::anthropic(&upstream);
    for (host, operation) in [
        (&openai, OperationKind::OpenAiResponses),
        (&anthropic, MESSAGES),
    ] {
        assert_eq!(
            upstream
                .client()
                .fetch_models(host.target(0), operation, &keep()),
            Err(FetchError::Upstream(Code::ProtocolIncompatible))
        );
    }
}

#[test]
fn a_confirmed_inference_sends_one_fixed_prompt() {
    let missing = r#"{"type":"error","error":{"type":"not_found_error","message":"x"}}"#;
    let denied = r#"{"type":"error","error":{"type":"permission_error","message":"x"}}"#;
    let chat = r#"{"id":"c","object":"chat.completion","choices":[{"message":{}}]}"#;
    for (status, body, expected) in [
        ("200 OK", MESSAGE, Code::Verified),
        ("200 OK", chat, Code::ProtocolIncompatible),
        ("404 X", missing, Code::ModelNotFound),
        ("404 X", "{}", Code::ProtocolIncompatible),
        ("403 X", denied, Code::AuthRejected403),
    ] {
        let upstream = Upstream::start(move |_, _| response(status, "application/json", body));
        let host = Host::anthropic(&upstream);
        let model = host.settings[0].model_entry_ids[0];
        let client = upstream.client();
        assert!(
            client
                .test_inference(host.target(0), MESSAGES, model, false, &keep())
                .is_err()
        );
        assert_eq!(upstream.accepted(), 0);
        let evidence = client
            .test_inference(host.target(0), MESSAGES, model, true, &keep())
            .unwrap();
        assert_eq!(evidence.result_code, expected, "{status} {body}");
        let requests = upstream.requests();
        assert_eq!(requests.len(), 1);
        assert_form(&requests[0]);
        assert!(requests[0].starts_with("POST /v1/messages HTTP/1.1\r\n"));
        assert!(requests[0].ends_with(
            "\r\n\r\n{\"model\":\"shared-model\",\"max_tokens\":16,\"messages\":[{\"role\":\"user\",\"content\":\"ping\"}],\"stream\":false}"
        ));
        host.assert_idle();
    }
}

#[test]
fn the_protocol_test_makes_no_connection() {
    let upstream = Upstream::start(|_, _| Reply::Silent);
    let host = Host::anthropic(&upstream);
    let evidence = upstream
        .client()
        .test_protocol(host.target(0), MESSAGES)
        .unwrap();
    assert_eq!(evidence.result_code, Code::Unsupported);
    assert_eq!(upstream.accepted(), 0);
}
