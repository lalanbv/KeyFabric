#![forbid(unsafe_code)]

//! The Gemini dialect against synthetic loopback upstreams. What all dialects share, such as
//! the connection, limits and cancelling, is tested in `openai.rs`.

mod common;

use common::{Host, KEY, Reply, Upstream, assert_key_only_in, json, keep, response};
use keynexus_ai::FetchError;
use keynexus_types::{
    AllowedOperations, CatalogCompleteness, OperationKind, ProbeResultCode as Code,
};

const GENERATE: OperationKind = OperationKind::GeminiGenerateContent;
const EMBED: OperationKind = OperationKind::GeminiEmbedContent;

const MODEL_LIST: &str = r#"{"models":[{"name":"models/m"}]}"#;
const WRONG_KEY: &str = r#"{"error":{"code":400,"message":"x","status":"INVALID_ARGUMENT","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"API_KEY_INVALID"}]}}"#;

/// Checks what every request of this dialect has in common.
fn assert_form(request: &str) {
    assert_key_only_in("x-goog-api-key: ", request, KEY);
    assert!(!request.to_lowercase().contains("\r\nauthorization:"));
    assert!(!request.lines().next().unwrap().contains("key="));
}

fn error(code: u16, status: &str) -> String {
    format!(r#"{{"error":{{"code":{code},"message":"x","status":"{status}"}}}}"#)
}

#[test]
fn pages_follow_the_token_and_keep_the_named_operations() {
    let upstream = Upstream::start(|n, _| {
        json(match n {
            0 => {
                r#"{"models":[{"name":"models/a","displayName":"A","supportedGenerationMethods":["generateContent","countTokens"]}],"nextPageToken":"t/1="}"#
            }
            1 => r#"{"nextPageToken":"t2"}"#,
            _ => {
                r#"{"models":[{"name":"models/e","supportedGenerationMethods":["embedContent"]},{"name":"models/n"}]}"#
            }
        })
    });
    let host = Host::gemini(&upstream);
    let snapshot = upstream
        .client()
        .fetch_models(host.target(0), GENERATE, &keep())
        .unwrap();
    let models: Vec<_> = snapshot
        .items
        .iter()
        .map(|m| {
            let label = m.display_label.as_ref().map(|label| label.as_str());
            let operations = m.candidate_operations;
            (m.provider_model_id.as_str(), label, operations)
        })
        .collect();
    assert_eq!(
        models,
        [
            ("a", Some("A"), AllowedOperations::single(GENERATE)),
            ("e", None, AllowedOperations::single(EMBED)),
            ("n", None, AllowedOperations::empty()),
        ]
    );
    assert_eq!(snapshot.completeness, CatalogCompleteness::CompleteNonEmpty);
    let requests = upstream.requests();
    let lines: Vec<_> = requests.iter().map(|r| r.lines().next().unwrap()).collect();
    assert_eq!(
        lines,
        [
            "GET /v1beta/models?pageSize=256 HTTP/1.1",
            "GET /v1beta/models?pageSize=256&pageToken=t%2F1%3D HTTP/1.1",
            "GET /v1beta/models?pageSize=256&pageToken=t2 HTTP/1.1",
        ]
    );
    requests.iter().for_each(|request| assert_form(request));
    assert_eq!(upstream.accepted(), 3);
    host.assert_idle();
}

#[test]
fn list_answers_are_sorted_into_results() {
    let cases = [
        ("200 OK", MODEL_LIST.to_string(), Code::AuthUnverified),
        ("200 OK", "{}".into(), Code::ProtocolIncompatible),
        (
            "200 OK",
            r#"{"data":[],"has_more":false}"#.into(),
            Code::ProtocolIncompatible,
        ),
        ("400 X", WRONG_KEY.into(), Code::AuthRejected401),
        (
            "400 X",
            error(400, "FAILED_PRECONDITION"),
            Code::ProtocolIncompatible,
        ),
        ("402 X", error(402, "RESOURCE_EXHAUSTED"), Code::RateLimited),
        (
            "403 X",
            error(403, "PERMISSION_DENIED"),
            Code::AuthRejected403,
        ),
        ("404 X", error(404, "NOT_FOUND"), Code::ProtocolIncompatible),
        ("429 X", error(429, "RESOURCE_EXHAUSTED"), Code::RateLimited),
        ("503 X", error(503, "UNAVAILABLE"), Code::TransportFailed),
    ];
    for (status, body, expected) in cases {
        let upstream = Upstream::start({
            let body = body.clone();
            move |_, _| response(status, "application/json", &body)
        });
        let host = Host::gemini(&upstream);
        let evidence = upstream
            .client()
            .test_authentication(host.target(0), GENERATE, &keep())
            .unwrap();
        assert_eq!(evidence.result_code, expected, "{status} {body}");
        let requests = upstream.requests();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].starts_with("GET /v1beta/models?pageSize=20 HTTP/1.1\r\n"));
        assert_form(&requests[0]);
        host.assert_idle();
    }
}

#[test]
fn a_wrong_key_is_named_when_fetching_but_not_to_other_dialects() {
    let upstream = Upstream::start(|_, _| response("400 X", "application/json", WRONG_KEY));
    let client = upstream.client();
    for (host, operation, expected) in [
        (Host::gemini(&upstream), GENERATE, Code::AuthRejected401),
        (
            Host::with_key(&upstream),
            OperationKind::OpenAiResponses,
            Code::ProtocolIncompatible,
        ),
        (
            Host::anthropic(&upstream),
            OperationKind::AnthropicMessages,
            Code::ProtocolIncompatible,
        ),
    ] {
        assert_eq!(
            client.fetch_models(host.target(0), operation, &keep()),
            Err(FetchError::Upstream(expected))
        );
        host.assert_idle();
    }
}

#[test]
fn a_confirmed_inference_sends_one_fixed_prompt() {
    let answer = r#"{"candidates":[{"content":{},"finishReason":"MAX_TOKENS"}]}"#;
    let vector = r#"{"embedding":{"values":[0.1,0.2]}}"#;
    let missing = error(404, "NOT_FOUND");
    let denied = error(403, "PERMISSION_DENIED");
    for (operation, status, body, expected) in [
        (GENERATE, "200 OK", answer, Code::Verified),
        (EMBED, "200 OK", vector, Code::Verified),
        (GENERATE, "200 OK", vector, Code::ProtocolIncompatible),
        (EMBED, "200 OK", answer, Code::ProtocolIncompatible),
        (GENERATE, "400 X", WRONG_KEY, Code::AuthRejected401),
        (EMBED, "404 X", missing.as_str(), Code::ModelNotFound),
        (GENERATE, "404 X", "{}", Code::ProtocolIncompatible),
        (GENERATE, "403 X", denied.as_str(), Code::AuthRejected403),
    ] {
        let upstream = Upstream::start({
            let body = body.to_string();
            move |_, _| response(status, "application/json", &body)
        });
        let host = Host::gemini(&upstream);
        let model = host.settings[0].model_entry_ids[0];
        let client = upstream.client();
        assert!(
            client
                .test_inference(host.target(0), operation, model, false, &keep())
                .is_err()
        );
        assert_eq!(upstream.accepted(), 0);
        let evidence = client
            .test_inference(host.target(0), operation, model, true, &keep())
            .unwrap();
        assert_eq!(evidence.result_code, expected, "{status} {body}");
        let requests = upstream.requests();
        assert_eq!(requests.len(), 1);
        assert_form(&requests[0]);
        let (line, sent) = if operation == EMBED {
            (
                "POST /v1beta/models/shared-model:embedContent HTTP/1.1\r\n",
                r#"{"model":"models/shared-model","content":{"parts":[{"text":"ping"}]}}"#,
            )
        } else {
            (
                "POST /v1beta/models/shared-model:generateContent HTTP/1.1\r\n",
                r#"{"contents":[{"role":"user","parts":[{"text":"ping"}]}],"generationConfig":{"maxOutputTokens":16}}"#,
            )
        };
        assert!(requests[0].starts_with(line));
        assert!(requests[0].ends_with(&format!("\r\n\r\n{sent}")));
        host.assert_idle();
    }
}

#[test]
fn the_protocol_test_makes_no_connection() {
    let upstream = Upstream::start(|_, _| Reply::Silent);
    let host = Host::gemini(&upstream);
    for operation in [GENERATE, EMBED] {
        let evidence = upstream
            .client()
            .test_protocol(host.target(0), operation)
            .unwrap();
        assert_eq!(evidence.result_code, Code::Unsupported);
    }
    assert_eq!(upstream.accepted(), 0);
}
