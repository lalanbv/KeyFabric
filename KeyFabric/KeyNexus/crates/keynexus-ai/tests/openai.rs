#![forbid(unsafe_code)]

//! The OpenAI dialect against synthetic loopback upstreams, admitted by a real host runtime.

mod common;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use common::{
    Fixed, Flag, HOST, Host, KEY, Reply, Upstream, assert_key_only_in_authorization, certificate,
    client, json, keep, loopback, response, wait_until,
};
use keynexus_ai::{FetchError, ProviderClient, ResolveHost};
use keynexus_types::limits::MAX_CATALOG_PAGE_BYTES;
use keynexus_types::{
    CatalogCompleteness, CatalogSnapshot, EgressNetworkPolicy, NexusError, OperationKind,
    ProbeEvidence, ProbeResultCode, TlsBoundary,
};

const RESPONSES: OperationKind = OperationKind::OpenAiResponses;
const CHAT: OperationKind = OperationKind::OpenAiChatCompletions;

fn page(ids: &[&str], tail: &str) -> Reply {
    let data: Vec<_> = ids
        .iter()
        .map(|id| format!(r#"{{"id":"{id}","object":"model","created":1,"owned_by":"synthetic"}}"#))
        .collect();
    json(&format!(
        r#"{{"object":"list","data":[{}]{tail}}}"#,
        data.join(",")
    ))
}

fn ids(snapshot: &CatalogSnapshot) -> Vec<&str> {
    snapshot
        .items
        .iter()
        .map(|item| item.provider_model_id.as_str())
        .collect()
}

fn code(evidence: Result<ProbeEvidence, NexusError>) -> ProbeResultCode {
    evidence.unwrap().result_code
}

fn list_code(client: &ProviderClient, host: &Host) -> ProbeResultCode {
    code(client.test_model_list(host.target(0), RESPONSES, &keep()))
}

#[test]
fn pages_are_fetched_one_by_one_each_with_its_own_admission() {
    let upstream = Upstream::start(|n, _| match n {
        0 => page(&["a/1", "b"], r#","has_more":true,"last_id":"b/x&y""#),
        1 => page(&[], r#","has_more":true,"last_id":"c""#),
        _ => page(&["d"], r#","has_more":false,"last_id":"d""#),
    });
    let host = Host::with_key(&upstream);
    let snapshot = upstream
        .client()
        .fetch_models(host.target(0), RESPONSES, &keep())
        .unwrap();
    assert_eq!(ids(&snapshot), ["a/1", "b", "d"]);
    assert_eq!(snapshot.completeness, CatalogCompleteness::CompleteNonEmpty);
    assert_eq!(snapshot.pages_fetched, 3);
    assert!(
        snapshot
            .items
            .iter()
            .all(|m| m.candidate_operations.is_empty())
    );

    let requests = upstream.requests();
    let lines: Vec<_> = requests.iter().map(|r| r.lines().next().unwrap()).collect();
    assert_eq!(
        lines,
        [
            "GET /v1/models?limit=256 HTTP/1.1",
            "GET /v1/models?limit=256&after=b%2Fx%26y HTTP/1.1",
            "GET /v1/models?limit=256&after=c HTTP/1.1",
        ]
    );
    let authority = format!("\r\nHost: {HOST}:{}\r\n", upstream.port);
    for request in &requests {
        assert_key_only_in_authorization(request, KEY);
        assert!(request.contains(&authority));
    }
    assert_eq!(upstream.accepted(), 3);
    assert!(!format!("{snapshot:?}").contains("kf_synthetic"));
    host.assert_idle();
}

#[test]
fn a_round_is_bounded_and_never_claims_more_than_it_read() {
    // Always more to come: the host's eight pages are the end.
    let endless = Upstream::start(|n, _| {
        page(
            &[&format!("m{n}")],
            &format!(r#","has_more":true,"last_id":"m{n}""#),
        )
    });
    let host = Host::with_key(&endless);
    let snapshot = endless
        .client()
        .fetch_models(host.target(0), RESPONSES, &keep())
        .unwrap();
    assert_eq!(snapshot.items.len(), 8);
    assert_eq!(snapshot.completeness, CatalogCompleteness::PartialTruncated);
    assert_eq!(endless.accepted(), 8);

    // An upstream that ignores the token would repeat itself forever.
    let stuck = Upstream::start(|_, _| page(&["m"], r#","has_more":true,"last_id":"m""#));
    let host = Host::with_key(&stuck);
    assert_eq!(
        stuck
            .client()
            .fetch_models(host.target(0), RESPONSES, &keep()),
        Err(FetchError::Upstream(ProbeResultCode::ProtocolIncompatible))
    );
    assert_eq!(stuck.accepted(), 2);
    let kept = host
        .runtime
        .catalog_snapshot(&host.settings[0].profile_id, host.settings[0].setting_id)
        .unwrap()
        .unwrap();
    assert_eq!(ids(&kept), ["m"]);
    assert_eq!(kept.completeness, CatalogCompleteness::PartialTruncated);
    host.assert_idle();
}

#[test]
fn an_empty_list_a_long_one_and_a_skipped_item_are_told_apart() {
    let many: Vec<_> = (0..257).map(|i| format!("m{i}")).collect();
    let many: Vec<_> = many.iter().map(String::as_str).collect();
    let bad = "x".repeat(257);
    for (reply, count, completeness) in [
        (vec![], 0, CatalogCompleteness::CompleteEmpty),
        (many, 256, CatalogCompleteness::PartialTruncated),
        (vec![&bad, "ok"], 1, CatalogCompleteness::PartialTruncated),
    ] {
        let reply: Vec<_> = reply.into_iter().map(str::to_string).collect();
        let upstream = Upstream::start(move |_, _| {
            page(&reply.iter().map(String::as_str).collect::<Vec<_>>(), "")
        });
        let host = Host::with_key(&upstream);
        let snapshot = upstream
            .client()
            .fetch_models(host.target(0), CHAT, &keep())
            .unwrap();
        assert_eq!(
            (snapshot.items.len(), snapshot.completeness),
            (count, completeness)
        );
    }
}

#[test]
fn the_base_url_test_needs_no_key_and_sends_no_request() {
    let upstream = Upstream::start(|_, _| Reply::Silent);
    let host = Host::openai(&upstream.base_url());
    let client = upstream.client();
    let evidence = client.test_base_url(host.target(0), &keep()).unwrap();
    assert_eq!(evidence.result_code, ProbeResultCode::Verified);
    wait_until("handshake", || {
        upstream.handshakes.load(Ordering::Acquire) == 1
    });
    // The same empty slot refuses everything that needs a key, before connecting.
    assert!(
        client
            .test_model_list(host.target(0), RESPONSES, &keep())
            .is_err()
    );
    assert!(
        client
            .fetch_models(host.target(0), RESPONSES, &keep())
            .is_err()
    );
    assert_eq!(upstream.accepted(), 1);
    assert!(upstream.requests().is_empty());
    host.assert_idle();
}

#[test]
fn a_destination_that_does_not_match_never_gets_a_request() {
    let named_otherwise = Upstream::start_as("other.example.test", |_, _| page(&[], ""));
    let upstream = Upstream::start(|_, _| page(&[], ""));
    let policy = EgressNetworkPolicy::loopback_direct;
    let foreign_ca = certificate(HOST).0;
    let mapped: IpAddr = Ipv4Addr::LOCALHOST.to_ipv6_mapped().into();
    let cases = [
        (
            "name",
            &named_otherwise,
            client(&named_otherwise.ca, policy(), loopback()),
        ),
        (
            "issuer",
            &upstream,
            client(&foreign_ca, policy(), loopback()),
        ),
        (
            "address",
            &upstream,
            client(
                &upstream.ca,
                EgressNetworkPolicy::public_direct(),
                loopback(),
            ),
        ),
        (
            "mapped address",
            &upstream,
            client(
                &upstream.ca,
                EgressNetworkPolicy::public_direct(),
                Arc::new(Fixed(vec![mapped])),
            ),
        ),
    ];
    for (what, upstream, client) in cases {
        let host = Host::with_key(upstream);
        let before = upstream.accepted();
        for evidence in [
            client.test_base_url(host.target(0), &keep()),
            client.test_model_list(host.target(0), RESPONSES, &keep()),
        ] {
            assert_eq!(code(evidence), ProbeResultCode::BindingMismatch, "{what}");
        }
        assert_eq!(
            client.fetch_models(host.target(0), RESPONSES, &keep()),
            Err(FetchError::Upstream(ProbeResultCode::BindingMismatch)),
            "{what}"
        );
        assert!(upstream.requests().is_empty(), "{what}");
        assert_eq!(
            upstream.accepted() > before,
            !what.contains("address"),
            "{what}: a forbidden address is not even dialed"
        );
        host.assert_idle();
    }
}

#[test]
fn an_approved_address_is_chosen_and_lookup_failures_are_transport_failures() {
    let upstream = Upstream::start(|_, _| page(&[], ""));
    let host = Host::with_key(&upstream);
    let with = |addresses: Vec<IpAddr>| {
        client(
            &upstream.ca,
            EgressNetworkPolicy::loopback_direct(),
            Arc::new(Fixed(addresses)),
        )
    };
    let private = Ipv4Addr::new(10, 0, 0, 1).into();
    assert_eq!(
        list_code(&with(vec![private, Ipv4Addr::LOCALHOST.into()]), &host),
        ProbeResultCode::Verified
    );
    assert_eq!(
        list_code(&with(vec![private]), &host),
        ProbeResultCode::BindingMismatch
    );
    assert_eq!(
        list_code(&with(vec![]), &host),
        ProbeResultCode::TransportFailed
    );
}

#[test]
fn a_success_does_not_prove_the_key_and_a_refusal_does_not_revoke_it() {
    let upstream = Upstream::start(|n, _| match n {
        0 => page(&["m"], ""),
        1 => response("401 Unauthorized", "application/json", "{}"),
        2 => response("403 Forbidden", "application/json", "{}"),
        _ => page(&["m"], ""),
    });
    let host = Host::with_key(&upstream);
    let client = upstream.client();
    let codes: Vec<_> = (0..4)
        .map(|_| code(client.test_authentication(host.target(0), RESPONSES, &keep())))
        .collect();
    assert_eq!(
        codes,
        [
            ProbeResultCode::AuthUnverified,
            ProbeResultCode::AuthRejected401,
            ProbeResultCode::AuthRejected403,
            ProbeResultCode::AuthUnverified,
        ]
    );
    for request in upstream.requests() {
        assert_key_only_in_authorization(&request, KEY);
        assert!(request.starts_with("GET /v1/models?limit=20 HTTP/1.1\r\n"));
    }
}

#[test]
fn each_kind_of_bad_answer_has_its_own_result() {
    let elsewhere = Upstream::start(|_, _| page(&["m"], ""));
    let location = format!(
        "HTTP/1.1 307 Temporary Redirect\r\nLocation: {}/models\r\nContent-Length: 0\r\n\r\n",
        elsewhere.base_url()
    );
    let good = r#"{"object":"list","data":[]}"#;
    let head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n";
    let huge = MAX_CATALOG_PAGE_BYTES + 1;
    use ProbeResultCode as Code;
    let cases: Vec<(&str, Reply, Code)> = vec![
        (
            "redirect",
            Reply::Send(location.into_bytes()),
            Code::UnexpectedRedirect,
        ),
        (
            "429",
            response("429 X", "application/json", "{}"),
            Code::RateLimited,
        ),
        (
            "500",
            response("500 X", "application/json", "{}"),
            Code::TransportFailed,
        ),
        (
            "404",
            response("404 X", "application/json", "{}"),
            Code::ProtocolIncompatible,
        ),
        (
            "204",
            response("204 X", "application/json", ""),
            Code::ProtocolIncompatible,
        ),
        (
            "html",
            response("200 OK", "text/html", "<html></html>"),
            Code::ProtocolIncompatible,
        ),
        (
            "html as json",
            json("<html></html>"),
            Code::ProtocolIncompatible,
        ),
        (
            "json as html",
            response("200 OK", "text/html", good),
            Code::ProtocolIncompatible,
        ),
        (
            "other json",
            json(r#"{"models":[]}"#),
            Code::ProtocolIncompatible,
        ),
        (
            "not http",
            Reply::Send(b"hello\r\n\r\n".to_vec()),
            Code::ProtocolIncompatible,
        ),
        ("empty", Reply::Send(Vec::new()), Code::TransportFailed),
        (
            "announced too large",
            Reply::Send(format!("{head}Content-Length: {huge}\r\n\r\n").into_bytes()),
            Code::ResponseLimitExceeded,
        ),
        (
            "sent too large",
            Reply::Send(format!("{head}\r\n{}", " ".repeat(huge)).into_bytes()),
            Code::ResponseLimitExceeded,
        ),
        // Complete JSON, but nobody said that this was the end.
        (
            "cut",
            Reply::Cut(format!("{head}\r\n{good}").into_bytes()),
            Code::TransportFailed,
        ),
        (
            "until close",
            Reply::Send(format!("{head}\r\n{good}").into_bytes()),
            Code::Verified,
        ),
    ];
    for (what, reply, expected) in cases {
        let reply = std::sync::Mutex::new(Some(reply));
        let upstream = Upstream::start(move |_, _| {
            // A second request would be a hidden retry.
            reply.lock().unwrap().take().expect("one request")
        });
        let host = Host::with_key(&upstream);
        assert_eq!(list_code(&upstream.client(), &host), expected, "{what}");
        assert_eq!(upstream.accepted(), 1, "{what}");
        host.assert_idle();
    }
    assert_eq!(elsewhere.accepted(), 0);
}

#[test]
fn a_failed_fetch_publishes_nothing() {
    let upstream = Upstream::start(|_, _| response("401 X", "application/json", "{}"));
    let host = Host::with_key(&upstream);
    assert_eq!(
        upstream
            .client()
            .fetch_models(host.target(0), RESPONSES, &keep()),
        Err(FetchError::Upstream(ProbeResultCode::AuthRejected401))
    );
    let setting = &host.settings[0];
    assert_eq!(
        host.runtime
            .catalog_snapshot(&setting.profile_id, setting.setting_id),
        Ok(None)
    );
    host.assert_idle();
}

#[test]
fn silence_and_a_slow_drip_end_with_the_time_limit() {
    let head =
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100000\r\n\r\n";
    thread::scope(|scope| {
        for drip in [false, true] {
            scope.spawn(move || {
                let upstream = Upstream::start(move |_, _| {
                    if drip {
                        Reply::Drip(head.to_vec())
                    } else {
                        Reply::Silent
                    }
                });
                let host = Host::with_key(&upstream);
                let start = Instant::now();
                assert_eq!(
                    upstream
                        .client()
                        .fetch_models(host.target(0), RESPONSES, &keep()),
                    Err(FetchError::Upstream(ProbeResultCode::TransportFailed))
                );
                let took = start.elapsed();
                assert!(took >= Duration::from_millis(4_500), "{took:?}");
                assert!(took < Duration::from_secs(8), "{took:?}");
                host.assert_idle();
            });
        }
    });
}

/// Blocks until released, like a lookup the system does not answer.
#[derive(Default)]
struct Stuck {
    released: AtomicBool,
    calls: AtomicUsize,
}

impl Stuck {
    fn release(&self) {
        self.released.store(true, Ordering::Release);
    }

    fn wait_for_call(&self, count: usize) {
        wait_until("lookup", || self.calls.load(Ordering::Acquire) >= count);
    }
}

impl ResolveHost for Stuck {
    fn resolve(&self, _: &str) -> std::io::Result<Vec<IpAddr>> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        while !self.released.load(Ordering::Acquire) {
            thread::sleep(Duration::from_millis(2));
        }
        Ok(vec![Ipv4Addr::LOCALHOST.into()])
    }
}

#[test]
fn cancelling_ends_a_wait_for_the_answer_and_for_the_lookup() {
    let upstream = Upstream::start(|_, _| Reply::Silent);
    let stuck = Arc::new(Stuck::default());
    let hanging = client(
        &upstream.ca,
        EgressNetworkPolicy::loopback_direct(),
        Arc::clone(&stuck) as Arc<dyn ResolveHost>,
    );
    for (what, client, sent) in [("answer", upstream.client(), 1), ("lookup", hanging, 1)] {
        let host = Host::with_key(&upstream);
        let cancel = Flag::default();
        let (result, took) = thread::scope(|scope| {
            let call = scope.spawn(|| {
                let start = Instant::now();
                let result = client.test_model_list(host.target(0), RESPONSES, &cancel);
                (result, start.elapsed())
            });
            if what == "answer" {
                wait_until("request", || upstream.requests().len() == 1);
            } else {
                stuck.wait_for_call(1);
            }
            cancel.set();
            call.join().unwrap()
        });
        assert_eq!(code(result), ProbeResultCode::Cancelled, "{what}");
        assert!(took < Duration::from_secs(3), "{what}: {took:?}");
        assert_eq!(upstream.requests().len(), sent, "{what}");
        host.assert_idle();
    }
    // The abandoned lookup returns, but nobody is called any more.
    let before = upstream.accepted();
    stuck.release();
    thread::sleep(Duration::from_millis(100));
    assert_eq!(upstream.accepted(), before);
}

#[test]
fn abandoned_lookups_are_limited() {
    let upstream = Upstream::start(|_, _| page(&[], ""));
    let stuck = Arc::new(Stuck::default());
    let client = client(
        &upstream.ca,
        EgressNetworkPolicy::loopback_direct(),
        Arc::clone(&stuck) as Arc<dyn ResolveHost>,
    );
    let host = Host::with_key(&upstream);
    for call_number in 1..=8 {
        let cancel = Flag::default();
        thread::scope(|scope| {
            let call = scope.spawn(|| client.test_base_url(host.target(0), &cancel));
            stuck.wait_for_call(call_number);
            cancel.set();
            assert_eq!(code(call.join().unwrap()), ProbeResultCode::Cancelled);
        });
    }
    // All places are taken by lookups that still hang, so this fails at once.
    let start = Instant::now();
    assert_eq!(
        code(client.test_base_url(host.target(0), &keep())),
        ProbeResultCode::TransportFailed
    );
    assert!(start.elapsed() < Duration::from_secs(2));
    stuck.release();
    wait_until("places are given back", || {
        code(client.test_base_url(host.target(0), &keep())) == ProbeResultCode::Verified
    });
}

#[test]
fn a_page_that_arrives_after_the_key_changed_is_not_published() {
    let host: Arc<OnceLock<Host>> = Arc::default();
    let upstream = Upstream::start({
        let host = Arc::clone(&host);
        move |n, _| {
            if n == 0 {
                host.get().unwrap().set_key(0, 1, b"kf_synthetic_second");
            }
            page(&["m"], "")
        }
    });
    assert!(host.set(Host::with_key(&upstream)).is_ok());
    let host = host.get().unwrap();
    let client = upstream.client();
    let setting = &host.settings[0];
    let fetch = || client.fetch_models(host.target(0), RESPONSES, &keep());
    assert_eq!(fetch(), Err(FetchError::Host(NexusError::Conflict)));
    assert_eq!(
        host.runtime
            .catalog_snapshot(&setting.profile_id, setting.setting_id),
        Ok(None)
    );
    host.assert_idle();
    assert_eq!(ids(&fetch().unwrap()), ["m"]);
    let requests = upstream.requests();
    assert_key_only_in_authorization(&requests[0], KEY);
    assert_key_only_in_authorization(&requests[1], b"kf_synthetic_second");
}

#[test]
fn settings_with_the_same_model_use_their_own_key_and_destination() {
    let [first, second] = [0, 1].map(|_| Upstream::start(|_, _| page(&["shared-model"], "")));
    let host = Host::new(&[&first.base_url(), &second.base_url()], &[RESPONSES]);
    host.set_key(0, 0, KEY);
    host.set_key(1, 0, b"kf_synthetic_other");
    for (i, (upstream, key)) in [(&first, KEY), (&second, b"kf_synthetic_other" as &[u8])]
        .into_iter()
        .enumerate()
    {
        upstream
            .client()
            .fetch_models(host.target(i), RESPONSES, &keep())
            .unwrap();
        assert_eq!(upstream.requests().len(), 1);
        assert_key_only_in_authorization(&upstream.requests()[0], key);
    }
    // The certificate of one is not accepted for the other.
    assert_eq!(
        code(first.client().test_base_url(host.target(1), &keep())),
        ProbeResultCode::BindingMismatch
    );
}

#[test]
fn what_cannot_be_tested_cheaply_or_is_not_allowed_makes_no_connection() {
    let upstream = Upstream::start(|_, _| page(&[], ""));
    let client = upstream.client();
    let host = Host::with_key(&upstream);
    for operation in [RESPONSES, CHAT] {
        assert_eq!(
            code(client.test_protocol(host.target(0), operation)),
            ProbeResultCode::Unsupported
        );
    }
    let model = host.settings[0].model_entry_ids[0];
    assert_eq!(
        client.test_inference(host.target(0), RESPONSES, model, false, &keep()),
        Err(NexusError::Forbidden)
    );

    let other = Host::new(
        &[&upstream.base_url()],
        &[OperationKind::GeminiGenerateContent],
    );
    other.set_key(0, 0, KEY);
    // Refused by the host for the binding, and by the client for the unknown dialect.
    for operation in [RESPONSES, OperationKind::GeminiGenerateContent] {
        assert_eq!(
            client.fetch_models(other.target(0), operation, &keep()),
            Err(FetchError::Host(NexusError::OperationNotAllowed))
        );
        assert_eq!(
            client.test_authentication(other.target(0), operation, &keep()),
            Err(NexusError::OperationNotAllowed)
        );
    }
    assert_eq!(upstream.accepted(), 0);
    host.assert_idle();
    other.assert_idle();
}

#[test]
fn a_confirmed_inference_sends_one_fixed_prompt() {
    let answer = r#"{"id":"r","object":"response","status":"incomplete","output":[]}"#;
    let chat = r#"{"id":"c","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"x"}}]}"#;
    let missing = r#"{"error":{"message":"x","type":"y","param":null,"code":"model_not_found"}}"#;
    use ProbeResultCode as Code;
    for (operation, status, body, expected) in [
        (RESPONSES, "200 OK", answer, Code::Verified),
        (CHAT, "200 OK", chat, Code::Verified),
        (CHAT, "200 OK", answer, Code::ProtocolIncompatible),
        (RESPONSES, "404 X", missing, Code::ModelNotFound),
        (RESPONSES, "403 X", missing, Code::ModelPermissionDenied),
        (RESPONSES, "404 X", "{}", Code::ProtocolIncompatible),
        (RESPONSES, "403 X", "{}", Code::AuthRejected403),
        (RESPONSES, "401 X", missing, Code::AuthRejected401),
    ] {
        let upstream = Upstream::start(move |_, _| response(status, "application/json", body));
        let host = Host::with_key(&upstream);
        let model = host.settings[0].model_entry_ids[0];
        let evidence = upstream
            .client()
            .test_inference(host.target(0), operation, model, true, &keep())
            .unwrap();
        assert_eq!(evidence.result_code, expected, "{status} {body}");
        assert!(!format!("{evidence:?}").contains("kf_synthetic"));
        let requests = upstream.requests();
        assert_eq!(requests.len(), 1);
        assert_key_only_in_authorization(&requests[0], KEY);
        let (path, input) = if operation == CHAT {
            (
                "chat/completions",
                r#""messages":[{"role":"user","content":"ping"}],"max_completion_tokens":16"#,
            )
        } else {
            ("responses", r#""input":"ping","max_output_tokens":16"#)
        };
        assert!(requests[0].starts_with(&format!("POST /v1/{path} HTTP/1.1\r\n")));
        assert!(requests[0].ends_with(&format!(
            "\r\n\r\n{{\"model\":\"shared-model\",{input},\"store\":false,\"stream\":false}}"
        )));
        host.assert_idle();
    }
}

#[test]
fn a_client_needs_roots_and_a_direct_policy() {
    let new = |roots: &[&[u8]], policy| ProviderClient::new(roots, policy, loopback()).err();
    let ca = certificate(HOST).0;
    let direct = EgressNetworkPolicy::public_direct;
    assert_eq!(new(&[], direct()), Some(NexusError::InvalidArgument));
    assert_eq!(new(&[b"no"], direct()), Some(NexusError::InvalidArgument));
    let proxy = EgressNetworkPolicy {
        tls_boundary: TlsBoundary::ProxyTunnel,
        approved_proxy_authority: Some("proxy.example.test:3128".into()),
        ..direct()
    };
    assert_eq!(new(&[&ca], proxy), Some(NexusError::InvalidPolicy));
    assert_eq!(new(&[&ca], direct()), None);
}

/// <summary>取消后不可中断的系统解析仍由宿主排空，返回后不得再发起连接。</summary>
#[test]
fn cancelled_lookup_holds_runtime_until_resolver_returns() {
    use keynexus_types::{RuntimeLifecycleState, ShutdownDeadline};
    let upstream = Upstream::start(|_, _| Reply::Silent);
    let stuck = Arc::new(Stuck::default());
    let client = client(
        &upstream.ca,
        EgressNetworkPolicy::loopback_direct(),
        stuck.clone(),
    );
    let host = Host::with_key(&upstream);
    let cancel = Flag::default();
    thread::scope(|scope| {
        let call = scope.spawn(|| client.test_base_url(host.target(0), &cancel));
        stuck.wait_for_call(1);
        cancel.set();
        assert_eq!(code(call.join().unwrap()), ProbeResultCode::Cancelled);
    });
    let stopping = host.runtime.stop(ShutdownDeadline::from_millis(0));
    let state = host.runtime.lifecycle_state();
    stuck.release();
    host.runtime
        .stop(ShutdownDeadline::from_millis(2_000))
        .unwrap();
    assert_eq!(stopping, Err(NexusError::ShutdownTimeout));
    assert_eq!(state, RuntimeLifecycleState::Draining);
    assert_eq!(
        host.runtime.lifecycle_state(),
        RuntimeLifecycleState::Stopped
    );
    assert_eq!(upstream.accepted(), 0);
}

/// <summary>错误正文在读取中被截断或超限时，不能依据状态码误判模型权限。</summary>
#[test]
fn inference_preserves_read_failure_for_error_body() {
    for (length, expected) in [
        (10, ProbeResultCode::TransportFailed),
        (
            MAX_CATALOG_PAGE_BYTES + 1,
            ProbeResultCode::ResponseLimitExceeded,
        ),
    ] {
        let upstream = Upstream::start(move |_, _| {
            Reply::Send(format!("HTTP/1.1 403 X\r\nContent-Type: application/json\r\nContent-Length: {length}\r\n\r\n{{}}").into_bytes())
        });
        let host = Host::with_key(&upstream);
        let model = host.settings[0].model_entry_ids[0];
        assert_eq!(
            code(
                upstream
                    .client()
                    .test_inference(host.target(0), RESPONSES, model, true, &keep())
            ),
            expected
        );
        host.assert_idle();
    }
}

/// <summary>解析器返回地址的同时取消，即使等待方尚未到轮询点也不得拨号。</summary>
#[test]
fn cancellation_during_resolution_precedes_dial() {
    struct Cancelling(Arc<Flag>);
    impl ResolveHost for Cancelling {
        fn resolve(&self, _: &str) -> std::io::Result<Vec<IpAddr>> {
            self.0.set();
            Ok(vec![Ipv4Addr::LOCALHOST.into()])
        }
    }
    let upstream = Upstream::start(|_, _| Reply::Silent);
    let host = Host::with_key(&upstream);
    let flag = Arc::new(Flag::default());
    let client = client(
        &upstream.ca,
        EgressNetworkPolicy::loopback_direct(),
        Arc::new(Cancelling(flag.clone())),
    );
    assert_eq!(
        code(client.test_base_url(host.target(0), &*flag)),
        ProbeResultCode::Cancelled
    );
    // 另一次正常握手使监听线程处理完此前排队的连接。
    assert_eq!(
        code(upstream.client().test_base_url(host.target(0), &keep())),
        ProbeResultCode::Verified
    );
    assert_eq!(upstream.accepted(), 1);
    host.assert_idle();
}

/// <summary>未主动取消时，停机同样应唤醒等待方，尚在阻塞的解析仍保持登记。</summary>
#[test]
fn shutdown_ends_wait_even_without_caller_cancellation() {
    use keynexus_types::ShutdownDeadline;
    let upstream = Upstream::start(|_, _| Reply::Silent);
    let stuck = Arc::new(Stuck::default());
    let client = client(
        &upstream.ca,
        EgressNetworkPolicy::loopback_direct(),
        stuck.clone(),
    );
    let host = Host::with_key(&upstream);
    thread::scope(|scope| {
        let call = scope.spawn(|| client.test_base_url(host.target(0), &keep()));
        stuck.wait_for_call(1);
        assert_eq!(
            host.runtime.stop(ShutdownDeadline::from_millis(0)),
            Err(NexusError::ShutdownTimeout)
        );
        let start = Instant::now();
        let result = call.join().unwrap();
        stuck.release();
        assert!(result.is_err() || code(result) == ProbeResultCode::Cancelled);
        assert!(start.elapsed() < Duration::from_secs(3));
    });
    host.runtime
        .stop(ShutdownDeadline::from_millis(2_000))
        .unwrap();
    assert_eq!(host.runtime.active_registrations(), 0);
    assert_eq!(upstream.accepted(), 0);
}
