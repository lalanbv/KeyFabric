#![forbid(unsafe_code)]

//! KF-09 / I1 end-to-end local acceptance suite over real loopback TLS 1.3 HTTPS.
//!
//! Uses only synthetic keys and loopback fake HTTPS upstreams with independent
//! ephemeral local CAs. Each upstream records the received path, Authorization
//! header, and model field (`07-validation.md` G5/G8, `29-two-person-development-plan.md` KF-09).

#[path = "support/loopback.rs"]
mod loopback;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use keynexus_core::{AuthBuffer, RevealBuffer, SecretInput};
use keynexus_host::{
    LocalNexusRuntime, LocalSettingSpec, ModelSpec, NexusBuilder, SelectionSpec, VerifiedConnection,
};
use keynexus_types::EgressNetworkPolicy;
use keynexus_types::limits::MAX_API_KEY_LEN;
use keynexus_types::{
    AllowedOperations, ApplicationId, AuthMode, BindingId, CanonicalDestination, DisplayLabel,
    EndpointId, NexusError, OperationKind, ProfileId, ProviderBinding, ProviderId, ProviderModelId,
    ShutdownDeadline, SlotAccessPolicy, VersionLabel,
};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};

#[derive(Clone, Debug, Eq, PartialEq)]
struct RecordedRequest {
    path: String,
    authorization: Option<String>,
    body: String,
}

struct EphemeralTlsMaterial {
    ca_der: CertificateDer<'static>,
    server_config: Arc<ServerConfig>,
}

#[allow(deprecated)]
fn test_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn generate_tls_material(server_san: &str) -> EphemeralTlsMaterial {
    let provider = test_crypto_provider();

    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "KeyFabric KF-09 Test CA");
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut leaf_params = CertificateParams::new(vec![server_san.to_string()]).unwrap();
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, server_san);
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

    let server_config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf_cert.der().clone(), ca_cert.der().clone()],
            PrivateKeyDer::try_from(leaf_key.serialize_der()).unwrap(),
        )
        .unwrap();

    EphemeralTlsMaterial {
        ca_der: ca_cert.der().clone(),
        server_config: Arc::new(server_config),
    }
}

struct FakeHttpsUpstream {
    addr: SocketAddr,
    ca_der: CertificateDer<'static>,
    records: Arc<Mutex<Vec<RecordedRequest>>>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl FakeHttpsUpstream {
    fn start(server_san: &str) -> Self {
        let tls = generate_tls_material(server_san);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let records = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));

        let records_bg = Arc::clone(&records);
        let stop_bg = Arc::clone(&stop);
        let server_cfg = Arc::clone(&tls.server_config);
        let worker = thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((tcp, _)) => {
                        let _ = tcp.set_nonblocking(false);
                        let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = tcp.set_write_timeout(Some(Duration::from_secs(2)));
                        let Ok(conn) = ServerConnection::new(Arc::clone(&server_cfg)) else {
                            continue;
                        };
                        let mut stream = StreamOwned::new(conn, tcp);
                        if let Some(req) = read_http_request(&mut stream) {
                            records_bg.lock().unwrap().push(req);
                            let resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"status\":\"ok\"}";
                            let _ = stream.write_all(resp);
                            let _ = stream.flush();
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            ca_der: tls.ca_der,
            records,
            stop,
            worker: Some(worker),
        }
    }

    fn base_url(&self, host_label: &str) -> String {
        format!("https://{host_label}:{}/v1", self.addr.port())
    }

    fn recorded(&self) -> Vec<RecordedRequest> {
        self.records.lock().unwrap().clone()
    }
}

impl Drop for FakeHttpsUpstream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn read_http_request(
    stream: &mut StreamOwned<ServerConnection, TcpStream>,
) -> Option<RecordedRequest> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).ok()? == 0 {
        return None;
    }
    let path = request_line.split_whitespace().nth(1)?.to_string();
    let mut authorization = None;
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).ok()? == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            if name.eq_ignore_ascii_case("authorization") {
                authorization = Some(value.trim().to_string());
            } else if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body).ok()?;
    }
    Some(RecordedRequest {
        path,
        authorization,
        body: String::from_utf8(body).ok()?,
    })
}

/// Reference non-streaming Bearer HTTPS sender bound strictly to one `PreparedAttempt`.
///
/// 1. Prepares the selected attempt (holding a host registration).
/// 2. Dials loopback TCP and completes real TLS verification (CA + SNI) BEFORE admission.
/// 3. Builds `VerifiedConnection` and invokes `admit_prepared_auth_into`.
/// 4. Writes the single HTTP/1.1 POST request on that exact verified TLS stream, clears
///    `AuthBuffer`, reads the response, and finishes the attempt registration.
fn send_once_over_verified_https(
    runtime: &LocalNexusRuntime,
    profile_id: &ProfileId,
    dial_addr: SocketAddr,
    trusted_ca: &CertificateDer<'static>,
    tls_sni_override: Option<&str>,
    pre_admit_hook: Option<Box<dyn FnOnce() + '_>>,
) -> Result<String, NexusError> {
    let attempt = runtime.prepare_selected_dispatch(profile_id)?;
    if !dial_addr.ip().is_loopback() || dial_addr.port() != attempt.destination().port() {
        return Err(NexusError::DestinationMismatch);
    }

    let mut roots = RootCertStore::empty();
    roots
        .add(trusted_ca.clone())
        .map_err(|_| NexusError::DestinationMismatch)?;
    let client_cfg = ClientConfig::builder_with_provider(test_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| NexusError::Unavailable)?
        .with_root_certificates(roots)
        .with_no_client_auth();

    let sni_host = tls_sni_override.unwrap_or_else(|| attempt.destination().tls_server_name());
    let server_name =
        ServerName::try_from(sni_host.to_string()).map_err(|_| NexusError::DestinationMismatch)?;
    let tcp = TcpStream::connect_timeout(&dial_addr, Duration::from_secs(2))
        .map_err(|_| NexusError::Unavailable)?;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(2)));

    let tls_conn = ClientConnection::new(Arc::new(client_cfg), server_name)
        .map_err(|_| NexusError::Unavailable)?;
    let mut tls_stream = StreamOwned::new(tls_conn, tcp);
    // Force full TLS handshake verification before constructing `VerifiedConnection` or admitting auth.
    while tls_stream.conn.is_handshaking() {
        if tls_stream.conn.complete_io(&mut tls_stream.sock).is_err() {
            attempt.finish();
            return Err(NexusError::DestinationMismatch);
        }
    }

    if let Some(hook) = pre_admit_hook {
        hook();
    }

    let evidence = loopback::evidence(
        &tls_stream.sock,
        dial_addr,
        attempt.destination(),
        sni_host,
        true,
    )?;
    // 已完成握手也不能让回环地址通过公网策略。仅本夹具显式批准回环。
    assert_eq!(
        VerifiedConnection::verify_with_egress_policy(
            &attempt,
            &evidence,
            &EgressNetworkPolicy::public_direct()
        ),
        Err(NexusError::DestinationMismatch)
    );
    let verified = VerifiedConnection::verify_with_egress_policy(
        &attempt,
        &evidence,
        &EgressNetworkPolicy::loopback_direct(),
    )?;

    let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
    let admitted = match runtime.admit_prepared_auth_into(&attempt, &verified, &mut auth) {
        Ok(admitted) => admitted,
        Err(err) => {
            assert!(
                auth.is_empty(),
                "failed admission must leave AuthBuffer empty"
            );
            attempt.finish();
            return Err(err);
        }
    };

    let rel_path = match admitted.operation {
        OperationKind::OpenAiResponses => "responses",
        OperationKind::OpenAiChatCompletions => "chat/completions",
        _ => {
            auth.clear();
            attempt.finish();
            return Err(NexusError::OperationNotAllowed);
        }
    };
    let req_path = admitted.destination.join_operation_path(rel_path)?;
    let payload = format!(
        "{{\"model\":\"{}\",\"input\":\"synthetic-ping\"}}",
        admitted.provider_model_id.as_str()
    );
    let bearer = std::str::from_utf8(auth.as_bytes()).map_err(|_| NexusError::InvalidSecretByte)?;
    let http_req = format!(
        "POST {req_path} HTTP/1.1\r\nHost: {}:{}\r\nAuthorization: Bearer {bearer}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        admitted.destination.host(),
        admitted.destination.port(),
        payload.len()
    );

    let write_res = tls_stream
        .write_all(http_req.as_bytes())
        .and_then(|()| tls_stream.flush());
    // Clear SDK authentication buffer immediately after handoff to transport.
    auth.clear();
    if write_res.is_err() {
        attempt.finish();
        return Err(NexusError::Unavailable);
    }

    let mut response = String::new();
    let _ = tls_stream.read_to_string(&mut response);
    attempt.finish();
    Ok(response)
}

#[test]
fn i1_local_closed_loop_keeps_configurations_and_upstream_requests_separate() {
    let upstream_a = FakeHttpsUpstream::start("localhost");
    let upstream_b = FakeHttpsUpstream::start("localhost");
    assert_ne!(upstream_a.addr.port(), upstream_b.addr.port());
    let untrusted_ca = generate_tls_material("localhost").ca_der;

    let mut builder = NexusBuilder::new(ApplicationId::new("keynexus.i1-e2e").unwrap())
        .application_version(VersionLabel::new("0.1.0+i1").unwrap());
    let profile = builder
        .register_profile(
            ProfileId::new("default").unwrap(),
            DisplayLabel::new("Local Only").unwrap(),
        )
        .unwrap();

    // Setting A: private, zero models initially.
    builder
        .register_local_setting(
            &profile,
            LocalSettingSpec {
                label: DisplayLabel::new("Config A (Zero Models)").unwrap(),
                slot_label: None,
                binding: ProviderBinding {
                    binding_id: BindingId::from_bytes([0x11; 16]),
                    provider_id: ProviderId::new("openai").unwrap(),
                    endpoint_id: EndpointId::new("local-a").unwrap(),
                    destination: CanonicalDestination::parse_https(
                        &upstream_a.base_url("localhost"),
                    )
                    .unwrap(),
                    auth_mode: AuthMode::ApiKey,
                    allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                },
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![],
            },
        )
        .unwrap();

    // Setting B: private, two models sharing one slot.
    builder
        .register_local_setting(
            &profile,
            LocalSettingSpec {
                label: DisplayLabel::new("Config B (Multi Models)").unwrap(),
                slot_label: None,
                binding: ProviderBinding {
                    binding_id: BindingId::from_bytes([0x22; 16]),
                    provider_id: ProviderId::new("openai").unwrap(),
                    endpoint_id: EndpointId::new("local-b").unwrap(),
                    destination: CanonicalDestination::parse_https(
                        &upstream_b.base_url("localhost"),
                    )
                    .unwrap(),
                    auth_mode: AuthMode::ApiKey,
                    allowed_operations: AllowedOperations::from_slice(&[
                        OperationKind::OpenAiResponses,
                        OperationKind::OpenAiChatCompletions,
                    ]),
                },
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![
                    ModelSpec {
                        provider_model_id: ProviderModelId::new("gpt-4.1-mini").unwrap(),
                        label: DisplayLabel::new("Mini").unwrap(),
                        operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                        enabled: true,
                    },
                    ModelSpec {
                        provider_model_id: ProviderModelId::new("gpt-4.1-pro").unwrap(),
                        label: DisplayLabel::new("Pro").unwrap(),
                        operations: AllowedOperations::from_slice(&[
                            OperationKind::OpenAiResponses,
                            OperationKind::OpenAiChatCompletions,
                        ]),
                        enabled: true,
                    },
                ],
            },
        )
        .unwrap();

    let started = builder.start_local().unwrap();
    let runtime = started.runtime;
    let cfg_a = &started.registered_settings[0];
    let cfg_b = &started.registered_settings[1];
    let model_b_mini = cfg_b.model_entry_ids[0];
    let model_b_pro = cfg_b.model_entry_ids[1];

    let admin_a = runtime.local_admin(cfg_a.slot_id).unwrap();
    let admin_b = runtime.local_admin(cfg_b.slot_id).unwrap();

    // 1. Zero-model Config A can store and locally view its synthetic key, but cannot select or send inference.
    assert_eq!(
        admin_a.set_local(
            0,
            SecretInput::from_bytes(b"synthetic-key-A-alpha").unwrap()
        ),
        Ok(1)
    );
    let mut reveal_a = RevealBuffer::<MAX_API_KEY_LEN>::new();
    assert_eq!(
        admin_a.get_key_into(1, &mut reveal_a),
        Ok(b"synthetic-key-A-alpha".len())
    );
    assert_eq!(reveal_a.as_bytes(), b"synthetic-key-A-alpha");
    reveal_a.clear();

    assert_eq!(
        runtime.confirm_selection(
            0,
            SelectionSpec {
                profile_id: profile.clone(),
                setting_id: cfg_a.setting_id,
                model_entry_id: None,
                operation: OperationKind::OpenAiResponses,
            },
        ),
        Err(NexusError::NoModelSelected)
    );
    assert_eq!(
        send_once_over_verified_https(
            &runtime,
            &profile,
            upstream_a.addr,
            &upstream_a.ca_der,
            None,
            None
        ),
        Err(NexusError::NoModelSelected)
    );
    assert!(upstream_a.recorded().is_empty());
    assert!(upstream_b.recorded().is_empty());

    // 2. Configure Key B and select Config B / Mini -> real HTTPS request hits fake upstream with exact Key B + Mini.
    assert_eq!(
        admin_b.set_local(
            0,
            SecretInput::from_bytes(b"synthetic-key-B-bravo").unwrap()
        ),
        Ok(1)
    );
    runtime
        .confirm_selection(
            0,
            SelectionSpec {
                profile_id: profile.clone(),
                setting_id: cfg_b.setting_id,
                model_entry_id: Some(model_b_mini),
                operation: OperationKind::OpenAiResponses,
            },
        )
        .unwrap();

    let resp1 = send_once_over_verified_https(
        &runtime,
        &profile,
        upstream_b.addr,
        &upstream_b.ca_der,
        None,
        None,
    )
    .unwrap();
    assert!(resp1.starts_with("HTTP/1.1 200 OK"));
    assert_eq!(
        admin_b.snapshot().unwrap().last_admitted_credential_rev,
        Some(1)
    );

    // 3. Switch to Pro on the same Config B without rewriting Key B or adding a slot.
    runtime
        .confirm_selection(
            1,
            SelectionSpec {
                profile_id: profile.clone(),
                setting_id: cfg_b.setting_id,
                model_entry_id: Some(model_b_pro),
                operation: OperationKind::OpenAiChatCompletions,
            },
        )
        .unwrap();
    let resp2 = send_once_over_verified_https(
        &runtime,
        &profile,
        upstream_b.addr,
        &upstream_b.ca_der,
        None,
        None,
    )
    .unwrap();
    assert!(resp2.starts_with("HTTP/1.1 200 OK"));

    // 4. Negative TLS checks: untrusted CA and wrong SNI must fail before admission with 0 new requests.
    assert_eq!(
        send_once_over_verified_https(
            &runtime,
            &profile,
            upstream_b.addr,
            &untrusted_ca,
            None,
            None
        ),
        Err(NexusError::DestinationMismatch)
    );
    assert_eq!(
        send_once_over_verified_https(
            &runtime,
            &profile,
            upstream_b.addr,
            &upstream_b.ca_der,
            Some("wrong-host.invalid"),
            None
        ),
        Err(NexusError::DestinationMismatch)
    );
    assert_eq!(upstream_b.recorded().len(), 2);

    // 5. Switch to A after B's TLS handshake but before admission. Only a fresh attempt can send to A.
    let (model_a_id, _) = runtime
        .add_model(
            &profile,
            cfg_a.setting_id,
            0,
            ModelSpec {
                provider_model_id: ProviderModelId::new("o4-mini").unwrap(),
                label: DisplayLabel::new("A-Model").unwrap(),
                operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                enabled: true,
            },
        )
        .unwrap();
    let selection_a = SelectionSpec {
        profile_id: profile.clone(),
        setting_id: cfg_a.setting_id,
        model_entry_id: Some(model_a_id),
        operation: OperationKind::OpenAiResponses,
    };
    let stale = send_once_over_verified_https(
        &runtime,
        &profile,
        upstream_b.addr,
        &upstream_b.ca_der,
        None,
        Some(Box::new(|| {
            runtime.confirm_selection(2, selection_a.clone()).unwrap();
        })),
    );
    assert_eq!(stale, Err(NexusError::Conflict));
    assert_eq!(upstream_b.recorded().len(), 2);
    assert!(upstream_a.recorded().is_empty());

    let send_to_a = || {
        send_once_over_verified_https(
            &runtime,
            &profile,
            upstream_a.addr,
            &upstream_a.ca_der,
            None,
            None,
        )
        .unwrap()
    };
    assert!(send_to_a().starts_with("HTTP/1.1 200 OK"));

    runtime
        .confirm_selection(
            3,
            SelectionSpec {
                profile_id: profile.clone(),
                setting_id: cfg_b.setting_id,
                model_entry_id: Some(model_b_pro),
                operation: OperationKind::OpenAiChatCompletions,
            },
        )
        .unwrap();
    let back_to_b = send_once_over_verified_https(
        &runtime,
        &profile,
        upstream_b.addr,
        &upstream_b.ca_der,
        None,
        None,
    )
    .unwrap();
    assert!(back_to_b.starts_with("HTTP/1.1 200 OK"));
    assert_eq!(admin_b.snapshot().unwrap().credential_rev, Some(1));
    assert_eq!(upstream_b.recorded().len(), 3);

    // 6. Emergency disarm after TLS handshake but before admission rejects the attempt with 0 new requests.
    let res_disarmed = send_once_over_verified_https(
        &runtime,
        &profile,
        upstream_b.addr,
        &upstream_b.ca_der,
        None,
        Some(Box::new(|| {
            admin_b.block_and_disarm().unwrap();
        })),
    );
    assert_eq!(res_disarmed, Err(NexusError::NoCurrentValue));
    assert_eq!(upstream_a.recorded().len(), 1);
    runtime.confirm_selection(4, selection_a).unwrap();
    assert!(send_to_a().starts_with("HTTP/1.1 200 OK"));
    assert_eq!(admin_a.snapshot().unwrap().credential_rev, Some(1));

    // Verify exact upstream observations (5 valid requests, 0 unexpected requests).
    let records = upstream_b.recorded();
    assert_eq!(records.len(), 3);
    assert_eq!(records[0].path, "/v1/responses");
    assert_eq!(
        records[0].authorization.as_deref(),
        Some("Bearer synthetic-key-B-bravo")
    );
    assert_eq!(
        records[0].body,
        r#"{"model":"gpt-4.1-mini","input":"synthetic-ping"}"#
    );

    assert_eq!(records[1].path, "/v1/chat/completions");
    assert_eq!(
        records[1].authorization.as_deref(),
        Some("Bearer synthetic-key-B-bravo")
    );
    assert_eq!(
        records[1].body,
        r#"{"model":"gpt-4.1-pro","input":"synthetic-ping"}"#
    );
    assert_eq!(records[2], records[1]);

    let records = upstream_a.recorded();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].path, "/v1/responses");
    assert_eq!(
        records[0].authorization.as_deref(),
        Some("Bearer synthetic-key-A-alpha")
    );
    assert_eq!(
        records[0].body,
        r#"{"model":"o4-mini","input":"synthetic-ping"}"#
    );
    assert_eq!(records[1], records[0]);

    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}
