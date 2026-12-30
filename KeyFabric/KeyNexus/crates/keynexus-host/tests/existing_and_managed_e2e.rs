#![forbid(unsafe_code)]

//! KF-13 / I3 end-to-end acceptance suite over real loopback TLS 1.3 HTTPS.
//!
//! Covers `Existing`, independent local `Baseline`, externally `Leased`, and `NoAuth`
//! coexistence, scoped legacy-client draining during source switches, retry/redial
//! version fences, explicit adoption, non-fallback on revocation/expiry/crash, and
//! non-secret restart intent restoration (`14-existing-app-integration.md`,
//! `29-two-person-development-plan.md` KF-13).

#[path = "support/loopback.rs"]
mod loopback;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use keynexus_core::{AuthBuffer, ManualClock, SecretInput};
use keynexus_host::{
    BindingDisclosureSpec, ConfigTargetRowSpec, ControlStartConfig, DispatchedRoute,
    LocalNexusRuntime, LocalSettingSpec, ModelSpec, NexusBuilder, VerifiedConnection,
};
use keynexus_types::EgressNetworkPolicy;
use keynexus_types::limits::MAX_API_KEY_LEN;
use keynexus_types::{
    AcquireMode, AllowedOperations, ApplicationId, AuthMode, AuthScheme, BindingId,
    BlockedConfirmationReason, CanonicalDestination, CertFingerprint, DisplayLabel, EndpointId,
    ExistingEntryId, ExistingTarget, GrantCapabilities, NexusError, NoAuthTarget, OfferId,
    OperationKind, OperationOutcome, OperationQueryResult, PairingOffer, ProfileId,
    ProviderBinding, ProviderId, ProviderModelId, SelectedSource, ShutdownDeadline,
    SlotAccessPolicy, SlotLabel, SlotStateKind, SlotVisibility, SourceIntentState, TargetAddress,
    TlsBoundary, VerifiedPeerIdentity, VersionLabel,
};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use zeroize::Zeroizing;

const FIXTURE_IO_TIMEOUT: Duration = Duration::from_secs(3);
const FIXTURE_REQUEST_HEAD_LIMIT: usize = MAX_API_KEY_LEN + 1024;
const FIXTURE_REQUEST_BODY_LIMIT: usize = 16 * 1024;
const FIXTURE_RESPONSE_HEAD_LIMIT: u64 = 512;
const FIXTURE_RESPONSE_BODY: &[u8; 15] = br#"{"status":"ok"}"#;

#[derive(Clone, Debug, Eq, PartialEq)]
struct RecordedRequest {
    path: String,
    authorization: Option<String>,
    body: String,
}

#[allow(deprecated)]
fn test_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

struct FakeHttpsUpstream {
    addr: SocketAddr,
    ca_der: CertificateDer<'static>,
    records: Arc<Mutex<Vec<RecordedRequest>>>,
    tls_only_closes: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl FakeHttpsUpstream {
    fn start(server_san: &str) -> Self {
        let provider = test_crypto_provider();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "KeyFabric KF-13 Test CA");
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let mut leaf_params = CertificateParams::new(vec![server_san.to_string()]).unwrap();
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, server_san);
        let leaf_key = KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

        let server_config = Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![leaf_cert.der().clone(), ca_cert.der().clone()],
                    PrivateKeyDer::try_from(leaf_key.serialize_der()).unwrap(),
                )
                .unwrap(),
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let records = Arc::new(Mutex::new(Vec::new()));
        let tls_only_closes = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let records_bg = Arc::clone(&records);
        let tls_only_closes_bg = Arc::clone(&tls_only_closes);
        let stop_bg = Arc::clone(&stop);
        let worker = thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((tcp, _)) => {
                        let _ = tcp.set_nonblocking(false);
                        let _ = tcp.set_read_timeout(Some(FIXTURE_IO_TIMEOUT));
                        let _ = tcp.set_write_timeout(Some(FIXTURE_IO_TIMEOUT));
                        let Ok(conn) = ServerConnection::new(Arc::clone(&server_config)) else {
                            continue;
                        };
                        let mut stream = StreamOwned::new(conn, tcp);
                        let mut reader = BufReader::new(&mut stream);
                        let request = match reader.fill_buf() {
                            Ok([]) => {
                                stream.conn.send_close_notify();
                                if stream.flush().is_ok() {
                                    tls_only_closes_bg.fetch_add(1, Ordering::Relaxed);
                                }
                                None
                            }
                            Ok(_) => read_http_request(&mut reader),
                            Err(_) => None,
                        };
                        if let Some(req) = request {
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
            ca_der: ca_cert.der().clone(),
            records,
            tls_only_closes,
            stop,
            worker: Some(worker),
        }
    }

    fn https_url(&self, path: &str) -> String {
        format!("https://127.0.0.1:{}{}", self.addr.port(), path)
    }

    fn recorded(&self) -> Vec<RecordedRequest> {
        self.records.lock().unwrap().clone()
    }
}

impl Drop for FakeHttpsUpstream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// <summary>读取一行以 CRLF 结尾的 HTTP 首部，并把实际读取字节计入总上限。</summary>
fn read_bounded_http_line<R: BufRead>(reader: &mut R, remaining: &mut usize) -> Option<Vec<u8>> {
    if *remaining < 2 {
        return None;
    }
    let limit = u64::try_from(*remaining).ok()?;
    let mut line = Vec::new();
    let bytes = reader
        .by_ref()
        .take(limit)
        .read_until(b'\n', &mut line)
        .ok()?;
    if bytes == 0 || bytes > *remaining || !line.ends_with(b"\r\n") {
        return None;
    }
    *remaining -= bytes;
    Some(line)
}

/// <summary>解析已确认存在应用字节的单个合成请求，先校验首部与长度再读取有界正文。</summary>
fn read_http_request<R: BufRead>(reader: &mut R) -> Option<RecordedRequest> {
    let mut remaining_head = FIXTURE_REQUEST_HEAD_LIMIT;
    let request_line = read_bounded_http_line(reader, &mut remaining_head)?;
    let request_line = std::str::from_utf8(request_line.strip_suffix(b"\r\n")?).ok()?;
    if request_line
        .bytes()
        .any(|byte| !(0x20..=0x7e).contains(&byte))
    {
        return None;
    }
    let mut parts = request_line.split(' ');
    let method = parts.next()?;
    let path = parts.next()?;
    let version = parts.next()?;
    if method != "POST"
        || path.is_empty()
        || !path.starts_with('/')
        || version != "HTTP/1.1"
        || parts.next().is_some()
    {
        return None;
    }

    let mut authorization = None;
    let mut content_length = None;
    loop {
        let line = read_bounded_http_line(reader, &mut remaining_head)?;
        let line = line.strip_suffix(b"\r\n")?;
        if line.is_empty() {
            break;
        }
        let line = std::str::from_utf8(line).ok()?;
        let (name, value) = line.split_once(':')?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
        {
            return None;
        }
        let value = value.trim_matches([' ', '\t']);
        if !value
            .bytes()
            .all(|byte| byte == b'\t' || (0x20..=0x7e).contains(&byte))
        {
            return None;
        }
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return None;
        }
        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some()
                || value.is_empty()
                || !value.bytes().all(|byte| byte.is_ascii_digit())
            {
                return None;
            }
            let parsed = value.parse::<usize>().ok()?;
            if parsed > FIXTURE_REQUEST_BODY_LIMIT {
                return None;
            }
            content_length = Some(parsed);
        } else if name.eq_ignore_ascii_case("authorization") {
            if authorization.is_some() {
                return None;
            }
            authorization = Some(value.to_string());
        }
    }
    let content_length = content_length?;
    let mut body_bytes = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body_bytes).ok()?;
    }
    Some(RecordedRequest {
        path: path.to_string(),
        authorization,
        body: String::from_utf8(body_bytes).ok()?,
    })
}

#[test]
fn fixture_request_accepts_complete_requests_at_explicit_limits() {
    let ordinary = b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer synthetic-key\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
    assert_eq!(
        read_http_request(&mut ordinary.as_slice()),
        Some(RecordedRequest {
            path: "/v1/chat/completions".to_string(),
            authorization: Some("Bearer synthetic-key".to_string()),
            body: "{}".to_string(),
        })
    );

    let head_prefix = b"POST /v1 HTTP/1.1\r\nX-Filler: ";
    let head_suffix = b"\r\nContent-Length: 2\r\n\r\n";
    let padding = FIXTURE_REQUEST_HEAD_LIMIT - head_prefix.len() - head_suffix.len();
    let mut exact_head = Vec::new();
    exact_head.extend_from_slice(head_prefix);
    exact_head.resize(exact_head.len() + padding, b'x');
    exact_head.extend_from_slice(head_suffix);
    assert_eq!(exact_head.len(), FIXTURE_REQUEST_HEAD_LIMIT);
    exact_head.extend_from_slice(b"{}");
    let parsed = read_http_request(&mut exact_head.as_slice()).unwrap();
    assert_eq!(parsed.path, "/v1");
    assert_eq!(parsed.body, "{}");

    let head = format!("POST /v1 HTTP/1.1\r\nContent-Length: {FIXTURE_REQUEST_BODY_LIMIT}\r\n\r\n");
    let mut exact_body = head.into_bytes();
    exact_body.extend(std::iter::repeat_n(b'x', FIXTURE_REQUEST_BODY_LIMIT));
    let parsed = read_http_request(&mut exact_body.as_slice()).unwrap();
    assert_eq!(parsed.body.len(), FIXTURE_REQUEST_BODY_LIMIT);
}

#[test]
fn fixture_request_rejects_oversized_and_incomplete_heads_before_body_reads() {
    struct PanicOnRead;

    impl Read for PanicOnRead {
        fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
            panic!("超限或未完成的请求不得继续读取正文");
        }
    }

    struct FixedBudgetRepeat {
        remaining: usize,
    }

    impl Read for FixedBudgetRepeat {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            assert!(
                self.remaining > 0,
                "无界测试输入超过固定读取预算，解析器未及时拒绝"
            );
            let count = self.remaining.min(buffer.len());
            buffer[..count].fill(b'x');
            self.remaining -= count;
            Ok(count)
        }
    }

    let head_prefix = b"POST /v1 HTTP/1.1\r\nX-Filler: ";
    let head_suffix = b"\r\nContent-Length: 0\r\n\r\n";
    let padding = FIXTURE_REQUEST_HEAD_LIMIT + 1 - head_prefix.len() - head_suffix.len();
    let mut oversized_head = Vec::new();
    oversized_head.extend_from_slice(head_prefix);
    oversized_head.resize(oversized_head.len() + padding, b'x');
    oversized_head.extend_from_slice(head_suffix);
    assert_eq!(oversized_head.len(), FIXTURE_REQUEST_HEAD_LIMIT + 1);
    assert_eq!(read_http_request(&mut oversized_head.as_slice()), None);

    let oversized_body = format!(
        "POST /v1 HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
        FIXTURE_REQUEST_BODY_LIMIT + 1
    );
    let mut guarded = BufReader::new(std::io::Cursor::new(oversized_body).chain(PanicOnRead));
    assert_eq!(read_http_request(&mut guarded), None);

    let mut unbounded_head = BufReader::new(
        std::io::Cursor::new(b"POST /v1 HTTP/1.1\r\nX-Filler: ".to_vec()).chain(
            FixedBudgetRepeat {
                remaining: FIXTURE_REQUEST_HEAD_LIMIT + 1024,
            },
        ),
    );
    assert_eq!(read_http_request(&mut unbounded_head), None);

    let incomplete: &[&[u8]] = &[
        b"POST /v1 HTTP/1.1\r\nContent-Length: 0\r\n",
        b"POST /v1 HTTP/1.1\nContent-Length: 0\n\n",
        b"POST /v1 HTTP/1.1\r\nContent-Length 0\r\n\r\n",
        b"POST /v1 HTTP/1.1\r\nContent-Length: +0\r\n\r\n",
        b"POST /v1 HTTP/1.1\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
        b"POST /v1 HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nabc",
        b"POST /v1 HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        b"POST /v1 HTTP/1.1\r\nHost : 127.0.0.1\r\nContent-Length: 0\r\n\r\n",
        b"POST /v1 HTTP/1.1 extra\r\nContent-Length: 0\r\n\r\n",
        b"GET /v1 HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
        b"POST v1 HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
        b"POST /v1 HTTP/1.0\r\nContent-Length: 0\r\n\r\n",
        b"POST /v1 HTTP/1.1\r\nContent-Length: 999999999999999999999999999999999999999\r\n\r\n",
        b"POST /v1 HTTP/1.1\r\n\r\n",
    ];
    for (index, request) in incomplete.iter().enumerate() {
        let mut reader = *request;
        assert_eq!(
            read_http_request(&mut reader),
            None,
            "invalid fixture request {index}"
        );
    }
}

/// <summary>以相同合法空正文为对照，逐项核对假上游不支持的字段。</summary>
#[test]
fn fixture_request_rejects_invalid_fields_with_otherwise_valid_framing() {
    let request_with = |extra: &[u8]| {
        let mut request =
            b"POST /v1 HTTP/1.1\r\nContent-Length: 0\r\nAuthorization: Bearer synthetic-key\r\n"
                .to_vec();
        request.extend_from_slice(extra);
        request.extend_from_slice(b"\r\n");
        request
    };
    let accepted = request_with(b"X-Fixture: a\tb\r\n");
    assert_eq!(
        read_http_request(&mut accepted.as_slice()),
        Some(RecordedRequest {
            path: "/v1".to_string(),
            authorization: Some("Bearer synthetic-key".to_string()),
            body: String::new(),
        })
    );

    let invalid: &[(&str, &[u8])] = &[
        (
            "unsupported transfer encoding",
            b"Transfer-Encoding: gzip\r\n",
        ),
        ("duplicate authorization", b"authorization:\r\n"),
        ("embedded NUL", b"X-Fixture: a\0b\r\n"),
        ("bare carriage return", b"X-Fixture: a\rb\r\n"),
        ("embedded DEL", b"X-Fixture: a\x7fb\r\n"),
    ];
    for &(reason, field) in invalid {
        let request = request_with(field);
        assert_eq!(read_http_request(&mut request.as_slice()), None, "{reason}");
    }
}

#[test]
fn fixture_request_rejects_truncated_bodies_and_read_failures() {
    struct PrefixThenError {
        prefix: Vec<u8>,
        position: usize,
    }

    impl Read for PrefixThenError {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            if self.position == self.prefix.len() {
                return Err(std::io::ErrorKind::ConnectionReset.into());
            }
            let available = &self.prefix[self.position..];
            let count = available.len().min(buffer.len());
            buffer[..count].copy_from_slice(&available[..count]);
            self.position += count;
            Ok(count)
        }
    }

    let truncated = b"POST /v1 HTTP/1.1\r\nContent-Length: 4\r\n\r\nab";
    assert_eq!(read_http_request(&mut truncated.as_slice()), None);
    let invalid_utf8 = b"POST /v1 HTTP/1.1\r\nContent-Length: 1\r\n\r\n\xff";
    assert_eq!(read_http_request(&mut invalid_utf8.as_slice()), None);

    let header_error = b"POST /v1 HTTP/1.1\r\nContent-Length: ";
    let mut reader = BufReader::new(PrefixThenError {
        prefix: header_error.to_vec(),
        position: 0,
    });
    assert_eq!(read_http_request(&mut reader), None);

    let body_error = b"POST /v1 HTTP/1.1\r\nContent-Length: 4\r\n\r\nab";
    let mut reader = BufReader::new(PrefixThenError {
        prefix: body_error.to_vec(),
        position: 0,
    });
    assert_eq!(read_http_request(&mut reader), None);
}

fn build_tls_client(ca_der: &CertificateDer<'static>) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(ca_der.clone()).unwrap();
    Arc::new(
        ClientConfig::builder_with_provider(test_crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// <summary>限制回环测试的连接、单次读和单次写等待，不把它当作产品的总截止。</summary>
fn connect_to_upstream(addr: SocketAddr) -> Result<TcpStream, NexusError> {
    let tcp = TcpStream::connect_timeout(&addr, FIXTURE_IO_TIMEOUT)
        .map_err(|_| NexusError::Unavailable)?;
    tcp.set_read_timeout(Some(FIXTURE_IO_TIMEOUT))
        .and_then(|()| tcp.set_write_timeout(Some(FIXTURE_IO_TIMEOUT)))
        .map_err(|_| NexusError::Unavailable)?;
    Ok(tcp)
}

/// <summary>仅验证夹具的固定长度成功应答；读满声明的正文即完成，不等待 TLS EOF。</summary>
fn read_fixture_response(stream: impl Read) -> Result<(), NexusError> {
    let mut reader = BufReader::new(stream).take(FIXTURE_RESPONSE_HEAD_LIMIT);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .map_err(|_| NexusError::Unavailable)?;
    if line != "HTTP/1.1 200 OK\r\n" {
        return Err(NexusError::Unavailable);
    }

    let mut length = None;
    loop {
        line.clear();
        reader
            .read_line(&mut line)
            .map_err(|_| NexusError::Unavailable)?;
        let header = line.strip_suffix("\r\n").ok_or(NexusError::Unavailable)?;
        if header.is_empty() {
            break;
        }
        let (name, value) = header.split_once(':').ok_or(NexusError::Unavailable)?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
            || value
                .bytes()
                .any(|byte| byte.is_ascii_control() && byte != b'\t')
            || name.eq_ignore_ascii_case("transfer-encoding")
        {
            return Err(NexusError::Unavailable);
        }
        if name.eq_ignore_ascii_case("content-length") {
            let value = value.trim_matches([' ', '\t']);
            if length.is_some() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(NexusError::Unavailable);
            }
            length = Some(
                value
                    .parse::<usize>()
                    .map_err(|_| NexusError::Unavailable)?,
            );
        }
    }

    if length != Some(FIXTURE_RESPONSE_BODY.len()) {
        return Err(NexusError::Unavailable);
    }
    let mut body = [0; FIXTURE_RESPONSE_BODY.len()];
    reader
        .into_inner()
        .read_exact(&mut body)
        .map_err(|_| NexusError::Unavailable)?;
    if &body != FIXTURE_RESPONSE_BODY {
        return Err(NexusError::Unavailable);
    }
    Ok(())
}

fn send_http_post_tls(
    addr: SocketAddr,
    ca_der: &CertificateDer<'static>,
    path: &str,
    auth_header: Option<&str>,
    body: &str,
) -> Result<(), NexusError> {
    let tcp = connect_to_upstream(addr)?;
    let cfg = build_tls_client(ca_der);
    let server_name = ServerName::try_from("127.0.0.1".to_string()).unwrap();
    let conn =
        ClientConnection::new(cfg, server_name).map_err(|_| NexusError::DestinationMismatch)?;
    let mut stream = StreamOwned::new(conn, tcp);
    let mut raw = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        addr.port(),
        body.len()
    );
    if let Some(auth) = auth_header {
        raw.push_str(&format!("Authorization: {auth}\r\n"));
    }
    raw.push_str("Connection: close\r\n\r\n");
    raw.push_str(body);
    stream
        .write_all(raw.as_bytes())
        .map_err(|_| NexusError::Unavailable)?;
    stream.flush().map_err(|_| NexusError::Unavailable)?;
    read_fixture_response(&mut stream)
}

/// <summary>在未注入取消的回环中，返回实际送达请求所使用的凭证版本。</summary>
fn send_nexus_attempt(
    runtime: &LocalNexusRuntime,
    attempt: &mut keynexus_host::PreparedAttempt,
    upstream: &FakeHttpsUpstream,
    dialed_dest: CanonicalDestination,
    expected_credential_rev: Option<u64>,
) -> Result<u64, NexusError> {
    send_nexus_attempt_at_handoff(
        runtime,
        attempt,
        upstream,
        dialed_dest,
        expected_credential_rev,
        |_| {},
    )
    .map(|revision| revision.expect("未注入取消的回环请求应完成交接"))
}

/// <summary>在准入与写入之间注入动作。成功取消双向确认 TLS 关闭，先清理再归还控制登记。</summary>
fn send_nexus_attempt_at_handoff(
    runtime: &LocalNexusRuntime,
    attempt: &mut keynexus_host::PreparedAttempt,
    upstream: &FakeHttpsUpstream,
    dialed_dest: CanonicalDestination,
    expected_credential_rev: Option<u64>,
    before_handoff: impl FnOnce(&keynexus_host::PreparedAttempt),
) -> Result<Option<u64>, NexusError> {
    let tcp = connect_to_upstream(upstream.addr)?;
    let cfg = build_tls_client(&upstream.ca_der);
    let server_name = ServerName::try_from(dialed_dest.tls_server_name().to_string()).unwrap();
    let tls =
        ClientConnection::new(cfg, server_name).map_err(|_| NexusError::DestinationMismatch)?;
    let mut stream = StreamOwned::new(tls, tcp);
    // Complete TLS handshake before verifying connection and admitting credentials.
    let mut verified_chain = true;
    while stream.conn.is_handshaking() {
        if stream.conn.complete_io(&mut stream.sock).is_err() {
            verified_chain = false;
            break;
        }
    }
    let verified = VerifiedConnection::verify_with_egress_policy(
        attempt,
        &loopback::evidence(
            &stream.sock,
            upstream.addr,
            &dialed_dest,
            dialed_dest.tls_server_name(),
            verified_chain,
        )?,
        &EgressNetworkPolicy::loopback_direct(),
    )?;

    let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
    let admitted = runtime.admit_prepared_auth_with_rev_into(
        attempt,
        &verified,
        expected_credential_rev,
        &mut auth,
    )?;
    before_handoff(attempt);
    if attempt.is_cancelled() {
        auth.clear();
        stream.conn.send_close_notify();
        let closed = stream.flush().and_then(|()| stream.read(&mut [0u8; 1]));
        drop(stream);
        attempt.release_control_resources();
        let application_bytes = closed.map_err(|_| NexusError::Unavailable)?;
        assert_eq!(application_bytes, 0, "未交接请求却收到应用数据");
        return Ok(None);
    }

    let body = format!("{{\"model\":\"{}\"}}", admitted.provider_model_id);
    let path = format!("{}/chat/completions", admitted.destination.path_prefix());
    let raw = Zeroizing::new(format!(
        "POST {path} HTTP/1.1\r\nHost: {}:{}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        admitted.destination.host(),
        admitted.destination.port(),
        std::str::from_utf8(auth.as_bytes()).unwrap(),
        body.len()
    ));
    auth.clear();
    let write_res = stream
        .write_all(raw.as_bytes())
        .and_then(|()| stream.flush());
    // 先擦除夹具控制的请求副本，再归还控制登记；写回失败时先销毁传输。
    drop(raw);
    if write_res.is_err() {
        drop(stream);
        attempt.release_control_resources();
        return Err(NexusError::Unavailable);
    }
    attempt.release_control_resources();
    read_fixture_response(&mut stream)?;
    Ok(Some(admitted.admission.credential_rev))
}

#[test]
fn fixture_response_rejects_prefixes_and_invalid_framing() {
    let invalid: &[&[u8]] = &[
        b"HTTP/1.1 2000 OK\r\nContent-Length: 15\r\n\r\n{\"status\":\"ok\"}",
        b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\n",
        b"HTTP/1.1 200 OK\r\n\r\n{\"status\":\"ok\"}",
        b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\n{\"status\":\"ok\"}",
        b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\ncontent-length: 15\r\n\r\n{\"status\":\"ok\"}",
        b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\nTransfer-Encoding: chunked\r\n\r\n{\"status\":\"ok\"}",
        b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\nTransfer-Encoding : chunked\r\n\r\n{\"status\":\"ok\"}",
        b"HTTP/1.1 200 OK\r\nX-Fixture: a\0b\r\nContent-Length: 15\r\n\r\n{\"status\":\"ok\"}",
        b"HTTP/1.1 200 OK\r\nX-Fixture: a\rb\r\nContent-Length: 15\r\n\r\n{\"status\":\"ok\"}",
        b"HTTP/1.1 200 OK\r\nX-Fixture: a\x7fb\r\nContent-Length: 15\r\n\r\n{\"status\":\"ok\"}",
        b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n{\"status\":\"ok\"",
        b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n{\"status\":\"no\"}",
    ];
    for (index, response) in invalid.iter().enumerate() {
        assert_eq!(
            read_fixture_response(*response),
            Err(NexusError::Unavailable),
            "invalid fixture response {index}"
        );
    }
}

#[test]
fn fixture_response_limits_headers_without_discarding_buffered_body() {
    let head_start = "HTTP/1.1 200 OK\r\nX-Filler: ";
    let head_end = "\r\nContent-Length: 15\r\n\r\n";
    let limit = FIXTURE_RESPONSE_HEAD_LIMIT as usize;
    for (head_len, expected) in [(limit, Ok(())), (limit + 1, Err(NexusError::Unavailable))] {
        let padding = "x".repeat(head_len - head_start.len() - head_end.len());
        let mut response = format!("{head_start}{padding}{head_end}").into_bytes();
        response.extend_from_slice(FIXTURE_RESPONSE_BODY);
        assert_eq!(read_fixture_response(response.as_slice()), expected);
    }
}

#[test]
fn fixture_response_reads_declared_body_without_waiting_for_eof() {
    struct ReadTimeout;

    impl Read for ReadTimeout {
        fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::TimedOut.into())
        }
    }

    let headers = b"HTTP/1.1 200 OK\r\nX-Fixture: a\tb\r\nContent-Length: 15\r\n\r\n";
    let complete = headers
        .as_slice()
        .chain(FIXTURE_RESPONSE_BODY.as_slice())
        .chain(ReadTimeout);
    assert_eq!(read_fixture_response(complete), Ok(()));
    let partial = headers.as_slice().chain(b"{".as_slice()).chain(ReadTimeout);
    assert_eq!(read_fixture_response(partial), Err(NexusError::Unavailable));
}

#[test]
fn existing_local_managed_and_no_auth_coexist_with_scoped_drain_and_no_silent_fallback() {
    let legacy_upstream = FakeHttpsUpstream::start("127.0.0.1");
    let managed_upstream = FakeHttpsUpstream::start("127.0.0.1");
    let local_no_auth_upstream = FakeHttpsUpstream::start("127.0.0.1");

    // 1. Start host with two profiles (`work` and `personal`) — NO control listener started yet!
    let mut builder = NexusBuilder::new(ApplicationId::new("kf13-hybrid-app").unwrap())
        .application_version(VersionLabel::new("1.0.0").unwrap());
    let work = builder
        .register_profile(
            ProfileId::new("work").unwrap(),
            DisplayLabel::new("Work Profile").unwrap(),
        )
        .unwrap();
    let personal = builder
        .register_profile(
            ProfileId::new("personal").unwrap(),
            DisplayLabel::new("Personal Profile").unwrap(),
        )
        .unwrap();
    let started = builder.start_local().unwrap();
    let runtime = started.runtime;

    // Confirm legacy `Existing` entries on BOTH profiles (host app keeps its own native key store).
    let legacy_key_1 = "synthetic-legacy-native-key-1";
    let legacy_key_2 = "synthetic-legacy-native-key-2";
    let work_existing = SelectedSource::Existing(ExistingTarget {
        existing_id: ExistingEntryId::new("legacy-openai-primary").unwrap(),
        provider_model_id: Some(ProviderModelId::new("legacy-gpt-a").unwrap()),
        operation: OperationKind::OpenAiChatCompletions,
    });
    let personal_existing = SelectedSource::Existing(ExistingTarget {
        existing_id: ExistingEntryId::new("legacy-openai-personal").unwrap(),
        provider_model_id: Some(ProviderModelId::new("legacy-gpt-p").unwrap()),
        operation: OperationKind::OpenAiChatCompletions,
    });

    let rec_work = runtime
        .confirm_source_selection(&work, 0, work_existing.clone())
        .unwrap();
    let _rec_personal = runtime
        .confirm_source_selection(&personal, 0, personal_existing)
        .unwrap();
    assert!(runtime.active_control().is_none());

    // Baseline Existing dispatch succeeds without control and sends ONLY legacy_key_1 to legacy_upstream.
    let DispatchedRoute::Existing(legacy_disp) = runtime.begin_dispatch(&work).unwrap() else {
        panic!("expected Existing route");
    };
    assert_eq!(
        legacy_disp.target().existing_id.as_str(),
        "legacy-openai-primary"
    );
    send_http_post_tls(
        legacy_upstream.addr,
        &legacy_upstream.ca_der,
        "/v1/chat/completions",
        Some(&format!("Bearer {legacy_key_1}")),
        "{\"model\":\"legacy-gpt-a\"}",
    )
    .unwrap();
    legacy_disp.finish();
    assert_eq!(legacy_upstream.recorded().len(), 1);
    assert_eq!(
        legacy_upstream.recorded()[0].authorization.as_deref(),
        Some("Bearer synthetic-legacy-native-key-1")
    );

    // 2. Enable control and onboard 2 managed configs (0 models + 2 models) via Scout;
    // acquiring a leased key MUST NOT disturb active `Existing` routing!
    let clock = ManualClock::new(10_000);
    let ctrl = runtime
        .start_control(ControlStartConfig {
            clock: clock.clone(),
            server_ca_der: vec![0x30, 0x82, 0x01, 0x05],
            server_leaf_sha256: CertFingerprint::from_bytes([0xaa; 32]),
            registry_label: Some(DisplayLabel::new("KF13 Host").unwrap()),
        })
        .unwrap();
    let rt_id = ctrl.control_runtime_id();
    ctrl.mark_listener_ready(rt_id).unwrap();

    let public_write_policy = SlotAccessPolicy {
        visibility: SlotVisibility::Public,
        discover: true,
        pair: true,
        inspect: true,
        preview_config: false,
        get_key: false,
        write_credential: true,
        write_config: false,
    };
    let write_caps = GrantCapabilities {
        inspect: true,
        write: true,
        ..GrantCapabilities::empty()
    };

    let managed_dest =
        CanonicalDestination::parse_https(&managed_upstream.https_url("/v1")).unwrap();
    let offer_zero = PairingOffer {
        offer_id: OfferId::from_bytes([1; 16]),
        instance_id: rt_id.instance_id,
        epoch: rt_id.epoch,
        client_ca_der: vec![0x30, 0x82, 0x01, 0x01],
        client_leaf_sha256: CertFingerprint::from_bytes([11; 32]),
    };
    let offer_two = PairingOffer {
        offer_id: OfferId::from_bytes([2; 16]),
        instance_id: rt_id.instance_id,
        epoch: rt_id.epoch,
        client_ca_der: vec![0x30, 0x82, 0x01, 0x02],
        client_leaf_sha256: CertFingerprint::from_bytes([12; 32]),
    };

    let onboarded = ctrl
        .approve_config_targets(vec![
            ConfigTargetRowSpec {
                profile_id: work.clone(),
                setting_label: DisplayLabel::new("Managed Zero Models").unwrap(),
                slot_label: Some(SlotLabel::new("managed-zero").unwrap()),
                binding: ProviderBinding {
                    binding_id: BindingId::from_bytes([0x31; 16]),
                    provider_id: ProviderId::new("openai").unwrap(),
                    endpoint_id: EndpointId::new("zero").unwrap(),
                    destination: managed_dest.clone(),
                    auth_mode: AuthMode::ApiKey,
                    allowed_operations: AllowedOperations::single(
                        OperationKind::OpenAiChatCompletions,
                    ),
                },
                access_policy: public_write_policy,
                initial_models: vec![],
                offer: offer_zero,
                capabilities: write_caps,
                grant_ttl_ms: 120_000,
                binding_disclosure: Some(BindingDisclosureSpec {
                    audience: "managed.example.test".to_string(),
                    dialect: ProviderId::new("openai").unwrap(),
                    api_version: Some(VersionLabel::new("v1").unwrap()),
                    auth_scheme: AuthScheme::Bearer,
                    scope: None,
                    tls_boundary: TlsBoundary::Direct,
                }),
            },
            ConfigTargetRowSpec {
                profile_id: work.clone(),
                setting_label: DisplayLabel::new("Managed Two Models").unwrap(),
                slot_label: Some(SlotLabel::new("managed-two").unwrap()),
                binding: ProviderBinding {
                    binding_id: BindingId::from_bytes([0x32; 16]),
                    provider_id: ProviderId::new("openai").unwrap(),
                    endpoint_id: EndpointId::new("two").unwrap(),
                    destination: managed_dest.clone(),
                    auth_mode: AuthMode::ApiKey,
                    allowed_operations: AllowedOperations::single(
                        OperationKind::OpenAiChatCompletions,
                    ),
                },
                access_policy: public_write_policy,
                initial_models: vec![
                    ModelSpec {
                        provider_model_id: ProviderModelId::new("managed-model-1").unwrap(),
                        label: DisplayLabel::new("Managed 1").unwrap(),
                        operations: AllowedOperations::single(OperationKind::OpenAiChatCompletions),
                        enabled: true,
                    },
                    ModelSpec {
                        provider_model_id: ProviderModelId::new("managed-model-2").unwrap(),
                        label: DisplayLabel::new("Managed 2").unwrap(),
                        operations: AllowedOperations::single(OperationKind::OpenAiChatCompletions),
                        enabled: true,
                    },
                ],
                offer: offer_two.clone(),
                capabilities: write_caps,
                grant_ttl_ms: 120_000,
                binding_disclosure: Some(BindingDisclosureSpec {
                    audience: "managed.example.test".to_string(),
                    dialect: ProviderId::new("openai").unwrap(),
                    api_version: Some(VersionLabel::new("v1").unwrap()),
                    auth_scheme: AuthScheme::Bearer,
                    scope: None,
                    tls_boundary: TlsBoundary::Direct,
                }),
            },
        ])
        .unwrap();
    let row_two = onboarded[1].as_ref().unwrap();
    let managed_admin = runtime.local_admin(row_two.slot_id).unwrap();
    managed_admin.allow_external(row_two.slot_rev).unwrap();

    // Scout binds and acquires a leased key on row_two.
    let conn = ctrl.accept_connection().unwrap();
    let target = TargetAddress {
        instance_id: rt_id.instance_id,
        epoch: rt_id.epoch,
        profile_id: work.clone(),
        slot_id: row_two.slot_id,
    };
    ctrl.bind_target(
        conn,
        Some(VerifiedPeerIdentity {
            instance_id: rt_id.instance_id,
            epoch: rt_id.epoch,
            client_leaf_sha256: offer_two.client_leaf_sha256,
        }),
        target.clone(),
        row_two.grant_id,
    )
    .unwrap();
    let acq = ctrl
        .acquire(
            conn,
            &target,
            row_two.grant_id,
            1,
            row_two.slot_rev + 1,
            AcquireMode::Unleased,
            30_000,
            SecretInput::from_bytes(b"synthetic-managed-key-v1").unwrap(),
            None,
        )
        .unwrap();
    let (rev_v1, lease_id) = match acq {
        OperationQueryResult::Complete {
            outcome: OperationOutcome::Acquire { rev, lease_id },
            ..
        } => (rev, lease_id),
        other => panic!("unexpected acquire: {other:?}"),
    };

    // Even after Scout wrote a leased key, `work` STILL routes to `Existing`!
    assert_eq!(runtime.source_intent_record(&work).unwrap(), rec_work);
    assert_eq!(managed_upstream.recorded().len(), 0);

    // 3. Scoped switch from `Existing` -> `Nexus`: must drain in-flight legacy dispatch on `work`
    // while `personal` continues dispatching uninterrupted!
    let DispatchedRoute::Existing(in_flight_legacy) = runtime.begin_dispatch(&work).unwrap() else {
        panic!("expected Existing dispatch");
    };
    let nexus_source = SelectedSource::Nexus {
        setting_id: row_two.setting_id,
        model_entry_id: row_two.model_entry_ids[0],
        operation: OperationKind::OpenAiChatCompletions,
    };
    let (switch_handle, pending_rec) = runtime
        .begin_source_switch(&work, rec_work.selection_rev, nexus_source.clone())
        .unwrap();
    assert!(matches!(
        pending_rec.state,
        SourceIntentState::PendingSwitch { .. }
    ));
    // New dispatches on `work` are gated while switching, while `personal` stays open!
    assert_eq!(runtime.begin_dispatch(&work).err(), Some(NexusError::Busy));
    let DispatchedRoute::Existing(personal_disp) = runtime.begin_dispatch(&personal).unwrap()
    else {
        panic!("unrelated profile must remain open");
    };
    personal_disp.finish();

    // Switch cannot complete while legacy client has an in-flight dispatch!
    assert_eq!(
        runtime.complete_source_switch(&switch_handle, ShutdownDeadline::from_millis(20)),
        Err(NexusError::ShutdownTimeout)
    );
    // Once in-flight legacy finishes, switch completes cleanly!
    in_flight_legacy.finish();
    let switched_rec = runtime
        .complete_source_switch(&switch_handle, ShutdownDeadline::from_millis(200))
        .unwrap();
    assert_eq!(
        switched_rec.state,
        SourceIntentState::Active(nexus_source.clone())
    );

    // 4. 已准入但未交接时取消。随后同一上游实际只收到新的独立请求。
    let DispatchedRoute::Nexus(mut cancelled_attempt) = runtime.begin_dispatch(&work).unwrap()
    else {
        panic!("expected Nexus route for cancellation");
    };
    assert_eq!(
        send_nexus_attempt_at_handoff(
            &runtime,
            &mut cancelled_attempt,
            &managed_upstream,
            managed_dest.clone(),
            Some(rev_v1),
            |attempt| {
                assert!(attempt.holds_control_resources());
                attempt.cancel();
            },
        ),
        Ok(None)
    );
    assert!(cancelled_attempt.is_cancelled());
    assert!(!cancelled_attempt.holds_control_resources());
    cancelled_attempt.finish();

    // Managed dispatch delivers ONLY `synthetic-managed-key-v1` + `managed-model-1` to `managed_upstream`!
    let DispatchedRoute::Nexus(mut attempt1) = runtime.begin_dispatch(&work).unwrap() else {
        panic!("expected Nexus route");
    };
    let admitted_rev1 = send_nexus_attempt(
        &runtime,
        &mut attempt1,
        &managed_upstream,
        managed_dest.clone(),
        None,
    )
    .unwrap();
    assert_eq!(admitted_rev1, rev_v1);
    assert!(!attempt1.holds_control_resources());
    assert_eq!(managed_upstream.recorded().len(), 1);
    assert_eq!(managed_upstream.tls_only_closes.load(Ordering::Relaxed), 1);
    assert_eq!(
        managed_upstream.recorded()[0].authorization.as_deref(),
        Some("Bearer synthetic-managed-key-v1")
    );
    assert_eq!(
        managed_upstream.recorded()[0].body,
        "{\"model\":\"managed-model-1\"}"
    );

    // Wrong destination is rejected BEFORE admission with 0 requests sent to wrong upstream!
    let DispatchedRoute::Nexus(mut wrong_dest_attempt) = runtime.begin_dispatch(&work).unwrap()
    else {
        panic!("expected Nexus route");
    };
    let wrong_dest = CanonicalDestination::parse_https(&legacy_upstream.https_url("/v1")).unwrap();
    assert_eq!(
        send_nexus_attempt(
            &runtime,
            &mut wrong_dest_attempt,
            &legacy_upstream,
            wrong_dest,
            None,
        ),
        Err(NexusError::DestinationMismatch)
    );
    wrong_dest_attempt.finish();
    assert_eq!(legacy_upstream.recorded().len(), 1); // unchanged!

    // Retry while credential_rev matches succeeds; after Scout rotates key, retry with old credential_rev FAILS!
    let mut retry_ok = runtime.reprepare_retry(&attempt1, rev_v1).unwrap();
    assert_eq!(
        send_nexus_attempt(
            &runtime,
            &mut retry_ok,
            &managed_upstream,
            managed_dest.clone(),
            Some(rev_v1),
        ),
        Ok(rev_v1)
    );
    retry_ok.finish();

    // Scout rotates to v2.
    let rot = ctrl
        .rotate(
            conn,
            &target,
            row_two.grant_id,
            2,
            rev_v1,
            lease_id,
            SecretInput::from_bytes(b"synthetic-managed-key-v2").unwrap(),
            None,
        )
        .unwrap();
    let rev_v2 = match rot {
        OperationQueryResult::Complete {
            outcome: OperationOutcome::Rotate { rev },
            ..
        } => rev,
        other => panic!("unexpected rotate: {other:?}"),
    };
    // Retry pinned to old rev_v1 is rejected (no stale-key replay)!
    assert_eq!(
        runtime.reprepare_retry(&attempt1, rev_v1).err(),
        Some(NexusError::Conflict)
    );
    attempt1.finish();

    // New independent request immediately uses rotated v2!
    let DispatchedRoute::Nexus(mut attempt2) = runtime.begin_dispatch(&work).unwrap() else {
        panic!("expected Nexus route");
    };
    assert_eq!(
        send_nexus_attempt(
            &runtime,
            &mut attempt2,
            &managed_upstream,
            managed_dest.clone(),
            None,
        ),
        Ok(rev_v2)
    );
    attempt2.finish();
    assert_eq!(
        managed_upstream
            .recorded()
            .last()
            .unwrap()
            .authorization
            .as_deref(),
        Some("Bearer synthetic-managed-key-v2")
    );

    // 5. Lease expiry blocks managed dispatch with ZERO silent fallback to Existing!
    clock.advance(30_000);
    let DispatchedRoute::Nexus(mut expired_attempt) = runtime.begin_dispatch(&work).unwrap() else {
        panic!("must stay on Nexus and NEVER silently fall back to Existing");
    };
    assert_eq!(
        send_nexus_attempt(
            &runtime,
            &mut expired_attempt,
            &managed_upstream,
            managed_dest.clone(),
            None,
        ),
        Err(NexusError::NoCurrentValue)
    );
    expired_attempt.finish();
    assert_eq!(
        managed_admin.snapshot().unwrap().state,
        SlotStateKind::Blocked
    );
    assert_eq!(legacy_upstream.recorded().len(), 1); // zero silent fallback!

    // 6. Explicit switch to NoAuth sends request with NO Authorization header and NEVER touches any slot!
    let no_auth_dest =
        CanonicalDestination::parse_https(&local_no_auth_upstream.https_url("/v1")).unwrap();
    let (sw_no_auth, _) = runtime
        .begin_source_switch(
            &work,
            switched_rec.selection_rev,
            SelectedSource::NoAuth(NoAuthTarget::https(
                no_auth_dest,
                OperationKind::OpenAiChatCompletions,
            )),
        )
        .unwrap();
    let no_auth_rec = runtime
        .complete_source_switch(&sw_no_auth, ShutdownDeadline::from_millis(200))
        .unwrap();
    let DispatchedRoute::NoAuth(na_disp) = runtime.begin_dispatch(&work).unwrap() else {
        panic!("expected NoAuth route");
    };
    send_http_post_tls(
        local_no_auth_upstream.addr,
        &local_no_auth_upstream.ca_der,
        "/v1/chat/completions",
        None,
        "{\"model\":\"local-noauth\"}",
    )
    .unwrap();
    na_disp.finish();
    assert_eq!(local_no_auth_upstream.recorded().len(), 1);
    assert_eq!(local_no_auth_upstream.recorded()[0].authorization, None);

    // 7. Explicit switch back to Existing routes cleanly with latest legacy key 2!
    let (sw_back, _) = runtime
        .begin_source_switch(&work, no_auth_rec.selection_rev, work_existing)
        .unwrap();
    let back_rec = runtime
        .complete_source_switch(&sw_back, ShutdownDeadline::from_millis(200))
        .unwrap();
    let DispatchedRoute::Existing(legacy_again) = runtime.begin_dispatch(&work).unwrap() else {
        panic!("expected Existing route after explicit fallback");
    };
    send_http_post_tls(
        legacy_upstream.addr,
        &legacy_upstream.ca_der,
        "/v1/chat/completions",
        Some(&format!("Bearer {legacy_key_2}")),
        "{\"model\":\"legacy-gpt-a\"}",
    )
    .unwrap();
    legacy_again.finish();
    assert_eq!(legacy_upstream.recorded().len(), 2);
    assert_eq!(
        legacy_upstream.recorded()[1].authorization.as_deref(),
        Some("Bearer synthetic-legacy-native-key-2")
    );

    // 8. Interrupted/unknown switch enters BlockedPendingConfirmation (NEVER falls back to Existing)!
    let (sw_crash, _) = runtime
        .begin_source_switch(&work, back_rec.selection_rev, nexus_source.clone())
        .unwrap();
    let unknown_rec = runtime.mark_source_switch_unknown(sw_crash).unwrap();
    assert_eq!(
        unknown_rec.state,
        SourceIntentState::BlockedPendingConfirmation {
            reason: BlockedConfirmationReason::SwitchOutcomeUnknown,
            last_intended: Some(nexus_source),
        }
    );
    assert_eq!(
        runtime.begin_dispatch(&work).err(),
        Some(NexusError::Forbidden)
    );

    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

#[test]
fn adopt_existing_entry_and_host_restart_intent_restoration() {
    let mut builder = NexusBuilder::new(ApplicationId::new("kf13-adopt-host").unwrap());
    let work = builder
        .register_profile(
            ProfileId::new("work").unwrap(),
            DisplayLabel::new("Work").unwrap(),
        )
        .unwrap();
    let legacy_only = builder
        .register_profile(
            ProfileId::new("legacy").unwrap(),
            DisplayLabel::new("Legacy Only").unwrap(),
        )
        .unwrap();
    let started = builder.start_local().unwrap();
    let runtime = started.runtime;

    let work_existing = SelectedSource::Existing(ExistingTarget {
        existing_id: ExistingEntryId::new("native-work-entry").unwrap(),
        provider_model_id: None,
        operation: OperationKind::OpenAiChatCompletions,
    });
    let legacy_existing = SelectedSource::Existing(ExistingTarget {
        existing_id: ExistingEntryId::new("native-legacy-entry").unwrap(),
        provider_model_id: None,
        operation: OperationKind::OpenAiChatCompletions,
    });
    let rec_work = runtime
        .confirm_source_selection(&work, 0, work_existing.clone())
        .unwrap();
    let rec_legacy = runtime
        .confirm_source_selection(&legacy_only, 0, legacy_existing.clone())
        .unwrap();

    // Hold an in-flight legacy dispatch on `work`: adoption MUST fail drain timeout and restore Existing cleanly!
    let DispatchedRoute::Existing(in_flight) = runtime.begin_dispatch(&work).unwrap() else {
        panic!("expected Existing");
    };
    let adopt_spec = LocalSettingSpec {
        label: DisplayLabel::new("Adopted Work Entry").unwrap(),
        slot_label: Some(SlotLabel::new("adopted-work").unwrap()),
        binding: ProviderBinding {
            binding_id: BindingId::from_bytes([0x66; 16]),
            provider_id: ProviderId::new("openai").unwrap(),
            endpoint_id: EndpointId::new("primary").unwrap(),
            destination: CanonicalDestination::parse_https("https://api.example.test/v1").unwrap(),
            auth_mode: AuthMode::ApiKey,
            allowed_operations: AllowedOperations::single(OperationKind::OpenAiChatCompletions),
        },
        access_policy: SlotAccessPolicy::private(),
        initial_models: vec![ModelSpec {
            provider_model_id: ProviderModelId::new("gpt-adopted").unwrap(),
            label: DisplayLabel::new("Adopted Model").unwrap(),
            operations: AllowedOperations::single(OperationKind::OpenAiChatCompletions),
            enabled: true,
        }],
    };
    assert_eq!(
        runtime.adopt_existing_entry(
            &work,
            rec_work.selection_rev,
            ShutdownDeadline::from_millis(20),
            adopt_spec.clone(),
            SecretInput::from_bytes(b"synthetic-adopted-key").unwrap(),
            0,
            OperationKind::OpenAiChatCompletions,
        ),
        Err(NexusError::ShutdownTimeout)
    );
    // Original Existing state restored intact because adoption did not commit!
    assert_eq!(
        runtime.source_intent_record(&work).unwrap().state,
        SourceIntentState::Active(work_existing)
    );
    in_flight.finish();

    // Now adoption drains immediately and publishes the new Nexus setting + active selection!
    let (adopted_reg, adopted_intent) = runtime
        .adopt_existing_entry(
            &work,
            rec_work.selection_rev,
            ShutdownDeadline::from_millis(200),
            adopt_spec,
            SecretInput::from_bytes(b"synthetic-adopted-key").unwrap(),
            0,
            OperationKind::OpenAiChatCompletions,
        )
        .unwrap();
    assert_eq!(
        runtime
            .local_admin(adopted_reg.slot_id)
            .unwrap()
            .snapshot()
            .unwrap()
            .state,
        SlotStateKind::Baseline
    );
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();

    // Restart a fresh host restoring non-secret SourceIntentRecords:
    // - `legacy_only` (`Active(Existing)`) resumes directly!
    // - `work` (`Active(Nexus)`) boots into `BlockedPendingConfirmation` (no silent fallback to Existing)!
    // - `corrupted` boots into `BlockedPendingConfirmation(CorruptedOrIncompleteIntent)`!
    let mut builder2 = NexusBuilder::new(ApplicationId::new("kf13-adopt-host").unwrap());
    let work2 = builder2
        .register_profile(
            ProfileId::new("work").unwrap(),
            DisplayLabel::new("Work").unwrap(),
        )
        .unwrap();
    let legacy2 = builder2
        .register_profile(
            ProfileId::new("legacy").unwrap(),
            DisplayLabel::new("Legacy Only").unwrap(),
        )
        .unwrap();
    let corrupted2 = builder2
        .register_profile(
            ProfileId::new("corrupted").unwrap(),
            DisplayLabel::new("Corrupted").unwrap(),
        )
        .unwrap();
    builder2.restore_source_intent(adopted_intent).unwrap();
    builder2.restore_source_intent(rec_legacy).unwrap();
    builder2
        .restore_corrupted_source_intent(&corrupted2)
        .unwrap();

    let restarted = builder2.start_local().unwrap().runtime;
    assert_eq!(
        restarted.begin_dispatch(&work2).err(),
        Some(NexusError::Forbidden)
    );
    assert!(matches!(
        restarted.source_intent_record(&work2).unwrap().state,
        SourceIntentState::BlockedPendingConfirmation {
            reason: BlockedConfirmationReason::RestartRequiresConfirmation,
            ..
        }
    ));
    assert_eq!(
        restarted.begin_dispatch(&corrupted2).err(),
        Some(NexusError::Forbidden)
    );
    assert!(matches!(
        restarted.source_intent_record(&corrupted2).unwrap().state,
        SourceIntentState::BlockedPendingConfirmation {
            reason: BlockedConfirmationReason::CorruptedOrIncompleteIntent,
            last_intended: None,
        }
    ));
    // `legacy` resumes Existing immediately with zero control runtime!
    let DispatchedRoute::Existing(resumed) = restarted.begin_dispatch(&legacy2).unwrap() else {
        panic!("expected Existing profile to resume cleanly after restart");
    };
    assert_eq!(
        resumed.target(),
        &match legacy_existing {
            SelectedSource::Existing(t) => t,
            _ => unreachable!(),
        }
    );
    resumed.finish();
    restarted.stop(ShutdownDeadline::from_millis(500)).unwrap();
}
