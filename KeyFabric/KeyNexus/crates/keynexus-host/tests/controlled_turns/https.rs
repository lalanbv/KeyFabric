//! KF-16 可控回合专用的回环 HTTPS 夹具，仅接收测试生成的合成凭证和正文。

use std::borrow::Borrow;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use keynexus_core::AuthBuffer;
use keynexus_host::{AdmittedDispatch, LocalNexusRuntime, PreparedAttempt, VerifiedConnection};
use keynexus_types::EgressNetworkPolicy;
use keynexus_types::limits::MAX_API_KEY_LEN;
use keynexus_types::{CanonicalDestination, ConditionalTurnTicket, NexusError, OperationKind};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};

/// <summary>保存假 HTTPS 上游实际读取到的路径、凭证标头与正文。</summary>
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct RecordedHttpsRequest {
    pub(super) path: String,
    pub(super) credential_header_name: Option<String>,
    pub(super) credential_header_value: Option<String>,
    pub(super) body: String,
}

/// <summary>单次双向屏障。任一端提前退出时让另一端报错，避免握手失败后无限等待。</summary>
pub(super) struct HttpsGate {
    signal: mpsc::Sender<()>,
    peer: mpsc::Receiver<()>,
}

impl HttpsGate {
    /// <summary>创建两个互相通知的端点，每个端点只交给一个参与者。</summary>
    pub(super) fn pair() -> (Self, Self) {
        let (left, from_left) = mpsc::channel();
        let (right, from_right) = mpsc::channel();
        (
            Self {
                signal: left,
                peer: from_right,
            },
            Self {
                signal: right,
                peer: from_left,
            },
        )
    }

    /// <summary>报告已到达握手或流分块边界，收到对端信号后才能继续。</summary>
    pub(super) fn wait(self) {
        self.signal.send(()).expect("屏障对端已退出");
        self.peer
            .recv_timeout(Duration::from_secs(3))
            .expect("等待屏障放行失败");
    }

    /// <summary>先确认对端到达屏障，完成宿主变更和断言后再放行。</summary>
    pub(super) fn while_paused(self, change: impl FnOnce()) {
        self.peer
            .recv_timeout(Duration::from_secs(3))
            .expect("等待对端到达屏障失败");
        change();
        self.signal.send(()).expect("屏障放行前对端已退出");
    }
}

/// <summary>保存 loopback HTTPS 测试使用的信任根与服务器 TLS 配置。</summary>
struct EphemeralTlsMaterial {
    ca_der: CertificateDer<'static>,
    server_config: Arc<ServerConfig>,
}

#[allow(deprecated)]
/// <summary>建立測試專用的 rustls 加密提供者。</summary>
fn test_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// <summary>建立僅供本機 TLS 假上游使用的短效 CA 與 localhost 憑證。</summary>
fn generate_tls_material(label: &str) -> EphemeralTlsMaterial {
    let provider = test_crypto_provider();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, format!("KeyFabric KF-16 {label} CA"));
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut leaf_params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "localhost");
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();
    let server_config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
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

/// <summary>按顺序验证正常关闭或完整请求；票据争用一次接收两个连接，不预设胜出顺序。</summary>
pub(super) enum Exchange {
    TlsOnly(HttpsGate),
    TlsOnlyPaused {
        before_close: HttpsGate,
        confirmed: HttpsGate,
    },
    Stream(&'static str, Option<HttpsGate>),
    TicketRace(HttpsGate),
    LoseReply,
    CutStream,
    MissingDone,
    RateLimit,
}

/// <summary>客户端单次暂停的位置。握手和准入成功代表不同的交接条件。</summary>
pub(super) enum ClientPause {
    Handshake(HttpsGate),
    Admitted(HttpsGate),
}

/// <summary>客户端实际读到的结果。准入拒绝、读超时或格式错误均不能替代指定的故障。</summary>
#[derive(Debug, Eq, PartialEq)]
pub(super) enum TurnReply {
    Complete(String),
    CancelledBeforeWrite,
    NoStatus,
    Interrupted(String),
    MissingDone(String),
    RateLimited,
}

/// <summary>承载合成请求并逐段回传带有上游身份的 SSE 事件。</summary>
pub(super) struct FakeHttpsUpstream {
    addr: SocketAddr,
    ca_der: CertificateDer<'static>,
    records: Arc<Mutex<Vec<RecordedHttpsRequest>>>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl FakeHttpsUpstream {
    /// <summary>啟動可記錄一筆回合請求並逐段回傳 SSE 事件的 loopback HTTPS 上游。</summary>
    pub(super) fn start(label: &'static str) -> Self {
        Self::start_controlled(label, vec![Exchange::Stream(label, None)])
    }

    /// <summary>啟動可按序處理多個回合步驟並回傳對應 SSE 標記的 loopback HTTPS 上游。
    /// 允許指定數量只完成 TLS、但在 HTTP 請求前遭准入拒絕的連線後繼續接收。
    /// 每次拒绝都要验证关闭通知，流式响应可在首段发送后暂停。</summary>
    pub(super) fn start_controlled(label: &str, exchanges: Vec<Exchange>) -> Self {
        assert!(!exchanges.is_empty());
        let tls = generate_tls_material(label);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let records = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let records_worker = Arc::clone(&records);
        let stop_worker = Arc::clone(&stop);
        let server_config = Arc::clone(&tls.server_config);
        let worker = thread::spawn(move || {
            let accept = || {
                let tcp = loop {
                    if stop_worker.load(Ordering::Acquire) {
                        return None;
                    }
                    match listener.accept() {
                        Ok((tcp, _)) => {
                            break tcp;
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(error) => {
                            panic!("假上游接受连接失败 {error}");
                        }
                    }
                };
                tcp.set_nonblocking(false).unwrap();
                tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                tcp.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
                let connection = ServerConnection::new(Arc::clone(&server_config)).unwrap();
                Some(StreamOwned::new(connection, tcp))
            };
            for exchange in exchanges {
                let Some(mut stream) = accept() else {
                    return;
                };
                if !matches!(
                    exchange,
                    Exchange::TlsOnly(_) | Exchange::TlsOnlyPaused { .. } | Exchange::TicketRace(_)
                ) {
                    // 即使丢失整份回复，也先由接收端独立确认请求已经到达。
                    let request = read_https_request(BufReader::new(&mut stream))
                        .expect("未收到完整 HTTP 请求");
                    records_worker.lock().unwrap().push(request);
                }
                match exchange {
                    Exchange::TicketRace(gate) => {
                        let Some(other) = accept() else {
                            return;
                        };
                        serve_ticket_race([stream, other], &records_worker, gate);
                        continue;
                    }
                    tls_only @ (Exchange::TlsOnly(_) | Exchange::TlsOnlyPaused { .. }) => {
                        // 只接受正常 TLS 关闭。任何一个应用字节、超时或解析错误都不能算作零收件。
                        assert_eq!(stream.read(&mut [0u8; 1]).unwrap(), 0);
                        let confirmed = match tls_only {
                            Exchange::TlsOnly(confirmed) => confirmed,
                            Exchange::TlsOnlyPaused {
                                before_close,
                                confirmed,
                            } => {
                                before_close.wait();
                                confirmed
                            }
                            _ => unreachable!(),
                        };
                        // 回送关闭通知后再等测试线程确认，客户端无需提前释放仍有未读数据的连接。
                        stream.conn.send_close_notify();
                        stream.flush().unwrap();
                        confirmed.wait();
                        continue;
                    }
                    Exchange::Stream(label, gate) => {
                        write_sse_response(&mut stream, label, gate);
                        continue;
                    }
                    Exchange::LoseReply => {}
                    Exchange::CutStream | Exchange::MissingDone => {
                        stream.write_all(SSE_HEADERS).unwrap();
                        write_sse_chunk(&mut stream, "data: partial-a\n\n");
                        // HTTP 已完整结束时，缺少业务结束事件仍不能当成本轮成功。
                        if matches!(exchange, Exchange::MissingDone) {
                            stream.write_all(b"0\r\n\r\n").unwrap();
                        }
                    }
                    Exchange::RateLimit => {
                        stream.write_all(RATE_LIMIT_REPLY).unwrap();
                    }
                }
                // 用正常的 TLS 结束通知控制 HTTP 截断点，避免把平台相关的连接重置当成证据。
                stream.conn.send_close_notify();
                stream.flush().unwrap();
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

    /// <summary>回傳測試用 HTTPS 目的地，保留 localhost 憑證名稱並指向上游專屬埠。</summary>
    pub(super) fn base_url(&self) -> String {
        format!("https://localhost:{}/v1", self.addr.port())
    }

    /// <summary>回傳上游實際收到的合成 HTTPS 請求副本。</summary>
    pub(super) fn recorded(&self) -> Vec<RecordedHttpsRequest> {
        self.records.lock().unwrap().clone()
    }
}

impl Drop for FakeHttpsUpstream {
    /// <summary>停止 loopback 接收器並等待其工作執行緒完成清理。</summary>
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let result = worker.join();
            if !thread::panicking() {
                result.expect("假上游收件校验失败");
            }
        }
    }
}

/// <summary>两端都握手后才读应用数据；确认一端正常关闭且另一端完整交接后才回送首段。</summary>
fn serve_ticket_race(
    mut streams: [StreamOwned<ServerConnection, TcpStream>; 2],
    records: &Mutex<Vec<RecordedHttpsRequest>>,
    first_event: HttpsGate,
) {
    for stream in &mut streams {
        while stream.conn.is_handshaking() {
            stream.conn.complete_io(&mut stream.sock).unwrap();
        }
    }
    let mut winner = None;
    for mut stream in streams {
        let mut reader = BufReader::new(&mut stream);
        // 保留首字节交给同一个解析器。截断、超时和缺少关闭通知都不能算作零收件。
        if reader.fill_buf().unwrap().is_empty() {
            stream.conn.send_close_notify();
            stream.flush().unwrap();
        } else {
            assert!(winner.is_none(), "同一张票据在两条连接上都发出了应用数据");
            let request = read_https_request(reader).expect("票据请求不完整");
            records.lock().unwrap().push(request);
            winner = Some(stream);
        }
    }
    let mut stream = winner.expect("两条连接均未交接票据请求");
    write_sse_response(&mut stream, "ticket-race", Some(first_event));
}

/// <summary>讀取假上游的一筆 HTTP 請求並保留認證標頭與正文供測試斷言。</summary>
fn read_https_request(mut reader: impl BufRead) -> Option<RecordedHttpsRequest> {
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).ok()? == 0 {
        return None;
    }
    let path = request_line.split_whitespace().nth(1)?.to_owned();
    let mut credential_header_name = None;
    let mut credential_header_value = None;
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).ok()? == 0 {
            return None;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            if name.eq_ignore_ascii_case("authorization") || name.eq_ignore_ascii_case("x-api-key")
            {
                // 重复或混用两种认证标头都应失败，不能只保留最后一个值。
                assert!(credential_header_name.is_none(), "收到多份认证标头");
                credential_header_name = Some(name.to_ascii_lowercase());
                credential_header_value = Some(value.trim().to_owned());
            } else if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().ok()?;
            }
        }
    }
    let mut body = vec![0u8; content_length];
    reader.read_exact(&mut body).ok()?;
    Some(RecordedHttpsRequest {
        path,
        credential_header_name,
        credential_header_value,
        body: String::from_utf8(body).ok()?,
    })
}

const SSE_HEADERS: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
const RATE_LIMIT_REPLY: &[u8] =
    b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// <summary>整块写出并刷新，确保正常响应和断流样例的首段具有相同的分块格式。</summary>
fn write_sse_chunk(stream: &mut StreamOwned<ServerConnection, TcpStream>, event: &str) {
    let chunk = format!("{:x}\r\n{}\r\n", event.len(), event);
    stream.write_all(chunk.as_bytes()).unwrap();
    stream.flush().unwrap();
}

/// <summary>透過分塊傳輸回傳兩個帶有上游標記的 SSE 事件。</summary>
fn write_sse_response(
    stream: &mut StreamOwned<ServerConnection, TcpStream>,
    label: &str,
    mut first_event_gate: Option<HttpsGate>,
) {
    stream.write_all(SSE_HEADERS).unwrap();
    for event in [
        format!("data: {label}-first\n\n"),
        format!("data: {label}-last\n\ndata: [DONE]\n\n"),
    ] {
        write_sse_chunk(stream, &event);
        // 首段已写入传输，尾段尚未产生。操作顺序不依赖调度速度或固定延时。
        if let Some(gate) = first_event_gate.take() {
            gate.wait();
        }
    }
    stream.write_all(b"0\r\n\r\n").unwrap();
    stream.flush().unwrap();
}

/// <summary>在已驗證的 loopback TLS 連線上執行准入、送出單輪請求並收集 SSE 正文。
/// 分開 TLS 完成與准入交接屏障，讓測試可在真實發送前確定性交錯宿主狀態變更。</summary>
pub(super) fn send_turn_step_over_https(
    runtime: &LocalNexusRuntime,
    attempt: &keynexus_host::PreparedAttempt,
    upstream: &FakeHttpsUpstream,
    body: &str,
    handshake_gate: Option<HttpsGate>,
) -> Result<(u64, String), NexusError> {
    let (revision, reply) = exchange_turn_step(
        runtime,
        attempt,
        upstream,
        body,
        handshake_gate.map(ClientPause::Handshake),
    )?;
    match reply {
        TurnReply::Complete(events) => Ok((revision, events)),
        other => panic!("预期完整事件流，实际收到 {other:?}"),
    }
}

/// <summary>执行一次交接，保留响应中断的位置，由持有原尝试的调用方在清理前报告终态。</summary>
pub(super) fn exchange_turn_step(
    runtime: &LocalNexusRuntime,
    attempt: &keynexus_host::PreparedAttempt,
    upstream: &FakeHttpsUpstream,
    body: &str,
    pause: Option<ClientPause>,
) -> Result<(u64, TurnReply), NexusError> {
    exchange_over_https(
        attempt.destination().tls_server_name(),
        upstream,
        body,
        pause,
        |evidence, auth| {
            let verified = VerifiedConnection::verify_with_egress_policy(
                attempt,
                evidence,
                &EgressNetworkPolicy::loopback_direct(),
            )?;
            runtime
                .admit_prepared_auth_into(attempt, &verified, auth)
                .map(|admitted| (attempt, admitted))
        },
    )
}

/// <summary>在实际握手后的连接上消费票据，并持有其准入守卫直到交接或拒绝清理完成。</summary>
pub(super) fn exchange_conditional_ticket(
    runtime: &LocalNexusRuntime,
    ticket: &ConditionalTurnTicket,
    now_ms: u64,
    upstream: &FakeHttpsUpstream,
    body: &str,
    pause: Option<ClientPause>,
) -> Result<(u64, TurnReply), NexusError> {
    exchange_over_https(
        ticket.destination.tls_server_name(),
        upstream,
        body,
        pause,
        |evidence, auth| {
            runtime.admit_conditional_turn_ticket_with_egress_guarded_into(
                ticket,
                evidence,
                &EgressNetworkPolicy::loopback_direct(),
                now_ms,
                auth,
            )
        },
    )
}

/// <summary>统一验证实际 TLS 目的地与零收件；成功时保留尝试，直到读完响应或关闭连接。</summary>
fn exchange_over_https<Attempt: Borrow<PreparedAttempt>>(
    server_name: &str,
    upstream: &FakeHttpsUpstream,
    body: &str,
    pause: Option<ClientPause>,
    admit: impl FnOnce(
        &keynexus_host::DialedConnectionEvidence,
        &mut AuthBuffer<MAX_API_KEY_LEN>,
    ) -> Result<(Attempt, AdmittedDispatch), NexusError>,
) -> Result<(u64, TurnReply), NexusError> {
    let mut roots = RootCertStore::empty();
    roots
        .add(upstream.ca_der.clone())
        .map_err(|_| NexusError::DestinationMismatch)?;
    let client_config = ClientConfig::builder_with_provider(test_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|_| NexusError::Unavailable)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server_name_for_tls = ServerName::try_from(server_name.to_owned())
        .map_err(|_| NexusError::DestinationMismatch)?;
    let tcp = TcpStream::connect_timeout(&upstream.addr, Duration::from_secs(3))
        .map_err(|_| NexusError::Unavailable)?;
    tcp.set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|_| NexusError::Unavailable)?;
    tcp.set_write_timeout(Some(Duration::from_secs(3)))
        .map_err(|_| NexusError::Unavailable)?;
    let connection = ClientConnection::new(Arc::new(client_config), server_name_for_tls)
        .map_err(|_| NexusError::Unavailable)?;
    let mut stream = StreamOwned::new(connection, tcp);
    while stream.conn.is_handshaking() {
        stream
            .conn
            .complete_io(&mut stream.sock)
            .map_err(|_| NexusError::DestinationMismatch)?;
    }

    // 先報告 TLS 握手完成，再等待測試呼叫方完成准入前的狀態交錯。
    let admitted_gate = match pause {
        Some(ClientPause::Handshake(gate)) => {
            gate.wait();
            None
        }
        Some(ClientPause::Admitted(gate)) => Some(gate),
        None => None,
    };
    // 两台上游都使用 localhost 证书，须用实际拨号端口验证目标，不能把准备的地址当作连接证据。
    let destination = CanonicalDestination::parse_https(&upstream.base_url())?;
    let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
    let evidence =
        crate::loopback::evidence(&stream.sock, upstream.addr, &destination, server_name, true)?;
    let (attempt, admitted) = match admit(&evidence, &mut auth) {
        Ok(admitted) => admitted,
        Err(error) => {
            // 用 TLS 正常关闭区分准入拒绝和连接中断，拒绝分支不构造 HTTP 报文。
            assert!(auth.as_bytes().is_empty());
            close_without_request(stream)?;
            return Err(error);
        }
    };
    if let Some(gate) = admitted_gate {
        assert!(!auth.as_bytes().is_empty());
        assert!(!attempt.borrow().is_cancelled());
        gate.wait();
    }
    // 在构造任何认证标头和 HTTP 字节前处理可见取消。准入记录保留，不能以此推断网络可撤回。
    if attempt.borrow().is_cancelled() {
        auth.clear();
        assert!(auth.as_bytes().is_empty());
        close_without_request(stream)?;
        return Ok((
            admitted.admission.credential_rev,
            TurnReply::CancelledBeforeWrite,
        ));
    }
    let (path, header_name, header_value) = match admitted.operation {
        OperationKind::OpenAiResponses => (
            "responses",
            "authorization",
            format!("Bearer {}", String::from_utf8_lossy(auth.as_bytes())),
        ),
        OperationKind::AnthropicMessages => (
            "messages",
            "x-api-key",
            String::from_utf8_lossy(auth.as_bytes()).into_owned(),
        ),
        _ => {
            auth.clear();
            return Err(NexusError::OperationNotAllowed);
        }
    };
    let request_path = match admitted.destination.join_operation_path(path) {
        Ok(path) => path,
        Err(error) => {
            auth.clear();
            return Err(error);
        }
    };
    let request = format!(
        "POST {request_path} HTTP/1.1\r\nHost: {}:{}\r\n{header_name}: {header_value}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        admitted.destination.host(),
        admitted.destination.port(),
        body.len()
    );
    let write_result = stream
        .write_all(request.as_bytes())
        .and_then(|()| stream.flush());
    auth.clear();
    write_result.map_err(|_| NexusError::Unavailable)?;
    let reply = read_turn_reply(stream)?;
    Ok((admitted.admission.credential_rev, reply))
}

/// <summary>双向确认 TLS 关闭，防止客户端过早丢弃连接导致 Windows 接收端报告连接中止。</summary>
fn close_without_request(
    mut stream: StreamOwned<ClientConnection, TcpStream>,
) -> Result<(), NexusError> {
    stream.conn.send_close_notify();
    stream.flush().map_err(|_| NexusError::Unavailable)?;
    // 保留原连接，直至消费完握手后消息并收到对端关闭通知。超时、重置及应用数据均不能算成功。
    let count = stream
        .read(&mut [0u8; 1])
        .map_err(|_| NexusError::Unavailable)?;
    assert_eq!(count, 0, "未交接请求却收到应用数据");
    Ok(())
}

/// <summary>讀取並解碼假上游回傳的 HTTP chunked SSE 正文。分别报告无状态行、限流和流中截断。</summary>
fn read_turn_reply(
    stream: StreamOwned<ClientConnection, TcpStream>,
) -> Result<TurnReply, NexusError> {
    let mut reader = BufReader::new(stream);
    let mut status = String::new();
    let count = reader
        .read_line(&mut status)
        .map_err(|_| NexusError::Unavailable)?;
    if count == 0 {
        return Ok(TurnReply::NoStatus);
    }
    let rate_limited = status == "HTTP/1.1 429 Too Many Requests\r\n";
    if !rate_limited && status != "HTTP/1.1 200 OK\r\n" {
        return Err(NexusError::Unavailable);
    }
    let mut empty_body = false;
    loop {
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .map_err(|_| NexusError::Unavailable)?;
        if line == "\r\n" || line == "\n" {
            break;
        }
        if line.is_empty() {
            return Err(NexusError::Unavailable);
        }
        if line == "Content-Length: 0\r\n" {
            empty_body = true;
        }
    }
    if rate_limited {
        assert!(empty_body);
        assert_eq!(reader.read(&mut [0u8; 1]).unwrap(), 0);
        return Ok(TurnReply::RateLimited);
    }
    let mut body = Vec::new();
    loop {
        let mut size_line = String::new();
        let count = reader
            .read_line(&mut size_line)
            .map_err(|_| NexusError::Unavailable)?;
        if count == 0 {
            let partial = String::from_utf8(body).map_err(|_| NexusError::Unavailable)?;
            return Ok(TurnReply::Interrupted(partial));
        }
        let size =
            usize::from_str_radix(size_line.trim(), 16).map_err(|_| NexusError::Unavailable)?;
        if size == 0 {
            loop {
                let mut trailer = String::new();
                let count = reader
                    .read_line(&mut trailer)
                    .map_err(|_| NexusError::Unavailable)?;
                if count == 0 {
                    return Err(NexusError::Unavailable);
                }
                if trailer == "\r\n" || trailer == "\n" {
                    break;
                }
            }
            break;
        }
        let old_len = body.len();
        body.resize(old_len + size, 0);
        reader
            .read_exact(&mut body[old_len..])
            .map_err(|_| NexusError::Unavailable)?;
        let mut chunk_end = [0u8; 2];
        reader
            .read_exact(&mut chunk_end)
            .map_err(|_| NexusError::Unavailable)?;
        if chunk_end != *b"\r\n" {
            return Err(NexusError::Unavailable);
        }
    }
    let events = String::from_utf8(body).map_err(|_| NexusError::Unavailable)?;
    if !events.ends_with("data: [DONE]\n\n") {
        return Ok(TurnReply::MissingDone(events));
    }
    Ok(TurnReply::Complete(events))
}
