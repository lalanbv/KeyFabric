//! Loopback HTTPS upstream with a temporary CA, and a host with synthetic keys.

// Every test file uses its own part of this.
#![allow(dead_code)]

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use keynexus_ai::{ProviderClient, ResolveHost, SettingTarget};
use keynexus_core::SecretInput;
use keynexus_host::{
    CancellationProbe, LocalNexusRuntime, LocalSettingSpec, ModelSpec, NexusBuilder,
    RegisteredLocalSetting,
};
use keynexus_types::{
    AllowedOperations, ApplicationId, AuthMode, BindingId, CanonicalDestination, DisplayLabel,
    EgressNetworkPolicy, EndpointId, OperationKind, ProfileId, ProviderBinding, ProviderId,
    ProviderModelId, SlotAccessPolicy,
};
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
use rustls::pki_types::PrivateKeyDer;
use rustls::{ServerConfig, ServerConnection, StreamOwned};

pub const HOST: &str = "models.example.test";
pub const KEY: &[u8] = b"kf_synthetic_first";

pub enum Reply {
    /// Sends the bytes and closes properly.
    Send(Vec<u8>),
    /// Sends the bytes and drops the socket without the TLS goodbye.
    Cut(Vec<u8>),
    /// Sends the bytes, then one more byte every 20 ms.
    Drip(Vec<u8>),
    /// Never answers.
    Silent,
}

pub fn response(status: &str, media: &str, body: &str) -> Reply {
    Reply::Send(
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: {media}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes(),
    )
}

pub fn json(body: &str) -> Reply {
    response("200 OK", "application/json", body)
}

type Handler = dyn Fn(usize, &str) -> Reply + Send + Sync;

pub struct Upstream {
    pub port: u16,
    pub ca: Vec<u8>,
    pub accepted: Arc<AtomicUsize>,
    pub handshakes: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl Upstream {
    /// `handler` gets the number of the request, from 0, and its whole text.
    pub fn start(handler: impl Fn(usize, &str) -> Reply + Send + Sync + 'static) -> Self {
        Self::start_as(HOST, handler)
    }

    pub fn start_as(
        name: &str,
        handler: impl Fn(usize, &str) -> Reply + Send + Sync + 'static,
    ) -> Self {
        let (ca, config) = certificate(name);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let handshakes = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let handler: Arc<Handler> = Arc::new(handler);
        let worker = thread::spawn({
            let (accepted, handshakes) = (Arc::clone(&accepted), Arc::clone(&handshakes));
            let (requests, stop) = (Arc::clone(&requests), Arc::clone(&stop));
            move || {
                let mut connections = Vec::new();
                while !stop.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((sock, _)) => {
                            accepted.fetch_add(1, Ordering::AcqRel);
                            let config = Arc::clone(&config);
                            let (handshakes, requests) =
                                (Arc::clone(&handshakes), Arc::clone(&requests));
                            let (stop, handler) = (Arc::clone(&stop), Arc::clone(&handler));
                            connections.push(thread::spawn(move || {
                                serve(sock, config, &handshakes, &requests, &stop, &*handler);
                            }));
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(2));
                        }
                        Err(e) => panic!("accept: {e}"),
                    }
                }
                for connection in connections {
                    connection.join().unwrap();
                }
            }
        });
        Self {
            port,
            ca,
            accepted,
            handshakes,
            requests,
            stop,
            worker: Some(worker),
        }
    }

    pub fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }

    pub fn accepted(&self) -> usize {
        self.accepted.load(Ordering::Acquire)
    }

    pub fn origin(&self) -> String {
        format!("https://{HOST}:{}", self.port)
    }

    pub fn base_url(&self) -> String {
        self.origin() + "/v1"
    }

    pub fn client(&self) -> ProviderClient {
        client(&self.ca, EgressNetworkPolicy::loopback_direct(), loopback())
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let result = worker.join();
            if !thread::panicking() {
                result.expect("upstream");
            }
        }
    }
}

pub fn certificate(name: &str) -> (Vec<u8>, Arc<ServerConfig>) {
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca = ca.self_signed(&ca_key).unwrap();
    let key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec![name.to_string()])
        .unwrap()
        .signed_by(&key, &ca, &ca_key)
        .unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
        )
        .unwrap();
    (ca.der().to_vec(), Arc::new(config))
}

fn serve(
    sock: TcpStream,
    config: Arc<ServerConfig>,
    handshakes: &AtomicUsize,
    requests: &Mutex<Vec<String>>,
    stop: &AtomicBool,
    handler: &Handler,
) {
    sock.set_nonblocking(false).unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(20)))
        .unwrap();
    sock.set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut tls = StreamOwned::new(ServerConnection::new(config).unwrap(), sock);
    let mut text = Vec::new();
    let mut greeted = false;
    let mut buf = [0; 4096];
    while !is_complete(&text) {
        if stop.load(Ordering::Acquire) {
            return;
        }
        let read = tls.read(&mut buf);
        if !greeted && !tls.conn.is_handshaking() {
            greeted = true;
            handshakes.fetch_add(1, Ordering::AcqRel);
        }
        match read {
            Ok(0) => return,
            Ok(n) => text.extend_from_slice(&buf[..n]),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(_) => return,
        }
    }
    let text = String::from_utf8(text).unwrap();
    let number = {
        let mut requests = requests.lock().unwrap();
        requests.push(text.clone());
        requests.len() - 1
    };
    match handler(number, &text) {
        Reply::Send(bytes) => {
            // The client may leave early, for instance when the answer is too large.
            let _ = tls.write_all(&bytes);
            tls.conn.send_close_notify();
            let _ = tls.flush();
        }
        Reply::Cut(bytes) => {
            let _ = tls.write_all(&bytes);
            let _ = tls.flush();
        }
        Reply::Drip(bytes) => {
            let _ = tls.write_all(&bytes);
            while !stop.load(Ordering::Acquire) && tls.write_all(b"x").is_ok() {
                if tls.flush().is_err() {
                    return;
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
        Reply::Silent => {
            while !stop.load(Ordering::Acquire) {
                match tls.read(&mut buf) {
                    Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                    _ => return,
                }
            }
        }
    }
}

fn is_complete(text: &[u8]) -> bool {
    let Some(end) = text.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let head = std::str::from_utf8(&text[..end]).unwrap();
    let length = head
        .lines()
        .find_map(|line| line.strip_prefix("Content-Length: "))
        .map_or(0, |length| length.parse().unwrap());
    text.len() >= end + 4 + length
}

/// Always the same addresses, and a count of the lookups.
pub struct Fixed(pub Vec<IpAddr>);

impl ResolveHost for Fixed {
    fn resolve(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
        assert_eq!(host, HOST);
        Ok(self.0.clone())
    }
}

pub fn loopback() -> Arc<dyn ResolveHost> {
    Arc::new(Fixed(vec![Ipv4Addr::LOCALHOST.into()]))
}

pub fn client(
    ca: &[u8],
    policy: EgressNetworkPolicy,
    resolver: Arc<dyn ResolveHost>,
) -> ProviderClient {
    ProviderClient::new(&[ca], policy, resolver).unwrap()
}

#[derive(Default)]
pub struct Flag(AtomicBool);

impl Flag {
    pub fn set(&self) {
        self.0.store(true, Ordering::Release);
    }
}

impl CancellationProbe for Flag {
    fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// Never cancelled.
pub fn keep() -> Flag {
    Flag::default()
}

pub struct Host {
    pub runtime: Arc<LocalNexusRuntime>,
    pub settings: Vec<RegisteredLocalSetting>,
}

impl Host {
    /// One setting per base URL, all with the same model, none with a key yet.
    pub fn new(base_urls: &[&str], operations: &[OperationKind]) -> Self {
        let operations = AllowedOperations::from_slice(operations);
        let mut builder = NexusBuilder::new(ApplicationId::new("keynexus-ai-tests").unwrap());
        let profile = builder
            .register_profile(
                ProfileId::new("default").unwrap(),
                DisplayLabel::new("Default").unwrap(),
            )
            .unwrap();
        let settings = base_urls
            .iter()
            .enumerate()
            .map(|(i, url)| {
                let spec = LocalSettingSpec {
                    label: DisplayLabel::new(format!("Setting {i}")).unwrap(),
                    slot_label: None,
                    binding: ProviderBinding {
                        binding_id: BindingId::from_bytes([u8::try_from(i).unwrap() + 1; 16]),
                        provider_id: ProviderId::new("synthetic").unwrap(),
                        endpoint_id: EndpointId::new(format!("endpoint-{i}")).unwrap(),
                        destination: CanonicalDestination::parse_https(url).unwrap(),
                        auth_mode: AuthMode::ApiKey,
                        allowed_operations: operations,
                    },
                    access_policy: SlotAccessPolicy::private(),
                    initial_models: vec![ModelSpec {
                        provider_model_id: ProviderModelId::new("shared-model").unwrap(),
                        label: DisplayLabel::new("Shared").unwrap(),
                        operations,
                        enabled: true,
                    }],
                };
                builder.register_local_setting(&profile, spec).unwrap()
            })
            .collect();
        Self {
            runtime: Arc::new(builder.start_local().unwrap().runtime),
            settings,
        }
    }

    pub fn openai(base_url: &str) -> Self {
        Self::new(
            &[base_url],
            &[
                OperationKind::OpenAiResponses,
                OperationKind::OpenAiChatCompletions,
            ],
        )
    }

    /// The usual case: one setting with [`KEY`].
    pub fn with_key(upstream: &Upstream) -> Self {
        let host = Self::openai(&upstream.base_url());
        host.set_key(0, 0, KEY);
        host
    }

    /// The same for the Anthropic dialect, whose base URL has no version.
    pub fn anthropic(upstream: &Upstream) -> Self {
        let host = Self::new(&[&upstream.origin()], &[OperationKind::AnthropicMessages]);
        host.set_key(0, 0, KEY);
        host
    }

    /// The same for the Gemini dialect, whose base URL ends in another version.
    pub fn gemini(upstream: &Upstream) -> Self {
        let operations = [
            OperationKind::GeminiGenerateContent,
            OperationKind::GeminiEmbedContent,
        ];
        let host = Self::new(&[&(upstream.origin() + "/v1beta")], &operations);
        host.set_key(0, 0, KEY);
        host
    }

    pub fn set_key(&self, setting: usize, if_rev: u64, key: &[u8]) -> u64 {
        self.runtime
            .local_admin(self.settings[setting].slot_id)
            .unwrap()
            .set_local(if_rev, SecretInput::from_bytes(key).unwrap())
            .unwrap()
    }

    pub fn target(&self, setting: usize) -> SettingTarget<'_> {
        SettingTarget {
            runtime: &self.runtime,
            profile_id: &self.settings[setting].profile_id,
            setting_id: self.settings[setting].setting_id,
        }
    }

    /// Nothing the host counts is left behind by a finished call.
    pub fn assert_idle(&self) {
        assert_eq!(
            self.runtime
                .catalog_active_operation_counts(&self.settings[0].profile_id),
            Ok((0, 0))
        );
    }
}

pub fn wait_until(what: &str, done: impl Fn() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(5), "{what}");
        thread::sleep(Duration::from_millis(2));
    }
}

/// The key stands in this one header, and nothing else of the request may contain it.
pub fn assert_key_only_in(header: &str, request: &str, key: &[u8]) {
    let key = std::str::from_utf8(key).unwrap();
    assert_eq!(request.matches(key).count(), 1);
    let expected = format!("{header}{key}");
    assert_eq!(request.lines().filter(|line| *line == expected).count(), 1);
}

pub fn assert_key_only_in_authorization(request: &str, key: &[u8]) {
    assert_key_only_in("Authorization: Bearer ", request, key);
}
