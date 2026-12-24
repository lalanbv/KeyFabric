//! The controller here is rustls' ordinary client with synthetic certificates, over loopback
//! TCP. `KeyFabric/Tests/interop` repeats the exchange with KeyScout over real endpoints.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread::JoinHandle;
use std::time::Instant;

use keynexus_types::{EpochId, InstanceId};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use rustls::client::Resumption;
use rustls::crypto::ring::sign::any_ecdsa_type;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{ClientConfig, ClientConnection, HandshakeKind, SupportedProtocolVersion};

use super::*;
use crate::identity::server_name;
use crate::stream::ASK_AGAIN;

const LONG: Duration = Duration::from_secs(20);
const RUNTIME: ControlRuntimeId = ControlRuntimeId {
    instance_id: InstanceId::from_bytes([0xa7; 16]),
    epoch: EpochId::from_bytes([0xe1; 16]),
};
const TLS13: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];

impl TimedStream for TcpStream {
    fn read_within(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        self.set_read_timeout(Some(timeout))?;
        within(self.read(buf))
    }
    fn write_within(&mut self, buf: &[u8], timeout: Duration) -> io::Result<usize> {
        self.set_write_timeout(Some(timeout))?;
        within(self.write(buf))
    }
}

/// On Windows a socket timeout now and then ends with `ERROR_IO_PENDING` (997) instead of
/// `WSAETIMEDOUT`. Either way only this wait is over.
fn within(result: io::Result<usize>) -> io::Result<usize> {
    if cfg!(windows)
        && result
            .as_ref()
            .is_err_and(|e| e.raw_os_error() == Some(997))
    {
        return Err(io::ErrorKind::TimedOut.into());
    }
    result
}

/// Writes as told by its pace: freely, a little at a time, or not at all, as from a client that
/// no longer reads.
struct Paced(TcpStream, Arc<std::sync::atomic::AtomicU8>);

const FREE: u8 = 0;
const TRICKLE: u8 = 1;
const STALLED: u8 = 2;

impl TimedStream for Paced {
    fn read_within(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        self.0.read_within(buf, timeout)
    }
    fn write_within(&mut self, buf: &[u8], timeout: Duration) -> io::Result<usize> {
        match self.1.load(Ordering::Relaxed) {
            TRICKLE => {
                std::thread::sleep(Duration::from_millis(5));
                self.0.write_within(&buf[..buf.len().min(256)], timeout)
            }
            STALLED => {
                std::thread::sleep(timeout);
                Err(io::ErrorKind::TimedOut.into())
            }
            _ => self.0.write_within(buf, timeout),
        }
    }
}

/// Moves one byte per call and is interrupted before each one.
struct Choppy(TcpStream, bool);

impl Choppy {
    fn interrupted(&mut self) -> io::Result<()> {
        self.1 = !self.1;
        if self.1 {
            return Err(io::ErrorKind::Interrupted.into());
        }
        Ok(())
    }
}

impl TimedStream for Choppy {
    fn read_within(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        self.interrupted()?;
        self.0.read_within(&mut buf[..1], timeout)
    }
    fn write_within(&mut self, buf: &[u8], timeout: Duration) -> io::Result<usize> {
        self.interrupted()?;
        self.0.write_within(&buf[..1], timeout)
    }
}

fn plain(_: &mut CertificateParams) {}

fn year(year: i32) -> impl Fn(&mut CertificateParams) {
    move |p| {
        p.not_before = rcgen::date_time_ymd(year, 1, 1);
        p.not_after = rcgen::date_time_ymd(year + 1, 1, 1);
    }
}

fn certified(leaf: &Certificate, key: &KeyPair) -> CertifiedKey {
    let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    CertifiedKey::new(vec![leaf.der().clone()], any_ecdsa_type(&der).unwrap())
}

/// A controller's certificates for one pairing.
struct Controller {
    root: Certificate,
    leaf: Certificate,
    key: KeyPair,
}

impl Controller {
    fn new(root: impl Fn(&mut CertificateParams), leaf: impl Fn(&mut CertificateParams)) -> Self {
        let mut p = CertificateParams::default();
        p.distinguished_name
            .push(DnType::CommonName, "synthetic root");
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        root(&mut p);
        let root_key = KeyPair::generate().unwrap();
        let root = p.self_signed(&root_key).unwrap();

        let mut p = CertificateParams::default();
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        leaf(&mut p);
        let key = KeyPair::generate().unwrap();
        let leaf = p.signed_by(&key, &root, &root_key).unwrap();
        Self { root, leaf, key }
    }

    fn leaf_sha256(&self) -> CertFingerprint {
        CertFingerprint::from_bytes(sha256(self.leaf.der()))
    }

    /// The host as it knows this controller after approving it.
    fn paired(&self) -> Arc<dyn ClientRoots> {
        let (leaf, root) = (self.leaf_sha256(), self.root.der().to_vec());
        Arc::new(move |asked: &CertFingerprint| (*asked == leaf).then(|| root.clone()))
    }

    /// Trusts `host` the way a controller does: its root, its leaf's name and usage.
    fn config(
        &self,
        host: &ServerIdentity,
        versions: &[&'static SupportedProtocolVersion],
        alpn: &[&[u8]],
    ) -> ClientConfig {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(host.ca_der())).unwrap();
        let key = certified(&self.leaf, &self.key);
        let mut config = ClientConfig::builder_with_provider(crypto())
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(roots)
            .with_client_cert_resolver(Arc::new(SingleCertAndKey::from(key)));
        config.alpn_protocols = alpn.iter().map(|name| name.to_vec()).collect();
        config
    }
}

/// What the controller saw.
#[derive(Debug, Default)]
struct Seen {
    data: Vec<u8>,
    kind: Option<HandshakeKind>,
    failed: bool,
}

/// Runs a controller on the other end of the returned socket: handshake, send `request` in one
/// piece, read `reply` bytes, then close TLS properly if `close`.
fn controller(
    config: Arc<ClientConfig>,
    request: Vec<u8>,
    reply: usize,
    close: bool,
) -> (TcpStream, JoinHandle<Seen>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let mut socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (host, _) = listener.accept().unwrap();
    for end in [&socket, &host] {
        end.set_nodelay(true).unwrap();
    }
    socket.set_read_timeout(Some(LONG)).unwrap();
    let thread = std::thread::spawn(move || {
        let name = ServerName::try_from(server_name(&RUNTIME.instance_id)).unwrap();
        let mut tls = ClientConnection::new(config, name).unwrap();
        let mut seen = Seen {
            data: vec![0; reply],
            ..Seen::default()
        };
        let mut run = || -> io::Result<()> {
            // rustls sends this together with the last handshake message.
            tls.writer().write_all(&request)?;
            while tls.is_handshaking() || tls.wants_write() {
                tls.complete_io(&mut socket)?;
            }
            seen.kind = tls.handshake_kind();
            rustls::Stream::new(&mut tls, &mut socket).read_exact(&mut seen.data)?;
            if close {
                tls.send_close_notify();
                tls.complete_io(&mut socket)?;
            }
            Ok(())
        };
        let result = run();
        seen.failed = result.is_err();
        let _ = socket.shutdown(Shutdown::Write);
        let _ = socket.read_to_end(&mut Vec::new());
        seen
    });
    (host, thread)
}

fn accept<S: TimedStream>(
    stream: S,
    host: &ServerIdentity,
    roots: Arc<dyn ClientRoots>,
) -> Result<(TlsStream<S>, VerifiedPeerIdentity), HandshakeError> {
    let config = config(host, roots).unwrap();
    TlsStream::accept(stream, config, RUNTIME, &Deadline::after(LONG))
}

fn host() -> ServerIdentity {
    ServerIdentity::generate(&RUNTIME.instance_id).unwrap()
}

fn bytes(len: usize) -> Vec<u8> {
    (0..len)
        .map(|n| b'a' + u8::try_from(n % 26).unwrap())
        .collect()
}

fn read_exactly<S: TimedStream>(tls: &mut TlsStream<S>, len: usize) -> Vec<u8> {
    let mut data = vec![0; len];
    let mut at = 0;
    while at < len {
        let n = tls.read_within(&mut data[at..], LONG).unwrap();
        assert_ne!(n, 0, "ended early");
        at += n;
    }
    data
}

/// The largest frame, prefix included.
const FRAME: usize = 16_388;

#[test]
fn a_paired_controller_is_recognised_and_the_largest_frames_cross() {
    let (host, client) = (host(), Controller::new(plain, plain));
    let (request, reply) = (bytes(FRAME), bytes(FRAME));
    for chopped in [false, true] {
        let config = Arc::new(client.config(&host, TLS13, &[b"other", ALPN]));
        let (socket, seen) = controller(config, request.clone(), FRAME, false);
        let peer = if chopped {
            let (mut tls, peer) = accept(Choppy(socket, false), &host, client.paired()).unwrap();
            assert!(read_exactly(&mut tls, FRAME) == request);
            tls.write_all_within(&reply, &Deadline::after(LONG))
                .unwrap();
            peer
        } else {
            let (mut tls, peer) = accept(socket, &host, client.paired()).unwrap();
            assert!(read_exactly(&mut tls, FRAME) == request);
            tls.write_all_within(&reply, &Deadline::after(LONG))
                .unwrap();
            peer
        };
        assert_eq!(peer.control_runtime(), RUNTIME);
        assert_eq!(peer.client_leaf_sha256, client.leaf_sha256());
        let seen = seen.join().unwrap();
        assert!(!seen.failed && seen.data == reply);
    }
}

fn refused(client: &Controller, roots: Arc<dyn ClientRoots>) -> HandshakeError {
    let host = host();
    let config = Arc::new(client.config(&host, TLS13, &[ALPN]));
    refused_with(&host, config, roots)
}

fn refused_with(
    host: &ServerIdentity,
    config: Arc<ClientConfig>,
    roots: Arc<dyn ClientRoots>,
) -> HandshakeError {
    let (socket, seen) = controller(config, b"x".to_vec(), 1, false);
    let error = accept(socket, host, roots).err().expect("refused");
    assert!(seen.join().unwrap().failed);
    error
}

#[test]
fn a_controller_without_a_grant_is_not_verified() {
    let (client, other) = (Controller::new(plain, plain), Controller::new(plain, plain));
    let verdict = HandshakeError::ClientNotVerified;
    assert_eq!(refused(&client, other.paired()), verdict, "unknown leaf");
    // As after a revocation.
    let none = Arc::new(|_: &CertFingerprint| None);
    assert_eq!(refused(&client, none), verdict, "nobody is paired");
    let root = other.root.der().to_vec();
    let wrong = Arc::new(move |_: &CertFingerprint| Some(root.clone()));
    assert_eq!(refused(&client, wrong), verdict, "someone else's root");

    let host = host();
    let mut config = client.config(&host, TLS13, &[ALPN]);
    config.client_auth_cert_resolver = Arc::new(NoCertificate);
    assert_eq!(
        refused_with(&host, Arc::new(config), client.paired()),
        verdict,
        "no certificate"
    );
    let mut config = client.config(&host, TLS13, &[ALPN]);
    let key = certified(&client.leaf, &other.key);
    config.client_auth_cert_resolver = Arc::new(SingleCertAndKey::from(key));
    assert_eq!(
        refused_with(&host, Arc::new(config), client.paired()),
        verdict,
        "the right certificate without its key"
    );
}

#[derive(Debug)]
struct NoCertificate;

impl rustls::client::ResolvesClientCert for NoCertificate {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        None
    }
    fn has_certs(&self) -> bool {
        false
    }
}

/// The host knows the leaf in every case, so only the named rule can refuse.
#[test]
fn a_paired_leaf_still_has_to_be_valid_for_its_root_use_and_time() {
    let this_year = 1970 + i32::try_from(UnixTime::now().as_secs() / 31_556_952).unwrap();
    type Change = Box<dyn Fn(&mut CertificateParams)>;
    let keep = || -> Change { Box::new(plain) };
    let cases: [(&str, Change, Change); 8] = [
        ("expired", keep(), Box::new(year(this_year - 2))),
        ("not yet valid", keep(), Box::new(year(this_year + 2))),
        (
            "server usage",
            keep(),
            Box::new(|p| p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth]),
        ),
        (
            "a CA",
            keep(),
            Box::new(|p| p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained)),
        ),
        ("root is no CA", Box::new(|p| p.is_ca = IsCa::NoCa), keep()),
        (
            "root says it is no CA",
            Box::new(|p| p.is_ca = IsCa::ExplicitNoCa),
            keep(),
        ),
        (
            "root may not sign",
            Box::new(|p| p.key_usages = vec![KeyUsagePurpose::DigitalSignature]),
            keep(),
        ),
        ("good", keep(), keep()),
    ];
    for (name, root, leaf) in cases {
        let client = Controller::new(root, leaf);
        if name == "good" {
            let host = host();
            let config = Arc::new(client.config(&host, TLS13, &[ALPN]));
            let (socket, seen) = controller(config, vec![], 0, false);
            drop(accept(socket, &host, client.paired()).unwrap());
            seen.join().unwrap();
        } else {
            assert_eq!(
                refused(&client, client.paired()),
                HandshakeError::ClientNotVerified,
                "{name}"
            );
        }
    }
}

#[test]
fn only_keyfabric_0_over_tls_1_3_is_spoken() {
    let (host, client) = (host(), Controller::new(plain, plain));
    let tls12: &[&SupportedProtocolVersion] = &[&rustls::version::TLS12];
    for (versions, alpn) in [
        (TLS13, [].as_slice()),
        (TLS13, &[b"keyfabric/1".as_slice(), b"h2"]),
        (tls12, &[ALPN]),
    ] {
        let config = Arc::new(client.config(&host, versions, alpn));
        assert_eq!(
            refused_with(&host, config, client.paired()),
            HandshakeError::WrongProtocol,
            "{alpn:?}"
        );
    }
}

/// The controller is willing to resume and to send early data.
#[test]
fn every_connection_repeats_the_whole_handshake() {
    let (host, client) = (host(), Controller::new(plain, plain));
    let mut asks = client.config(&host, TLS13, &[ALPN]);
    asks.resumption = Resumption::in_memory_sessions(8);
    asks.enable_early_data = true;
    let asks = Arc::new(asks);
    // The host keeps one configuration for all connections of an epoch.
    let host_config = config(&host, client.paired()).unwrap();
    for _ in 0..3 {
        let (socket, seen) = controller(Arc::clone(&asks), b"ping".to_vec(), 4, false);
        let deadline = Deadline::after(LONG);
        let (mut tls, _) =
            TlsStream::accept(socket, Arc::clone(&host_config), RUNTIME, &deadline).unwrap();
        assert_eq!(read_exactly(&mut tls, 4), b"ping");
        tls.write_all_within(b"pong", &Deadline::after(LONG))
            .unwrap();
        drop(tls);
        let seen = seen.join().unwrap();
        assert!(!seen.failed);
        assert_eq!(seen.kind, Some(HandshakeKind::Full));
    }
}

/// A controller that does not wait for replies gets them one after the other all the same.
#[test]
fn requests_sent_ahead_neither_get_lost_nor_get_in_the_way() {
    let (host, client) = (host(), Controller::new(plain, plain));
    let request = bytes(3 * FRAME);
    let config = Arc::new(client.config(&host, TLS13, &[ALPN]));
    let (socket, seen) = controller(config, request.clone(), 3 * FRAME, false);
    let (mut tls, _) = accept(socket, &host, client.paired()).unwrap();
    for turn in request.chunks(FRAME) {
        assert!(read_exactly(&mut tls, FRAME) == turn);
        tls.write_all_within(turn, &Deadline::after(LONG)).unwrap();
    }
    drop(tls);
    let seen = seen.join().unwrap();
    assert!(!seen.failed && seen.data == request);
}

#[test]
fn only_a_closed_tls_session_reads_as_an_end() {
    let (host, client) = (host(), Controller::new(plain, plain));
    for close in [true, false] {
        let config = Arc::new(client.config(&host, TLS13, &[ALPN]));
        let (socket, seen) = controller(config, b"synthetic".to_vec(), 0, close);
        let (mut tls, _) = accept(socket, &host, client.paired()).unwrap();
        // Less than a record at a time.
        assert_eq!(read_exactly(&mut tls, 4), b"synt");
        assert_eq!(read_exactly(&mut tls, 5), b"hetic");
        for _ in 0..2 {
            let end = tls.read_within(&mut [0; 8], LONG);
            if close {
                assert_eq!(end.unwrap(), 0);
            } else {
                assert_eq!(end.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
            }
        }
        drop(tls);
        seen.join().unwrap();
    }
}

#[test]
fn a_changed_record_is_refused() {
    /// Flips one bit of what arrives next once armed.
    struct Flip(TcpStream, Arc<AtomicBool>);
    impl TimedStream for Flip {
        fn read_within(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
            let len = self.0.read_within(buf, timeout)?;
            if len > 0 && self.1.swap(false, Ordering::Relaxed) {
                buf[len - 1] ^= 1;
            }
            Ok(len)
        }
        fn write_within(&mut self, buf: &[u8], timeout: Duration) -> io::Result<usize> {
            self.0.write_within(buf, timeout)
        }
    }
    let (host, client) = (host(), Controller::new(plain, plain));
    let config = Arc::new(client.config(&host, TLS13, &[ALPN]));
    // Nothing is sent with the handshake; closing sends a record afterwards.
    let (socket, seen) = controller(config, vec![], 4, true);
    let armed = Arc::new(AtomicBool::new(false));
    let (mut tls, _) = accept(Flip(socket, Arc::clone(&armed)), &host, client.paired()).unwrap();
    armed.store(true, Ordering::Relaxed);
    tls.write_all_within(b"pong", &Deadline::after(LONG))
        .unwrap();
    let error = tls.read_within(&mut [0; 8], LONG).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    drop(tls);
    seen.join().unwrap();
}

#[test]
fn a_silent_or_trickling_client_cannot_extend_the_handshake() {
    let (host, client) = (host(), Controller::new(plain, plain));
    for trickle in [false, true] {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let mut peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (socket, _) = listener.accept().unwrap();
        let (stop, stopped) = mpsc::channel::<()>();
        let thread = std::thread::spawn(move || {
            // The header of a long handshake record, then its body byte by byte.
            let mut next = [0x16, 3, 1, 0x3f, 0, 1]
                .into_iter()
                .chain(std::iter::repeat(0));
            while stopped.recv_timeout(Duration::from_millis(5)) == Err(RecvTimeoutError::Timeout) {
                if trickle {
                    let _ = peer.write_all(&[next.next().unwrap()]);
                }
            }
        });
        let start = Instant::now();
        let limit = Duration::from_millis(150);
        let error = TlsStream::accept(
            socket,
            config(&host, client.paired()).unwrap(),
            RUNTIME,
            &Deadline::after(limit),
        )
        .err();
        assert_eq!(error, Some(HandshakeError::TimedOut));
        assert!(start.elapsed() >= limit / 2 && start.elapsed() < LONG / 2);
        stop.send(()).unwrap();
        thread.join().unwrap();
    }
}

/// A stopping host does not sit out the handshake of a client that says nothing, or little.
#[test]
fn a_handshake_the_host_no_longer_wants_ends_early() {
    let (host, client) = (host(), Controller::new(plain, plain));
    for trickle in [false, true] {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let mut peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (socket, _) = listener.accept().unwrap();
        let (stop, stopped) = mpsc::channel::<()>();
        let thread = std::thread::spawn(move || {
            let mut next = [0x16, 3, 1, 0x3f, 0, 1]
                .into_iter()
                .chain(std::iter::repeat(0));
            while stopped.recv_timeout(Duration::from_millis(5)) == Err(RecvTimeoutError::Timeout) {
                if trickle {
                    let _ = peer.write_all(&[next.next().unwrap()]);
                }
            }
        });
        let asked = std::cell::Cell::new(0);
        let ask = || {
            asked.set(asked.get() + 1);
            (asked.get() < 3).then_some(LONG)
        };
        let start = Instant::now();
        let error = TlsStream::accept(
            socket,
            config(&host, client.paired()).unwrap(),
            RUNTIME,
            &Deadline::asking(LONG, &ask),
        )
        .err();
        assert_eq!(error, Some(HandshakeError::TimedOut));
        assert_eq!(asked.get(), 3);
        assert!(start.elapsed() >= ASK_AGAIN * 3 && start.elapsed() < LONG / 2);
        stop.send(()).unwrap();
        thread.join().unwrap();
    }
}

/// While the host is asked midway: a reply that keeps moving is sent whole; one that does not
/// ends at the host's next refusal or shorter budget, not when its own time is up.
#[test]
fn a_reply_goes_out_whole_or_ends_when_the_host_says() {
    let (host, client) = (host(), Controller::new(plain, plain));
    let ms = Duration::from_millis;
    // Pace, the host's answers in turn, how often it is asked, and the shortest time taken.
    let cases: [(u8, &[Option<Duration>], usize, Duration); 3] = [
        (TRICKLE, &[], 2, ASK_AGAIN * 2),
        (STALLED, &[Some(LONG), Some(LONG), None], 3, ASK_AGAIN * 2),
        (STALLED, &[Some(ms(50))], 1, ASK_AGAIN),
    ];
    for (pace, answers, asks, least) in cases {
        let config = Arc::new(client.config(&host, TLS13, &[ALPN]));
        let reply = bytes(FRAME);
        let whole = pace == TRICKLE;
        let (socket, seen) = controller(config, bytes(16), FRAME, false);
        let paced = Arc::new(std::sync::atomic::AtomicU8::new(FREE));
        let (mut tls, _) =
            accept(Paced(socket, Arc::clone(&paced)), &host, client.paired()).unwrap();
        assert!(read_exactly(&mut tls, 16) == bytes(16));
        paced.store(pace, Ordering::Relaxed);
        let asked = std::cell::Cell::new(0);
        let ask = || {
            asked.set(asked.get() + 1);
            answers.get(asked.get() - 1).copied().unwrap_or(Some(LONG))
        };
        let start = Instant::now();
        let written = tls.write_all_within(&reply, &Deadline::asking(LONG, &ask));
        let took = start.elapsed();
        assert_eq!(written.is_ok(), whole, "{pace}: {written:?}");
        if !whole {
            assert_eq!(written.unwrap_err().kind(), io::ErrorKind::TimedOut);
            assert_eq!(asked.get(), asks, "{pace}");
        } else {
            assert!(asked.get() >= asks, "{pace}: asked {}", asked.get());
        }
        assert!(took >= least / 2 && took < LONG / 2, "{pace}: {took:?}");
        drop(tls);
        let seen = seen.join().unwrap();
        assert_eq!(!seen.failed && seen.data == reply, whole, "{pace}");
    }
}

#[test]
fn nothing_readable_stays_in_the_buffers() {
    let (host, client) = (host(), Controller::new(plain, plain));
    let request = bytes(9_000);
    let config = Arc::new(client.config(&host, TLS13, &[ALPN]));
    let (socket, seen) = controller(config, request.clone(), 5_000, false);
    let (mut tls, _) = accept(socket, &host, client.paired()).unwrap();
    let mut got = Vec::new();
    while got.len() < request.len() {
        let mut piece = [0; 700];
        let len = tls.read_within(&mut piece, LONG).unwrap();
        got.extend_from_slice(&piece[..len]);
        // What has been handed over is gone here.
        assert!(tls.plain.len <= request.len() - got.len());
        for buffer in [&tls.incoming, &tls.plain] {
            assert!(buffer.buf[buffer.len..].iter().all(|&b| b == 0));
        }
    }
    assert!(got == request);
    tls.write_all_within(&bytes(5_000), &Deadline::after(LONG))
        .unwrap();
    assert!(tls.outgoing.buf.iter().all(|&b| b == 0));
    drop(tls);
    assert!(!seen.join().unwrap().failed);
}

#[test]
fn every_epoch_gets_its_own_identity() {
    let (a, b) = (host(), host());
    assert_ne!(a.leaf_sha256(), b.leaf_sha256());
    assert_ne!(a.ca_der(), b.ca_der());
    assert!(is_ca(a.ca_der()));
    assert!(a.ca_der().len() <= 4_096);
    assert_eq!(format!("{a:?}"), "ServerIdentity(..)");
    assert_eq!(
        server_name(&InstanceId::from_bytes(
            *b"\x00\x01\x0a\xff\x10\x20\x30\x40\x50\x60\x70\x80\x90\xa0\xb0\xc0"
        )),
        "kf-00010aff102030405060708090a0b0c0.invalid"
    );

    // Only a controller that expects this instance accepts it.
    let client = Controller::new(plain, plain);
    let other = ServerIdentity::generate(&InstanceId::from_bytes([0xa8; 16])).unwrap();
    let config = Arc::new(client.config(&other, TLS13, &[ALPN]));
    let (socket, seen) = controller(config, vec![], 0, false);
    assert!(accept(socket, &other, client.paired()).is_err());
    assert!(seen.join().unwrap().failed);
}
