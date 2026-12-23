//! The host here is rustls' ordinary server with synthetic certificates, over loopback TCP. The
//! tests of `local` repeat one exchange over the real endpoints.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::Instant;

use keyscout_core::{PendingOffer, RuntimeId, TrustedTarget, decode_offer};
use keyscout_types::ProfileId;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CustomExtension, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::crypto::ring::sign::any_ecdsa_type;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{HandshakeKind, ServerConfig, ServerConnection, SupportedProtocolVersion};

use super::*;
use crate::exchange::FrameConnection;

const LONG: Duration = Duration::from_secs(20);
const INSTANCE: Id16 = Id16::from_bytes([0xa7; 16]);
const OTHER_INSTANCE: Id16 = Id16::from_bytes([0xa8; 16]);

impl TimedStream for TcpStream {
    fn read_within(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        self.set_read_timeout(Some(timeout))?;
        within(self.read(buf))
    }
    fn write_within(&mut self, buf: &[u8], timeout: Duration) -> io::Result<usize> {
        self.set_write_timeout(Some(timeout))?;
        within(self.write(buf))
    }
    fn flush_within(&mut self, _: Duration) -> io::Result<()> {
        Ok(())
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
    fn flush_within(&mut self, timeout: Duration) -> io::Result<()> {
        self.interrupted()?;
        self.0.flush_within(timeout)
    }
}

fn year(year: i32) -> impl Fn(&mut CertificateParams) {
    move |p| {
        p.not_before = rcgen::date_time_ymd(year, 1, 1);
        p.not_after = rcgen::date_time_ymd(year + 1, 1, 1);
    }
}

fn host_name(id: &Id16) -> String {
    server_name(id).unwrap().to_str().into_owned()
}

/// The host's certificates for one epoch.
pub(crate) struct HostIdentity {
    root: Certificate,
    leaf: Certificate,
    leaf_key: KeyPair,
}

impl HostIdentity {
    #[cfg(any(windows, target_os = "linux"))]
    pub(crate) fn for_instance(id: &Id16) -> Self {
        let name = host_name(id);
        Self::new(plain, move |p| {
            p.subject_alt_names = CertificateParams::new(vec![name.clone()])
                .unwrap()
                .subject_alt_names;
        })
    }

    fn new(root: impl Fn(&mut CertificateParams), leaf: impl Fn(&mut CertificateParams)) -> Self {
        let mut p = CertificateParams::default();
        p.distinguished_name
            .push(DnType::CommonName, "synthetic root");
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        root(&mut p);
        let root_key = KeyPair::generate().unwrap();
        let root = p.self_signed(&root_key).unwrap();

        let mut p = CertificateParams::new(vec![host_name(&INSTANCE)]).unwrap();
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        leaf(&mut p);
        let leaf_key = KeyPair::generate().unwrap();
        let leaf = p.signed_by(&leaf_key, &root, &root_key).unwrap();
        Self {
            root,
            leaf,
            leaf_key,
        }
    }

    pub(crate) fn pin(&self) -> CertificatePin {
        CertificatePin::new(self.root.der(), sha256(self.leaf.der())).unwrap()
    }

    /// Requires a client certificate under `client`'s root, as a host does for its grants.
    fn config(
        &self,
        client: &CertificatePin,
        versions: &[&'static SupportedProtocolVersion],
        alpn: &[&[u8]],
    ) -> Arc<ServerConfig> {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(client.ca_der())).unwrap();
        let clients = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), crypto())
            .build()
            .unwrap();
        let mut config = ServerConfig::builder_with_provider(crypto())
            .with_protocol_versions(versions)
            .unwrap()
            .with_client_cert_verifier(clients)
            .with_single_cert(
                vec![self.leaf.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.leaf_key.serialize_der())),
            )
            .unwrap();
        config.alpn_protocols = alpn.iter().map(|name| name.to_vec()).collect();
        Arc::new(config)
    }
}

const TLS13: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];

/// What the host saw.
#[derive(Debug, Default)]
struct Seen {
    client_leaf: Option<[u8; 32]>,
    alpn: Option<Vec<u8>>,
    version: Option<ProtocolVersion>,
    kind: Option<HandshakeKind>,
    /// Application data, in the clear.
    data: Vec<u8>,
    failed: bool,
}

/// [`host`] on a new loopback connection, whose other end is returned.
fn serve(
    config: Arc<ServerConfig>,
    request: usize,
    replies: Vec<Vec<u8>>,
    close: bool,
) -> (TcpStream, JoinHandle<Seen>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    client.set_nodelay(true).unwrap();
    let (mut socket, _) = listener.accept().unwrap();
    socket.set_nodelay(true).unwrap();
    socket.set_read_timeout(Some(LONG)).unwrap();
    let host = std::thread::spawn(move || {
        let seen = host(&mut socket, config, request, &replies, close);
        // Let the other side read what was sent, alerts included, before the socket goes.
        let _ = socket.shutdown(Shutdown::Write);
        let _ = socket.read_to_end(&mut Vec::new());
        seen
    });
    (client, host)
}

/// Serves one connection: handshake, read `request` bytes, write each of `replies` as its own
/// piece, then close TLS properly if `close`.
fn host(
    socket: &mut (impl Read + Write),
    config: Arc<ServerConfig>,
    request: usize,
    replies: &[Vec<u8>],
    close: bool,
) -> Seen {
    let mut tls = ServerConnection::new(config).unwrap();
    let mut seen = Seen::default();
    let mut run = || -> io::Result<()> {
        while tls.is_handshaking() {
            tls.complete_io(socket)?;
        }
        seen.client_leaf = tls.peer_certificates().map(|chain| sha256(&chain[0]));
        seen.alpn = tls.alpn_protocol().map(<[u8]>::to_vec);
        seen.version = tls.protocol_version();
        seen.kind = tls.handshake_kind();
        let mut stream = rustls::Stream::new(&mut tls, socket);
        seen.data = vec![0; request];
        stream.read_exact(&mut seen.data)?;
        for piece in replies {
            stream.write_all(piece)?;
            stream.flush()?;
        }
        if close {
            tls.send_close_notify();
            tls.complete_io(socket)?;
        }
        Ok(())
    };
    let result = run();
    seen.failed = result.is_err();
    seen
}

/// Answers one `request` with `reply` for the client that `client` pins. `false` if it never
/// got that far.
#[cfg(any(windows, target_os = "linux"))]
pub(crate) fn answer(
    mut stream: impl Read + Write,
    identity: &HostIdentity,
    client: &CertificatePin,
    request: &[u8],
    reply: &[u8],
) -> bool {
    let config = identity.config(client, TLS13, &[ALPN]);
    let seen = host(&mut stream, config, request.len(), &[reply.to_vec()], false);
    !seen.failed && seen.data == request && seen.client_leaf.as_ref() == Some(client.leaf_sha256())
}

fn plain(_: &mut CertificateParams) {}

fn frame(len: usize) -> Vec<u8> {
    let mut frame = u32::try_from(len).unwrap().to_be_bytes().to_vec();
    frame.extend((0..len).map(|n| b'a' + u8::try_from(n % 26).unwrap()));
    frame
}

fn connect<S: TimedStream>(
    stream: S,
    server: &CertificatePin,
    client: &ClientIdentity,
) -> Result<TlsStream<S>, HandshakeError> {
    TlsStream::connect(stream, &INSTANCE, server, client, &Deadline::after(LONG))
}

fn refused(
    host: &HostIdentity,
    pin: &CertificatePin,
    versions: &[&'static SupportedProtocolVersion],
    alpn: &[&[u8]],
) -> HandshakeError {
    let client = ClientIdentity::generate().unwrap();
    let config = host.config(client.pin(), versions, alpn);
    let (socket, host) = serve(config, 1, vec![], false);
    let error = connect(socket, pin, &client).err().expect("refused");
    let seen = host.join().unwrap();
    assert!(seen.failed && seen.data.iter().all(|&b| b == 0), "{seen:?}");
    error
}

#[test]
fn both_sides_are_verified_and_the_largest_frames_cross() {
    let host = HostIdentity::new(plain, plain);
    let client = ClientIdentity::generate().unwrap();
    let request = frame(16_384);
    for (chopped, pieces) in [(false, 1), (false, 7), (true, 3)] {
        let reply = frame(16_384);
        let size = reply.len().div_ceil(pieces);
        let replies = reply.chunks(size).map(<[u8]>::to_vec).collect();
        let config = host.config(client.pin(), TLS13, &[b"other", ALPN]);
        let (socket, served) = serve(config, request.len(), replies, false);
        if chopped {
            let tls = connect(Choppy(socket, false), &host.pin(), &client).unwrap();
            let mut conn = FrameConnection::new(tls);
            assert!(*conn.exchange(&request, LONG).unwrap() == *reply);
        } else {
            let tls = connect(socket, &host.pin(), &client).unwrap();
            let mut conn = FrameConnection::new(tls);
            assert!(*conn.exchange(&request, LONG).unwrap() == *reply);
        }
        let seen = served.join().unwrap();
        assert!(!seen.failed && seen.data == request);
        assert_eq!(seen.client_leaf.as_ref(), Some(client.pin().leaf_sha256()));
        assert_eq!(seen.alpn.as_deref(), Some(ALPN));
        assert_eq!(seen.version, Some(ProtocolVersion::TLSv1_3));
    }
}

#[test]
fn a_host_without_the_approved_certificates_is_not_verified() {
    let host = HostIdentity::new(plain, plain);
    let same_shape = HostIdentity::new(plain, plain);
    let pin = |root: &HostIdentity, leaf: &HostIdentity| {
        CertificatePin::new(root.root.der(), sha256(leaf.leaf.der())).unwrap()
    };
    // Another host altogether, then each half of the pin on its own.
    for pin in [
        same_shape.pin(),
        pin(&host, &same_shape),
        pin(&same_shape, &host),
    ] {
        assert_eq!(
            refused(&host, &pin, TLS13, &[ALPN]),
            HandshakeError::HostNotVerified
        );
    }
}

/// The certificates are public: anyone who has seen a handshake or the approval can show them.
#[test]
fn the_right_certificates_without_their_key_do_not_help() {
    let host = HostIdentity::new(plain, plain);
    let client = ClientIdentity::generate().unwrap();
    let mut config = host.config(client.pin(), TLS13, &[ALPN]);
    let other = KeyPair::generate().unwrap().serialize_der();
    let key = any_ecdsa_type(&PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(other))).unwrap();
    Arc::get_mut(&mut config).unwrap().cert_resolver = Arc::new(SingleCertAndKey::from(
        CertifiedKey::new(vec![host.leaf.der().clone()], key),
    ));
    let (socket, served) = serve(config, 1, vec![], false);
    assert_eq!(
        connect(socket, &host.pin(), &client).err(),
        Some(HandshakeError::HostNotVerified)
    );
    assert!(served.join().unwrap().failed);
}

/// The pin matches in every case, so only the named rule can refuse.
#[test]
fn a_pinned_leaf_still_has_to_be_valid_for_this_instance_and_use() {
    let this_year = 1970 + i32::try_from(UnixTime::now().as_secs() / 31_556_952).unwrap();
    type Change = Box<dyn Fn(&mut CertificateParams)>;
    let named = |name: String| -> Change {
        Box::new(move |p| {
            p.subject_alt_names = CertificateParams::new(vec![name.clone()])
                .unwrap()
                .subject_alt_names;
        })
    };
    let cases: [(&str, Change); 8] = [
        ("other instance", named(host_name(&OTHER_INSTANCE))),
        ("unrelated name", named("localhost".into())),
        ("no name", Box::new(|p| p.subject_alt_names.clear())),
        ("expired", Box::new(year(this_year - 2))),
        ("not yet valid", Box::new(year(this_year + 2))),
        (
            "client usage",
            Box::new(|p| p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth]),
        ),
        (
            "other usage",
            Box::new(|p| p.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning]),
        ),
        (
            "a CA",
            Box::new(|p| p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained)),
        ),
    ];
    for (name, change) in cases {
        let host = HostIdentity::new(plain, change);
        assert_eq!(
            refused(&host, &host.pin(), TLS13, &[ALPN]),
            HandshakeError::HostNotVerified,
            "{name}"
        );
    }
}

/// Fails the test when the client touches it.
struct Untouched;

impl TimedStream for Untouched {
    fn read_within(&mut self, _: &mut [u8], _: Duration) -> io::Result<usize> {
        panic!("read")
    }
    fn write_within(&mut self, _: &[u8], _: Duration) -> io::Result<usize> {
        panic!("written")
    }
    fn flush_within(&mut self, _: Duration) -> io::Result<()> {
        panic!("flushed")
    }
}

#[test]
fn a_root_that_is_no_ca_certificate_is_refused_before_anything_is_sent() {
    let client = ClientIdentity::generate().unwrap();
    let no_ca = HostIdentity::new(|p| p.is_ca = IsCa::NoCa, plain);
    let explicit = HostIdentity::new(|p| p.is_ca = IsCa::ExplicitNoCa, plain);
    let no_signing = HostIdentity::new(
        |p| p.key_usages = vec![KeyUsagePurpose::DigitalSignature],
        plain,
    );
    // The second one says CA as well; which of them counts is not for us to pick.
    let twice = HostIdentity::new(
        |p| {
            p.custom_extensions = vec![CustomExtension::from_oid_content(
                &[2, 5, 29, 19],
                vec![0x30, 3, 1, 1, 0xff],
            )];
        },
        plain,
    );
    let good = HostIdentity::new(plain, plain);
    let trailing = [good.root.der(), [0].as_slice()].concat();
    let cut = &good.root.der()[..good.root.der().len() - 1];
    for (name, root) in [
        ("no basic constraints", no_ca.root.der().as_ref()),
        ("CA false", explicit.root.der()),
        ("key not for signing", no_signing.root.der()),
        ("two basic constraints", twice.root.der()),
        ("the leaf", good.leaf.der()),
        ("trailing byte", &trailing),
        ("cut short", cut),
        ("not a certificate", b"synthetic"),
    ] {
        let pin = CertificatePin::new(root, sha256(good.leaf.der())).unwrap();
        assert_eq!(
            connect(Untouched, &pin, &client).err(),
            Some(HandshakeError::UnusableRoot),
            "{name}"
        );
    }
    assert!(!is_ca(twice.root.der()));
    // A root that does not restrict its key's use may sign.
    let unrestricted = HostIdentity::new(|p| p.key_usages.clear(), plain);
    assert!(is_ca(unrestricted.root.der()));
}

#[test]
fn only_keyfabric_0_over_tls_1_3_is_spoken() {
    let host = HostIdentity::new(plain, plain);
    let tls12: &[&SupportedProtocolVersion] = &[&rustls::version::TLS12];
    for (versions, alpn) in [
        (TLS13, [].as_slice()),
        (TLS13, &[b"keyfabric/1".as_slice(), b"h2"]),
        (tls12, &[ALPN]),
    ] {
        assert_eq!(
            refused(&host, &host.pin(), versions, alpn),
            HandshakeError::WrongProtocol,
            "{alpn:?}"
        );
    }
}

/// The host offers tickets, as rustls does by default.
#[test]
fn a_second_connection_repeats_the_whole_handshake() {
    let host = HostIdentity::new(plain, plain);
    let client = ClientIdentity::generate().unwrap();
    let mut config = host.config(client.pin(), TLS13, &[ALPN]);
    Arc::get_mut(&mut config).unwrap().max_early_data_size = 16_384;
    let (request, reply) = (frame(2), frame(9));
    for _ in 0..2 {
        let served = Arc::clone(&config);
        let (socket, served) = serve(served, request.len(), vec![reply.clone()], false);
        let mut conn = FrameConnection::new(connect(socket, &host.pin(), &client).unwrap());
        assert!(*conn.exchange(&request, LONG).unwrap() == *reply);
        drop(conn);
        assert_eq!(served.join().unwrap().kind, Some(HandshakeKind::Full));
    }
}

#[test]
fn a_host_that_refuses_the_client_shows_in_the_first_exchange() {
    let host = HostIdentity::new(plain, plain);
    let (client, other) = (
        ClientIdentity::generate().unwrap(),
        ClientIdentity::generate().unwrap(),
    );
    let config = host.config(other.pin(), TLS13, &[ALPN]);
    let (socket, served) = serve(config, 1, vec![], false);
    let mut conn = FrameConnection::new(connect(socket, &host.pin(), &client).unwrap());
    assert_eq!(
        conn.exchange(&frame(2), LONG).err(),
        Some(ExchangeError::Lost)
    );
    assert!(!conn.is_open());
    drop(conn);
    let seen = served.join().unwrap();
    assert!(seen.failed && seen.client_leaf.is_none());
}

#[test]
fn a_reply_cut_short_is_lost_however_it_ends() {
    let host = HostIdentity::new(plain, plain);
    let client = ClientIdentity::generate().unwrap();
    let request = frame(2);
    for close in [false, true] {
        let config = host.config(client.pin(), TLS13, &[ALPN]);
        let part = frame(9)[..8].to_vec();
        let (socket, served) = serve(config, request.len(), vec![part], close);
        let mut conn = FrameConnection::new(connect(socket, &host.pin(), &client).unwrap());
        assert_eq!(
            conn.exchange(&request, LONG).err(),
            Some(ExchangeError::Lost)
        );
        drop(conn);
        served.join().unwrap();
    }
}

/// `read_within` tells a proper end from a cut connection, and both stay that way.
#[test]
fn only_a_closed_tls_session_reads_as_an_end() {
    let host = HostIdentity::new(plain, plain);
    let client = ClientIdentity::generate().unwrap();
    for close in [true, false] {
        let config = host.config(client.pin(), TLS13, &[ALPN]);
        let (socket, served) = serve(config, 0, vec![b"synthetic".to_vec()], close);
        let mut tls = connect(socket, &host.pin(), &client).unwrap();
        let mut buf = [0; 32];
        // Less than a record at a time.
        assert_eq!(tls.read_within(&mut buf[..4], LONG).unwrap(), 4);
        assert_eq!(tls.read_within(&mut buf[4..], LONG).unwrap(), 5);
        assert_eq!(&buf[..9], b"synthetic");
        for _ in 0..2 {
            let end = tls.read_within(&mut buf, LONG);
            if close {
                assert_eq!(end.unwrap(), 0);
            } else {
                assert_eq!(end.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
            }
        }
        if close {
            assert!(tls.write_within(b"x", LONG).is_err());
        }
        drop(tls);
        served.join().unwrap();
    }
}

#[test]
fn a_changed_record_is_refused() {
    /// Flips one bit of the first byte run that arrives after `armed` is set.
    struct Flip(TcpStream, Arc<std::sync::atomic::AtomicBool>);
    impl TimedStream for Flip {
        fn read_within(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
            let len = self.0.read_within(buf, timeout)?;
            if len > 0 && self.1.swap(false, std::sync::atomic::Ordering::Relaxed) {
                buf[len - 1] ^= 1;
            }
            Ok(len)
        }
        fn write_within(&mut self, buf: &[u8], timeout: Duration) -> io::Result<usize> {
            self.0.write_within(buf, timeout)
        }
        fn flush_within(&mut self, timeout: Duration) -> io::Result<()> {
            self.0.flush_within(timeout)
        }
    }
    let host = HostIdentity::new(plain, plain);
    let client = ClientIdentity::generate().unwrap();
    let request = frame(2);
    let config = host.config(client.pin(), TLS13, &[ALPN]);
    let (socket, served) = serve(config, request.len(), vec![frame(9)], false);
    let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let tls = connect(Flip(socket, Arc::clone(&armed)), &host.pin(), &client).unwrap();
    armed.store(true, std::sync::atomic::Ordering::Relaxed);
    let mut conn = FrameConnection::new(tls);
    assert_eq!(
        conn.exchange(&request, LONG).err(),
        Some(ExchangeError::Lost)
    );
    drop(conn);
    served.join().unwrap();
}

#[test]
fn a_silent_or_trickling_peer_cannot_extend_the_handshake() {
    let host = HostIdentity::new(plain, plain);
    let client = ClientIdentity::generate().unwrap();
    for trickle in [false, true] {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        let (stop, stopped) = mpsc::channel::<()>();
        let thread = std::thread::spawn(move || {
            // The header of a long handshake record, then its body byte by byte.
            let mut next = [0x16, 3, 3, 0x3f, 0]
                .into_iter()
                .chain(std::iter::repeat(2));
            while stopped.recv_timeout(Duration::from_millis(5)).is_err() {
                if trickle {
                    let _ = peer.write_all(&[next.next().unwrap()]);
                }
            }
        });
        let start = Instant::now();
        let limit = Duration::from_millis(150);
        let error = TlsStream::connect(
            socket,
            &INSTANCE,
            &host.pin(),
            &client,
            &Deadline::after(limit),
        )
        .err();
        assert_eq!(error, Some(HandshakeError::TimedOut));
        assert!(start.elapsed() >= limit && start.elapsed() < LONG / 2);
        stop.send(()).unwrap();
        thread.join().unwrap();
    }
}

#[test]
fn nothing_readable_stays_in_the_buffers() {
    let host = HostIdentity::new(plain, plain);
    let client = ClientIdentity::generate().unwrap();
    let (request, reply) = (frame(5_000), frame(9_000));
    let config = host.config(client.pin(), TLS13, &[ALPN]);
    let (socket, served) = serve(config, request.len(), vec![reply.clone()], false);
    let mut tls = connect(socket, &host.pin(), &client).unwrap();
    tls.write_within(&request, LONG).unwrap();
    assert!(tls.outgoing.buf.iter().all(|&b| b == 0));
    let mut got = vec![0; reply.len()];
    let mut len = 0;
    while len < got.len() {
        len += tls.read_within(&mut got[len..], LONG).unwrap();
        // What has been handed over is gone here.
        let left = reply.len() - len;
        assert!(tls.plain.len <= left);
        assert!(tls.plain.buf[tls.plain.len..].iter().all(|&b| b == 0));
    }
    assert!(got == reply);
    for buffer in [&tls.incoming, &tls.plain] {
        assert!(buffer.buf[buffer.len..].iter().all(|&b| b == 0));
    }
    drop(tls);
    served.join().unwrap();
}

#[test]
fn every_identity_is_new_and_fits_the_offer() {
    let (a, b) = (
        ClientIdentity::generate().unwrap(),
        ClientIdentity::generate().unwrap(),
    );
    assert_ne!(a.pin().leaf_sha256(), b.pin().leaf_sha256());
    assert_ne!(a.pin().ca_der(), b.pin().ca_der());
    assert!(is_ca(a.pin().ca_der()));
    let leaf = &a.resolver();
    let debug = format!("{a:?}{leaf:?}");
    assert!(debug.starts_with("ClientIdentity(..)"));

    let target = TrustedTarget {
        runtime: RuntimeId {
            instance_id: INSTANCE,
            epoch: OTHER_INSTANCE,
        },
        profile_id: ProfileId::new("prod.main").unwrap(),
        slot_id: INSTANCE,
    };
    let offer = PendingOffer::new(target, OTHER_INSTANCE, a.pin().clone()).encode();
    assert_eq!(&decode_offer(&offer).unwrap().client, a.pin());
}

#[test]
fn the_server_name_is_the_one_in_the_contract() {
    assert_eq!(
        host_name(&Id16::from_bytes(
            *b"\x00\x01\x0a\xff\x10\x20\x30\x40\x50\x60\x70\x80\x90\xa0\xb0\xc0"
        )),
        "kf-00010aff102030405060708090a0b0c0.invalid"
    );
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stall {
    /// Takes this many bytes, then times out.
    Write(usize),
    Flush,
}

/// Fails once as told by `.1`, and counts the calls.
struct Stalling(TcpStream, Arc<std::sync::Mutex<(Option<Stall>, usize)>>);

impl TimedStream for Stalling {
    fn read_within(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        self.1.lock().unwrap().1 += 1;
        self.0.read_within(buf, timeout)
    }
    fn write_within(&mut self, buf: &[u8], timeout: Duration) -> io::Result<usize> {
        let mut state = self.1.lock().unwrap();
        state.1 += 1;
        match state.0 {
            Some(Stall::Write(0)) => {
                state.0 = None;
                Err(io::ErrorKind::TimedOut.into())
            }
            Some(Stall::Write(left)) => {
                let len = left.min(buf.len());
                state.0 = Some(Stall::Write(left - len));
                self.0.write_within(&buf[..len], timeout)
            }
            _ => self.0.write_within(buf, timeout),
        }
    }
    fn flush_within(&mut self, _: Duration) -> io::Result<()> {
        let mut state = self.1.lock().unwrap();
        state.1 += 1;
        if state.0 == Some(Stall::Flush) {
            state.0 = None;
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(())
    }
}

/// Nothing goes through `tls` any more, in either direction.
fn assert_unusable(tls: &mut TlsStream<Stalling>) {
    let calls = tls.stream.1.lock().unwrap().1;
    let mut buf = [0; 8];
    for _ in 0..2 {
        for error in [
            tls.write_within(b"again", LONG).unwrap_err(),
            tls.flush_within(LONG).unwrap_err(),
            tls.read_within(&mut buf, LONG).unwrap_err(),
        ] {
            assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        }
    }
    assert_eq!(
        tls.stream.1.lock().unwrap().1,
        calls,
        "the peer was reached"
    );
}

#[test]
fn nothing_follows_a_record_that_could_not_be_sent() {
    let host = HostIdentity::new(plain, plain);
    let client = ClientIdentity::generate().unwrap();
    let request = frame(100);
    for stall in [Stall::Write(0), Stall::Write(7), Stall::Flush] {
        let config = host.config(client.pin(), TLS13, &[ALPN]);
        let (socket, served) = serve(config, request.len(), vec![], false);
        let state = Arc::default();
        let stream = Stalling(socket, Arc::clone(&state));
        let mut tls = connect(stream, &host.pin(), &client).unwrap();
        state.lock().unwrap().0 = Some(stall);
        let error = tls.write_within(&request, LONG).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{stall:?}");
        assert_unusable(&mut tls);
        // Not dropped yet: a reset could overtake what was sent.
        tls.stream.0.shutdown(Shutdown::Write).unwrap();
        let seen = served.join().unwrap();
        // A part of a record is worth nothing to the host.
        assert_eq!(seen.failed, stall != Stall::Flush, "{stall:?}");
        assert_eq!(seen.data == request, stall == Stall::Flush, "{stall:?}");
    }
}

#[test]
fn nothing_follows_a_record_that_could_not_be_read() {
    let host = HostIdentity::new(plain, plain);
    let client = ClientIdentity::generate().unwrap();
    let config = host.config(client.pin(), TLS13, &[ALPN]);
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut peer, _) = listener.accept().unwrap();
    peer.set_read_timeout(Some(LONG)).unwrap();
    let served = std::thread::spawn(move || {
        let mut tls = ServerConnection::new(config).unwrap();
        while tls.is_handshaking() || tls.wants_write() {
            tls.complete_io(&mut peer).unwrap();
        }
        let mut record = vec![0x17, 3, 3, 0, 32];
        record.extend([0xa5; 32]);
        peer.write_all(&record).unwrap();
        let _ = peer.read_to_end(&mut Vec::new());
    });
    let stream = Stalling(socket, Arc::default());
    let mut tls = connect(stream, &host.pin(), &client).unwrap();
    let error = tls.read_within(&mut [0; 32], LONG).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_unusable(&mut tls);
    drop(tls);
    served.join().unwrap();
}
