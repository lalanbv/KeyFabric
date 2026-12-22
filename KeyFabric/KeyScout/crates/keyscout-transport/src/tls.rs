//! TLS 1.3 to one paired host (`04-protocol.md` §2, `05-security.md` "配对与平台约束").
//!
//! The host proves itself with the certificates of the approval the user accepted, and with
//! nothing else: its dedicated root is the only trust anchor, and the leaf must be the pinned
//! one. ALPN must settle on `keyfabric/0`. Nothing is resumed and nothing is sent early.
//!
//! This drives rustls through its unbuffered interface, so every buffer here is ours to wipe.
//! One copy is out of reach: rustls 0.23 hands each decrypted record over in a heap buffer of
//! its own and frees it without wiping.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use keyscout_core::CertificatePin;
use keyscout_types::Id16;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{Resumption, UnbufferedClientConnection};
use rustls::crypto::{CryptoProvider, ring as provider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::unbuffered::ConnectionState;
use rustls::{
    AlertDescription, CertificateError, ClientConfig, DigitallySignedStruct, Error,
    ProtocolVersion, RootCertStore, SignatureScheme,
};
use zeroize::Zeroize;

use crate::der::is_ca;
use crate::exchange::{Deadline, ExchangeError, TimedStream};
use crate::identity::ClientIdentity;

#[cfg(test)]
pub(crate) mod tests;

const ALPN: &[u8] = b"keyfabric/0";
/// Most plaintext in one record.
const RECORD: usize = 16_384;
/// Header and expansion of one record (RFC 8446 §5.2).
const RECORD_OVERHEAD: usize = 5 + 256;
/// Room for a record and the start of the next. The host's handshake messages fit as well:
/// its root and leaf are pairing material of at most a few kilobytes.
const WIRE: usize = 2 * (RECORD + RECORD_OVERHEAD);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HandshakeError {
    /// The approval's `serverCaDer` is not a CA certificate. Nothing was sent.
    UnusableRoot,
    /// The peer could not show the certificates of the approval, or not for this instance and
    /// time.
    HostNotVerified,
    /// The peer does not speak `keyfabric/0` over TLS 1.3.
    WrongProtocol,
    TimedOut,
    Lost,
}

impl From<io::Error> for HandshakeError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Self::TimedOut,
            _ => match error.get_ref().and_then(|e| e.downcast_ref::<Error>()) {
                Some(Error::InvalidCertificate(_)) => Self::HostNotVerified,
                Some(
                    Error::PeerIncompatible(_)
                    | Error::AlertReceived(
                        AlertDescription::NoApplicationProtocol | AlertDescription::ProtocolVersion,
                    ),
                ) => Self::WrongProtocol,
                _ => Self::Lost,
            },
        }
    }
}

pub(crate) fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    out.copy_from_slice(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref());
    out
}

/// The only name the host's leaf may carry here. It is compared, never looked up.
fn server_name(instance_id: &Id16) -> Result<ServerName<'static>, HandshakeError> {
    let mut name = String::from("kf-");
    for byte in instance_id.as_bytes() {
        name.push(char::from(b"0123456789abcdef"[usize::from(byte >> 4)]));
        name.push(char::from(b"0123456789abcdef"[usize::from(byte & 0xf)]));
    }
    name.push_str(".invalid");
    ServerName::try_from(name).map_err(|_| HandshakeError::Lost)
}

/// webpki's checks (signature, chain, validity, server usage, name) against the dedicated root,
/// plus the pin.
#[derive(Debug)]
struct PinnedHost {
    leaf_sha256: [u8; 32],
    webpki: Arc<WebPkiServerVerifier>,
}

impl PinnedHost {
    fn new(
        pin: &CertificatePin,
        provider: Arc<CryptoProvider>,
    ) -> Result<Arc<Self>, HandshakeError> {
        let mut roots = RootCertStore::empty();
        if !is_ca(pin.ca_der()) || roots.add(CertificateDer::from(pin.ca_der())).is_err() {
            return Err(HandshakeError::UnusableRoot);
        }
        let webpki = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .map_err(|_| HandshakeError::UnusableRoot)?;
        Ok(Arc::new(Self {
            leaf_sha256: *pin.leaf_sha256(),
            webpki,
        }))
    }
}

impl ServerCertVerifier for PinnedHost {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if sha256(end_entity) != self.leaf_sha256 {
            return Err(CertificateError::ApplicationVerificationFailure.into());
        }
        self.webpki
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    /// Not reachable: only TLS 1.3 is offered.
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(CertificateError::BadSignature.into())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.webpki.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.webpki.supported_verify_schemes()
    }
}

#[allow(
    deprecated,
    reason = "ring has no post-quantum key exchange; this traffic never leaves the machine"
)]
fn crypto() -> Arc<CryptoProvider> {
    Arc::new(provider::default_provider())
}

fn config(
    identity: &ClientIdentity,
    server: &CertificatePin,
) -> Result<ClientConfig, HandshakeError> {
    let provider = crypto();
    let host = PinnedHost::new(server, Arc::clone(&provider))?;
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| HandshakeError::WrongProtocol)?
        .dangerous()
        .with_custom_certificate_verifier(host)
        .with_client_cert_resolver(identity.resolver());
    config.alpn_protocols = vec![ALPN.to_vec()];
    config.resumption = Resumption::disabled();
    config.enable_early_data = false;
    Ok(config)
}

/// A TLS stream to a verified host.
pub(crate) struct TlsStream<S> {
    stream: S,
    tls: UnbufferedClientConnection,
    /// From the peer, not yet consumed. rustls decrypts in place here.
    incoming: Bytes,
    /// Encrypted and not yet sent.
    outgoing: Bytes,
    /// Decrypted and not yet read.
    plain: Bytes,
    ended: bool,
    /// TLS failed, or something could not be sent and an unknown part of it has left. Nothing
    /// may follow.
    broken: bool,
}

impl<S: TimedStream> TlsStream<S> {
    /// `server` and `instance_id` come from the imported approval, `identity` from the offer it
    /// answers. Returning means the host is verified; whether the host accepts `identity` only
    /// shows with its first reply.
    pub(crate) fn connect(
        stream: S,
        instance_id: &Id16,
        server: &CertificatePin,
        identity: &ClientIdentity,
        deadline: &Deadline,
    ) -> Result<Self, HandshakeError> {
        let config = Arc::new(config(identity, server)?);
        let tls = UnbufferedClientConnection::new(config, server_name(instance_id)?)
            .map_err(|_| HandshakeError::Lost)?;
        let mut this = Self {
            stream,
            tls,
            incoming: Bytes::new(WIRE),
            outgoing: Bytes::new(WIRE),
            plain: Bytes::new(RECORD),
            ended: false,
            broken: false,
        };
        this.drive(deadline, |this| this.ended || !this.tls.is_handshaking())?;
        if this.ended {
            return Err(HandshakeError::Lost);
        }
        // rustls accepts a peer that ignores ALPN.
        if this.tls.alpn_protocol() != Some(ALPN)
            || this.tls.protocol_version() != Some(ProtocolVersion::TLSv1_3)
        {
            return Err(HandshakeError::WrongProtocol);
        }
        Ok(this)
    }

    /// Processes what has arrived, sends what TLS itself wants to send, and reads more until
    /// `done`. It never reads once `done` holds.
    fn drive(&mut self, deadline: &Deadline, done: impl Fn(&Self) -> bool) -> io::Result<()> {
        loop {
            let status = self.tls.process_tls_records(self.incoming.filled_mut());
            let discard = status.discard;
            // Whether nothing more can be done with what has arrived.
            let mut idle = false;
            let mut delivered = false;
            let result = match status.state {
                Ok(ConnectionState::EncodeTlsData(mut data)) => data
                    .encode(self.outgoing.spare_mut())
                    .map(|len| self.outgoing.grow(len))
                    .map_err(|_| broken()),
                Ok(ConnectionState::TransmitTlsData(data)) => {
                    data.done();
                    send(&mut self.stream, &mut self.outgoing, deadline)
                }
                Ok(ConnectionState::ReadTraffic(mut data)) => {
                    delivered = true;
                    let mut result = Ok(());
                    while let Some(record) = data.next_record() {
                        result = match record {
                            Ok(record) => self.plain.push(record.payload),
                            Err(error) => Err(failed(error)),
                        };
                        if result.is_err() {
                            break;
                        }
                    }
                    result
                }
                Ok(ConnectionState::PeerClosed | ConnectionState::Closed) => {
                    self.ended = true;
                    Ok(())
                }
                Ok(ConnectionState::BlockedHandshake | ConnectionState::WriteTraffic(_)) => {
                    idle = true;
                    Ok(())
                }
                // Early data is for servers; anything newer is not expected.
                Ok(_) => Err(broken()),
                Err(error) => Err(failed(error)),
            };
            self.incoming.consume(discard);
            // Unlike a failed read below, none of these can be tried again.
            self.broken |= result.is_err();
            result?;
            // One record at a time: the next one may not fit into `plain` yet.
            if (idle || delivered || self.ended) && done(self) {
                // What TLS still has to send goes out with the next call.
                return Ok(());
            }
            if !idle && !self.ended {
                continue;
            }
            let room = self.incoming.spare_mut().len();
            if room == 0 {
                // A handshake message that does not fit.
                return Err(broken());
            }
            let len = retry(deadline, |left| {
                self.stream.read_within(self.incoming.spare_mut(), left)
            })?;
            match len {
                0 => return Err(io::ErrorKind::UnexpectedEof.into()),
                1.. if len > room => return Err(broken()),
                _ => self.incoming.grow(len),
            }
        }
    }

    fn write_record(&mut self, buf: &[u8], timeout: Duration) -> io::Result<usize> {
        let deadline = Deadline::after(timeout);
        let len = buf.len().min(RECORD);
        // Reach the state that accepts data. Everything is processed already, so this does not
        // wait unless TLS has something of its own to send.
        self.drive(&deadline, |_| true)?;
        if self.ended {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let status = self.tls.process_tls_records(self.incoming.filled_mut());
        let (discard, state) = (status.discard, status.state);
        let Ok(ConnectionState::WriteTraffic(mut traffic)) = state else {
            return Err(broken());
        };
        let sealed = traffic.encrypt(&buf[..len], self.outgoing.spare_mut());
        self.incoming.consume(discard);
        self.outgoing.grow(sealed.map_err(|_| broken())?);
        send(&mut self.stream, &mut self.outgoing, &deadline)?;
        Ok(len)
    }

    /// Runs `call`, which sends, unless the stream is unusable. It is after any error.
    fn sending<T>(&mut self, call: impl FnOnce(&mut Self) -> io::Result<T>) -> io::Result<T> {
        self.usable()?;
        // Set during the call, so that a panic leaves it set.
        self.broken = true;
        let result = call(self);
        self.broken = result.is_err();
        result
    }

    fn usable(&self) -> io::Result<()> {
        if self.broken {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        Ok(())
    }
}

impl<S: TimedStream> TimedStream for TlsStream<S> {
    /// `Ok(0)` only after the peer has closed TLS properly; a cut connection is an error. A
    /// read that only timed out may be repeated.
    fn read_within(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        self.usable()?;
        if self.plain.filled().is_empty() && !self.ended {
            self.drive(&Deadline::after(timeout), |this| {
                this.ended || !this.plain.filled().is_empty()
            })?;
        }
        let len = buf.len().min(self.plain.filled().len());
        buf[..len].copy_from_slice(&self.plain.filled()[..len]);
        self.plain.consume(len);
        Ok(len)
    }

    /// Encrypts up to one record and sends all of it. After an error every later call fails
    /// too: part of a record may have left.
    fn write_within(&mut self, buf: &[u8], timeout: Duration) -> io::Result<usize> {
        self.sending(|this| this.write_record(buf, timeout))
    }

    fn flush_within(&mut self, timeout: Duration) -> io::Result<()> {
        self.sending(|this| {
            retry(&Deadline::after(timeout), |left| {
                this.stream.flush_within(left)
            })
        })
    }
}

fn send(stream: &mut impl TimedStream, out: &mut Bytes, deadline: &Deadline) -> io::Result<()> {
    while !out.filled().is_empty() {
        let len = retry(deadline, |left| stream.write_within(out.filled(), left))?;
        if len == 0 || len > out.filled().len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        out.consume(len);
    }
    retry(deadline, |left| stream.flush_within(left))
}

/// Calls again after an interruption, always with what is left of the time.
fn retry<T>(deadline: &Deadline, mut call: impl FnMut(Duration) -> io::Result<T>) -> io::Result<T> {
    loop {
        let left = deadline
            .remaining()
            .map_err(|_: ExchangeError| io::Error::from(io::ErrorKind::TimedOut))?;
        match call(left) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

fn broken() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn failed(error: Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

/// A fixed buffer whose bytes are wiped as soon as they are consumed.
struct Bytes {
    buf: Box<[u8]>,
    len: usize,
}

impl Bytes {
    fn new(capacity: usize) -> Self {
        Self {
            buf: vec![0; capacity].into_boxed_slice(),
            len: 0,
        }
    }

    fn filled(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    fn filled_mut(&mut self) -> &mut [u8] {
        &mut self.buf[..self.len]
    }

    fn spare_mut(&mut self) -> &mut [u8] {
        &mut self.buf[self.len..]
    }

    /// `len` bytes of the spare part are now in use.
    fn grow(&mut self, len: usize) {
        debug_assert!(len <= self.buf.len() - self.len);
        self.len = self.len.saturating_add(len).min(self.buf.len());
    }

    fn push(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.spare_mut()
            .get_mut(..bytes.len())
            .ok_or_else(broken)?
            .copy_from_slice(bytes);
        self.grow(bytes.len());
        Ok(())
    }

    fn consume(&mut self, len: usize) {
        let len = len.min(self.len);
        self.buf.copy_within(len..self.len, 0);
        let rest = self.len - len;
        self.buf[rest..self.len].zeroize();
        self.len = rest;
    }
}

impl Drop for Bytes {
    fn drop(&mut self) {
        // All of it: a failed call may have written past `len`.
        self.buf.zeroize();
    }
}
