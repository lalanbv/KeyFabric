//! The host's side of TLS 1.3 (`04-protocol.md` §2, `05-security.md` "配对与平台约束").
//!
//! A controller shows the leaf it was paired with, and that leaf is checked against the root
//! from its own offer and nothing else. ALPN must settle on `keyfabric/0`. Nothing is resumed
//! and no early data is accepted. TLS only says who is there: every request is still decided by
//! the host's grants.
//!
//! This drives rustls through its unbuffered interface, so every buffer here is ours to wipe.
//! One copy is out of reach: rustls 0.23 hands each decrypted record over in a heap buffer of
//! its own and frees it without wiping.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use keynexus_types::{CertFingerprint, ControlRuntimeId, VerifiedPeerIdentity};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::{CryptoProvider, ring as provider, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{NoServerSessionStorage, UnbufferedServerConnection, WebPkiClientVerifier};
use rustls::unbuffered::ConnectionState;
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error, ProtocolVersion,
    RootCertStore, ServerConfig, SignatureScheme,
};
use zeroize::Zeroize;

use crate::der::is_ca;
use crate::identity::{IdentityError, ServerIdentity};
use crate::stream::{Deadline, TimedStream};

#[cfg(test)]
pub(crate) mod tests;

const ALPN: &[u8] = b"keyfabric/0";
/// Most plaintext in one record.
const RECORD: usize = 16_384;
/// Header and expansion of one record (RFC 8446 §5.2).
const RECORD_OVERHEAD: usize = 5 + 256;
/// Room for a record and the start of the next, and for a client's handshake messages.
const WIRE: usize = 2 * (RECORD + RECORD_OVERHEAD);

/// Which roots the host currently trusts, one for each paired controller.
///
/// This is asked during the handshake, so it must not block on anything a client controls.
pub trait ClientRoots: Send + Sync {
    /// The `clientCaDer` of the offer that was approved for this leaf, as long as its grant is
    /// in force. `None` ends the handshake.
    fn root_for(&self, leaf_sha256: &CertFingerprint) -> Option<Vec<u8>>;
}

impl<F: Fn(&CertFingerprint) -> Option<Vec<u8>> + Send + Sync> ClientRoots for F {
    fn root_for(&self, leaf_sha256: &CertFingerprint) -> Option<Vec<u8>> {
        self(leaf_sha256)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HandshakeError {
    /// No certificate, an unknown one, or one that is not valid for its root, use and time.
    ClientNotVerified,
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
                Some(Error::InvalidCertificate(_) | Error::NoCertificatesPresented) => {
                    Self::ClientNotVerified
                }
                Some(Error::PeerIncompatible(_) | Error::NoApplicationProtocol) => {
                    Self::WrongProtocol
                }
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

#[allow(
    deprecated,
    reason = "ring has no post-quantum key exchange; this traffic never leaves the machine"
)]
fn crypto() -> Arc<CryptoProvider> {
    Arc::new(provider::default_provider())
}

struct PairedClients {
    roots: Arc<dyn ClientRoots>,
    crypto: Arc<CryptoProvider>,
}

impl core::fmt::Debug for PairedClients {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PairedClients(..)")
    }
}

impl ClientCertVerifier for PairedClients {
    /// Empty: who is paired is nobody else's business.
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    /// webpki's checks (chain, validity, client usage) against the one root of this leaf.
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        let unknown = || Error::from(CertificateError::ApplicationVerificationFailure);
        let leaf = CertFingerprint::from_bytes(sha256(end_entity));
        let root = self.roots.root_for(&leaf).ok_or_else(unknown)?;
        let mut roots = RootCertStore::empty();
        if !is_ca(&root) || roots.add(CertificateDer::from(root)).is_err() {
            return Err(unknown());
        }
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&self.crypto))
            .build()
            .map_err(|_| unknown())?
            .verify_client_cert(end_entity, intermediates, now)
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
        let algorithms = &self.crypto.signature_verification_algorithms;
        verify_tls13_signature(message, cert, dss, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.crypto
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub(crate) fn config(
    identity: &ServerIdentity,
    roots: Arc<dyn ClientRoots>,
) -> Result<Arc<ServerConfig>, IdentityError> {
    let crypto = crypto();
    let clients = PairedClients {
        roots,
        crypto: Arc::clone(&crypto),
    };
    let mut config = ServerConfig::builder_with_provider(crypto)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| IdentityError)?
        .with_client_cert_verifier(Arc::new(clients))
        .with_cert_resolver(identity.resolver());
    config.alpn_protocols = vec![ALPN.to_vec()];
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    config.max_early_data_size = 0;
    Ok(Arc::new(config))
}

/// A TLS stream to a controller whose certificate has been verified.
pub(crate) struct TlsStream<S> {
    stream: S,
    tls: UnbufferedServerConnection,
    /// From the peer, not yet consumed. rustls decrypts in place here.
    incoming: Bytes,
    /// Encrypted and not yet sent.
    outgoing: Bytes,
    /// Decrypted and not yet read.
    plain: Bytes,
    ended: bool,
}

impl<S: TimedStream> TlsStream<S> {
    /// Returns the identity as the host knows it: the runtime this endpoint serves and the leaf
    /// the client proved to hold the key of.
    pub(crate) fn accept(
        stream: S,
        config: Arc<ServerConfig>,
        runtime: ControlRuntimeId,
        deadline: &Deadline,
    ) -> Result<(Self, VerifiedPeerIdentity), HandshakeError> {
        let tls = UnbufferedServerConnection::new(config).map_err(|_| HandshakeError::Lost)?;
        let mut this = Self {
            stream,
            tls,
            incoming: Bytes::new(WIRE),
            outgoing: Bytes::new(WIRE),
            plain: Bytes::new(RECORD),
            ended: false,
        };
        this.drive(deadline, |this| this.ended || !this.tls.is_handshaking())?;
        if this.ended {
            return Err(HandshakeError::Lost);
        }
        // rustls accepts a client that leaves ALPN out.
        if this.tls.alpn_protocol() != Some(ALPN)
            || this.tls.protocol_version() != Some(ProtocolVersion::TLSv1_3)
        {
            return Err(HandshakeError::WrongProtocol);
        }
        let leaf = this
            .tls
            .peer_certificates()
            .and_then(|chain| chain.first())
            .ok_or(HandshakeError::ClientNotVerified)?;
        let peer = VerifiedPeerIdentity {
            instance_id: runtime.instance_id,
            epoch: runtime.epoch,
            client_leaf_sha256: CertFingerprint::from_bytes(sha256(leaf)),
        };
        Ok((this, peer))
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
                // Early data is never offered; anything newer is not expected.
                Ok(_) => Err(broken()),
                Err(error) => Err(failed(error)),
            };
            self.incoming.consume(discard);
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
    /// `Ok(0)` only after the peer has closed TLS properly; a cut connection is an error.
    pub(crate) fn read_within(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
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

    pub(crate) fn write_all_within(
        &mut self,
        mut buf: &[u8],
        deadline: &Deadline,
    ) -> io::Result<()> {
        while !buf.is_empty() {
            let len = self.write_record(buf, deadline)?;
            buf = &buf[len..];
        }
        Ok(())
    }

    /// Encrypts up to one record and sends all of it. After an error the stream is unusable:
    /// part of a record may have left.
    ///
    /// What the client may already have sent stays untouched. The host answers one request
    /// before it looks at the next.
    fn write_record(&mut self, buf: &[u8], deadline: &Deadline) -> io::Result<usize> {
        let len = buf.len().min(RECORD);
        loop {
            match self.tls.process_tls_records(&mut []).state {
                Ok(ConnectionState::WriteTraffic(mut traffic)) => {
                    let sealed = traffic
                        .encrypt(&buf[..len], self.outgoing.spare_mut())
                        .map_err(|_| broken())?;
                    self.outgoing.grow(sealed);
                    send(&mut self.stream, &mut self.outgoing, deadline)?;
                    return Ok(len);
                }
                Ok(ConnectionState::EncodeTlsData(mut data)) => {
                    let len = data
                        .encode(self.outgoing.spare_mut())
                        .map_err(|_| broken())?;
                    self.outgoing.grow(len);
                }
                Ok(ConnectionState::TransmitTlsData(data)) => {
                    data.done();
                    send(&mut self.stream, &mut self.outgoing, deadline)?;
                }
                _ => return Err(broken()),
            }
        }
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
    Ok(())
}

/// Calls again after an interruption, always with what is left of the time.
fn retry<T>(deadline: &Deadline, mut call: impl FnMut(Duration) -> io::Result<T>) -> io::Result<T> {
    loop {
        let left = deadline
            .remaining()
            .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))?;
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
pub(crate) struct Bytes {
    buf: Box<[u8]>,
    len: usize,
}

impl Bytes {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            buf: vec![0; capacity].into_boxed_slice(),
            len: 0,
        }
    }

    pub(crate) fn filled(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    fn filled_mut(&mut self) -> &mut [u8] {
        &mut self.buf[..self.len]
    }

    pub(crate) fn spare_mut(&mut self) -> &mut [u8] {
        &mut self.buf[self.len..]
    }

    /// `len` bytes of the spare part are now in use.
    pub(crate) fn grow(&mut self, len: usize) {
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

    pub(crate) fn consume(&mut self, len: usize) {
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
