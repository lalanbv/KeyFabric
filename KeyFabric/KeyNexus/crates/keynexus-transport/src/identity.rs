//! The host's TLS identity for one control epoch (`05-security.md` "配对与平台约束").
//!
//! Every epoch gets a new root, a new leaf and new keys. The root's key signs that one leaf and
//! is then gone. The leaf's key never leaves this process and cannot be exported.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use keynexus_types::{CertFingerprint, InstanceId};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType,
};
use rustls::crypto::ring::sign::any_ecdsa_type;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use zeroize::Zeroize;

use crate::tls::sha256;

const DAY: Duration = Duration::from_secs(24 * 60 * 60);
/// Tolerates a clock that is corrected backwards.
const BEFORE: Duration = DAY;
/// An epoch has no fixed end. One that lasts longer has to be restarted: controllers refuse an
/// expired leaf.
const AFTER: Duration = Duration::from_secs(365 * 24 * 60 * 60);

/// The system refused randomness, or the clock is outside what a certificate can hold.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IdentityError;

impl core::fmt::Display for IdentityError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("could not set up the control identity")
    }
}

impl std::error::Error for IdentityError {}

impl From<rcgen::Error> for IdentityError {
    fn from(_: rcgen::Error) -> Self {
        Self
    }
}

/// The TLS server identity of one control epoch.
///
/// Its public half goes into every `PairingApproval` of the epoch. Never reuse it for another
/// epoch.
pub struct ServerIdentity {
    key: Arc<CertifiedKey>,
    ca_der: Vec<u8>,
    leaf_sha256: CertFingerprint,
}

impl ServerIdentity {
    /// Controllers only accept the leaf for `instance_id`, whose name it carries.
    ///
    /// # Errors
    /// See [`IdentityError`].
    pub fn generate(instance_id: &InstanceId) -> Result<Self, IdentityError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| IdentityError)?;

        let mut root = params("KeyNexus control root", now)?;
        root.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        root.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let root_key = SecretKeyPair::generate()?;
        let root = root.self_signed(&root_key.0)?;

        let mut leaf = params("KeyNexus control", now)?;
        leaf.is_ca = IsCa::ExplicitNoCa;
        leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        leaf.subject_alt_names = vec![SanType::DnsName(server_name(instance_id).try_into()?)];
        leaf.use_authority_key_identifier_extension = true;
        let leaf_key = SecretKeyPair::generate()?;
        let leaf = leaf.signed_by(&leaf_key.0, &root, &root_key.0)?;

        let mut der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.0.serialize_der()));
        let signer = any_ecdsa_type(&der);
        der.zeroize();
        Ok(Self {
            ca_der: root.der().to_vec(),
            leaf_sha256: CertFingerprint::from_bytes(sha256(leaf.der())),
            key: Arc::new(CertifiedKey::new(
                vec![leaf.der().clone()],
                signer.map_err(|_| IdentityError)?,
            )),
        })
    }

    /// `serverCaDer` of this epoch's approvals.
    #[must_use]
    pub fn ca_der(&self) -> &[u8] {
        &self.ca_der
    }

    /// `serverLeafSha256` of this epoch's approvals.
    #[must_use]
    pub const fn leaf_sha256(&self) -> CertFingerprint {
        self.leaf_sha256
    }

    pub(crate) fn resolver(&self) -> Arc<SingleCertAndKey> {
        Arc::new(SingleCertAndKey::from(Arc::clone(&self.key)))
    }
}

impl core::fmt::Debug for ServerIdentity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ServerIdentity(..)")
    }
}

/// It is compared by controllers, never looked up.
pub(crate) fn server_name(instance_id: &InstanceId) -> String {
    format!("kf-{}.invalid", instance_id.to_hex())
}

/// rcgen does not wipe its copy of the key by itself.
struct SecretKeyPair(KeyPair);

impl SecretKeyPair {
    fn generate() -> Result<Self, rcgen::Error> {
        KeyPair::generate().map(Self)
    }
}

impl Drop for SecretKeyPair {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

fn params(name: &str, now: Duration) -> Result<CertificateParams, IdentityError> {
    let epoch = rcgen::date_time_ymd(1970, 1, 1);
    let mut params = CertificateParams::default();
    params.not_before = epoch + now.checked_sub(BEFORE).ok_or(IdentityError)?;
    params.not_after = epoch + now.saturating_add(AFTER);
    // The default name is rcgen's own.
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, name.to_owned());
    Ok(params)
}
