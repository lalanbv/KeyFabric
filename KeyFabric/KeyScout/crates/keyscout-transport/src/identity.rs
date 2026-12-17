//! The controller's own TLS identity for one pairing (`05-security.md` "配对与平台约束").
//!
//! Every offer gets a new root, a new leaf and a new key. The root's key signs that one leaf
//! and is then gone. The leaf's key never leaves this process and cannot be exported.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use keyscout_core::CertificatePin;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use rustls::crypto::ring::sign::any_ecdsa_type;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use zeroize::Zeroize;

/// How far the certificates reach to either side of their creation. It outlasts the longest
/// grant (one hour) and tolerates a corrected clock; the host decides when the grant ends.
const VALIDITY: Duration = Duration::from_secs(24 * 60 * 60);

/// The system refused randomness, or the clock is outside what a certificate can hold.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IdentityError;

impl core::fmt::Display for IdentityError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("could not create a pairing identity")
    }
}

impl std::error::Error for IdentityError {}

impl From<rcgen::Error> for IdentityError {
    fn from(_: rcgen::Error) -> Self {
        Self
    }
}

/// A TLS client identity for one `PairingOffer`.
///
/// Keep it next to the `PendingOffer` made from [`pin`](Self::pin) and use it only for the
/// grant that answers that offer. The host records the leaf as used, so it never pairs twice.
pub struct ClientIdentity {
    key: Arc<CertifiedKey>,
    pin: CertificatePin,
}

impl ClientIdentity {
    /// # Errors
    /// See [`IdentityError`].
    pub fn generate() -> Result<Self, IdentityError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| IdentityError)?;

        let mut params = params("KeyScout pairing root", now)?;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let root_key = SecretKeyPair::generate()?;
        let root = params.self_signed(&root_key.0)?;

        let mut params = self::params("KeyScout pairing", now)?;
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.use_authority_key_identifier_extension = true;
        let leaf_key = SecretKeyPair::generate()?;
        let leaf = params.signed_by(&leaf_key.0, &root, &root_key.0)?;

        let mut der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.0.serialize_der()));
        let signer = any_ecdsa_type(&der);
        der.zeroize();
        Ok(Self {
            pin: pin(&root, &leaf)?,
            key: Arc::new(CertifiedKey::new(
                vec![leaf.der().clone()],
                signer.map_err(|_| IdentityError)?,
            )),
        })
    }

    /// The public half, for `PendingOffer::new`.
    #[must_use]
    pub const fn pin(&self) -> &CertificatePin {
        &self.pin
    }

    pub(crate) fn resolver(&self) -> Arc<SingleCertAndKey> {
        Arc::new(SingleCertAndKey::from(Arc::clone(&self.key)))
    }
}

impl core::fmt::Debug for ClientIdentity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ClientIdentity(..)")
    }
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
    params.not_before = epoch + now.checked_sub(VALIDITY).ok_or(IdentityError)?;
    params.not_after = epoch + now.saturating_add(VALIDITY);
    // The default name is rcgen's own.
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, name.to_owned());
    Ok(params)
}

fn pin(root: &Certificate, leaf: &Certificate) -> Result<CertificatePin, IdentityError> {
    CertificatePin::new(root.der(), crate::tls::sha256(leaf.der())).map_err(|_| IdentityError)
}
