//! Pairing materials (`pairing-materials-1`) on the controller side.
//!
//! Rules come from `Docs/Contracts/0/pairing.md`. KeyScout reads a host's registry
//! candidate and directed locator, writes its own `PairingOffer`, keeps that offer while
//! it is unanswered, and imports the host's `PairingApproval` (with the
//! `BindingConfirmation` when there is one) against the offer and the target the user
//! confirmed through the trusted host channel. The import yields the [`Target`] a
//! `TargetSession` binds with.
//!
//! A registry file is only a candidate: it never decides which instance or epoch is
//! trusted. Errors carry no copy of the material.

use keyscout_types::{Capability, DisplayText, Id16, ProfileId, Target};

use crate::json::{Doc, Invalid, NodeId, Parser};

/// The pairing material contract revision this module follows.
pub const PAIRING_REVISION: &str = "pairing-materials-1";
/// Largest registry file.
pub const MAX_REGISTRY_BYTES: usize = 2_048;
/// Largest locator, offer, approval or binding confirmation.
pub const MAX_MATERIAL_BYTES: usize = 8_192;
/// Largest decoded `clientCaDer` / `serverCaDer`.
pub const MAX_CA_DER_BYTES: usize = 4_096;

/// Why a material was refused, as the contract classifies it offline.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PairingError {
    /// The material is longer than its limit; it was not parsed.
    LimitExceeded,
    /// Structure, encoding, value or registry file name breaks the contract.
    BadRequest,
    /// Well formed, but it does not belong to the trusted target, the current offer or
    /// the approval, or a required binding confirmation is missing.
    Forbidden,
}

impl PairingError {
    #[must_use]
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::LimitExceeded => "LIMIT_EXCEEDED",
            Self::BadRequest => "BAD_REQUEST",
            Self::Forbidden => "FORBIDDEN",
        }
    }
}

impl core::fmt::Display for PairingError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::LimitExceeded => "pairing material exceeds its size limit",
            Self::BadRequest => "pairing material violates pairing-materials-1",
            Self::Forbidden => "pairing material does not match the trusted target or offer",
        })
    }
}

impl std::error::Error for PairingError {}

impl From<Invalid> for PairingError {
    fn from(_: Invalid) -> Self {
        Self::BadRequest
    }
}

type R<T> = Result<T, PairingError>;

/// One control runtime of a host: `(instanceId, epoch)`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct RuntimeId {
    pub instance_id: Id16,
    pub epoch: Id16,
}

/// A registry file: a discovery candidate, never a trust decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegistryCandidate {
    pub runtime: RuntimeId,
    /// Public text, shown as plain text. `None` when the member is absent.
    pub label: Option<DisplayText>,
}

/// The slot the user picked through the trusted host channel.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TrustedTarget {
    pub runtime: RuntimeId,
    pub profile_id: ProfileId,
    pub slot_id: Id16,
}

impl TrustedTarget {
    /// Checks that a directed locator names this target's control runtime.
    ///
    /// # Errors
    /// [`PairingError::Forbidden`] when the instance or epoch differs.
    pub fn check_locator(&self, locator: RuntimeId) -> R<()> {
        if locator == self.runtime {
            Ok(())
        } else {
            Err(PairingError::Forbidden)
        }
    }
}

/// The capabilities an approval grants. May be empty; `write ⇒ inspect`,
/// `renew ⇒ write`, `preview_config ⇒ inspect`, `edit_own_settings ⇒ preview_config`,
/// `get_key` stands alone.
#[derive(Clone, Copy, Default, Eq, PartialEq, Hash)]
pub struct GrantCapabilities(u8);

impl GrantCapabilities {
    const fn bit(c: Capability) -> u8 {
        1 << (c as u8)
    }

    /// # Errors
    /// [`PairingError::BadRequest`] for a repeat or a broken dependency.
    pub fn new(list: &[Capability]) -> R<Self> {
        let mut bits = 0u8;
        for &c in list {
            if bits & Self::bit(c) != 0 {
                return Err(PairingError::BadRequest);
            }
            bits |= Self::bit(c);
        }
        let set = Self(bits);
        let needs = |a: Capability, b: Capability| !set.contains(a) || set.contains(b);
        if needs(Capability::Write, Capability::Inspect)
            && needs(Capability::Renew, Capability::Write)
            && needs(Capability::PreviewConfig, Capability::Inspect)
            && needs(Capability::EditOwnSettings, Capability::PreviewConfig)
        {
            Ok(set)
        } else {
            Err(PairingError::BadRequest)
        }
    }

    #[must_use]
    pub const fn contains(self, c: Capability) -> bool {
        self.0 & Self::bit(c) != 0
    }

    pub fn iter(self) -> impl Iterator<Item = Capability> {
        Capability::ALL
            .into_iter()
            .filter(move |c| self.contains(*c))
    }

    /// `write` and `get_key` require a binding confirmation on import.
    #[must_use]
    pub const fn needs_binding(self) -> bool {
        self.contains(Capability::Write) || self.contains(Capability::GetKey)
    }
}

impl core::fmt::Debug for GrantCapabilities {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

/// A public certificate pin: the dedicated root and the leaf's SHA-256.
#[derive(Clone, Eq, PartialEq)]
pub struct CertificatePin {
    ca_der: Vec<u8>,
    leaf_sha256: [u8; 32],
}

impl CertificatePin {
    /// # Errors
    /// [`PairingError::BadRequest`] when the root is empty or longer than 4 096 bytes.
    /// Whether it is a well-formed X.509 CA is left to trust import and the handshake.
    pub fn new(ca_der: &[u8], leaf_sha256: [u8; 32]) -> R<Self> {
        if ca_der.is_empty() || ca_der.len() > MAX_CA_DER_BYTES {
            return Err(PairingError::BadRequest);
        }
        Ok(Self {
            ca_der: ca_der.to_vec(),
            leaf_sha256,
        })
    }

    #[must_use]
    pub fn ca_der(&self) -> &[u8] {
        &self.ca_der
    }

    #[must_use]
    pub const fn leaf_sha256(&self) -> &[u8; 32] {
        &self.leaf_sha256
    }
}

impl core::fmt::Debug for CertificatePin {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "CertificatePin(ca_der_len={})", self.ca_der.len())
    }
}

/// A decoded `PairingOffer`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OfferMaterial {
    pub offer_id: Id16,
    pub runtime: RuntimeId,
    pub client: CertificatePin,
}

impl OfferMaterial {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(160 + self.client.ca_der.len() * 4 / 3);
        out.extend_from_slice(b"{\"version\":0,\"offerId\":\"");
        out.extend_from_slice(&self.offer_id.to_wire());
        out.extend_from_slice(b"\",\"instanceId\":\"");
        out.extend_from_slice(&self.runtime.instance_id.to_wire());
        out.extend_from_slice(b"\",\"epoch\":\"");
        out.extend_from_slice(&self.runtime.epoch.to_wire());
        out.extend_from_slice(b"\",\"clientCaDer\":\"");
        base64url_encode(&self.client.ca_der, &mut out);
        out.extend_from_slice(b"\",\"clientLeafSha256\":\"");
        for b in self.client.leaf_sha256 {
            out.push(HEX[usize::from(b >> 4)]);
            out.push(HEX[usize::from(b & 0x0f)]);
        }
        out.extend_from_slice(b"\"}");
        out
    }
}

/// A decoded `PairingApproval`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingApproval {
    pub offer_id: Id16,
    pub runtime: RuntimeId,
    pub profile_id: ProfileId,
    pub slot_id: Id16,
    pub grant_id: Id16,
    pub capabilities: GrantCapabilities,
    /// `1 000..=3 600 000`, counted by the host from its approval commit.
    pub grant_ttl_ms: u32,
    pub server: CertificatePin,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthScheme {
    Bearer,
    XApiKey,
    XGoogApiKey,
}

impl AuthScheme {
    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Bearer => "bearer",
            Self::XApiKey => "x-api-key",
            Self::XGoogApiKey => "x-goog-api-key",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TlsBoundary {
    Direct,
    ProxyTunnel,
    ApprovedTermination,
}

impl TlsBoundary {
    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::ProxyTunnel => "proxy-tunnel",
            Self::ApprovedTermination => "approved-termination",
        }
    }
}

/// A decoded `BindingConfirmation`: the non-secret description of where the key is used.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BindingConfirmation {
    pub offer_id: Id16,
    pub runtime: RuntimeId,
    pub profile_id: ProfileId,
    pub slot_id: Id16,
    pub grant_id: Id16,
    pub binding_id: Id16,
    pub audience: String,
    /// Display form checked against the material rules only; the trusted host and the
    /// sender check the real canonical address.
    pub base_url: String,
    pub dialect: ProfileId,
    pub api_version: Option<String>,
    pub auth_scheme: AuthScheme,
    pub scope: Option<String>,
    pub tls_boundary: TlsBoundary,
    /// Present when the approval atomically created a setting.
    pub setting_id: Option<Id16>,
}

/// The result of a successful import.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairedGrant {
    /// What a `TargetSession` binds with.
    pub target: Target,
    pub capabilities: GrantCapabilities,
    pub grant_ttl_ms: u32,
    /// The host's certificate pin for the handshake.
    pub server: CertificatePin,
    pub binding: Option<BindingConfirmation>,
}

/// The controller's own unanswered offer for a slot that the host makes only when it approves.
/// Until then nobody can name the target, so nothing can be imported: [`at`](Self::at) comes
/// first.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NewSlotOffer {
    offer: OfferMaterial,
}

impl NewSlotOffer {
    /// Starts an offer to the instance the user picked. The rest is as in [`PendingOffer::new`].
    #[must_use]
    pub const fn new(runtime: RuntimeId, offer_id: Id16, client: CertificatePin) -> Self {
        Self {
            offer: OfferMaterial {
                offer_id,
                runtime,
                client,
            },
        }
    }

    #[must_use]
    pub const fn offer(&self) -> &OfferMaterial {
        &self.offer
    }

    /// The `PairingOffer` JSON material. It does not say that the slot is a new one.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.offer.encode()
    }

    /// The same offer, for the slot the host has made. `target` must have come through the
    /// trusted host channel; do not read it out of the approval that it is to be checked
    /// against.
    ///
    /// # Errors
    /// [`PairingError::Forbidden`] when `target` names another instance or epoch.
    pub fn at(&self, target: TrustedTarget) -> R<PendingOffer> {
        target.check_locator(self.offer.runtime)?;
        Ok(PendingOffer {
            target,
            offer: self.offer.clone(),
        })
    }
}

/// The controller's own unanswered offer. Keep it until an approval imports; discard it
/// after that, or when the user gives up.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingOffer {
    target: TrustedTarget,
    offer: OfferMaterial,
}

impl PendingOffer {
    /// Starts an offer to `target`. `offer_id` must come from a CSPRNG and never repeat;
    /// `client` is the controller's own dedicated root and leaf pin.
    #[must_use]
    pub fn new(target: TrustedTarget, offer_id: Id16, client: CertificatePin) -> Self {
        Self {
            target,
            offer: OfferMaterial {
                offer_id,
                runtime: target.runtime,
                client,
            },
        }
    }

    /// Reloads a stored offer for `target`.
    ///
    /// # Errors
    /// Size and shape errors as [`decode_offer`]; [`PairingError::Forbidden`] when the
    /// offer was made for another instance or epoch.
    pub fn restore(target: TrustedTarget, body: &[u8]) -> R<Self> {
        let offer = decode_offer(body)?;
        if offer.runtime != target.runtime {
            return Err(PairingError::Forbidden);
        }
        Ok(Self { target, offer })
    }

    #[must_use]
    pub const fn target(&self) -> &TrustedTarget {
        &self.target
    }

    #[must_use]
    pub const fn offer(&self) -> &OfferMaterial {
        &self.offer
    }

    /// The `PairingOffer` JSON material.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.offer.encode()
    }

    /// Imports the host's approval, and its binding confirmation when there is one.
    /// The caller must have received the binding confirmation through the trusted host
    /// channel; this only checks that it belongs to the approval.
    ///
    /// # Errors
    /// [`PairingError::LimitExceeded`] / [`PairingError::BadRequest`] for a material that
    /// fails on its own; [`PairingError::Forbidden`] when the approval or confirmation
    /// names another runtime, offer, profile, slot or grant, or when the approval grants
    /// `write` or `get_key` without a confirmation.
    pub fn import(&self, approval: &[u8], binding: Option<&[u8]>) -> R<PairedGrant> {
        let approval = decode_approval(approval)?;
        let binding = binding.map(decode_binding).transpose()?;
        let t = &self.target;
        if approval.runtime != t.runtime
            || approval.offer_id != self.offer.offer_id
            || approval.profile_id != t.profile_id
            || approval.slot_id != t.slot_id
        {
            return Err(PairingError::Forbidden);
        }
        match &binding {
            Some(b) => {
                if b.runtime != approval.runtime
                    || b.offer_id != approval.offer_id
                    || b.profile_id != approval.profile_id
                    || b.slot_id != approval.slot_id
                    || b.grant_id != approval.grant_id
                {
                    return Err(PairingError::Forbidden);
                }
            }
            None if approval.capabilities.needs_binding() => {
                return Err(PairingError::Forbidden);
            }
            None => {}
        }
        Ok(PairedGrant {
            target: Target {
                instance_id: t.runtime.instance_id,
                epoch: t.runtime.epoch,
                profile_id: t.profile_id,
                slot_id: t.slot_id,
                grant_id: approval.grant_id,
            },
            capabilities: approval.capabilities,
            grant_ttl_ms: approval.grant_ttl_ms,
            server: approval.server,
            binding,
        })
    }
}

/// Reads a registry file. `file_name` is the file's own name, `<instance-hex>.json`.
///
/// # Errors
/// [`PairingError::LimitExceeded`] above 2 048 bytes; [`PairingError::BadRequest`] for
/// any shape error or a file name that does not match `instanceId`.
pub fn decode_registry(file_name: &str, body: &[u8]) -> R<RegistryCandidate> {
    let mut parser = Parser::default();
    let (doc, root) = open(&mut parser, body, MAX_REGISTRY_BYTES)?;
    let [versions, instance_id, epoch, label] = doc.exact(
        root,
        [
            ("versions", true),
            ("instanceId", true),
            ("epoch", true),
            ("label", false),
        ],
    )?;
    versions_zero(&doc, req(versions)?)?;
    let runtime = RuntimeId {
        instance_id: id16(&doc, req(instance_id)?)?,
        epoch: id16(&doc, req(epoch)?)?,
    };
    let label = label
        .map(|id| {
            let (buf, len) = doc.small_str::<64>(id)?;
            let text = core::str::from_utf8(&buf[..len]).map_err(|_| Invalid)?;
            DisplayText::new(text).map_err(|_| PairingError::BadRequest)
        })
        .transpose()?;
    let mut expected = [0u8; 37];
    for (i, b) in runtime.instance_id.as_bytes().iter().enumerate() {
        expected[2 * i] = HEX[usize::from(b >> 4)];
        expected[2 * i + 1] = HEX[usize::from(b & 0x0f)];
    }
    expected[32..].copy_from_slice(b".json");
    if file_name.as_bytes() != expected {
        return Err(PairingError::BadRequest);
    }
    Ok(RegistryCandidate { runtime, label })
}

/// Reads a `DirectedTarget` locator.
///
/// # Errors
/// [`PairingError::LimitExceeded`] above 8 192 bytes; [`PairingError::BadRequest`] for
/// any shape error.
pub fn decode_directed_target(body: &[u8]) -> R<RuntimeId> {
    let mut parser = Parser::default();
    let (doc, root) = open(&mut parser, body, MAX_MATERIAL_BYTES)?;
    let [versions, instance_id, epoch] = doc.exact(
        root,
        [("versions", true), ("instanceId", true), ("epoch", true)],
    )?;
    versions_zero(&doc, req(versions)?)?;
    Ok(RuntimeId {
        instance_id: id16(&doc, req(instance_id)?)?,
        epoch: id16(&doc, req(epoch)?)?,
    })
}

/// Reads a `PairingOffer`.
///
/// # Errors
/// As [`decode_directed_target`].
pub fn decode_offer(body: &[u8]) -> R<OfferMaterial> {
    let mut parser = Parser::default();
    let (doc, root) = open(&mut parser, body, MAX_MATERIAL_BYTES)?;
    let [version, offer_id, instance_id, epoch, ca, leaf] = doc.exact(
        root,
        [
            ("version", true),
            ("offerId", true),
            ("instanceId", true),
            ("epoch", true),
            ("clientCaDer", true),
            ("clientLeafSha256", true),
        ],
    )?;
    version_zero(&doc, req(version)?)?;
    Ok(OfferMaterial {
        offer_id: id16(&doc, req(offer_id)?)?,
        runtime: RuntimeId {
            instance_id: id16(&doc, req(instance_id)?)?,
            epoch: id16(&doc, req(epoch)?)?,
        },
        client: pin(&doc, req(ca)?, req(leaf)?)?,
    })
}

/// Reads a `PairingApproval` on its own, without matching it to an offer.
///
/// # Errors
/// As [`decode_directed_target`].
pub fn decode_approval(body: &[u8]) -> R<PairingApproval> {
    let mut parser = Parser::default();
    let (doc, root) = open(&mut parser, body, MAX_MATERIAL_BYTES)?;
    let [
        version,
        offer_id,
        instance_id,
        epoch,
        profile_id,
        slot_id,
        grant_id,
        capabilities,
        ttl,
        ca,
        leaf,
    ] = doc.exact(
        root,
        [
            ("version", true),
            ("offerId", true),
            ("instanceId", true),
            ("epoch", true),
            ("profileId", true),
            ("slotId", true),
            ("grantId", true),
            ("capabilities", true),
            ("grantTtlMs", true),
            ("serverCaDer", true),
            ("serverLeafSha256", true),
        ],
    )?;
    version_zero(&doc, req(version)?)?;
    let mut list = [Capability::Inspect; 6];
    let mut count = 0usize;
    for item in doc.array(req(capabilities)?)? {
        let c = Capability::ALL
            .into_iter()
            .find(|c| doc.str_eq(item, c.wire_name()))
            .ok_or(PairingError::BadRequest)?;
        // A seventh entry must repeat one of the six.
        *list.get_mut(count).ok_or(PairingError::BadRequest)? = c;
        count += 1;
    }
    let ttl = doc.unsigned(req(ttl)?)?;
    if !(1_000..=3_600_000).contains(&ttl) {
        return Err(PairingError::BadRequest);
    }
    Ok(PairingApproval {
        offer_id: id16(&doc, req(offer_id)?)?,
        runtime: RuntimeId {
            instance_id: id16(&doc, req(instance_id)?)?,
            epoch: id16(&doc, req(epoch)?)?,
        },
        profile_id: identifier(&doc, req(profile_id)?)?,
        slot_id: id16(&doc, req(slot_id)?)?,
        grant_id: id16(&doc, req(grant_id)?)?,
        capabilities: GrantCapabilities::new(&list[..count])?,
        grant_ttl_ms: ttl as u32,
        server: pin(&doc, req(ca)?, req(leaf)?)?,
    })
}

/// Reads a `BindingConfirmation` on its own, without matching it to an approval.
///
/// # Errors
/// As [`decode_directed_target`].
pub fn decode_binding(body: &[u8]) -> R<BindingConfirmation> {
    let mut parser = Parser::default();
    let (doc, root) = open(&mut parser, body, MAX_MATERIAL_BYTES)?;
    let [
        version,
        offer_id,
        instance_id,
        epoch,
        profile_id,
        slot_id,
        grant_id,
        binding_id,
        audience,
        base_url,
        dialect,
        api_version,
        auth_scheme,
        scope,
        tls_boundary,
        setting_id,
    ] = doc.exact(
        root,
        [
            ("version", true),
            ("offerId", true),
            ("instanceId", true),
            ("epoch", true),
            ("profileId", true),
            ("slotId", true),
            ("grantId", true),
            ("bindingId", true),
            ("audience", true),
            ("baseUrl", true),
            ("dialect", true),
            ("apiVersion", true),
            ("authScheme", true),
            ("scope", true),
            ("tlsBoundary", true),
            ("settingId", false),
        ],
    )?;
    version_zero(&doc, req(version)?)?;
    let scheme = req(auth_scheme)?;
    let auth_scheme = [
        AuthScheme::Bearer,
        AuthScheme::XApiKey,
        AuthScheme::XGoogApiKey,
    ]
    .into_iter()
    .find(|s| doc.str_eq(scheme, s.wire_name()))
    .ok_or(PairingError::BadRequest)?;
    let boundary = req(tls_boundary)?;
    let tls_boundary = [
        TlsBoundary::Direct,
        TlsBoundary::ProxyTunnel,
        TlsBoundary::ApprovedTermination,
    ]
    .into_iter()
    .find(|b| doc.str_eq(boundary, b.wire_name()))
    .ok_or(PairingError::BadRequest)?;
    let api_version = req(api_version)?;
    let api_version = if doc.is_null(api_version) {
        None
    } else {
        let text = string::<64>(&doc, api_version)?;
        if !ascii_identifier(&text, true) {
            return Err(PairingError::BadRequest);
        }
        Some(text)
    };
    let scope = req(scope)?;
    let scope = if doc.is_null(scope) {
        None
    } else {
        Some(plain_text::<128>(&doc, scope)?)
    };
    let base_url = string::<1024>(&doc, req(base_url)?)?;
    if !valid_base_url(&base_url) {
        return Err(PairingError::BadRequest);
    }
    Ok(BindingConfirmation {
        offer_id: id16(&doc, req(offer_id)?)?,
        runtime: RuntimeId {
            instance_id: id16(&doc, req(instance_id)?)?,
            epoch: id16(&doc, req(epoch)?)?,
        },
        profile_id: identifier(&doc, req(profile_id)?)?,
        slot_id: id16(&doc, req(slot_id)?)?,
        grant_id: id16(&doc, req(grant_id)?)?,
        binding_id: id16(&doc, req(binding_id)?)?,
        audience: plain_text::<128>(&doc, req(audience)?)?,
        base_url,
        dialect: identifier(&doc, req(dialect)?)?,
        api_version,
        auth_scheme,
        scope,
        tls_boundary,
        setting_id: setting_id.map(|id| id16(&doc, id)).transpose()?,
    })
}

const HEX: &[u8; 16] = b"0123456789abcdef";
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn open<'p, 'f>(parser: &'p mut Parser, body: &'f [u8], limit: usize) -> R<(Doc<'p, 'f>, NodeId)> {
    if body.len() > limit {
        return Err(PairingError::LimitExceeded);
    }
    Ok(parser.parse(body)?)
}

fn req(id: Option<NodeId>) -> R<NodeId> {
    id.ok_or(PairingError::BadRequest)
}

/// `versions` is exactly `[0]`.
fn versions_zero(doc: &Doc<'_, '_>, id: NodeId) -> R<()> {
    let mut items = doc.array(id)?;
    match (items.next(), items.next()) {
        (Some(only), None) => version_zero(doc, only),
        _ => Err(PairingError::BadRequest),
    }
}

/// `version` is exactly the integer `0`.
fn version_zero(doc: &Doc<'_, '_>, id: NodeId) -> R<()> {
    if doc.unsigned(id)? == 0 {
        Ok(())
    } else {
        Err(PairingError::BadRequest)
    }
}

fn id16(doc: &Doc<'_, '_>, id: NodeId) -> R<Id16> {
    let (buf, len) = doc.small_str::<22>(id)?;
    let text = core::str::from_utf8(&buf[..len]).map_err(|_| Invalid)?;
    Id16::parse_wire(text).map_err(|_| PairingError::BadRequest)
}

/// `profileId` and `dialect`: 1–64 ASCII letters, digits, `.`, `_` or `-`.
fn identifier(doc: &Doc<'_, '_>, id: NodeId) -> R<ProfileId> {
    let (buf, len) = doc.small_str::<64>(id)?;
    let text = core::str::from_utf8(&buf[..len]).map_err(|_| Invalid)?;
    ProfileId::new(text).map_err(|_| PairingError::BadRequest)
}

/// A decoded string of at most `N` bytes.
fn string<const N: usize>(doc: &Doc<'_, '_>, id: NodeId) -> R<String> {
    let (buf, len) = doc.small_str::<N>(id)?;
    let text = core::str::from_utf8(&buf[..len]).map_err(|_| Invalid)?;
    Ok(text.to_owned())
}

/// `audience` and a non-null `scope`: 1–`N` UTF-8 bytes without `Cc` or bidi format
/// controls, the same character rules as `label`.
fn plain_text<const N: usize>(doc: &Doc<'_, '_>, id: NodeId) -> R<String> {
    let text = string::<N>(doc, id)?;
    let forbidden = |c: char| {
        c.is_control()
            || matches!(
                c,
                '\u{061C}' | '\u{200E}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
            )
    };
    if text.is_empty() || text.chars().any(forbidden) {
        return Err(PairingError::BadRequest);
    }
    Ok(text)
}

fn ascii_identifier(text: &str, allow_plus: bool) -> bool {
    (1..=64).contains(&text.len())
        && text.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'.' | b'_' | b'-')
                || (allow_plus && b == b'+')
        })
}

/// 9–1 024 visible ASCII bytes, `https://` and a non-empty authority, no query,
/// fragment, backslash or `@`.
fn valid_base_url(url: &str) -> bool {
    (9..=1_024).contains(&url.len())
        && url
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'?' | b'#' | b'\\' | b'@'))
        // At least 9 bytes leave something after `https://`; a leading `/` would make the
        // authority empty.
        && url
            .strip_prefix("https://")
            .is_some_and(|rest| !rest.starts_with('/'))
}

fn pin(doc: &Doc<'_, '_>, ca: NodeId, leaf: NodeId) -> R<CertificatePin> {
    // Canonical base64url of 1–4 096 bytes is at most 5 462 characters.
    let mut text = vec![0u8; MAX_CA_DER_BYTES.div_ceil(3) * 4];
    let len = doc.decode_into(ca, &mut text)?;
    let ca_der = base64url_decode(&text[..len]).ok_or(PairingError::BadRequest)?;
    let (hex, hex_len) = doc.small_str::<64>(leaf)?;
    if hex_len != 64 {
        return Err(PairingError::BadRequest);
    }
    let mut leaf_sha256 = [0u8; 32];
    for (out, pair) in leaf_sha256.iter_mut().zip(hex.chunks_exact(2)) {
        let digit = |d: u8| HEX.iter().position(|&h| h == d).map(|v| v as u8);
        *out = (digit(pair[0]).ok_or(PairingError::BadRequest)? << 4)
            | digit(pair[1]).ok_or(PairingError::BadRequest)?;
    }
    CertificatePin::new(&ca_der, leaf_sha256)
}

fn base64url_encode(bytes: &[u8], out: &mut Vec<u8>) {
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, &b)| acc | u32::from(b) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            out.push(B64[((n >> (18 - 6 * i)) & 0x3f) as usize]);
        }
    }
}

/// Canonical unpadded base64url: no padding, no other characters, unused bits zero.
fn base64url_decode(text: &[u8]) -> Option<Vec<u8>> {
    if text.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 4 * 3 + 2);
    for chunk in text.chunks(4) {
        let mut n = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            let v = B64.iter().position(|&a| a == c)? as u32;
            n |= v << (18 - 6 * i);
        }
        let full = chunk.len() - 1;
        for i in 0..full {
            out.push((n >> (16 - 8 * i)) as u8);
        }
        // Bits past the last full byte must be zero.
        if n & ((1u32 << (24 - 8 * full)) - 1) != 0 {
            return None;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_round_trips_and_refuses_non_canonical_text() {
        for len in 0..10 {
            let bytes: Vec<u8> = (0..len).map(|i| (i * 37 + 250) as u8).collect();
            let mut text = Vec::new();
            base64url_encode(&bytes, &mut text);
            assert_eq!(base64url_decode(&text), Some(bytes), "{len}");
        }
        for bad in [
            &b"A"[..],
            b"AB",
            b"AAB",
            b"AA==",
            b"A+",
            b"A/",
            b"AQ=",
            b"AB C",
        ] {
            assert_eq!(base64url_decode(bad), None, "{bad:?}");
        }
        assert_eq!(base64url_decode(b"AQ"), Some(vec![1]));
        assert_eq!(base64url_decode(b"AQI"), Some(vec![1, 2]));
    }

    #[test]
    fn capability_dependencies_follow_the_contract() {
        use Capability::*;
        assert!(GrantCapabilities::new(&[]).is_ok());
        assert!(GrantCapabilities::new(&[GetKey]).is_ok());
        assert!(GrantCapabilities::new(&[Inspect, PreviewConfig, EditOwnSettings]).is_ok());
        assert!(GrantCapabilities::new(&[Inspect, Write, Renew]).is_ok());
        for bad in [
            &[Write][..],
            &[Inspect, Renew],
            &[PreviewConfig],
            &[Inspect, EditOwnSettings],
            &[Inspect, Inspect],
        ] {
            assert_eq!(
                GrantCapabilities::new(bad),
                Err(PairingError::BadRequest),
                "{bad:?}"
            );
        }
        assert!(GrantCapabilities::new(&[GetKey]).unwrap().needs_binding());
        assert!(
            !GrantCapabilities::new(&[Inspect, PreviewConfig])
                .unwrap()
                .needs_binding()
        );
    }
}
