use crate::limits::{MAX_CA_DER_BYTES, MAX_GRANT_TTL_MS, MIN_GRANT_TTL_MS};
use crate::{
    ApplicationId, AuthMode, BindingId, CanonicalDestination, CertFingerprint, DisplayLabel,
    EndpointId, EpochId, GrantId, InstanceId, LeaseId, ModelEntryId, NexusError, OfferId,
    PoolWatermarkSnapshot, ProfileId, ProviderId, ReadId, SettingId, SlotAccessPolicy, SlotId,
    SlotLabel, SlotStateKind, SlotVisibility, VersionLabel,
};

/// Pair `(instanceId, epoch)` uniquely identifying one control runtime generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ControlRuntimeId {
    pub instance_id: InstanceId,
    pub epoch: EpochId,
}

/// Complete four-tuple target address for `keyfabric/0` control operations.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct TargetAddress {
    pub instance_id: InstanceId,
    pub epoch: EpochId,
    pub profile_id: ProfileId,
    pub slot_id: SlotId,
}

impl TargetAddress {
    /// Returns the control runtime generation `(instanceId, epoch)` of this target.
    #[must_use]
    pub const fn control_runtime(&self) -> ControlRuntimeId {
        ControlRuntimeId {
            instance_id: self.instance_id,
            epoch: self.epoch,
        }
    }
}

/// Deduplicated capability set approved for one external grant (`04-protocol.md` §3).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub struct GrantCapabilities {
    pub inspect: bool,
    pub write: bool,
    pub renew: bool,
    pub get_key: bool,
    pub preview_config: bool,
    pub edit_own_settings: bool,
}

impl GrantCapabilities {
    /// Returns an empty capability set (valid for pairing-only grants).
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            inspect: false,
            write: false,
            renew: false,
            get_key: false,
            preview_config: false,
            edit_own_settings: false,
        }
    }

    /// Validates protocol capability dependencies (`04-protocol.md` §3, `Contracts/0/pairing.md`).
    pub const fn validate(&self) -> Result<(), NexusError> {
        if self.write && !self.inspect {
            return Err(NexusError::InvalidPolicy);
        }
        if self.renew && !self.write {
            return Err(NexusError::InvalidPolicy);
        }
        if self.preview_config && !self.inspect {
            return Err(NexusError::InvalidPolicy);
        }
        if self.edit_own_settings && !self.preview_config {
            return Err(NexusError::InvalidPolicy);
        }
        Ok(())
    }

    /// Returns true if this grant can submit sequenced write operations and therefore
    /// requires a dedicated 8-slot operation receipt pool (`04-protocol.md` §7).
    #[must_use]
    pub const fn allows_write_operations(&self) -> bool {
        self.write || self.edit_own_settings
    }

    /// Returns true if approving or redelivering this grant requires a verified
    /// `BindingConfirmation` (`04-protocol.md` §1, `Contracts/0/pairing.md`).
    #[must_use]
    pub const fn requires_binding_confirmation(&self) -> bool {
        self.write || self.get_key
    }

    /// Returns true if every enabled capability in `self` is currently permitted by `policy`.
    #[must_use]
    pub const fn allowed_by_policy(&self, policy: SlotAccessPolicy) -> bool {
        if self.inspect && !policy.inspect {
            return false;
        }
        if self.write && !(policy.inspect && policy.write_credential) {
            return false;
        }
        if self.renew && !(policy.inspect && policy.write_credential) {
            return false;
        }
        if self.get_key && !(matches!(policy.visibility, SlotVisibility::Public) && policy.get_key)
        {
            return false;
        }
        if self.preview_config && !(policy.inspect && policy.preview_config) {
            return false;
        }
        if self.edit_own_settings
            && !(policy.inspect && policy.preview_config && policy.write_config)
        {
            return false;
        }
        true
    }

    /// Returns the effective subset of capabilities in `self` currently allowed under `policy`,
    /// enforcing protocol capability dependencies (`15-visibility-getkey-sharing-hotreload.md`).
    #[must_use]
    pub const fn effective_under(self, policy: SlotAccessPolicy) -> Self {
        let inspect = self.inspect && policy.inspect;
        let write = self.write && inspect && policy.write_credential;
        let renew = self.renew && write;
        let get_key =
            self.get_key && matches!(policy.visibility, SlotVisibility::Public) && policy.get_key;
        let preview_config = self.preview_config && inspect && policy.preview_config;
        let edit_own_settings = self.edit_own_settings && preview_config && policy.write_config;
        Self {
            inspect,
            write,
            renew,
            get_key,
            preview_config,
            edit_own_settings,
        }
    }

    /// Returns the capabilities enabled in `self` that are NOT enabled in `other`.
    #[must_use]
    pub const fn difference(self, other: Self) -> Self {
        Self {
            inspect: self.inspect && !other.inspect,
            write: self.write && !other.write,
            renew: self.renew && !other.renew,
            get_key: self.get_key && !other.get_key,
            preview_config: self.preview_config && !other.preview_config,
            edit_own_settings: self.edit_own_settings && !other.edit_own_settings,
        }
    }

    /// Returns true if no capability flags are enabled.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        !(self.inspect
            || self.write
            || self.renew
            || self.get_key
            || self.preview_config
            || self.edit_own_settings)
    }

    /// Returns the deduplicated wire capability strings in canonical order.
    #[must_use]
    pub fn as_wire_names(&self) -> Vec<&'static str> {
        let mut names = Vec::with_capacity(6);
        if self.inspect {
            names.push("inspect");
        }
        if self.write {
            names.push("write");
        }
        if self.renew {
            names.push("renew");
        }
        if self.get_key {
            names.push("get_key");
        }
        if self.preview_config {
            names.push("preview_config");
        }
        if self.edit_own_settings {
            names.push("edit_own_settings");
        }
        names
    }
}

/// Explicit mode required by `Acquire` (`04-protocol.md` §3).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum AcquireMode {
    /// Allowed only when the slot is currently `blocked` or `baseline`.
    Unleased = 0,
    /// Allowed only when the slot is currently `leased` by a *different* grant.
    Replace = 1,
}

impl AcquireMode {
    /// Returns the canonical byte tag used in `keyfabric/0/write\0` MAC input.
    #[must_use]
    pub const fn canonical_tag(self) -> u8 {
        self as u8
    }
}

/// Wire authentication scheme disclosed in `BindingConfirmation` (`Contracts/0/pairing.md`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum AuthScheme {
    Bearer,
    XApiKey,
    XGoogApiKey,
}

impl AuthScheme {
    #[must_use]
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Bearer => "bearer",
            Self::XApiKey => "x-api-key",
            Self::XGoogApiKey => "x-goog-api-key",
        }
    }
}

/// TLS / proxy termination boundary disclosed in `BindingConfirmation` (`Contracts/0/pairing.md`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum TlsBoundary {
    Direct,
    ProxyTunnel,
    ApprovedTermination,
}

impl TlsBoundary {
    #[must_use]
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::ProxyTunnel => "proxy-tunnel",
            Self::ApprovedTermination => "approved-termination",
        }
    }
}

/// Non-secret discovery registry candidate published only when listener is ready and
/// at least one public slot has `discover == true` (`04-protocol.md` §1).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegistryCandidate {
    pub instance_id: InstanceId,
    pub epoch: EpochId,
    pub label: Option<DisplayLabel>,
}

impl RegistryCandidate {
    /// Returns the canonical registry filename `<32-lower-hex-instance-id>.json` (`04-protocol.md` §1).
    #[must_use]
    pub fn registry_filename(&self) -> String {
        format!("{}.json", self.instance_id.to_hex())
    }
}

/// Non-secret directed pairing locator delivered over a trusted out-of-band channel
/// (`Contracts/0/pairing.md`).
///
/// Unlike [`RegistryCandidate`], `DirectedTarget` is available whenever the control epoch
/// is serving and listener-ready, even if every slot is `Private` or has `discover == false`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct DirectedTarget {
    pub instance_id: InstanceId,
    pub epoch: EpochId,
}

impl DirectedTarget {
    /// Returns the `(instanceId, epoch)` control runtime identity.
    #[must_use]
    pub const fn control_runtime(&self) -> ControlRuntimeId {
        ControlRuntimeId {
            instance_id: self.instance_id,
            epoch: self.epoch,
        }
    }
}

/// Verified TLS/mTLS peer identity supplied by the transport boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct VerifiedPeerIdentity {
    pub instance_id: InstanceId,
    pub epoch: EpochId,
    pub client_leaf_sha256: CertFingerprint,
}

impl VerifiedPeerIdentity {
    /// Returns the `(instanceId, epoch)` pair authenticated for this peer.
    #[must_use]
    pub const fn control_runtime(&self) -> ControlRuntimeId {
        ControlRuntimeId {
            instance_id: self.instance_id,
            epoch: self.epoch,
        }
    }
}

/// Validated `PairingOffer` imported into the trusted host (`Contracts/0/pairing.md`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingOffer {
    pub offer_id: OfferId,
    pub instance_id: InstanceId,
    pub epoch: EpochId,
    pub client_ca_der: Vec<u8>,
    pub client_leaf_sha256: CertFingerprint,
}

impl PairingOffer {
    /// Validates offer bounds (`client_ca_der` 1..=4096 bytes).
    pub fn validate(&self) -> Result<(), NexusError> {
        if self.client_ca_der.is_empty() || self.client_ca_der.len() > MAX_CA_DER_BYTES {
            return Err(NexusError::InvalidArgument);
        }
        Ok(())
    }

    /// Returns the target `(instanceId, epoch)` declared in this offer.
    #[must_use]
    pub const fn control_runtime(&self) -> ControlRuntimeId {
        ControlRuntimeId {
            instance_id: self.instance_id,
            epoch: self.epoch,
        }
    }
}

/// Host-issued `PairingApproval` material (`Contracts/0/pairing.md`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingApproval {
    pub offer_id: OfferId,
    pub instance_id: InstanceId,
    pub epoch: EpochId,
    pub profile_id: ProfileId,
    pub slot_id: SlotId,
    pub grant_id: GrantId,
    pub capabilities: GrantCapabilities,
    pub grant_ttl_ms: u64,
    pub server_ca_der: Vec<u8>,
    pub server_leaf_sha256: CertFingerprint,
}

impl PairingApproval {
    /// Validates `grant_ttl_ms`, `capabilities`, and `server_ca_der`.
    pub fn validate(&self) -> Result<(), NexusError> {
        self.capabilities.validate()?;
        if !(MIN_GRANT_TTL_MS..=MAX_GRANT_TTL_MS).contains(&self.grant_ttl_ms) {
            return Err(NexusError::InvalidArgument);
        }
        if self.server_ca_der.is_empty() || self.server_ca_der.len() > MAX_CA_DER_BYTES {
            return Err(NexusError::InvalidArgument);
        }
        Ok(())
    }
}

/// Host-confirmed `BindingConfirmation` accompanying `write`/`get_key` (or explicitly
/// disclosed) approvals (`Contracts/0/pairing.md`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BindingConfirmation {
    pub offer_id: OfferId,
    pub instance_id: InstanceId,
    pub epoch: EpochId,
    pub profile_id: ProfileId,
    pub slot_id: SlotId,
    pub grant_id: GrantId,
    pub binding_id: BindingId,
    pub audience: String,
    pub base_url: CanonicalDestination,
    pub dialect: ProviderId,
    pub api_version: Option<VersionLabel>,
    pub auth_scheme: AuthScheme,
    pub scope: Option<String>,
    pub tls_boundary: TlsBoundary,
    pub setting_id: Option<SettingId>,
}

impl BindingConfirmation {
    /// Validates text fields (`audience` 1..=128 bytes, optional `scope` 1..=128 bytes,
    /// disallowing Unicode Cc and bidi controls) and canonical `baseUrl` length
    /// (`9..=1024` bytes per `Contracts/0/pairing.md` & `pairing-schema.json`).
    pub fn validate(&self) -> Result<(), NexusError> {
        validate_binding_text(&self.audience)?;
        if let Some(scope) = &self.scope {
            validate_binding_text(scope)?;
        }
        let url_len = self.base_url.canonical_url().len();
        if !(9..=1024).contains(&url_len) {
            return Err(NexusError::InvalidDestination);
        }
        Ok(())
    }
}

fn validate_binding_text(text: &str) -> Result<(), NexusError> {
    if text.is_empty() || text.len() > 128 {
        return Err(NexusError::InvalidArgument);
    }
    for ch in text.chars() {
        if ch.is_control()
            || matches!(
                ch,
                '\u{061C}'
                    | '\u{200E}'
                    | '\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
            )
        {
            return Err(NexusError::InvalidArgument);
        }
    }
    Ok(())
}

/// Original approval material delivered over the trusted host channel and retained
/// for lost-reply redelivery while the grant remains valid.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApprovedGrantMaterial {
    pub approval: PairingApproval,
    pub binding_confirmation: Option<BindingConfirmation>,
}

/// Per-grant lease projection returned inside `GetSlot` (`Contracts/0/slot-snapshot.md`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum LeaseProjection {
    /// Calling grant holds the active lease and may see its own `leaseId`.
    SelfLease {
        lease_id: LeaseId,
        remaining_ms: u64,
    },
    /// Another grant holds the active lease; neither holder identity nor `leaseId` is exposed.
    OtherLease { remaining_ms: u64 },
}

/// Complete 20-field non-secret `GetSlot` projection (`Contracts/0/slot-snapshot.md`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExternalSlotSnapshot {
    pub instance_id: InstanceId,
    pub epoch: EpochId,
    pub profile_id: ProfileId,
    pub slot_id: SlotId,
    pub application_id: ApplicationId,
    pub display_name: Option<DisplayLabel>,
    pub application_version: Option<VersionLabel>,
    pub keynexus_sdk_version: Option<VersionLabel>,
    pub slot_label: Option<SlotLabel>,
    pub provider_id: ProviderId,
    pub endpoint_id: EndpointId,
    pub auth_mode: AuthMode,
    pub state: SlotStateKind,
    pub rev: u64,
    pub policy_rev: u64,
    pub credential_rev: Option<u64>,
    pub last_admitted_credential_rev: Option<u64>,
    pub capabilities: GrantCapabilities,
    pub external_writes_allowed: bool,
    pub lease: Option<LeaseProjection>,
}

/// Trusted host-only summary of one grant on a slot (`04-protocol.md` §3, `10-multi-control.md`).
///
/// Never sent on wire.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GrantSummary {
    pub grant_id: GrantId,
    pub client_leaf_sha256: CertFingerprint,
    pub capabilities: GrantCapabilities,
    pub remaining_ms: u64,
    pub holds_active_lease: bool,
    pub pending_key_read: bool,
    pub host_display_name: Option<String>,
}

/// Per-grant capability delta previewed before applying a new [`SlotAccessPolicy`]
/// (`15-visibility-getkey-sharing-hotreload.md` §公有、私有及操作开关).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GrantPolicyImpact {
    pub grant_id: GrantId,
    pub host_display_name: Option<String>,
    pub holds_active_lease: bool,
    /// Capabilities this unexpired grant will REGAIN once the proposed policy takes effect.
    pub regained_capabilities: GrantCapabilities,
    /// Capabilities this unexpired grant will LOSE once the proposed policy takes effect.
    pub revoked_capabilities: GrantCapabilities,
    /// True if this grant has `get_key` and will regain `get_key` eligibility (still requires
    /// a fresh one-shot host approval for every `GetKey` call).
    pub regains_get_key_eligibility: bool,
}

/// Non-secret pre-confirmation preview of applying a proposed [`SlotAccessPolicy`] to a slot
/// (`15-visibility-getkey-sharing-hotreload.md` §公有、私有及操作开关).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyChangeImpact {
    pub slot_id: SlotId,
    pub current_policy: SlotAccessPolicy,
    pub proposed_policy: SlotAccessPolicy,
    /// True when the proposed policy disables `inspect` or `write_credential` while external
    /// writes are currently open, which will automatically drop the temporary write gate.
    pub will_pause_external_writes: bool,
    /// True when external writes are currently paused (or will be paused) and reopening
    /// `inspect` / `write_credential` will NOT automatically re-enable external writes.
    pub external_writes_stay_paused: bool,
    /// Unexpired grants whose effective capabilities would change under `proposed_policy`.
    pub affected_grants: Vec<GrantPolicyImpact>,
}

/// Accepted business outcome recorded in a grant's bounded receipt pool (`04-protocol.md` §5).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum OperationOutcome {
    Acquire {
        rev: u64,
        lease_id: LeaseId,
    },
    Rotate {
        rev: u64,
    },
    Renew {
        rev: u64,
    },
    Release {
        rev: u64,
    },
    /// Accepted `CreateSetting` draft creation (`setting_rev == 0`).
    CreateSetting {
        setting_id: SettingId,
        setting_rev: u64,
    },
    /// Accepted `CopySetting` independent draft creation (`setting_rev == 0`).
    CopySetting {
        setting_id: SettingId,
        setting_rev: u64,
    },
    /// Accepted `UpdateOwnSetting` edit (`setting_rev >= 1`; `added_model_entry_id` set iff `addModel`).
    UpdateOwnSetting {
        setting_id: SettingId,
        setting_rev: u64,
        added_model_entry_id: Option<ModelEntryId>,
    },
    /// Accepted write whose CAS (`ifRev`/`ifSettingRev`) or lease/state precondition failed (consumes `seq`).
    Conflict,
}

/// Result returned by `GetOperation` or an accepted credential write (`Contracts/0/credential-responses.md`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum OperationQueryResult {
    Complete { seq: u64, outcome: OperationOutcome },
    NotSeen { seq: u64 },
    OutcomeExpired { seq: u64 },
}

/// Non-secret single-use `GetKey` approval token delivered over the trusted channel (`Contracts/0/get-key.md`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyReadApprovalToken {
    pub target: TargetAddress,
    pub grant_id: GrantId,
    pub read_id: ReadId,
    pub expected_policy_rev: u64,
    pub expected_credential_rev: u64,
}

/// Bounded audit event recorded atomically at `GetKey` commit ("permitted return").
///
/// Intentionally omits `readId`, secret bytes, and secret length (`05-security.md` §4).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyReadAuditEvent {
    pub target: TargetAddress,
    pub grant_id: GrantId,
    pub client_leaf_sha256: CertFingerprint,
    pub policy_rev: u64,
    pub credential_rev: u64,
    pub recorded_at_ms: u64,
}

/// Non-secret per-pool resource watermark snapshot for an active control epoch
/// (`Contracts/0/runtime-budgets.md`, `07-validation.md` §性能预算).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ControlResourceWatermarks {
    pub control_registrations: usize,
    pub prebind_connections: PoolWatermarkSnapshot,
    pub bound_connections: PoolWatermarkSnapshot,
    pub in_flight_bound_requests: usize,
    pub grants: PoolWatermarkSnapshot,
    pub external_key_reads: PoolWatermarkSnapshot,
    pub key_read_audit_events: PoolWatermarkSnapshot,
    pub control_dispatch_attempts: PoolWatermarkSnapshot,
    pub used_offers: usize,
    pub used_client_leaves: usize,
    pub issued_grant_ids: usize,
    pub issued_lease_ids: usize,
    pub issued_read_ids: usize,
    pub active_cursor_chains: usize,
    pub prebind_timeouts_reaped: u64,
    pub bound_timeouts_reaped: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_dependencies_and_policy_checks_match_protocol() {
        assert_eq!(GrantCapabilities::empty().validate(), Ok(()));

        let bad_write = GrantCapabilities {
            write: true,
            ..GrantCapabilities::empty()
        };
        assert_eq!(bad_write.validate(), Err(NexusError::InvalidPolicy));

        let bad_renew = GrantCapabilities {
            inspect: true,
            renew: true,
            ..GrantCapabilities::empty()
        };
        assert_eq!(bad_renew.validate(), Err(NexusError::InvalidPolicy));

        let bad_edit = GrantCapabilities {
            inspect: true,
            edit_own_settings: true,
            ..GrantCapabilities::empty()
        };
        assert_eq!(bad_edit.validate(), Err(NexusError::InvalidPolicy));

        // get_key is independent of inspect.
        let get_key_only = GrantCapabilities {
            get_key: true,
            ..GrantCapabilities::empty()
        };
        assert_eq!(get_key_only.validate(), Ok(()));
        assert!(get_key_only.requires_binding_confirmation());
        assert!(!get_key_only.allows_write_operations());

        let private_policy = SlotAccessPolicy {
            visibility: SlotVisibility::Private,
            inspect: true,
            write_credential: true,
            ..SlotAccessPolicy::private()
        };
        assert!(!get_key_only.allowed_by_policy(private_policy));

        let public_get_key = SlotAccessPolicy {
            visibility: SlotVisibility::Public,
            get_key: true,
            ..SlotAccessPolicy::private()
        };
        assert!(get_key_only.allowed_by_policy(public_get_key));
    }

    #[test]
    fn cert_fingerprint_strict_lower_hex_validation() {
        let hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let fp = CertFingerprint::from_lower_hex(hex).unwrap();
        assert_eq!(fp.to_lower_hex(), hex);

        // Uppercase rejected.
        let upper = hex.to_ascii_uppercase();
        assert_eq!(
            CertFingerprint::from_lower_hex(&upper),
            Err(NexusError::InvalidArgument)
        );
        // Wrong length rejected.
        assert_eq!(
            CertFingerprint::from_lower_hex("0123"),
            Err(NexusError::InvalidArgument)
        );
    }
}
