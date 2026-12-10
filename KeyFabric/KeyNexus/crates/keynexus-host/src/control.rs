use std::collections::{BTreeMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use keynexus_core::{
    BoundedPool, ConfirmationMatch, ControlAdmissionContext, ControlClockGuard, EpochMacKey,
    ExternalWriteCommand, HostSlotMetadata, MonotonicClock, PendingConfirmationInfo, PoolLease,
    PreparedExternalKeyRead, PreparedGrantApproval, Registration, RevealBuffer, RuntimeGate,
    SecretBuffer, SecretInput, SlotCore, validate_lease_ttl_ms,
};
use keynexus_types::limits::{
    MAX_BOUND_CONNECTIONS, MAX_CA_DER_BYTES, MAX_CONTROL_DISPATCH_ATTEMPTS,
    MAX_CONTROL_REGISTRATIONS, MAX_EXTERNAL_GET_KEY_CONCURRENT, MAX_GRANTS_PER_INSTANCE,
    MAX_ISSUED_GRANT_IDS_PER_EPOCH, MAX_ISSUED_LEASE_IDS_PER_EPOCH, MAX_ISSUED_READ_IDS_PER_EPOCH,
    MAX_ISSUED_SLOT_IDS_PER_HOST, MAX_KEY_READ_AUDIT_EVENTS, MAX_ONBOARDING_BATCH_ROWS,
    MAX_PREBIND_CONNECTIONS, MAX_SLOTS_PER_HOST, MAX_USED_IDENTITIES_PER_EPOCH,
};
use keynexus_types::{
    AcquireMode, ApprovedGrantMaterial, AuthScheme, BindingConfirmation, CertFingerprint,
    ConfirmationTicketId, ControlRuntimeId, DisplayLabel, EpochId, ExternalSlotSnapshot,
    GrantCapabilities, GrantId, HostRunId, InstanceId, KeyReadApprovalToken, KeyReadAuditEvent,
    LeaseId, ModelEntryId, NexusError, OfferId, OperationQueryResult, PairingApproval,
    PairingOffer, ProfileId, ProviderBinding, ProviderId, ReadId, RegistryCandidate,
    RuntimeLifecycleState, SettingId, ShutdownDeadline, SlotAccessPolicy, SlotId, SlotLabel,
    SlotSpec, TargetAddress, TlsBoundary, VerifiedPeerIdentity, VersionLabel,
};

use crate::directory::{ModelEntry, ModelSpec, ProfileDirectory, SettingEntry};
use crate::id_gen::{IssuedIdRegistry, next_unique_bytes};
use crate::subscription::SubscriptionHub;

/// Configuration supplied when explicitly starting an optional control epoch on a serving host.
pub struct ControlStartConfig {
    /// Verified monotonic-with-sleep clock source (`27-runtime-lifecycle-contract.md` §2).
    pub clock: Arc<dyn MonotonicClock>,
    /// Dedicated public server CA DER included in issued `PairingApproval` materials (1..=4096 B).
    pub server_ca_der: Vec<u8>,
    /// SHA-256 fingerprint of the control server TLS leaf certificate.
    pub server_leaf_sha256: CertFingerprint,
    /// Optional public non-secret label advertised in discovery registry candidates.
    pub registry_label: Option<DisplayLabel>,
}

/// Non-secret binding disclosure details confirmed by the trusted host UI for `BindingConfirmation`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BindingDisclosureSpec {
    pub audience: String,
    pub dialect: ProviderId,
    pub api_version: Option<VersionLabel>,
    pub auth_scheme: AuthScheme,
    pub scope: Option<String>,
    pub tls_boundary: TlsBoundary,
}

/// One independent row reviewed by the trusted host in `ApproveConfigTargets` (`04-protocol.md` §1).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigTargetRowSpec {
    pub profile_id: ProfileId,
    pub setting_label: DisplayLabel,
    pub slot_label: Option<SlotLabel>,
    pub binding: ProviderBinding,
    pub access_policy: SlotAccessPolicy,
    pub initial_models: Vec<ModelSpec>,
    pub offer: PairingOffer,
    pub capabilities: GrantCapabilities,
    pub grant_ttl_ms: u64,
    pub binding_disclosure: Option<BindingDisclosureSpec>,
}

/// Output produced for one successfully committed row in `ApproveConfigTargets`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApprovedConfigTargetRow {
    pub profile_id: ProfileId,
    pub setting_id: SettingId,
    pub slot_id: SlotId,
    pub model_entry_ids: Vec<ModelEntryId>,
    pub grant_id: GrantId,
    pub slot_rev: u64,
    pub material: ApprovedGrantMaterial,
}

/// Host-local pending confirmation handle returned by [`ControlRuntime::import_pairing_offer`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingPairingConfirmation {
    pub ticket: ConfirmationTicketId,
    pub profile_id: ProfileId,
    pub slot_id: SlotId,
    pub offer: PairingOffer,
    pub capabilities: GrantCapabilities,
    pub grant_ttl_ms: u64,
    pub observed_rev: u64,
    pub deadline_ms: u64,
    pub binding_disclosure: Option<BindingDisclosureSpec>,
}

struct PrebindEntry {
    _lease: PoolLease,
}

struct BoundEntry {
    target: TargetAddress,
    grant_id: GrantId,
    peer: VerifiedPeerIdentity,
    _lease: PoolLease,
}

struct PairingCoordinator {
    used_offers: HashSet<OfferId>,
    used_client_leaves: HashSet<CertFingerprint>,
    max_used_identities: usize,
    prebind_connections: BTreeMap<u64, PrebindEntry>,
    bound_connections: BTreeMap<u64, BoundEntry>,
    audit_events: VecDeque<KeyReadAuditEvent>,
}

impl PairingCoordinator {
    fn new() -> Self {
        Self {
            used_offers: HashSet::new(),
            used_client_leaves: HashSet::new(),
            max_used_identities: MAX_USED_IDENTITIES_PER_EPOCH,
            prebind_connections: BTreeMap::new(),
            bound_connections: BTreeMap::new(),
            audit_events: VecDeque::with_capacity(MAX_KEY_READ_AUDIT_EVENTS),
        }
    }

    fn identity_is_unused(&self, offer_id: OfferId, leaf: CertFingerprint) -> bool {
        !self.used_offers.contains(&offer_id) && !self.used_client_leaves.contains(&leaf)
    }

    fn has_used_identity_capacity(&self) -> bool {
        self.used_offers.len() < self.max_used_identities
            && self.used_client_leaves.len() < self.max_used_identities
    }

    fn record_used_identity(&mut self, offer_id: OfferId, leaf: CertFingerprint) {
        self.used_offers.insert(offer_id);
        self.used_client_leaves.insert(leaf);
    }

    fn record_audit_event(&mut self, event: KeyReadAuditEvent) {
        if self.audit_events.len() < MAX_KEY_READ_AUDIT_EVENTS {
            self.audit_events.push_back(event);
        }
    }
}

/// Shared internal state for one control epoch (`instanceId`, `epoch`).
pub(crate) struct ControlRuntimeInner {
    pub(crate) host_run_id: HostRunId,
    pub(crate) control_runtime_id: ControlRuntimeId,
    pub(crate) host_meta: HostSlotMetadata,
    pub(crate) registry_label: Option<DisplayLabel>,
    pub(crate) server_ca_der: Vec<u8>,
    pub(crate) server_leaf_sha256: CertFingerprint,
    pub(crate) host_gate: Arc<RuntimeGate>,
    pub(crate) control_gate: Arc<RuntimeGate>,
    pub(crate) clock_guard: Arc<ControlClockGuard>,
    pub(crate) mac_key: EpochMacKey,
    pub(crate) listener_ready: AtomicBool,
    pub(crate) grant_pool: Arc<BoundedPool>,
    pub(crate) prebind_pool: Arc<BoundedPool>,
    pub(crate) bound_pool: Arc<BoundedPool>,
    pub(crate) external_key_read_pool: Arc<BoundedPool>,
    pub(crate) audit_pool: Arc<BoundedPool>,
    pub(crate) control_dispatch_pool: Arc<BoundedPool>,
    pub(crate) issued_grant_ids: IssuedIdRegistry,
    pub(crate) issued_lease_ids: IssuedIdRegistry,
    pub(crate) issued_read_ids: IssuedIdRegistry,
    pub(crate) issued_slot_ids: Arc<IssuedIdRegistry>,
    pub(crate) slots: Arc<RwLock<BTreeMap<SlotId, Arc<SlotCore>>>>,
    pub(crate) profiles: Arc<BTreeMap<ProfileId, Arc<ProfileDirectory>>>,
    pub(crate) subscriptions: Arc<SubscriptionHub>,
    coordinator: Mutex<PairingCoordinator>,
    next_conn_id: AtomicU64,
}

impl ControlRuntimeInner {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        host_run_id: HostRunId,
        instance_id: InstanceId,
        epoch: EpochId,
        host_meta: HostSlotMetadata,
        config: ControlStartConfig,
        host_gate: Arc<RuntimeGate>,
        issued_slot_ids: Arc<IssuedIdRegistry>,
        slots: Arc<RwLock<BTreeMap<SlotId, Arc<SlotCore>>>>,
        profiles: Arc<BTreeMap<ProfileId, Arc<ProfileDirectory>>>,
        subscriptions: Arc<SubscriptionHub>,
    ) -> Result<Arc<Self>, NexusError> {
        if config.server_ca_der.is_empty() || config.server_ca_der.len() > MAX_CA_DER_BYTES {
            return Err(NexusError::InvalidArgument);
        }
        let clock_guard = Arc::new(ControlClockGuard::verify_and_new(config.clock)?);
        let mut mac_bytes = [0u8; 32];
        mac_bytes[..16].copy_from_slice(&next_unique_bytes());
        mac_bytes[16..].copy_from_slice(&next_unique_bytes());
        let mac_key = EpochMacKey::from_bytes(mac_bytes);

        let coordinator = Mutex::new(PairingCoordinator::new());
        drop(coordinator.lock());

        Ok(Arc::new(Self {
            host_run_id,
            control_runtime_id: ControlRuntimeId { instance_id, epoch },
            host_meta,
            registry_label: config.registry_label,
            server_ca_der: config.server_ca_der,
            server_leaf_sha256: config.server_leaf_sha256,
            host_gate,
            control_gate: RuntimeGate::new(MAX_CONTROL_REGISTRATIONS),
            clock_guard,
            mac_key,
            listener_ready: AtomicBool::new(false),
            grant_pool: BoundedPool::new(MAX_GRANTS_PER_INSTANCE),
            prebind_pool: BoundedPool::new(MAX_PREBIND_CONNECTIONS),
            bound_pool: BoundedPool::new(MAX_BOUND_CONNECTIONS),
            external_key_read_pool: BoundedPool::new(MAX_EXTERNAL_GET_KEY_CONCURRENT),
            audit_pool: BoundedPool::new(MAX_KEY_READ_AUDIT_EVENTS),
            control_dispatch_pool: BoundedPool::new(MAX_CONTROL_DISPATCH_ATTEMPTS),
            issued_grant_ids: IssuedIdRegistry::new(MAX_ISSUED_GRANT_IDS_PER_EPOCH),
            issued_lease_ids: IssuedIdRegistry::new(MAX_ISSUED_LEASE_IDS_PER_EPOCH),
            issued_read_ids: IssuedIdRegistry::new(MAX_ISSUED_READ_IDS_PER_EPOCH),
            issued_slot_ids,
            slots,
            profiles,
            subscriptions,
            coordinator,
            next_conn_id: AtomicU64::new(1),
        }))
    }

    pub(crate) fn is_ready(&self) -> bool {
        self.listener_ready.load(Ordering::Acquire)
            && !self.control_gate.is_stop_requested()
            && !self.host_gate.is_stop_requested()
            && !self.clock_guard.is_faulted()
    }

    pub(crate) fn require_ready(&self) -> Result<(), NexusError> {
        if self.clock_guard.is_faulted() {
            return Err(NexusError::ClockFault);
        }
        if !self.listener_ready.load(Ordering::Acquire)
            || self.control_gate.is_stop_requested()
            || self.host_gate.is_stop_requested()
        {
            return Err(NexusError::Unavailable);
        }
        Ok(())
    }

    pub(crate) fn stop(&self, deadline: ShutdownDeadline) -> Result<(), NexusError> {
        let start = std::time::Instant::now();
        self.listener_ready.store(false, Ordering::Release);
        self.control_gate.wait_sealed(deadline)?;
        let remaining = deadline.as_duration().saturating_sub(start.elapsed());
        self.control_gate
            .wait_drained(ShutdownDeadline::from_duration(remaining))?;

        // Clear all slots' grants, leases, receipts, confirmations, and key-read approvals
        // belonging to this epoch while preserving Baseline values, selection, and monotonic rev.
        let slot_list: Vec<Arc<SlotCore>> = {
            let guard = self.slots.read().map_err(|_| NexusError::Unavailable)?;
            guard.values().cloned().collect()
        };
        for slot in slot_list {
            let _ = slot.clear_control_epoch(self.control_runtime_id);
        }

        if let Ok(mut coord) = self.coordinator.lock() {
            coord.prebind_connections.clear();
            coord.bound_connections.clear();
        }
        self.subscriptions.notify_change();
        Ok(())
    }
}

/// Optional control-epoch handle started from [`crate::LocalNexusRuntime::start_control`].
///
/// Coordinates pairing confirmation, per-row onboarding (`ApproveConfigTargets`),
/// prebind/bound connection pools, multi-grant operations, bounded receipt recovery,
/// dedicated `GetKey` double-fence, and graceful control shutdown without any OS IPC
/// or network transport dependency (`KF-10`).
#[derive(Clone)]
pub struct ControlRuntime {
    pub(crate) inner: Arc<ControlRuntimeInner>,
}

impl ControlRuntime {
    /// Returns this control epoch's `(instanceId, epoch)` identifier pair.
    #[must_use]
    pub fn control_runtime_id(&self) -> ControlRuntimeId {
        self.inner.control_runtime_id
    }

    /// Returns this control epoch's lifecycle state (`Serving`, `Draining`, or `Stopped`).
    #[must_use]
    pub fn lifecycle_state(&self) -> RuntimeLifecycleState {
        self.inner.control_gate.lifecycle_state()
    }

    /// Returns the number of active control registrations in this epoch.
    #[must_use]
    pub fn active_registrations(&self) -> usize {
        self.inner.control_gate.active_registrations()
    }

    /// Marks the listener as verified ready for this exact control epoch (`27` §1).
    ///
    /// Rejects stale runtime IDs or epochs that have already begun stopping.
    pub fn mark_listener_ready(&self, prepared: ControlRuntimeId) -> Result<(), NexusError> {
        if prepared != self.inner.control_runtime_id
            || self.inner.control_gate.is_stop_requested()
            || self.inner.host_gate.is_stop_requested()
            || self.inner.clock_guard.is_faulted()
        {
            return Err(NexusError::Unavailable);
        }
        self.inner.listener_ready.store(true, Ordering::Release);
        Ok(())
    }

    /// Returns the public discovery registry candidate ONLY when this exact control epoch is
    /// serving, listener-ready, and at least one slot is `Public` with `discover == true`.
    #[must_use]
    pub fn discovery_candidate(&self) -> Option<RegistryCandidate> {
        if !self.inner.is_ready() {
            return None;
        }
        let guard = self.inner.slots.read().ok()?;
        let has_discoverable = guard.values().any(|slot| slot.is_discoverable_public());
        if !has_discoverable {
            return None;
        }
        Some(RegistryCandidate {
            instance_id: self.inner.control_runtime_id.instance_id,
            epoch: self.inner.control_runtime_id.epoch,
            label: self.inner.registry_label.clone(),
        })
    }

    /// Permanently trips this control epoch's clock fault latch (RT-01 fault testing / clock watchdog).
    pub fn latch_clock_fault(&self) {
        self.inner.clock_guard.latch_fault();
    }

    /// Returns true once this control epoch's clock fault latch is tripped.
    #[must_use]
    pub fn is_clock_faulted(&self) -> bool {
        self.inner.clock_guard.is_faulted()
    }

    /// Requests stop on this control epoch without waiting.
    pub fn request_stop(&self) {
        self.inner.listener_ready.store(false, Ordering::Release);
        self.inner.control_gate.request_stop();
    }

    /// Gracefully seals, drains, and clears this control epoch while preserving host `Baseline`
    /// values, user selections, and monotonic slot `rev` (`27-runtime-lifecycle-contract.md` §3).
    pub fn stop(&self, deadline: ShutdownDeadline) -> Result<(), NexusError> {
        self.inner.stop(deadline)
    }

    /// Imports a validated `PairingOffer` onto an existing slot, opening a 60-second local
    /// confirmation window (`Contracts/0/pairing.md`).
    pub fn import_pairing_offer(
        &self,
        profile_id: &ProfileId,
        slot_id: SlotId,
        offer: PairingOffer,
        capabilities: GrantCapabilities,
        grant_ttl_ms: u64,
        binding_disclosure: Option<BindingDisclosureSpec>,
    ) -> Result<PendingPairingConfirmation, NexusError> {
        self.inner.require_ready()?;
        offer.validate()?;
        capabilities.validate()?;
        if offer.control_runtime() != self.inner.control_runtime_id {
            return Err(NexusError::Forbidden);
        }
        if let Some(disclosure) = &binding_disclosure {
            validate_binding_disclosure(disclosure)?;
        }

        let slot = self.slot_in_profile(profile_id, slot_id)?;
        let host_reg = self.inner.host_gate.register()?;
        let control_reg = self.inner.control_gate.register()?;
        let ticket = ConfirmationTicketId::from_bytes(next_unique_bytes());
        let binding_confirmed = binding_disclosure.is_some();

        let info: PendingConfirmationInfo = slot.open_pairing_confirmation(
            &host_reg,
            &control_reg,
            &self.inner.clock_guard,
            self.inner.control_runtime_id,
            ticket,
            offer.offer_id,
            offer.client_leaf_sha256,
            capabilities,
            grant_ttl_ms,
            binding_confirmed,
        )?;

        Ok(PendingPairingConfirmation {
            ticket: info.ticket,
            profile_id: profile_id.clone(),
            slot_id,
            offer,
            capabilities,
            grant_ttl_ms,
            observed_rev: info.observed_rev,
            deadline_ms: info.deadline_ms,
            binding_disclosure,
        })
    }

    /// Cancels an exact pending pairing confirmation on a slot.
    pub fn cancel_pairing_confirmation(
        &self,
        confirmation: &PendingPairingConfirmation,
    ) -> Result<bool, NexusError> {
        let slot = self.slot_in_profile(&confirmation.profile_id, confirmation.slot_id)?;
        slot.cancel_pairing_confirmation(self.inner.control_runtime_id, confirmation.ticket)
    }

    /// Atomically approves a pending local pairing confirmation (`ApproveGrant`), issuing
    /// `PairingApproval` (and `BindingConfirmation` when disclosed/required) and advancing `rev`.
    pub fn approve_grant(
        &self,
        confirmation: &PendingPairingConfirmation,
    ) -> Result<(u64, ApprovedGrantMaterial), NexusError> {
        self.inner.require_ready()?;
        confirmation.offer.validate()?;
        confirmation.capabilities.validate()?;

        let slot = self.slot_in_profile(&confirmation.profile_id, confirmation.slot_id)?;
        let binding_info =
            self.find_setting_binding_for_slot(&confirmation.profile_id, confirmation.slot_id)?;

        let host_reg = self.inner.host_gate.register()?;
        let control_reg = self.inner.control_gate.register()?;

        // Reserve grant pool and prepare material outside locks (`27-runtime-lifecycle-contract.md` §1).
        let grant_pool_lease = self
            .inner
            .grant_pool
            .try_reserve()
            .map_err(|_| NexusError::LimitExceeded)?;
        let grant_id = GrantId::from_bytes(
            self.inner
                .issued_grant_ids
                .issue()
                .map_err(|_| NexusError::LimitExceeded)?,
        );

        let material = build_approved_material(
            self.inner.control_runtime_id,
            &confirmation.profile_id,
            confirmation.slot_id,
            grant_id,
            &confirmation.offer,
            confirmation.capabilities,
            confirmation.grant_ttl_ms,
            &self.inner.server_ca_der,
            self.inner.server_leaf_sha256,
            confirmation.binding_disclosure.as_ref(),
            binding_info.as_ref(),
            None,
        )?;
        let prepared = PreparedGrantApproval::new(grant_id, material.clone(), grant_pool_lease);

        // Lock order: pairing_coordinator -> single slot -> dual permits (Host -> Control).
        let mut coord = self
            .inner
            .coordinator
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        let identity_unused = coord.identity_is_unused(
            confirmation.offer.offer_id,
            confirmation.offer.client_leaf_sha256,
        );
        let used_capacity_available = coord.has_used_identity_capacity();

        let expected = ConfirmationMatch {
            ticket: confirmation.ticket,
            control_runtime: self.inner.control_runtime_id,
            offer_id: confirmation.offer.offer_id,
            client_leaf_sha256: confirmation.offer.client_leaf_sha256,
            expected_rev: confirmation.observed_rev,
            grant_ttl_ms: confirmation.grant_ttl_ms,
            capabilities: confirmation.capabilities,
            binding_confirmed: confirmation.binding_disclosure.is_some(),
        };

        let rev = slot.commit_approved_grant(
            &host_reg,
            &control_reg,
            &self.inner.clock_guard,
            expected,
            identity_unused,
            used_capacity_available,
            prepared,
        )?;
        coord.record_used_identity(
            confirmation.offer.offer_id,
            confirmation.offer.client_leaf_sha256,
        );
        drop(coord);

        self.inner.subscriptions.notify_change();
        Ok((rev, material))
    }

    /// Re-fetches the original approval material for a lost trusted-channel reply without
    /// creating a new grant or extending TTL (`Contracts/0/pairing.md`).
    pub fn redeliver_grant_material(
        &self,
        profile_id: &ProfileId,
        slot_id: SlotId,
        grant_id: GrantId,
    ) -> Result<ApprovedGrantMaterial, NexusError> {
        self.inner.require_ready()?;
        let slot = self.slot_in_profile(profile_id, slot_id)?;
        let host_reg = self.inner.host_gate.register()?;
        let control_reg = self.inner.control_gate.register()?;
        slot.redeliver_grant_material(
            &host_reg,
            &control_reg,
            &self.inner.clock_guard,
            self.inner.control_runtime_id,
            grant_id,
        )
    }

    /// Per-row host onboarding (`ApproveConfigTargets`, max 8 rows per batch) (`04-protocol.md` §1).
    ///
    /// Each row independently creates a new setting, backing slot, and initial grant bound to its
    /// exact `offerId` and target (with `settingId` inside `BindingConfirmation`). Any failing row
    /// leaves zero half-created settings, slots, grants, or used-identity entries while preserving
    /// committed rows and never mutating user selection.
    pub fn approve_config_targets(
        &self,
        rows: Vec<ConfigTargetRowSpec>,
    ) -> Result<Vec<Result<ApprovedConfigTargetRow, NexusError>>, NexusError> {
        self.inner.require_ready()?;
        if rows.is_empty() {
            return Err(NexusError::InvalidArgument);
        }
        if rows.len() > MAX_ONBOARDING_BATCH_ROWS {
            return Err(NexusError::LimitExceeded);
        }

        let mut results = Vec::with_capacity(rows.len());
        for row in rows {
            results.push(self.approve_single_onboarding_row(row));
        }
        Ok(results)
    }

    fn approve_single_onboarding_row(
        &self,
        row: ConfigTargetRowSpec,
    ) -> Result<ApprovedConfigTargetRow, NexusError> {
        self.inner.require_ready()?;
        row.offer.validate()?;
        row.binding.validate()?;
        row.access_policy.validate()?;
        row.capabilities.validate()?;
        if row.offer.control_runtime() != self.inner.control_runtime_id {
            return Err(NexusError::Forbidden);
        }
        if !row.access_policy.pair || !row.capabilities.allowed_by_policy(row.access_policy) {
            return Err(NexusError::Forbidden);
        }
        if row.capabilities.requires_binding_confirmation() && row.binding_disclosure.is_none() {
            return Err(NexusError::Forbidden);
        }
        if let Some(disclosure) = &row.binding_disclosure {
            validate_binding_disclosure(disclosure)?;
        }
        for model in &row.initial_models {
            model.validate_against(&row.binding)?;
        }

        let profile = self
            .inner
            .profiles
            .get(&row.profile_id)
            .ok_or(NexusError::NotFound)?;

        let host_reg = self.inner.host_gate.register()?;
        let control_reg = self.inner.control_gate.register()?;

        // Reserve grant pool and prepare objects outside locks.
        let grant_pool_lease = self
            .inner
            .grant_pool
            .try_reserve()
            .map_err(|_| NexusError::LimitExceeded)?;

        // Check slot table capacity before issuing IDs.
        {
            let slots_guard = self
                .inner
                .slots
                .read()
                .map_err(|_| NexusError::Unavailable)?;
            if slots_guard.len() >= MAX_SLOTS_PER_HOST {
                return Err(NexusError::LimitExceeded);
            }
        }

        // Lock order: pairing_coordinator -> profile -> new slot -> dual permits.
        let mut coord = self
            .inner
            .coordinator
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        if !coord.identity_is_unused(row.offer.offer_id, row.offer.client_leaf_sha256) {
            return Err(NexusError::Forbidden);
        }
        if !coord.has_used_identity_capacity() {
            return Err(NexusError::LimitExceeded);
        }

        let slot_id = SlotId::from_bytes(
            self.inner
                .issued_slot_ids
                .issue()
                .map_err(|_| NexusError::LimitExceeded)?,
        );
        let setting_id = SettingId::from_bytes(next_unique_bytes());
        let grant_id = GrantId::from_bytes(
            self.inner
                .issued_grant_ids
                .issue()
                .map_err(|_| NexusError::LimitExceeded)?,
        );

        let material = build_approved_material(
            self.inner.control_runtime_id,
            &row.profile_id,
            slot_id,
            grant_id,
            &row.offer,
            row.capabilities,
            row.grant_ttl_ms,
            &self.inner.server_ca_der,
            self.inner.server_leaf_sha256,
            row.binding_disclosure.as_ref(),
            Some(&row.binding),
            Some(setting_id),
        )?;
        let prepared = PreparedGrantApproval::new(grant_id, material.clone(), grant_pool_lease);

        let slot_spec = SlotSpec {
            profile_id: row.profile_id.clone(),
            binding_id: row.binding.binding_id,
            provider_id: row.binding.provider_id.clone(),
            endpoint_id: row.binding.endpoint_id.clone(),
            slot_label: row.slot_label,
            auth_mode: row.binding.auth_mode,
            access_policy: row.access_policy,
        };
        let slot = Arc::new(SlotCore::new(
            self.inner.host_run_id,
            slot_id,
            slot_spec,
            Arc::clone(&self.inner.host_gate),
        )?);

        // Build model map outside profile lock.
        let issued_models = IssuedIdRegistry::new(MAX_ISSUED_SLOT_IDS_PER_HOST);
        let mut model_map = BTreeMap::new();
        let mut model_entry_ids = Vec::with_capacity(row.initial_models.len());
        for model_spec in row.initial_models {
            let model_id = ModelEntryId::from_bytes(issued_models.issue()?);
            model_entry_ids.push(model_id);
            model_map.insert(
                model_id,
                ModelEntry {
                    model_entry_id: model_id,
                    provider_model_id: model_spec.provider_model_id,
                    label: model_spec.label,
                    operations: model_spec.operations,
                    enabled: model_spec.enabled,
                },
            );
        }

        // Commit initial grant on the new slot before publishing into profile/slots maps.
        // If anything fails here, nothing is published to profiles, slots, or used_offers!
        let slot_rev = slot.commit_initial_onboarding_grant(
            &host_reg,
            &control_reg,
            &self.inner.clock_guard,
            self.inner.control_runtime_id,
            row.offer.client_leaf_sha256,
            row.capabilities,
            row.grant_ttl_ms,
            row.binding_disclosure.is_some(),
            prepared,
        )?;

        // Check slot capacity under write lock, then publish setting and slot atomically.
        {
            let mut profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
            let mut slots_guard = self
                .inner
                .slots
                .write()
                .map_err(|_| NexusError::Unavailable)?;
            if slots_guard.len() >= MAX_SLOTS_PER_HOST {
                return Err(NexusError::LimitExceeded);
            }
            profile_inner.settings.insert(
                setting_id,
                SettingEntry {
                    setting_id,
                    slot_id,
                    binding: row.binding,
                    label: row.setting_label,
                    setting_rev: 0,
                    dispatch_rev: 0,
                    local_disabled: false,
                    models: model_map,
                    issued_models,
                },
            );
            slots_guard.insert(slot_id, slot);
        }

        coord.record_used_identity(row.offer.offer_id, row.offer.client_leaf_sha256);
        drop(coord);
        self.inner.subscriptions.notify_change();

        Ok(ApprovedConfigTargetRow {
            profile_id: row.profile_id,
            setting_id,
            slot_id,
            model_entry_ids,
            grant_id,
            slot_rev,
            material,
        })
    }

    /// Accepts a new incoming control connection into the 4-slot pre-binding pool (`04-protocol.md` §7).
    ///
    /// Returns [`NexusError::ConnectionClosed`] when the pre-binding pool is full so the caller
    /// closes the connection immediately before handshake/binding.
    pub fn accept_connection(&self) -> Result<u64, NexusError> {
        self.inner.require_ready()?;
        let lease = self
            .inner
            .prebind_pool
            .try_reserve()
            .map_err(|_| NexusError::ConnectionClosed)?;
        let conn_id = self.inner.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let mut coord = self
            .inner
            .coordinator
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        coord
            .prebind_connections
            .insert(conn_id, PrebindEntry { _lease: lease });
        Ok(conn_id)
    }

    /// Rejects a non-`BindTarget` first request on a pre-binding connection, closing it and
    /// releasing its pre-binding pool slot (`Contracts/0/pairing.md`).
    pub fn reject_non_bind_first_request(&self, conn_id: u64) -> NexusError {
        if let Ok(mut coord) = self.inner.coordinator.lock() {
            coord.prebind_connections.remove(&conn_id);
        }
        NexusError::ConnectionClosed
    }

    /// Processes the mandatory `BindTarget` first request, transitioning `conn_id` from the
    /// 4-slot pre-binding pool into the 12-slot bound pool (at most 1 bound connection per grant).
    pub fn bind_target(
        &self,
        conn_id: u64,
        peer: Option<VerifiedPeerIdentity>,
        target: TargetAddress,
        grant_id: GrantId,
    ) -> Result<(), NexusError> {
        let prebind = {
            let mut coord = self
                .inner
                .coordinator
                .lock()
                .map_err(|_| NexusError::Unavailable)?;
            coord
                .prebind_connections
                .remove(&conn_id)
                .ok_or(NexusError::ConnectionClosed)?
        };
        // Hold `prebind` until we finish or exit so any failure releases it immediately.
        let _prebind_guard = prebind;

        self.inner.require_ready()?;
        let peer = peer.ok_or(NexusError::ConnectionClosed)?;
        if peer.control_runtime() != self.inner.control_runtime_id
            || target.control_runtime() != self.inner.control_runtime_id
        {
            return Err(NexusError::Forbidden);
        }

        let slot = self
            .slot_in_profile(&target.profile_id, target.slot_id)
            .map_err(|_| NexusError::Forbidden)?;
        let host_reg = self.inner.host_gate.register()?;
        let control_reg = self.inner.control_gate.register()?;

        // Authorize exact (control_runtime, peer, target, grant) before taking bound pool slot.
        slot.authorize_bind_target(
            &host_reg,
            &control_reg,
            &self.inner.clock_guard,
            peer,
            grant_id,
        )?;

        let mut coord = self
            .inner
            .coordinator
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        // Enforce at most 1 bound connection per grant without evicting the existing one.
        if coord
            .bound_connections
            .values()
            .any(|entry| entry.grant_id == grant_id)
        {
            return Err(NexusError::Busy);
        }
        let bound_lease = self
            .inner
            .bound_pool
            .try_reserve()
            .map_err(|_| NexusError::Busy)?;
        coord.bound_connections.insert(
            conn_id,
            BoundEntry {
                target,
                grant_id,
                peer,
                _lease: bound_lease,
            },
        );
        Ok(())
    }

    /// Disconnects a pre-binding or bound connection, releasing its connection pool slot without
    /// revoking the grant or its active lease (`04-protocol.md` §7).
    pub fn disconnect(&self, conn_id: u64) {
        if let Ok(mut coord) = self.inner.coordinator.lock() {
            coord.prebind_connections.remove(&conn_id);
            coord.bound_connections.remove(&conn_id);
        }
    }

    /// Executes `GetSlot` on a bound connection (`Contracts/0/slot-snapshot.md`).
    pub fn get_slot(
        &self,
        conn_id: u64,
        target: &TargetAddress,
        grant_id: GrantId,
    ) -> Result<ExternalSlotSnapshot, NexusError> {
        self.inner.require_ready()?;
        let peer = self.verify_bound_connection(conn_id, target, grant_id)?;
        let slot = self
            .slot_in_profile(&target.profile_id, target.slot_id)
            .map_err(|_| NexusError::Forbidden)?;
        let host_reg = self.inner.host_gate.register()?;
        let control_reg = self.inner.control_gate.register()?;
        slot.external_get_slot(
            &host_reg,
            &control_reg,
            &self.inner.clock_guard,
            peer,
            grant_id,
            &self.inner.host_meta,
        )
    }

    /// Executes `Acquire` on a bound connection (`04-protocol.md` §3, §5).
    #[allow(clippy::too_many_arguments)]
    pub fn acquire(
        &self,
        conn_id: u64,
        target: &TargetAddress,
        grant_id: GrantId,
        seq: u64,
        if_rev: u64,
        mode: AcquireMode,
        ttl_ms: u32,
        api_key: SecretInput<'_>,
        processing_deadline_ms: Option<u64>,
    ) -> Result<OperationQueryResult, NexusError> {
        self.inner.require_ready()?;
        if seq == 0 {
            return Err(NexusError::InvalidArgument);
        }
        validate_lease_ttl_ms(ttl_ms)?;
        let peer = self.verify_bound_connection(conn_id, target, grant_id)?;
        let mac = self
            .inner
            .mac_key
            .mac_acquire(target, grant_id, seq, if_rev, mode, ttl_ms, &api_key)?;
        let secret = SecretBuffer::from_input(api_key);
        let lease_id = LeaseId::from_bytes(
            self.inner
                .issued_lease_ids
                .issue()
                .map_err(|_| NexusError::LimitExceeded)?,
        );
        let slot = self
            .slot_in_profile(&target.profile_id, target.slot_id)
            .map_err(|_| NexusError::Forbidden)?;
        let host_reg = self.inner.host_gate.register()?;
        let control_reg = self.inner.control_gate.register()?;
        let res = slot.external_credential_write(
            &host_reg,
            &control_reg,
            &self.inner.clock_guard,
            peer,
            grant_id,
            seq,
            if_rev,
            mac,
            processing_deadline_ms,
            ExternalWriteCommand::Acquire {
                mode,
                ttl_ms,
                lease_id,
                secret,
            },
        )?;
        self.inner.subscriptions.notify_change();
        Ok(res)
    }

    /// Executes `Rotate` on a bound connection (`04-protocol.md` §3, §5).
    #[allow(clippy::too_many_arguments)]
    pub fn rotate(
        &self,
        conn_id: u64,
        target: &TargetAddress,
        grant_id: GrantId,
        seq: u64,
        if_rev: u64,
        lease_id: LeaseId,
        api_key: SecretInput<'_>,
        processing_deadline_ms: Option<u64>,
    ) -> Result<OperationQueryResult, NexusError> {
        self.inner.require_ready()?;
        if seq == 0 {
            return Err(NexusError::InvalidArgument);
        }
        let peer = self.verify_bound_connection(conn_id, target, grant_id)?;
        let mac = self
            .inner
            .mac_key
            .mac_rotate(target, grant_id, seq, if_rev, lease_id, &api_key)?;
        let secret = SecretBuffer::from_input(api_key);
        let slot = self
            .slot_in_profile(&target.profile_id, target.slot_id)
            .map_err(|_| NexusError::Forbidden)?;
        let host_reg = self.inner.host_gate.register()?;
        let control_reg = self.inner.control_gate.register()?;
        let res = slot.external_credential_write(
            &host_reg,
            &control_reg,
            &self.inner.clock_guard,
            peer,
            grant_id,
            seq,
            if_rev,
            mac,
            processing_deadline_ms,
            ExternalWriteCommand::Rotate { lease_id, secret },
        )?;
        self.inner.subscriptions.notify_change();
        Ok(res)
    }

    /// Executes `Renew` on a bound connection (`04-protocol.md` §3, §5).
    #[allow(clippy::too_many_arguments)]
    pub fn renew(
        &self,
        conn_id: u64,
        target: &TargetAddress,
        grant_id: GrantId,
        seq: u64,
        if_rev: u64,
        lease_id: LeaseId,
        ttl_ms: u32,
        processing_deadline_ms: Option<u64>,
    ) -> Result<OperationQueryResult, NexusError> {
        self.inner.require_ready()?;
        if seq == 0 {
            return Err(NexusError::InvalidArgument);
        }
        validate_lease_ttl_ms(ttl_ms)?;
        let peer = self.verify_bound_connection(conn_id, target, grant_id)?;
        let mac = self
            .inner
            .mac_key
            .mac_renew(target, grant_id, seq, if_rev, lease_id, ttl_ms)?;
        let slot = self
            .slot_in_profile(&target.profile_id, target.slot_id)
            .map_err(|_| NexusError::Forbidden)?;
        let host_reg = self.inner.host_gate.register()?;
        let control_reg = self.inner.control_gate.register()?;
        let res = slot.external_credential_write(
            &host_reg,
            &control_reg,
            &self.inner.clock_guard,
            peer,
            grant_id,
            seq,
            if_rev,
            mac,
            processing_deadline_ms,
            ExternalWriteCommand::Renew { lease_id, ttl_ms },
        )?;
        self.inner.subscriptions.notify_change();
        Ok(res)
    }

    /// Executes `Release` on a bound connection (`04-protocol.md` §3, §5).
    #[allow(clippy::too_many_arguments)]
    pub fn release(
        &self,
        conn_id: u64,
        target: &TargetAddress,
        grant_id: GrantId,
        seq: u64,
        if_rev: u64,
        lease_id: LeaseId,
        processing_deadline_ms: Option<u64>,
    ) -> Result<OperationQueryResult, NexusError> {
        self.inner.require_ready()?;
        if seq == 0 {
            return Err(NexusError::InvalidArgument);
        }
        let peer = self.verify_bound_connection(conn_id, target, grant_id)?;
        let mac = self
            .inner
            .mac_key
            .mac_release(target, grant_id, seq, if_rev, lease_id)?;
        let slot = self
            .slot_in_profile(&target.profile_id, target.slot_id)
            .map_err(|_| NexusError::Forbidden)?;
        let host_reg = self.inner.host_gate.register()?;
        let control_reg = self.inner.control_gate.register()?;
        let res = slot.external_credential_write(
            &host_reg,
            &control_reg,
            &self.inner.clock_guard,
            peer,
            grant_id,
            seq,
            if_rev,
            mac,
            processing_deadline_ms,
            ExternalWriteCommand::Release { lease_id },
        )?;
        self.inner.subscriptions.notify_change();
        Ok(res)
    }

    /// Executes `GetOperation(seq)` on a bound connection (`04-protocol.md` §5).
    pub fn get_operation(
        &self,
        conn_id: u64,
        target: &TargetAddress,
        grant_id: GrantId,
        seq: u64,
    ) -> Result<OperationQueryResult, NexusError> {
        self.inner.require_ready()?;
        let peer = self.verify_bound_connection(conn_id, target, grant_id)?;
        let slot = self
            .slot_in_profile(&target.profile_id, target.slot_id)
            .map_err(|_| NexusError::Forbidden)?;
        let host_reg = self.inner.host_gate.register()?;
        let control_reg = self.inner.control_gate.register()?;
        slot.external_get_operation(
            &host_reg,
            &control_reg,
            &self.inner.clock_guard,
            peer,
            grant_id,
            seq,
        )
    }

    /// Trusted host approval for one single-use external `GetKey` delivery (`ApproveKeyRead`).
    pub fn approve_key_read(
        &self,
        profile_id: &ProfileId,
        slot_id: SlotId,
        grant_id: GrantId,
        expected_policy_rev: u64,
        expected_credential_rev: u64,
    ) -> Result<KeyReadApprovalToken, NexusError> {
        self.inner.require_ready()?;
        let slot = self.slot_in_profile(profile_id, slot_id)?;
        let host_reg = self.inner.host_gate.register()?;
        let control_reg = self.inner.control_gate.register()?;
        let read_id = ReadId::from_bytes(
            self.inner
                .issued_read_ids
                .issue()
                .map_err(|_| NexusError::LimitExceeded)?,
        );
        slot.approve_external_key_read(
            &host_reg,
            &control_reg,
            &self.inner.clock_guard,
            self.inner.control_runtime_id,
            grant_id,
            read_id,
            expected_policy_rev,
            expected_credential_rev,
        )
    }

    /// Cancels a pending single-use `GetKey` approval on a grant.
    pub fn cancel_key_read(
        &self,
        profile_id: &ProfileId,
        slot_id: SlotId,
        grant_id: GrantId,
        read_id: ReadId,
    ) -> Result<bool, NexusError> {
        let slot = self.slot_in_profile(profile_id, slot_id)?;
        slot.cancel_external_key_read(self.inner.control_runtime_id, grant_id, read_id)
    }

    /// First `GetKey` fence on a bound connection (`Contracts/0/get-key.md` §3).
    ///
    /// Reserves bounded external-read and audit slots lock-outside, checks authorization &
    /// approval BEFORE capacity inside the slot lock, and atomically consumes the approval
    /// and records the "permitted return" audit event.
    pub fn commit_get_key(
        &self,
        conn_id: u64,
        target: &TargetAddress,
        grant_id: GrantId,
        read_id: ReadId,
        expected_credential_rev: u64,
    ) -> Result<PreparedExternalKeyRead, NexusError> {
        self.inner.require_ready()?;
        let peer = self.verify_bound_connection(conn_id, target, grant_id)?;
        let slot = self
            .slot_in_profile(&target.profile_id, target.slot_id)
            .map_err(|_| NexusError::Forbidden)?;
        let host_reg = self.inner.host_gate.register()?;
        let control_reg = self.inner.control_gate.register()?;

        let read_lease = self.inner.external_key_read_pool.try_reserve().ok();
        let audit_lease = self.inner.audit_pool.try_reserve().ok();

        let (prepared, audit_event) = slot.commit_external_key_read(
            &host_reg,
            &control_reg,
            &self.inner.clock_guard,
            conn_id,
            peer,
            grant_id,
            read_id,
            expected_credential_rev,
            read_lease,
            audit_lease,
        )?;
        if let Ok(mut coord) = self.inner.coordinator.lock() {
            coord.record_audit_event(audit_event);
        }
        Ok(prepared)
    }

    /// Second `GetKey` send-admission fence right before TLS handoff (`Contracts/0/get-key.md` §4).
    ///
    /// On any failure, zeroizes the secret buffer, disconnects the bound connection, keeps
    /// the approval consumed, and returns [`NexusError::ConnectionClosed`].
    pub fn handoff_get_key<const N: usize>(
        &self,
        target: &TargetAddress,
        prepared: &mut PreparedExternalKeyRead,
        out: &mut RevealBuffer<N>,
    ) -> Result<usize, NexusError> {
        out.clear();
        let conn_id = prepared.connection_id();
        let grant_id = prepared.grant_id();
        let conn_still_bound = self
            .verify_bound_connection(conn_id, target, grant_id)
            .is_ok();

        let Ok(slot) = self.slot_in_profile(&target.profile_id, target.slot_id) else {
            prepared.cancel_and_clear();
            self.disconnect(conn_id);
            return Err(NexusError::ConnectionClosed);
        };
        let (Ok(host_reg), Ok(control_reg)) = (
            self.inner.host_gate.register(),
            self.inner.control_gate.register(),
        ) else {
            prepared.cancel_and_clear();
            self.disconnect(conn_id);
            return Err(NexusError::ConnectionClosed);
        };

        let res = slot.handoff_external_key_read(
            &host_reg,
            &control_reg,
            &self.inner.clock_guard,
            prepared,
            conn_still_bound,
            out,
        );
        if res.is_err() {
            self.disconnect(conn_id);
        }
        res
    }

    /// Drains recorded `GetKey` audit events ("permitted return") for trusted host inspection.
    pub fn drain_key_read_audit_events(&self) -> Result<Vec<KeyReadAuditEvent>, NexusError> {
        let mut coord = self
            .inner
            .coordinator
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        Ok(coord.audit_events.drain(..).collect())
    }

    /// Returns the number of currently active bound connections (for observability/tests).
    #[must_use]
    pub fn bound_connection_count(&self) -> usize {
        self.inner
            .coordinator
            .lock()
            .map(|c| c.bound_connections.len())
            .unwrap_or(0)
    }

    /// Returns the number of currently active pre-binding connections (for observability/tests).
    #[must_use]
    pub fn prebind_connection_count(&self) -> usize {
        self.inner
            .coordinator
            .lock()
            .map(|c| c.prebind_connections.len())
            .unwrap_or(0)
    }

    /// Test helper to exercise the bounded `used_offers` / `used_client_leaves` hard limit.
    pub fn set_max_used_identities_for_test(&self, max: usize) -> Result<(), NexusError> {
        let mut coord = self
            .inner
            .coordinator
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        coord.max_used_identities = max;
        Ok(())
    }

    /// Acquires a control registration and dispatch pool lease for a control-dependent attempt.
    pub(crate) fn reserve_dispatch_control(
        &self,
    ) -> Result<
        (
            ControlRuntimeId,
            Registration,
            PoolLease,
            Arc<ControlClockGuard>,
        ),
        NexusError,
    > {
        self.inner.require_ready()?;
        let reg = self.inner.control_gate.register()?;
        let lease = self.inner.control_dispatch_pool.try_reserve()?;
        Ok((
            self.inner.control_runtime_id,
            reg,
            lease,
            Arc::clone(&self.inner.clock_guard),
        ))
    }

    /// Acquires a short-lived control registration for trusted local reveal of a `Leased` slot.
    pub(crate) fn register_control_op(
        &self,
    ) -> Result<(ControlRuntimeId, Registration, Arc<ControlClockGuard>), NexusError> {
        self.inner.require_ready()?;
        let reg = self.inner.control_gate.register()?;
        Ok((
            self.inner.control_runtime_id,
            reg,
            Arc::clone(&self.inner.clock_guard),
        ))
    }

    fn verify_bound_connection(
        &self,
        conn_id: u64,
        target: &TargetAddress,
        grant_id: GrantId,
    ) -> Result<VerifiedPeerIdentity, NexusError> {
        let coord = self
            .inner
            .coordinator
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        let entry = coord
            .bound_connections
            .get(&conn_id)
            .ok_or(NexusError::Forbidden)?;
        if entry.target != *target || entry.grant_id != grant_id {
            return Err(NexusError::Forbidden);
        }
        Ok(entry.peer)
    }

    fn slot_in_profile(
        &self,
        profile_id: &ProfileId,
        slot_id: SlotId,
    ) -> Result<Arc<SlotCore>, NexusError> {
        let guard = self
            .inner
            .slots
            .read()
            .map_err(|_| NexusError::Unavailable)?;
        let slot = guard.get(&slot_id).ok_or(NexusError::NotFound)?;
        if &slot.spec().profile_id != profile_id {
            return Err(NexusError::WrongTarget);
        }
        Ok(Arc::clone(slot))
    }

    fn find_setting_binding_for_slot(
        &self,
        profile_id: &ProfileId,
        slot_id: SlotId,
    ) -> Result<Option<ProviderBinding>, NexusError> {
        let profile = self
            .inner
            .profiles
            .get(profile_id)
            .ok_or(NexusError::NotFound)?;
        let inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
        Ok(inner
            .settings
            .values()
            .find(|entry| entry.slot_id == slot_id)
            .map(|entry| entry.binding.clone()))
    }
}

/// Control-epoch attachment carried by a [`crate::PreparedAttempt`] when targeting a `Leased` slot.
pub(crate) struct PreparedControlAttempt {
    pub(crate) control_runtime: ControlRuntimeId,
    pub(crate) control_registration: Registration,
    pub(crate) _control_attempt_lease: PoolLease,
    pub(crate) clock_guard: Arc<ControlClockGuard>,
}

impl PreparedControlAttempt {
    pub(crate) fn as_admission_context(&self) -> ControlAdmissionContext<'_> {
        ControlAdmissionContext {
            control_registration: &self.control_registration,
            control_runtime: self.control_runtime,
            clock: &self.clock_guard,
        }
    }
}

fn validate_binding_disclosure(disclosure: &BindingDisclosureSpec) -> Result<(), NexusError> {
    if disclosure.audience.is_empty() || disclosure.audience.len() > 128 {
        return Err(NexusError::InvalidArgument);
    }
    if let Some(scope) = &disclosure.scope {
        if scope.is_empty() || scope.len() > 128 {
            return Err(NexusError::InvalidArgument);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn build_approved_material(
    control_runtime: ControlRuntimeId,
    profile_id: &ProfileId,
    slot_id: SlotId,
    grant_id: GrantId,
    offer: &PairingOffer,
    capabilities: GrantCapabilities,
    grant_ttl_ms: u64,
    server_ca_der: &[u8],
    server_leaf_sha256: CertFingerprint,
    disclosure: Option<&BindingDisclosureSpec>,
    provider_binding: Option<&ProviderBinding>,
    setting_id: Option<SettingId>,
) -> Result<ApprovedGrantMaterial, NexusError> {
    let approval = PairingApproval {
        offer_id: offer.offer_id,
        instance_id: control_runtime.instance_id,
        epoch: control_runtime.epoch,
        profile_id: profile_id.clone(),
        slot_id,
        grant_id,
        capabilities,
        grant_ttl_ms,
        server_ca_der: server_ca_der.to_vec(),
        server_leaf_sha256,
    };
    approval.validate()?;

    let binding_confirmation = match disclosure {
        Some(spec) => {
            let binding = provider_binding.ok_or(NexusError::NotFound)?;
            let conf = BindingConfirmation {
                offer_id: offer.offer_id,
                instance_id: control_runtime.instance_id,
                epoch: control_runtime.epoch,
                profile_id: profile_id.clone(),
                slot_id,
                grant_id,
                binding_id: binding.binding_id,
                audience: spec.audience.clone(),
                base_url: binding.destination.clone(),
                dialect: spec.dialect.clone(),
                api_version: spec.api_version.clone(),
                auth_scheme: spec.auth_scheme,
                scope: spec.scope.clone(),
                tls_boundary: spec.tls_boundary,
                setting_id,
            };
            conf.validate()?;
            Some(conf)
        }
        None => None,
    };

    Ok(ApprovedGrantMaterial {
        approval,
        binding_confirmation,
    })
}
