use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ops::Bound::{Excluded, Unbounded};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use zeroize::Zeroize;

use keynexus_core::control::{
    ExternalSettingGrantContext, KeyReadConnection, OnboardingWindow, PairingDisclosure,
    pairing_material_digest,
};
use keynexus_core::{
    BoundedPool, ConfirmationMatch, ControlClockGuard, EpochMacKey, ExternalWriteCommand,
    HostSlotMetadata, MonotonicClock, OperationReceipt, PendingConfirmationInfo, PoolLease,
    PreparedExternalKeyRead, PreparedGrantApproval, Registration, RevealBuffer, RuntimeGate,
    SecretBuffer, SecretInput, SlotCore, WriteMethodKind, acquire_dual_permits,
    validate_lease_ttl_ms,
};
use keynexus_types::limits::{
    CONTROL_BOUND_IDLE_TIMEOUT_MS, CONTROL_BOUND_MAX_LIFETIME_MS, CONTROL_PREBIND_TIMEOUT_MS,
    CURSOR_TTL_MS, MAX_ACTIVE_CURSOR_CHAINS_PER_GRANT, MAX_BOUND_CONNECTIONS, MAX_CA_DER_BYTES,
    MAX_CONTROL_DISPATCH_ATTEMPTS, MAX_CONTROL_REGISTRATIONS, MAX_EXTERNAL_GET_KEY_CONCURRENT,
    MAX_GRANTS_PER_INSTANCE, MAX_ISSUED_GRANT_IDS_PER_EPOCH, MAX_ISSUED_LEASE_IDS_PER_EPOCH,
    MAX_ISSUED_READ_IDS_PER_EPOCH, MAX_ISSUED_SLOT_IDS_PER_HOST, MAX_KEY_READ_AUDIT_EVENTS,
    MAX_ONBOARDING_BATCH_ROWS, MAX_PAGE_RESULT_BYTES, MAX_PREBIND_CONNECTIONS, MAX_SLOTS_PER_HOST,
    MAX_USED_IDENTITIES_PER_EPOCH,
};
use keynexus_types::{
    AcquireMode, ApprovedGrantMaterial, AuthScheme, BindingConfirmation, CatalogEvidence,
    CertFingerprint, ConfirmationTicketId, ControlResourceWatermarks, ControlRuntimeId,
    DirectedTarget, DisplayLabel, EpochId, ExternalModelProjection, ExternalSettingModelsPage,
    ExternalSettingProjection, ExternalSettingsPage, ExternalSlotSnapshot, GrantCapabilities,
    GrantId, HostAuditAction, HostAuditActor, HostAuditEvent, HostAuditOutcome, HostRunId,
    InstanceId, KeyReadApprovalToken, KeyReadAuditEvent, LeaseId, ModelEntryId, NexusError,
    OfferId, OperationOutcome, OperationQueryResult, OwnerId, PairingApproval, PairingOffer,
    ProfileId, ProviderBinding, ProviderId, ReadId, RegistryCandidate, RuntimeLifecycleState,
    SettingChange, SettingId, SettingOwner, ShutdownDeadline, SlotAccessPolicy, SlotId, SlotLabel,
    SlotSpec, TargetAddress, TlsBoundary, VerifiedPeerIdentity, VersionLabel,
    validate_cursor_token, validate_page_limit,
};

use crate::audit::BoundedHostAuditLog;
use crate::directory::{
    ModelEntry, ModelSpec, PageVersion, ProfileDirectory, ProfileInner, SettingEntry,
    external_model_projection,
};
use crate::id_gen::{IssuedIdRegistry, next_sequence, random_id};
use crate::shutdown::{ShutdownCompletion, for_each_shutdown_slot};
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

impl<'a> From<&'a BindingDisclosureSpec> for PairingDisclosure<'a> {
    /// <summary>确认时固定宿主展示的完整内容，不只记录是否提供说明。</summary>
    fn from(spec: &'a BindingDisclosureSpec) -> Self {
        Self {
            audience: &spec.audience,
            dialect: &spec.dialect,
            api_version: spec.api_version.as_ref(),
            auth_scheme: spec.auth_scheme,
            scope: spec.scope.as_deref(),
            tls_boundary: spec.tls_boundary,
        }
    }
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
    prebind_deadline_ms: u64,
    _lease: Arc<PoolLease>,
}

/// <summary>调度守卫只预留一次派发机会，在守卫释放前不能再次派发。</summary>
#[derive(Clone, Copy, Eq, PartialEq)]
enum RequestState {
    Idle,
    Reserved,
    Dispatched,
}

struct BoundEntry {
    target: TargetAddress,
    grant_id: GrantId,
    peer: VerifiedPeerIdentity,
    request_state: RequestState,
    wire_turn: Option<u64>,
    read_slot: Arc<BoundedPool>,
    bound_max_deadline_ms: u64,
    idle_deadline_ms: u64,
    last_request_id: u64,
    _lease: Arc<PoolLease>,
}

impl BoundEntry {
    /// <summary>只向绑定的原目标和授权返回已经核验的对端。</summary>
    fn verified_peer(
        &self,
        target: &TargetAddress,
        grant_id: GrantId,
    ) -> Result<VerifiedPeerIdentity, NexusError> {
        if self.target != *target || self.grant_id != grant_id {
            return Err(NexusError::Forbidden);
        }
        Ok(self.peer)
    }

    /// <summary>守卫和读取可能按任意顺序释放。两者都结束后才允许下一次派发。</summary>
    fn has_in_flight_request(&self) -> bool {
        self.request_state != RequestState::Idle || self.read_slot.in_use() != 0
    }
}

/// <summary>同一次绑定从首帧预检到转池共用登记，退出时先释放控制登记。</summary>
pub(crate) struct BindingRegistration {
    conn_id: u64,
    control: Registration,
    host: Registration,
}

struct PairingCoordinator {
    used_offers: HashSet<OfferId>,
    // 已用记录只定位原槽及授权，撤权后仍防重用。证书字节只随活跃授权保存。
    used_client_leaves: HashMap<CertFingerprint, (SlotId, GrantId)>,
    max_used_identities: usize,
    prebind_connections: BTreeMap<u64, PrebindEntry>,
    bound_connections: BTreeMap<u64, BoundEntry>,
    audit_events: VecDeque<(KeyReadAuditEvent, PoolLease)>,
    prebind_timeouts_reaped: u64,
    bound_timeouts_reaped: u64,
}

impl PairingCoordinator {
    fn new() -> Self {
        Self {
            used_offers: HashSet::new(),
            used_client_leaves: HashMap::new(),
            max_used_identities: MAX_USED_IDENTITIES_PER_EPOCH,
            prebind_connections: BTreeMap::new(),
            bound_connections: BTreeMap::new(),
            audit_events: VecDeque::with_capacity(MAX_KEY_READ_AUDIT_EVENTS),
            prebind_timeouts_reaped: 0,
            bound_timeouts_reaped: 0,
        }
    }

    fn reap_expired(&mut self, sample: keynexus_core::ClockSample) -> (usize, usize) {
        let before_prebind = self.prebind_connections.len();
        self.prebind_connections
            .retain(|_, entry| sample.is_before(entry.prebind_deadline_ms));
        let reaped_prebind = before_prebind - self.prebind_connections.len();

        let before_bound = self.bound_connections.len();
        self.bound_connections.retain(|_, entry| {
            sample.is_before(entry.bound_max_deadline_ms)
                && sample.is_before(entry.idle_deadline_ms)
        });
        let reaped_bound = before_bound - self.bound_connections.len();

        self.prebind_timeouts_reaped = self
            .prebind_timeouts_reaped
            .saturating_add(reaped_prebind as u64);
        self.bound_timeouts_reaped = self
            .bound_timeouts_reaped
            .saturating_add(reaped_bound as u64);
        (reaped_prebind, reaped_bound)
    }

    fn identity_is_unused(&self, offer_id: OfferId, leaf: CertFingerprint) -> bool {
        !self.used_offers.contains(&offer_id) && !self.used_client_leaves.contains_key(&leaf)
    }

    fn has_used_identity_capacity(&self) -> bool {
        self.used_offers.len() < self.max_used_identities
            && self.used_client_leaves.len() < self.max_used_identities
    }

    fn record_used_identity(
        &mut self,
        offer_id: OfferId,
        leaf: CertFingerprint,
        slot_id: SlotId,
        grant_id: GrantId,
    ) {
        self.used_offers.insert(offer_id);
        self.used_client_leaves.insert(leaf, (slot_id, grant_id));
    }

    fn record_audit_event(&mut self, event: KeyReadAuditEvent, lease: PoolLease) {
        debug_assert!(self.audit_events.len() < MAX_KEY_READ_AUDIT_EVENTS);
        self.audit_events.push_back((event, lease));
    }

    fn bound_peer(
        &self,
        conn_id: u64,
        target: &TargetAddress,
        grant_id: GrantId,
    ) -> Result<VerifiedPeerIdentity, NexusError> {
        self.bound_connections
            .get(&conn_id)
            .ok_or(NexusError::Forbidden)?
            .verified_peer(target, grant_id)
    }

    /// <summary>在连接状态锁内推进请求编号，两条路径返回拒绝或忙碌时仍消耗编号。</summary>
    fn advance_wire_id(
        &mut self,
        conn_id: u64,
        request_id: u64,
    ) -> Result<&mut BoundEntry, NexusError> {
        use std::collections::btree_map::Entry;

        let Entry::Occupied(entry) = self.bound_connections.entry(conn_id) else {
            return Err(NexusError::ConnectionClosed);
        };
        // Enforce strictly increasing positive wire request `id` per connection (`04-protocol.md` §2).
        if request_id <= entry.get().last_request_id {
            entry.remove();
            return Err(NexusError::ConnectionClosed);
        }
        // Advance `last_request_id` as soon as a valid increasing id is observed on an open
        // bound connection so a `FORBIDDEN` / `BUSY` reply cannot be followed by reusing `id`.
        let entry = entry.into_mut();
        entry.last_request_id = request_id;
        Ok(entry)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum CursorQueryScope {
    ListSettings,
    ListSettingModels(SettingId),
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct CursorScope {
    target: TargetAddress,
    grant_id: GrantId,
    query: CursorQueryScope,
}

impl CursorScope {
    /// <summary>在配置锁内按本链的查询范围读取可见代际，不可见的模型目录没有可续用的版本。</summary>
    fn visible_rev(
        &self,
        profile: &ProfileInner,
        runtime: ControlRuntimeId,
        owner: Option<OwnerId>,
    ) -> Option<PageVersion> {
        let setting = match self.query {
            CursorQueryScope::ListSettings => None,
            CursorQueryScope::ListSettingModels(id) => Some(id),
        };
        profile.page_version(self.target.slot_id, runtime, self.grant_id, owner, setting)
    }
}

/// <summary>页快照只保留前驱令牌和链号。续页不会更新首次签发时的截止时间。</summary>
struct PageCursor<'a> {
    scope: CursorScope,
    visible_rev: PageVersion,
    previous: Option<(&'a str, u64)>,
    after_id: Option<[u8; 16]>,
    deadline_ms: u64,
}

#[derive(Clone, Debug)]
struct CursorChainEntry {
    chain_id: u64,
    scope: CursorScope,
    visible_rev: PageVersion,
    after_id: [u8; 16],
    deadline_ms: u64,
}

struct CursorTable {
    next_chain_id: u64,
    by_token: BTreeMap<String, CursorChainEntry>,
}

impl CursorTable {
    fn new() -> Self {
        Self {
            next_chain_id: 1,
            by_token: BTreeMap::new(),
        }
    }

    fn clear_all(&mut self) {
        self.by_token.clear();
    }

    fn clear_grant(&mut self, grant_id: GrantId) {
        self.by_token
            .retain(|_, entry| entry.scope.grant_id != grant_id);
    }

    /// <summary>在同一配置快照下复核权限与时限，并原子完成续页、尾页回收或新链准入。</summary>
    fn finish_page(
        &mut self,
        page: PageCursor<'_>,
        profile: &ProfileInner,
        runtime: ControlRuntimeId,
        grant: ExternalSettingGrantContext,
        next: Option<(String, [u8; 16])>,
    ) -> Result<Option<String>, NexusError> {
        let PageCursor {
            scope,
            visible_rev,
            previous,
            deadline_ms,
            ..
        } = page;
        let current = scope.visible_rev(profile, runtime, grant.owner_id);
        if let Some((old, id)) = previous {
            if self
                .by_token
                .get(old)
                .is_none_or(|entry| entry.chain_id != id)
            {
                // 另一请求已推进旧链时也先遵守当前对象权限，不得移除后继令牌。
                return Err(if current.is_none() {
                    NexusError::Forbidden
                } else {
                    NexusError::CursorStale
                });
            }
        }
        if current != Some(visible_rev) || !grant.sample.is_before(deadline_ms) {
            if let Some((old, _)) = previous {
                self.by_token.remove(old);
            }
            // `Contracts/0/credential-responses.md`: `CURSOR_STALE` is allowed ONLY on continuation pages.
            return Err(if current.is_none() {
                NexusError::Forbidden
            } else if previous.is_some() {
                NexusError::CursorStale
            } else {
                NexusError::Busy
            });
        }
        let Some((token, after_id)) = next else {
            if let Some((old, _)) = previous {
                self.by_token.remove(old);
            }
            return Ok(None);
        };
        if self.by_token.contains_key(&token) {
            return Err(NexusError::Unavailable);
        }
        // Atomically consume previous token when continuing a chain so concurrent
        // requests with the same cursor cannot fork one chain into two active tokens.
        let chain_id = if let Some((old, id)) = previous {
            self.by_token.remove(old);
            id
        } else {
            // Prune expired chains for this grant first.
            // 同一授权最多两条链。仅在新开链时检查这两条链的当前权限和代际。
            let mut count = 0;
            self.by_token.retain(|_, entry| {
                if entry.scope.grant_id != scope.grant_id {
                    return true;
                }
                let valid = grant.sample.is_before(entry.deadline_ms)
                    && entry.scope.visible_rev(profile, runtime, grant.owner_id)
                        == Some(entry.visible_rev);
                count += usize::from(valid);
                valid
            });
            // Enforce at most `MAX_ACTIVE_CURSOR_CHAINS_PER_GRANT` (2) active chains per grant:
            // reject a new chain when full rather than evicting an active chain (`04-protocol.md` §7,
            // `Contracts/0/runtime-budgets.md`).
            if count >= MAX_ACTIVE_CURSOR_CHAINS_PER_GRANT {
                return Err(NexusError::Busy);
            }
            let id = self.next_chain_id;
            self.next_chain_id = id.checked_add(1).ok_or(NexusError::LimitExceeded)?;
            id
        };

        self.by_token.insert(
            token.clone(),
            CursorChainEntry {
                chain_id,
                scope,
                visible_rev,
                after_id,
                deadline_ms,
            },
        );
        Ok(Some(token))
    }
}

/// <summary>整批持有审核额度，覆盖等待中的行、已生成的材料和锁外回调。异常展开时也归还。</summary>
struct OnboardingRows<'a> {
    in_use: &'a AtomicUsize,
    count: usize,
}

impl<'a> OnboardingRows<'a> {
    /// <summary>按整批一次预约，避免并发批次各占部分名额后互相阻塞。</summary>
    fn reserve(in_use: &'a AtomicUsize, count: usize) -> Result<Self, NexusError> {
        let mut used = in_use.load(Ordering::Acquire);
        loop {
            let total = used
                .checked_add(count)
                .filter(|total| *total <= MAX_ONBOARDING_BATCH_ROWS)
                .ok_or(NexusError::Busy)?;
            match in_use.compare_exchange_weak(used, total, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => break,
                Err(current) => used = current,
            }
        }
        Ok(Self { in_use, count })
    }
}

impl Drop for OnboardingRows<'_> {
    /// <summary>不依赖协调锁、时钟或新登记，停机中也能归还本批额度。</summary>
    fn drop(&mut self) {
        let previous = self.in_use.fetch_sub(self.count, Ordering::AcqRel);
        debug_assert!(previous >= self.count);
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
    pub(crate) shutdown: ShutdownCompletion,
    pub(crate) clock_guard: Arc<ControlClockGuard>,
    pub(crate) mac_key: EpochMacKey,
    pub(crate) listener_ready: AtomicBool,
    onboarding_rows: AtomicUsize,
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
    pub(crate) issued_setting_ids: Arc<IssuedIdRegistry>,
    pub(crate) slots: Arc<RwLock<BTreeMap<SlotId, Arc<SlotCore>>>>,
    pub(crate) slot_bindings: Arc<RwLock<BTreeMap<SlotId, ProviderBinding>>>,
    pub(crate) profiles: Arc<BTreeMap<ProfileId, Arc<ProfileDirectory>>>,
    pub(crate) subscriptions: Arc<SubscriptionHub>,
    pub(crate) audit_log: Arc<BoundedHostAuditLog>,
    coordinator: Mutex<PairingCoordinator>,
    cursors: Mutex<CursorTable>,
    next_conn_id: AtomicU64,
    /// <summary>仅在单元测试观测最终双许可与就绪复核之间的宿主调用点。</summary>
    #[cfg(test)]
    final_bound_request_probe: Mutex<Option<Box<dyn FnOnce() + Send>>>,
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
        issued_setting_ids: Arc<IssuedIdRegistry>,
        slots: Arc<RwLock<BTreeMap<SlotId, Arc<SlotCore>>>>,
        slot_bindings: Arc<RwLock<BTreeMap<SlotId, ProviderBinding>>>,
        profiles: Arc<BTreeMap<ProfileId, Arc<ProfileDirectory>>>,
        subscriptions: Arc<SubscriptionHub>,
        audit_log: Arc<BoundedHostAuditLog>,
    ) -> Result<Arc<Self>, NexusError> {
        if config.server_ca_der.is_empty() || config.server_ca_der.len() > MAX_CA_DER_BYTES {
            return Err(NexusError::InvalidArgument);
        }
        let clock_guard = Arc::new(ControlClockGuard::verify_and_new_with_host_gate(
            config.clock,
            Some(Arc::clone(&host_gate)),
        )?);
        let mut mac_bytes = [0u8; 32];
        if getrandom::getrandom(&mut mac_bytes).is_err() {
            mac_bytes.zeroize();
            return Err(NexusError::Unavailable);
        }
        let mac_key = EpochMacKey::from_bytes(mac_bytes);
        mac_bytes.zeroize();

        let coordinator = Mutex::new(PairingCoordinator::new());
        drop(coordinator.lock());
        let cursors = Mutex::new(CursorTable::new());
        drop(cursors.lock());

        let inner = Arc::new(Self {
            host_run_id,
            control_runtime_id: ControlRuntimeId { instance_id, epoch },
            host_meta,
            registry_label: config.registry_label,
            server_ca_der: config.server_ca_der,
            server_leaf_sha256: config.server_leaf_sha256,
            host_gate,
            control_gate: RuntimeGate::new(MAX_CONTROL_REGISTRATIONS),
            shutdown: ShutdownCompletion::default(),
            clock_guard,
            mac_key,
            listener_ready: AtomicBool::new(false),
            onboarding_rows: AtomicUsize::new(0),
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
            issued_setting_ids,
            slots,
            slot_bindings,
            profiles,
            subscriptions,
            audit_log,
            coordinator,
            cursors,
            next_conn_id: AtomicU64::new(1),
            #[cfg(test)]
            final_bound_request_probe: Mutex::new(None),
        });
        let weak_inner = Arc::downgrade(&inner);
        let installed = inner.clock_guard.set_fault_handler(Arc::new(move || {
            if let Some(inner) = weak_inner.upgrade() {
                inner.request_stop();
            }
        }));
        debug_assert!(installed);
        Ok(inner)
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

    /// <summary>取出并执行一次性观测；正式构建不编译此入口，观测回调不跨退出保留。</summary>
    #[cfg(test)]
    fn observe_final_bound_request_permits(&self) {
        let observer = self.final_bound_request_probe.lock().unwrap().take();
        if let Some(observer) = observer {
            observer();
        }
    }

    pub(crate) fn request_stop(&self) {
        self.control_gate.request_stop();
        self.listener_ready.store(false, Ordering::Release);
    }

    pub(crate) fn stop(&self, deadline: ShutdownDeadline) -> Result<(), NexusError> {
        if self.host_gate.is_in_callback_scope() || self.control_gate.is_in_callback_scope() {
            return Err(NexusError::CallbackReentrancy);
        }
        let start = std::time::Instant::now();
        self.request_stop();
        self.control_gate.wait_drained(deadline)?;
        let remaining = deadline.as_duration().saturating_sub(start.elapsed());
        self.shutdown
            .finish(ShutdownDeadline::from_duration(remaining), || {
                self.clear_epoch()
            })
    }

    fn clear_epoch(&self) -> Result<(), NexusError> {
        for_each_shutdown_slot(&self.slots, |slot| {
            slot.clear_control_epoch(self.control_runtime_id)
        })?;

        {
            let mut coord = self
                .coordinator
                .lock()
                .map_err(|_| NexusError::Unavailable)?;
            coord.prebind_connections.clear();
            coord.bound_connections.clear();
        }
        self.cursors
            .lock()
            .map_err(|_| NexusError::Unavailable)?
            .clear_all();
        for profile in self.profiles.values() {
            profile.clear_control_epoch_acls(self.control_runtime_id)?;
        }
        self.subscriptions.notify_change();
        Ok(())
    }

    pub(crate) fn clear_grant_cursors(&self, grant_id: GrantId) {
        if let Ok(mut cursors) = self.cursors.lock() {
            cursors.clear_grant(grant_id);
        }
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
        self.inner
            .shutdown
            .state(self.inner.control_gate.is_stop_requested())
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
        if prepared != self.inner.control_runtime_id {
            return Err(NexusError::Unavailable);
        }
        let result = (|| {
            let host_reg = self.inner.host_gate.register_control_linked()?;
            let control_reg = self.inner.control_gate.register()?;
            let (_host, _control) = acquire_dual_permits(&host_reg, &control_reg)?;
            if self.inner.clock_guard.is_faulted() {
                return Err(NexusError::Unavailable);
            }
            self.inner.listener_ready.store(true, Ordering::Release);
            Ok(())
        })();
        result.map_err(|_| NexusError::Unavailable)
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

    /// Returns the non-secret [`DirectedTarget`] locator for trusted out-of-band pairing
    /// (`Contracts/0/pairing.md`).
    ///
    /// Available whenever this control epoch is serving and listener-ready, even when no
    /// public discoverable slots exist.
    #[must_use]
    pub fn directed_target(&self) -> Option<DirectedTarget> {
        if !self.inner.is_ready() {
            return None;
        }
        Some(DirectedTarget {
            instance_id: self.inner.control_runtime_id.instance_id,
            epoch: self.inner.control_runtime_id.epoch,
        })
    }

    /// <summary>按客户端叶证书指纹取得本控制期有效授权的专用公开根证书，供传输层逐次握手验证。</summary>
    /// <remarks>未就绪、未知身份、授权失效、时钟失信或无法完成复核均返回 None。
    /// 按当前采样结算原槽的到期项。结果是本次握手的快照，不能缓存为授权。绑定与后续操作仍须复核。</remarks>
    #[must_use]
    pub fn client_ca_der(&self, leaf: &CertFingerprint) -> Option<Vec<u8>> {
        self.inner.require_ready().ok()?;
        let host_reg = self.inner.host_gate.register_control_linked().ok()?;
        let control_reg = self.inner.control_gate.register().ok()?;
        // 先释放索引和槽表锁，随后在原槽的撤权决定点复核。锁外才复制证书字节。
        let (slot_id, grant_id) = *self
            .inner
            .coordinator
            .lock()
            .ok()?
            .used_client_leaves
            .get(leaf)?;
        let slot = self.inner.slots.read().ok()?.get(&slot_id)?.clone();
        let root = slot.client_ca_for_handshake(
            &host_reg,
            &control_reg,
            &self.inner.clock_guard,
            self.control_runtime_id(),
            grant_id,
            *leaf,
        )?;
        Some(root.to_vec())
    }

    /// Reaps expired pre-binding (2 s) and bound (30 s idle / 60 s max) connections using a
    /// verified monotonic clock sample (`04-protocol.md` §7).
    ///
    /// Reaping retires logical connections without revoking grants or active leases.
    /// A live transport handle retains its pool slot until it is dropped.
    /// Returns `(reaped_prebind, reaped_bound)`.
    /// <summary>主动回收计入宿主控制组和当前控制期。登记不足时拒绝本次回收，不取时或修改连接表。</summary>
    pub fn reap_expired_connections(&self) -> Result<(usize, usize), NexusError> {
        self.inner.require_ready()?;
        // 主动扫描没有连接对象代持登记。先登记再调用时钟，既不持协调锁也不占提交许可。
        let host = self.inner.host_gate.register_control_linked()?;
        let control = self.inner.control_gate.register()?;
        // 时钟守卫在每次取时进入宿主回调作用域，禁止回调同步等待本次扫描自身。
        let sample = self.connection_sample()?;
        let mut coord = self
            .inner
            .coordinator
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        // 取时或等锁期间可能失信或退场。先保留失信错误，再用双许可排除已封闭的提交。
        self.inner.require_ready()?;
        let (_host, _control) = acquire_dual_permits(&host, &control)?;
        if self.inner.clock_guard.is_faulted() {
            return Err(NexusError::ClockFault);
        }
        Ok(coord.reap_expired(sample))
    }

    /// Returns `(bound_max_deadline_ms, idle_deadline_ms)` for a live bound connection, if present.
    #[must_use]
    pub fn bound_connection_deadlines(&self, conn_id: u64) -> Option<(u64, u64)> {
        let coord = self.inner.coordinator.lock().ok()?;
        coord
            .bound_connections
            .get(&conn_id)
            .map(|e| (e.bound_max_deadline_ms, e.idle_deadline_ms))
    }

    /// Returns a non-secret per-pool resource watermark snapshot for this control epoch
    /// (`Contracts/0/runtime-budgets.md`, `07-validation.md` §性能预算).
    pub fn resource_watermarks(&self) -> Result<ControlResourceWatermarks, NexusError> {
        let coord = self
            .inner
            .coordinator
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        let in_flight_bound_requests = coord
            .bound_connections
            .values()
            .filter(|e| e.has_in_flight_request())
            .count();
        let used_offers = coord.used_offers.len();
        let used_client_leaves = coord.used_client_leaves.len();
        let prebind_timeouts_reaped = coord.prebind_timeouts_reaped;
        let bound_timeouts_reaped = coord.bound_timeouts_reaped;
        drop(coord);

        let active_cursor_chains = self
            .inner
            .cursors
            .lock()
            .map(|c| c.by_token.len())
            .unwrap_or(0);

        Ok(ControlResourceWatermarks {
            control_registrations: self.inner.control_gate.active_registrations(),
            prebind_connections: self.inner.prebind_pool.watermark(),
            bound_connections: self.inner.bound_pool.watermark(),
            in_flight_bound_requests,
            grants: self.inner.grant_pool.watermark(),
            external_key_reads: self.inner.external_key_read_pool.watermark(),
            key_read_audit_events: self.inner.audit_pool.watermark(),
            control_dispatch_attempts: self.inner.control_dispatch_pool.watermark(),
            used_offers,
            used_client_leaves,
            issued_grant_ids: self.inner.issued_grant_ids.len(),
            issued_lease_ids: self.inner.issued_lease_ids.len(),
            issued_read_ids: self.inner.issued_read_ids.len(),
            active_cursor_chains,
            prebind_timeouts_reaped,
            bound_timeouts_reaped,
        })
    }

    /// Permanently trips this control epoch's clock fault latch and starts non-blocking drain
    /// (RT-01 fault testing / clock watchdog). The caller uses [`Self::stop`] to finish cleanup.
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
        self.inner.request_stop();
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
        let host_reg = self.inner.host_gate.register_control_linked()?;
        let control_reg = self.inner.control_gate.register()?;
        let ticket = ConfirmationTicketId::from_bytes(random_id()?);
        let binding_confirmed = binding_disclosure.is_some();

        let info: PendingConfirmationInfo = slot.open_pairing_confirmation_with_root(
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
            Some(pairing_material_digest(
                &offer.client_ca_der,
                binding_disclosure.as_ref().map(Into::into),
            )),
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
        self.approve_grant_with_owner(confirmation, None)
    }

    /// Atomically approves a pending local pairing confirmation and explicitly associates the
    /// issued grant with a trusted host [`OwnerId`] (`15-visibility-getkey-sharing-hotreload.md`).
    pub fn approve_grant_with_owner(
        &self,
        confirmation: &PendingPairingConfirmation,
        owner_id: Option<OwnerId>,
    ) -> Result<(u64, ApprovedGrantMaterial), NexusError> {
        let started = std::time::Instant::now();
        self.inner.require_ready()?;
        confirmation.offer.validate()?;
        if confirmation.offer.control_runtime() != self.control_runtime_id() {
            return Err(NexusError::Forbidden);
        }
        confirmation.capabilities.validate()?;
        if let Some(disclosure) = &confirmation.binding_disclosure {
            validate_binding_disclosure(disclosure)?;
        }

        let slot = self.slot_in_profile(&confirmation.profile_id, confirmation.slot_id)?;
        let binding_info =
            self.find_setting_binding_for_slot(&confirmation.profile_id, confirmation.slot_id)?;

        let host_reg = self.inner.host_gate.register_control_linked()?;
        let control_reg = self.inner.control_gate.register()?;

        // Pre-validate confirmation, policy, and unused identity BEFORE burning epoch `grantId`
        // (`Contracts/0/runtime-budgets.md`).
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
        let (pre_identity_unused, pre_used_capacity) = {
            let coord = self
                .inner
                .coordinator
                .lock()
                .map_err(|_| NexusError::Unavailable)?;
            (
                coord.identity_is_unused(
                    confirmation.offer.offer_id,
                    confirmation.offer.client_leaf_sha256,
                ),
                coord.has_used_identity_capacity(),
            )
        };
        slot.precheck_pending_confirmation_with_root(
            &self.inner.clock_guard,
            expected,
            pre_identity_unused,
            Some(pairing_material_digest(
                &confirmation.offer.client_ca_der,
                confirmation.binding_disclosure.as_ref().map(Into::into),
            )),
        )?;
        if !pre_used_capacity {
            return Err(NexusError::LimitExceeded);
        }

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
        let prepared = PreparedGrantApproval::with_owner(
            grant_id,
            owner_id,
            material.clone(),
            grant_pool_lease,
        )
        .with_client_ca_der(&confirmation.offer.client_ca_der)?;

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
            confirmation.slot_id,
            grant_id,
        );
        drop(coord);

        self.inner.subscriptions.notify_change();
        self.inner.audit_log.record_best_effort(HostAuditEvent {
            host_run_id: self.inner.host_run_id,
            instance_id: Some(self.inner.control_runtime_id.instance_id),
            slot_id: Some(confirmation.slot_id),
            actor: HostAuditActor::Local,
            action: HostAuditAction::ApproveGrant,
            rev: Some(rev),
            credential_rev: None,
            outcome: HostAuditOutcome::Ok,
            elapsed_us: started.elapsed().as_micros() as u64,
        });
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
        let host_reg = self.inner.host_gate.register_control_linked()?;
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
    /// <remarks>跨批累计超过八行时整批返回 Busy。各行共用本次调用的六十秒窗口，详见 [Self::approve_config_targets_with_owner]。</remarks>
    pub fn approve_config_targets(
        &self,
        rows: Vec<ConfigTargetRowSpec>,
    ) -> Result<Vec<Result<ApprovedConfigTargetRow, NexusError>>, NexusError> {
        self.approve_config_targets_with_owner(rows, None)
    }

    /// Per-row host onboarding (`ApproveConfigTargets`, max 8 rows per batch) associating each
    /// committed setting and grant with an explicit trusted host [`OwnerId`] (`KF-15`).
    /// <remarks>可信调用方须先核准未过期的逐行意图。空批次返回 InvalidArgument，超过八行返回 LimitExceeded。
    /// 两级登记或共享容量不足时整批不执行，行额度不足返回 Busy。受理后各行共享入口截止，
    /// 到期未提交的有效行返回 Forbidden，已提交行不回滚。回调退出并交付结果或异常退场后释放额度。</remarks>
    pub fn approve_config_targets_with_owner(
        &self,
        rows: Vec<ConfigTargetRowSpec>,
        owner_id: Option<OwnerId>,
    ) -> Result<Vec<Result<ApprovedConfigTargetRow, NexusError>>, NexusError> {
        self.inner.require_ready()?;
        if rows.is_empty() {
            return Err(NexusError::InvalidArgument);
        }
        if rows.len() > MAX_ONBOARDING_BATCH_ROWS {
            return Err(NexusError::LimitExceeded);
        }

        // 整批是同一个受跟踪的审批任务。行间等待和回调不得重开时限或借用下一代登记。
        let host_reg = self.inner.host_gate.register_control_linked()?;
        let control_reg = self.inner.control_gate.register()?;
        let _rows = OnboardingRows::reserve(&self.inner.onboarding_rows, rows.len())?;
        let mut window = catch_unwind(AssertUnwindSafe(|| {
            OnboardingWindow::start(&self.inner.clock_guard)
        }))
        .unwrap_or_else(|payload| {
            self.inner.clock_guard.latch_fault();
            resume_unwind(payload);
        })?;
        let mut results = Vec::with_capacity(rows.len());
        for row in rows {
            results.push(self.approve_single_onboarding_row(
                row,
                owner_id,
                &host_reg,
                &control_reg,
                &mut window,
            ));
        }
        Ok(results)
    }

    /// <summary>在同一任务的登记和窗口内独立提交一行，行内失败不影响已提交的其他目标。</summary>
    fn approve_single_onboarding_row(
        &self,
        row: ConfigTargetRowSpec,
        owner_id: Option<OwnerId>,
        host_reg: &Registration,
        control_reg: &Registration,
        window: &mut OnboardingWindow<'_>,
    ) -> Result<ApprovedConfigTargetRow, NexusError> {
        let started = std::time::Instant::now();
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

        // 先拒绝已用身份。材料和证书准备期间释放协调锁，避免阻塞其他连接的握手。
        let check_identity = || {
            let coord = self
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
            Ok(coord)
        };
        drop(check_identity()?);

        // 并发建档可能在锁外准备期间获胜，未发布的标识随失败行自动归还。
        let slot_reservation = self
            .inner
            .issued_slot_ids
            .reserve()
            .map_err(|_| NexusError::LimitExceeded)?;
        let setting_reservation = self
            .inner
            .issued_setting_ids
            .reserve()
            .map_err(|_| NexusError::LimitExceeded)?;
        let grant_reservation = self
            .inner
            .issued_grant_ids
            .reserve()
            .map_err(|_| NexusError::LimitExceeded)?;
        let slot_id = SlotId::from_bytes(slot_reservation.id());
        let setting_id = SettingId::from_bytes(setting_reservation.id());
        let grant_id = GrantId::from_bytes(grant_reservation.id());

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
        let prepared = PreparedGrantApproval::with_owner(
            grant_id,
            owner_id,
            material.clone(),
            grant_pool_lease,
        )
        .with_client_ca_der(&row.offer.client_ca_der)?;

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
                    catalog_evidence: CatalogEvidence::Unverified,
                },
            );
        }

        // Prepare SettingEntry completely outside profile/slots locks and short permits
        // (`27-runtime-lifecycle-contract.md` §1).
        let owner = owner_id
            .map(SettingOwner::Controller)
            .unwrap_or(SettingOwner::LocalHost);
        let canonical_binding = row.binding.clone();
        let setting_entry = SettingEntry::new_bound(
            setting_id,
            slot_id,
            row.binding,
            owner,
            row.setting_label,
            model_map,
            issued_models,
        )?;

        // Lock order: pairing_coordinator -> profile -> new slot -> dual permits.
        // 第二次检查与记录已用身份之间保持同一把锁。
        let mut coord = check_identity()?;
        // 先取得全部发布锁，避免在初始授权取时后仍等目录写锁。新槽的提交是唯一决定点。
        let slot_rev;
        {
            let mut profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
            let mut slots_guard = self
                .inner
                .slots
                .write()
                .map_err(|_| NexusError::Unavailable)?;
            let mut bindings_guard = self
                .inner
                .slot_bindings
                .write()
                .map_err(|_| NexusError::Unavailable)?;
            if slots_guard.len() >= MAX_SLOTS_PER_HOST {
                return Err(NexusError::LimitExceeded);
            }
            if profile_inner.settings.contains_key(&setting_id)
                || slots_guard.contains_key(&slot_id)
                || bindings_guard.contains_key(&slot_id)
            {
                return Err(NexusError::AlreadyExists);
            }

            // 目录项暂存于写锁内，外界尚不可见。树节点分配不占用短许可。
            profile_inner.settings.insert(setting_id, setting_entry);
            slots_guard.insert(slot_id, Arc::clone(&slot));
            bindings_guard.insert(slot_id, canonical_binding);
            // 核心在新槽锁内取得宿主、控制短许可，按最终采样核对确认并起算授权。
            // 展开边界只包含尚不可见的新槽，异常后该槽整体丢弃。共享锁留在外层，
            // 先锁存时钟失信并按拒绝路径撤回，再在所有共享锁外继续传播原异常。
            let mut unwind = None;
            let result = catch_unwind(AssertUnwindSafe(|| {
                slot.commit_initial_onboarding_grant_in_window(
                    host_reg,
                    control_reg,
                    window,
                    self.inner.control_runtime_id,
                    row.offer.client_leaf_sha256,
                    row.capabilities,
                    row.grant_ttl_ms,
                    row.binding_disclosure.is_some(),
                    prepared,
                )
            }))
            .unwrap_or_else(|payload| {
                self.inner.clock_guard.latch_fault();
                unwind = Some(payload);
                Err(NexusError::ClockFault)
            });
            slot_rev = match result {
                Ok(rev) => rev,
                Err(error) => {
                    // 失败不推进目录水位。先撤下暂存引用，再到锁外释放模型和未发布编号。
                    let cancelled = profile_inner.settings.remove(&setting_id);
                    let binding = bindings_guard.remove(&slot_id);
                    slots_guard.remove(&slot_id);
                    drop((bindings_guard, slots_guard, profile_inner, coord));
                    drop((cancelled, binding));
                    if let Some(payload) = unwind {
                        resume_unwind(payload);
                    }
                    return Err(error);
                }
            };
            slot_reservation.commit();
            setting_reservation.commit();
            grant_reservation.commit();
            profile_inner.bump_visible_rev_for_setting(setting_id, slot_id, owner);
            coord.record_used_identity(
                row.offer.offer_id,
                row.offer.client_leaf_sha256,
                slot_id,
                grant_id,
            );
        }
        drop(coord);
        self.inner.subscriptions.notify_change();
        self.inner.audit_log.record_best_effort(HostAuditEvent {
            host_run_id: self.inner.host_run_id,
            instance_id: Some(self.inner.control_runtime_id.instance_id),
            slot_id: Some(slot_id),
            actor: HostAuditActor::Local,
            action: HostAuditAction::ApproveGrant,
            rev: Some(slot_rev),
            credential_rev: None,
            outcome: HostAuditOutcome::Ok,
            elapsed_us: started.elapsed().as_micros() as u64,
        });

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
        // 直接入口没有传输对象代持登记。停机必须等本次受理退出后才能清空旧代际。
        let host = self.inner.host_gate.register_control_linked()?;
        let control = self.inner.control_gate.register()?;
        self.reserve_prebind(CONTROL_PREBIND_TIMEOUT_MS, &host, &control)
            .map(|(conn_id, _, _)| conn_id)
    }

    /// <summary>握手与等待绑定共用四个预绑定名额。传输持有的引用在物理清理后释放。</summary>
    pub(crate) fn reserve_prebind(
        &self,
        timeout_ms: u64,
        host: &Registration,
        control: &Registration,
    ) -> Result<(u64, u64, Arc<PoolLease>), NexusError> {
        self.inner.require_ready()?;
        let sample = self.connection_sample()?;
        let prebind_deadline_ms = self.inner.clock_guard.deadline_after(sample, timeout_ms)?;
        let mut coord = self
            .inner
            .coordinator
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        self.inner.require_ready()?;
        // Lazily reap expired prebind/bound entries before enforcing the 4-slot pool (`04-protocol.md` §5 #2).
        coord.reap_expired(sample);
        // 首个采样区间已覆盖截止时不能发号。取时或等锁期间的停止先于本次提交。
        if !sample.is_before(prebind_deadline_ms) {
            return Err(NexusError::ConnectionClosed);
        }
        self.inner.require_ready()?;
        let lease = self
            .inner
            .prebind_pool
            .try_reserve()
            .map_err(|_| NexusError::ConnectionClosed)?;
        let conn_id = next_sequence(&self.inner.next_conn_id)?;
        let lease = Arc::new(lease);
        coord.prebind_connections.insert(
            conn_id,
            PrebindEntry {
                prebind_deadline_ms,
                _lease: Arc::clone(&lease),
            },
        );
        self.commit_prebind(coord, conn_id, host, control, false)?;
        Ok((conn_id, prebind_deadline_ms, lease))
    }

    /// <summary>连接在协调锁外取时发生展开也封闭旧控制期，交由调用方完成原有清理。</summary>
    pub(crate) fn connection_sample(&self) -> Result<keynexus_core::ClockSample, NexusError> {
        match catch_unwind(AssertUnwindSafe(|| {
            self.inner.clock_guard.sample_verified()
        })) {
            Ok(sample) => sample,
            Err(payload) => {
                self.inner.clock_guard.latch_fault();
                resume_unwind(payload);
            }
        }
    }

    /// <summary>握手按原期限完成后，在同一名额内切换到等待绑定。仅由握手阶段调用一次。</summary>
    pub(crate) fn finish_wire_handshake(
        &self,
        conn_id: u64,
        host: &Registration,
        control: &Registration,
    ) -> Result<u64, NexusError> {
        let coord = self
            .inner
            .coordinator
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        self.inner.require_ready()?;
        self.commit_prebind(coord, conn_id, host, control, true)
    }

    /// <summary>在协调锁内按原截止复核。仅成功握手可以切换到新的等待绑定窗口。</summary>
    fn commit_prebind(
        &self,
        mut coord: std::sync::MutexGuard<'_, PairingCoordinator>,
        conn_id: u64,
        host: &Registration,
        control: &Registration,
        handshake_finished: bool,
    ) -> Result<u64, NexusError> {
        let result = catch_unwind(AssertUnwindSafe(|| {
            // 取时覆盖等锁和节点分配。双许可只保护最终判定，不能跨越准备或失败清理。
            let sample = self.inner.clock_guard.sample_verified()?;
            self.inner.require_ready()?;
            coord.reap_expired(sample);
            let entry = coord
                .prebind_connections
                .get_mut(&conn_id)
                .ok_or(NexusError::ConnectionClosed)?;
            let deadline = if handshake_finished {
                self.inner
                    .clock_guard
                    .deadline_after(sample, CONTROL_PREBIND_TIMEOUT_MS)?
            } else {
                entry.prebind_deadline_ms
            };
            if !sample.is_before(deadline) {
                return Err(NexusError::ConnectionClosed);
            }
            // 复用物理连接已有的两级登记，不能靠握手前的就绪状态开启下一阶段。
            let (_host, _control) = acquire_dual_permits(host, control)?;
            self.inner.require_ready()?;
            entry.prebind_deadline_ms = deadline;
            Ok(deadline)
        }));
        match result {
            Ok(Ok(deadline)) => Ok(deadline),
            Ok(Err(error)) => {
                coord.prebind_connections.remove(&conn_id);
                Err(error)
            }
            Err(payload) => {
                self.inner.clock_guard.latch_fault();
                coord.prebind_connections.remove(&conn_id);
                drop(coord);
                resume_unwind(payload);
            }
        }
    }

    /// <summary>完整收帧时排到队尾。每份授权至多一条绑定，轮次随绑定回收，帧仍由传输连接独占。</summary>
    pub(crate) fn queue_wire_turn(&self, conn_id: u64) -> Result<(), NexusError> {
        let mut coord = self
            .inner
            .coordinator
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        self.inner.require_ready()?;
        // 只扫描最多十二条绑定，不另建负载队列。空队列从头编号，禁止有等待者时回绕。
        let last = coord
            .bound_connections
            .values()
            .filter_map(|entry| entry.wire_turn)
            .max()
            .unwrap_or(0);
        let entry = coord
            .bound_connections
            .get_mut(&conn_id)
            .ok_or(NexusError::ConnectionClosed)?;
        debug_assert!(entry.wire_turn.is_none());
        entry.wire_turn = Some(last.checked_add(1).ok_or(NexusError::LimitExceeded)?);
        Ok(())
    }

    /// <summary>仅队首可开始派发。连接超时自动让位，处理超时仍交原派发器复核编号并生成应答。</summary>
    pub(crate) fn try_take_wire_turn(&self, conn_id: u64) -> Result<bool, NexusError> {
        let mut coord = self
            .inner
            .coordinator
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        self.inner.require_ready()?;
        let sample = self.inner.clock_guard.sample_verified()?;
        self.inner.require_ready()?;
        coord.reap_expired(sample);
        let first = coord
            .bound_connections
            .values()
            .filter_map(|entry| entry.wire_turn)
            .min();
        let entry = coord
            .bound_connections
            .get_mut(&conn_id)
            .ok_or(NexusError::ConnectionClosed)?;
        let turn = entry.wire_turn.ok_or(NexusError::ConnectionClosed)?;
        if Some(turn) != first {
            return Ok(false);
        }
        entry.wire_turn = None;
        Ok(true)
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
        let registration = self.register_binding(conn_id)?;
        self.bind_target_with_initial_id(&registration, peer, target, grant_id, 0)
            .map(drop)
    }

    /// <summary>首帧和直接入口共用登记失败清退路径，不能留下无人处理的预绑定。</summary>
    fn register_binding(&self, conn_id: u64) -> Result<BindingRegistration, NexusError> {
        // 首次取时前登记，防止关停越过排空等待后在协调锁上无期限阻塞。
        self.inner
            .host_gate
            .register_control_linked()
            .and_then(|host| {
                self.inner
                    .control_gate
                    .register()
                    .map(|control| BindingRegistration {
                        conn_id,
                        host,
                        control,
                    })
            })
            .inspect_err(|_| {
                self.reject_non_bind_first_request(conn_id);
            })
    }

    /// <summary>同时发布绑定和初始请求编号，直接调用绑定接口时用零表示未接收过线帧。</summary>
    /// <remarks>在同一临界区取得传输可持有的名额，避免逻辑回收先于物理连接转池。</remarks>
    pub(crate) fn bind_target_with_initial_id(
        &self,
        registration: &BindingRegistration,
        peer: Option<VerifiedPeerIdentity>,
        target: TargetAddress,
        grant_id: GrantId,
        initial_id: u64,
    ) -> Result<Arc<PoolLease>, NexusError> {
        let conn_id = registration.conn_id;
        let mut coord = self
            .inner
            .coordinator
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        // Hold `prebind` until we finish or exit so any failure releases it immediately.
        let prebind = coord
            .prebind_connections
            .remove(&conn_id)
            .ok_or(NexusError::ConnectionClosed)?;
        let result = catch_unwind(AssertUnwindSafe(|| {
            self.inner.require_ready()?;
            let initial = self.inner.clock_guard.sample_verified()?;
            self.inner.require_ready()?;
            coord.reap_expired(initial);
            // This entry was removed before authorization and is no longer visible to reap_expired.
            if !initial.is_before(prebind.prebind_deadline_ms) {
                coord.prebind_timeouts_reaped = coord.prebind_timeouts_reaped.saturating_add(1);
                return Err(NexusError::ConnectionClosed);
            }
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
            // Authorize exact (control_runtime, peer, target, grant) before taking bound pool slot.
            let check = slot.begin_bind_target_commit(
                &registration.host,
                &registration.control,
                &self.inner.clock_guard,
                peer,
                grant_id,
            )?;
            let sample = check.sample();
            drop(check);
            coord.reap_expired(sample);
            self.inner.require_ready()?;
            if !sample.is_before(prebind.prebind_deadline_ms) {
                coord.prebind_timeouts_reaped = coord.prebind_timeouts_reaped.saturating_add(1);
                return Err(NexusError::ConnectionClosed);
            }
            // Enforce at most 1 bound connection per grant without evicting the existing one.
            if coord
                .bound_connections
                .values()
                .any(|entry| entry.grant_id == grant_id)
            {
                return Err(NexusError::Busy);
            }
            let bound_lease = Arc::new(
                self.inner
                    .bound_pool
                    .try_reserve()
                    .map_err(|_| NexusError::Busy)?,
            );
            // 暂存期间截止均为零，节点在协调锁内不可见。失败由外层撤回并归还名额。
            coord.bound_connections.insert(
                conn_id,
                BoundEntry {
                    target,
                    grant_id,
                    peer,
                    request_state: RequestState::Idle,
                    wire_turn: None,
                    read_slot: BoundedPool::new(1),
                    bound_max_deadline_ms: 0,
                    idle_deadline_ms: 0,
                    last_request_id: initial_id,
                    _lease: Arc::clone(&bound_lease),
                },
            );
            // 槽内预检许可已经释放。转池须在同一份槽授权、预绑定期限和双许可下提交。
            let commit = slot.begin_bind_target_commit(
                &registration.host,
                &registration.control,
                &self.inner.clock_guard,
                peer,
                grant_id,
            )?;
            let sample = commit.sample();
            self.inner.require_ready()?;
            if !sample.is_before(prebind.prebind_deadline_ms) {
                coord.prebind_timeouts_reaped = coord.prebind_timeouts_reaped.saturating_add(1);
                return Err(NexusError::ConnectionClosed);
            }
            let entry = coord
                .bound_connections
                .get_mut(&conn_id)
                .ok_or(NexusError::ConnectionClosed)?;
            entry.bound_max_deadline_ms = self
                .inner
                .clock_guard
                .deadline_after(sample, CONTROL_BOUND_MAX_LIFETIME_MS)?;
            entry.idle_deadline_ms = self
                .inner
                .clock_guard
                .deadline_after(sample, CONTROL_BOUND_IDLE_TIMEOUT_MS)?
                .min(entry.bound_max_deadline_ms);
            drop(commit);
            Ok(bound_lease)
        }));
        match result {
            Ok(Ok(lease)) => Ok(lease),
            Ok(Err(error)) => {
                coord.bound_connections.remove(&conn_id);
                Err(error)
            }
            Err(payload) => {
                self.inner.clock_guard.latch_fault();
                coord.bound_connections.remove(&conn_id);
                drop(coord);
                resume_unwind(payload);
            }
        }
    }

    /// Disconnects a pre-binding or bound connection, releasing its connection pool slot without
    /// revoking the grant or its active lease (`04-protocol.md` §7).
    pub fn disconnect(&self, conn_id: u64) {
        if let Ok(mut coord) = self.inner.coordinator.lock() {
            coord.prebind_connections.remove(&conn_id);
            coord.bound_connections.remove(&conn_id);
        }
    }

    /// Acquires the per-connection single in-flight request guard on a bound connection
    /// (`04-protocol.md` §7, `07-validation.md` G18).
    ///
    /// Enforces:
    /// - active serving control runtime and exact `(conn_id, target, grant_id)` binding,
    /// - conservative server processing deadline check before taking the slot (`Busy` on expiry,
    ///   without consuming any write `seq`),
    /// - at most one in-flight request per bound connection (`Busy` when already busy),
    /// - paired host and control runtime registrations held until [`BoundRequestGuard`] drops.
    pub fn begin_bound_request(
        &self,
        conn_id: u64,
        target: TargetAddress,
        grant_id: GrantId,
        processing_deadline_ms: Option<u64>,
    ) -> Result<BoundRequestGuard, NexusError> {
        self.reserve_bound_request(conn_id, target, grant_id, processing_deadline_ms, None)
    }

    /// <summary>统一预留单连接请求名额，调度路径在真正派发时核对编号。</summary>
    /// Checks and advances the monotonic per-connection wire request `id` (`04-protocol.md` §2)
    /// and enforces bound connection max/idle deadlines (`04-protocol.md` §7) while taking
    /// the single in-flight request guard.
    pub(crate) fn reserve_bound_request(
        &self,
        conn_id: u64,
        target: TargetAddress,
        grant_id: GrantId,
        processing_deadline_ms: Option<u64>,
        wire: Option<(u64, Option<VerifiedPeerIdentity>)>,
    ) -> Result<BoundRequestGuard, NexusError> {
        self.inner.require_ready()?;
        // 先尝试双登记。仅已收线帧的容量拒绝延后返回，避免 BUSY 应答留下可重用的编号。
        // 未拿齐登记时只检查连接和消费编号，不延长空闲期、不发布请求或进入业务处理。
        let registrations = self
            .inner
            .host_gate
            .register_control_linked()
            .and_then(|host| {
                self.inner
                    .control_gate
                    .register()
                    .map(|control| (host, control))
            });
        if let Err(err) = &registrations {
            if wire.is_none() || *err != NexusError::CapacityExhausted {
                return Err(*err);
            }
        }
        let mut coord = self
            .inner
            .coordinator
            .lock()
            .map_err(|_| NexusError::Unavailable)?;

        // Sample inside the lock to include time spent waiting for the coordinator.
        let sample = self.inner.clock_guard.sample_verified()?;
        // 取时或等锁期间可能请求停止。先封闭后续决定，不能回收连接、延长空闲期或消费新的请求编号。
        self.inner.require_ready()?;
        // Reap expired connections first; if this connection timed out, close it cleanly.
        coord.reap_expired(sample);
        let (host_reg, control_reg) = match registrations {
            Ok(registrations) => registrations,
            Err(err) => {
                // 仅已收线帧的容量拒绝会走到这里。沿用既有拒绝语义，先消费已接收的编号并
                // 核对对端与目标，再返回 BUSY；不取得许可、不延长空闲期，也不发布守卫。
                if let Some((id, peer)) = wire {
                    let entry = coord.advance_wire_id(conn_id, id)?;
                    if peer.is_some_and(|p| p != entry.peer) {
                        return Err(NexusError::Forbidden);
                    }
                    entry.verified_peer(&target, grant_id)?;
                }
                return Err(err);
            }
        };
        // 最终发布前按宿主到控制期取得短许可。停止先于许可时不改动连接、不消费新的请求编号，
        // 也不发布守卫；许可先取得时，停止必须等本次有限提交及其原有登记完成排空。
        let (_host_permit, _control_permit) = acquire_dual_permits(&host_reg, &control_reg)?;
        #[cfg(test)]
        self.inner.observe_final_bound_request_permits();
        self.inner.require_ready()?;
        let entry = if let Some((id, peer)) = wire {
            let entry = coord.advance_wire_id(conn_id, id)?;
            // Verify peer identity & target/grant BEFORE checking processing deadline (Priority 2/4 -> 5).
            if peer.is_some_and(|p| p != entry.peer) {
                return Err(NexusError::Forbidden);
            }
            entry
        } else {
            coord
                .bound_connections
                .get_mut(&conn_id)
                .ok_or(NexusError::Forbidden)?
        };
        let peer = entry.verified_peer(&target, grant_id)?;
        // Check processing deadline AFTER verifying bound connection & target/grant (Priority 2/4 -> 5).
        if processing_deadline_ms.is_some_and(|deadline| !sample.is_before(deadline))
            || entry.has_in_flight_request()
        {
            return Err(NexusError::Busy);
        }
        // Slide idle deadline on activity with checked arithmetic, never exceeding 60s bound lifetime.
        entry.idle_deadline_ms = self
            .inner
            .clock_guard
            .deadline_after(sample, CONTROL_BOUND_IDLE_TIMEOUT_MS)?
            .min(entry.bound_max_deadline_ms);
        // Publish the in-flight state only after all fallible operations have completed.
        entry.request_state = if wire.is_some() {
            RequestState::Dispatched
        } else {
            RequestState::Reserved
        };
        drop(coord);
        drop(_host_permit);
        drop(_control_permit);
        Ok(BoundRequestGuard {
            inner: Arc::clone(&self.inner),
            conn_id,
            target,
            grant_id,
            peer,
            processing_deadline_ms,
            _host_reg: host_reg,
            _control_reg: control_reg,
            released: false,
        })
    }

    /// Returns the number of bound connections holding a [`BoundRequestGuard`] or a prepared read.
    #[must_use]
    pub fn in_flight_bound_request_count(&self) -> usize {
        self.inner
            .coordinator
            .lock()
            .map(|c| {
                c.bound_connections
                    .values()
                    .filter(|entry| entry.has_in_flight_request())
                    .count()
            })
            .unwrap_or(0)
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
        let host_reg = self.inner.host_gate.register_control_linked()?;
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
        let slot = self
            .slot_in_profile(&target.profile_id, target.slot_id)
            .map_err(|_| NexusError::Forbidden)?;
        let profile = self
            .inner
            .profiles
            .get(&target.profile_id)
            .ok_or(NexusError::Forbidden)?;
        let host_reg = self.inner.host_gate.register_control_linked()?;
        let control_reg = self.inner.control_gate.register()?;
        let profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let lease_id_candidate = random_id()?;
        let lease_id_capacity_available = self.inner.issued_lease_ids.has_capacity();
        let res = slot.external_credential_write_with_lease_issuer(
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
                // Placeholder replaced lazily by `issue_lease_id` only when Step 5 commits.
                lease_id: LeaseId::from_bytes([0u8; 16]),
                secret,
            },
            lease_id_capacity_available,
            || {
                self.inner
                    .issued_lease_ids
                    .issue_with_candidate(lease_id_candidate)
                    .map(LeaseId::from_bytes)
                    .map_err(|err| match err {
                        NexusError::CapacityExhausted => NexusError::LimitExceeded,
                        other => other,
                    })
            },
            |owner_id, receipt| {
                verify_setting_receipt_access(
                    &profile_inner,
                    target.slot_id,
                    self.inner.control_runtime_id,
                    grant_id,
                    owner_id,
                    receipt,
                )
            },
        )?;
        drop(profile_inner);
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
        let profile = self
            .inner
            .profiles
            .get(&target.profile_id)
            .ok_or(NexusError::Forbidden)?;
        let host_reg = self.inner.host_gate.register_control_linked()?;
        let control_reg = self.inner.control_gate.register()?;
        let profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let res = slot.external_credential_write_with(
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
            |owner_id, receipt| {
                verify_setting_receipt_access(
                    &profile_inner,
                    target.slot_id,
                    self.inner.control_runtime_id,
                    grant_id,
                    owner_id,
                    receipt,
                )
            },
        )?;
        drop(profile_inner);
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
        let profile = self
            .inner
            .profiles
            .get(&target.profile_id)
            .ok_or(NexusError::Forbidden)?;
        let host_reg = self.inner.host_gate.register_control_linked()?;
        let control_reg = self.inner.control_gate.register()?;
        let profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let res = slot.external_credential_write_with(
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
            |owner_id, receipt| {
                verify_setting_receipt_access(
                    &profile_inner,
                    target.slot_id,
                    self.inner.control_runtime_id,
                    grant_id,
                    owner_id,
                    receipt,
                )
            },
        )?;
        drop(profile_inner);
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
        let profile = self
            .inner
            .profiles
            .get(&target.profile_id)
            .ok_or(NexusError::Forbidden)?;
        let host_reg = self.inner.host_gate.register_control_linked()?;
        let control_reg = self.inner.control_gate.register()?;
        let profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let res = slot.external_credential_write_with(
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
            |owner_id, receipt| {
                verify_setting_receipt_access(
                    &profile_inner,
                    target.slot_id,
                    self.inner.control_runtime_id,
                    grant_id,
                    owner_id,
                    receipt,
                )
            },
        )?;
        drop(profile_inner);
        self.inner.subscriptions.notify_change();
        Ok(res)
    }

    /// Executes `GetOperation(seq)` on a bound connection (`04-protocol.md` §5, `settings.md`).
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
        let profile = self
            .inner
            .profiles
            .get(&target.profile_id)
            .ok_or(NexusError::Forbidden)?;
        let host_reg = self.inner.host_gate.register_control_linked()?;
        let control_reg = self.inner.control_gate.register()?;
        let profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
        slot.external_get_operation_with(
            &host_reg,
            &control_reg,
            &self.inner.clock_guard,
            peer,
            grant_id,
            seq,
            |owner_id, receipt| {
                verify_setting_receipt_access(
                    &profile_inner,
                    target.slot_id,
                    self.inner.control_runtime_id,
                    grant_id,
                    owner_id,
                    receipt,
                )
            },
        )
    }

    /// <summary>授权及对象可见性检查后才能识别游标。错用范围不能删除他人的链。</summary>
    fn page_cursor<'a>(
        &self,
        scope: CursorScope,
        token: Option<&'a str>,
        profile: &mut ProfileInner,
        grant: ExternalSettingGrantContext,
    ) -> Result<PageCursor<'a>, NexusError> {
        let runtime = self.inner.control_runtime_id;
        profile.observe_grant_owner(
            runtime,
            scope.grant_id,
            scope.target.slot_id,
            grant.owner_id,
        );
        let visible_rev = scope
            .visible_rev(profile, runtime, grant.owner_id)
            .ok_or(NexusError::Forbidden)?;
        let Some(token) = token else {
            if visible_rev.exhausted() {
                return Err(NexusError::Unavailable);
            }
            let deadline_ms = self
                .inner
                .clock_guard
                .deadline_after(grant.sample, CURSOR_TTL_MS)?
                .min(grant.grant_deadline_ms);
            return Ok(PageCursor {
                scope,
                visible_rev,
                previous: None,
                after_id: None,
                deadline_ms,
            });
        };
        let mut table = self
            .inner
            .cursors
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        let entry = table.by_token.get(token).ok_or(NexusError::Forbidden)?;
        if entry.scope != scope {
            return Err(NexusError::Forbidden);
        }
        if !grant.sample.is_before(entry.deadline_ms) || entry.visible_rev != visible_rev {
            table.by_token.remove(token);
            return Err(NexusError::CursorStale);
        }
        Ok(PageCursor {
            scope,
            visible_rev,
            previous: Some((token, entry.chain_id)),
            after_id: Some(entry.after_id),
            deadline_ms: entry.deadline_ms,
        })
    }

    /// Executes `ListSettings` on a bound connection with bounded opaque cursors and exact
    /// 12 KiB wire JSON result budget (`Contracts/0/settings.md`).
    pub fn list_settings(
        &self,
        conn_id: u64,
        target: &TargetAddress,
        grant_id: GrantId,
        cursor: Option<&str>,
        limit: u8,
    ) -> Result<ExternalSettingsPage, NexusError> {
        let max_items = validate_page_limit(limit)?;
        validate_cursor_token(cursor)?;
        self.inner.require_ready()?;
        let peer = self.verify_bound_connection(conn_id, target, grant_id)?;
        let slot = self
            .slot_in_profile(&target.profile_id, target.slot_id)
            .map_err(|_| NexusError::Forbidden)?;
        let profile = self
            .inner
            .profiles
            .get(&target.profile_id)
            .ok_or(NexusError::Forbidden)?;
        let host_reg = self.inner.host_gate.register_control_linked()?;
        let control_reg = self.inner.control_gate.register()?;

        let scope = CursorScope {
            target: target.clone(),
            grant_id,
            query: CursorQueryScope::ListSettings,
        };

        // Phase 1: authorize under `profile lock -> slot lock` and capture bounded snapshot.
        let (page, snapshot) = {
            let mut profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
            let grant_ctx = slot.authorize_external_setting_read(
                &host_reg,
                &control_reg,
                &self.inner.clock_guard,
                peer,
                grant_id,
            )?;
            // Phase 2: validate incoming cursor (after scope/object auth) and resolve chain deadline.
            let page = self.page_cursor(scope, cursor, &mut profile_inner, grant_ctx)?;
            // 有序索引以原始 16 字节标识排序。跳过前页末项，最多复制请求条数并探测一项。
            let start = page
                .after_id
                .map_or(Unbounded, |id| Excluded(SettingId::from_bytes(id)));
            let mut snapshot = Vec::with_capacity(max_items + 1);
            for (_, item) in profile_inner.settings.range((start, Unbounded)) {
                if let Some(relation) = profile_inner.setting_visibility_for(
                    target.slot_id,
                    self.inner.control_runtime_id,
                    grant_id,
                    grant_ctx.owner_id,
                    item,
                ) {
                    snapshot.push(item.external_projection(target.slot_id, relation));
                    if snapshot.len() > max_items {
                        break;
                    }
                }
            }
            (page, snapshot)
        };

        // Phase 3: lock-outside pagination in strict ascending 16-byte ID order within 12 KiB budget.
        let (items, has_more) = fit_settings_page(snapshot, max_items)?;
        let next = if has_more {
            let last = items.last().expect("non-final page has at least one item");
            Some((
                SettingId::from_bytes(random_id()?).to_base64url(),
                *last.setting_id.as_bytes(),
            ))
        } else {
            None
        };

        // Phase 4: pre-send re-verification of authorization and visible generation (`settings.md`).
        let next_cursor = {
            let profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
            // 先取配置锁，再取游标锁，最终取时包含等待两把锁的时间。
            let mut table = self
                .inner
                .cursors
                .lock()
                .map_err(|_| NexusError::Unavailable)?;
            let recheck = slot.authorize_external_setting_read(
                &host_reg,
                &control_reg,
                &self.inner.clock_guard,
                peer,
                grant_id,
            )?;
            table.finish_page(
                page,
                &profile_inner,
                self.inner.control_runtime_id,
                recheck,
                next,
            )?
        };

        Ok(ExternalSettingsPage { items, next_cursor })
    }

    /// Executes `PreviewConfig` on a bound connection (`Contracts/0/settings.md`).
    pub fn preview_config(
        &self,
        conn_id: u64,
        target: &TargetAddress,
        grant_id: GrantId,
        setting_id: SettingId,
    ) -> Result<ExternalSettingProjection, NexusError> {
        self.inner.require_ready()?;
        let peer = self.verify_bound_connection(conn_id, target, grant_id)?;
        let slot = self
            .slot_in_profile(&target.profile_id, target.slot_id)
            .map_err(|_| NexusError::Forbidden)?;
        let profile = self
            .inner
            .profiles
            .get(&target.profile_id)
            .ok_or(NexusError::Forbidden)?;
        let host_reg = self.inner.host_gate.register_control_linked()?;
        let control_reg = self.inner.control_gate.register()?;

        let profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let grant_ctx = slot.authorize_external_setting_read(
            &host_reg,
            &control_reg,
            &self.inner.clock_guard,
            peer,
            grant_id,
        )?;
        let entry = profile_inner
            .settings
            .get(&setting_id)
            .ok_or(NexusError::Forbidden)?;
        let relation = profile_inner
            .setting_visibility_for(
                target.slot_id,
                self.inner.control_runtime_id,
                grant_id,
                grant_ctx.owner_id,
                entry,
            )
            .ok_or(NexusError::Forbidden)?;
        Ok(entry.external_projection(target.slot_id, relation))
    }

    /// Executes `ListSettingModels` on a bound connection with bounded opaque cursors and exact
    /// 12 KiB wire JSON result budget (`Contracts/0/settings.md`).
    #[allow(clippy::too_many_arguments)]
    pub fn list_setting_models(
        &self,
        conn_id: u64,
        target: &TargetAddress,
        grant_id: GrantId,
        setting_id: SettingId,
        cursor: Option<&str>,
        limit: u8,
    ) -> Result<ExternalSettingModelsPage, NexusError> {
        let max_items = validate_page_limit(limit)?;
        validate_cursor_token(cursor)?;
        self.inner.require_ready()?;
        let peer = self.verify_bound_connection(conn_id, target, grant_id)?;
        let slot = self
            .slot_in_profile(&target.profile_id, target.slot_id)
            .map_err(|_| NexusError::Forbidden)?;
        let profile = self
            .inner
            .profiles
            .get(&target.profile_id)
            .ok_or(NexusError::Forbidden)?;
        let host_reg = self.inner.host_gate.register_control_linked()?;
        let control_reg = self.inner.control_gate.register()?;

        let scope = CursorScope {
            target: target.clone(),
            grant_id,
            query: CursorQueryScope::ListSettingModels(setting_id),
        };

        // Phase 1: authorize scope & exact object visibility under `profile lock -> slot lock`.
        let (page, snapshot) = {
            let mut profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
            let grant_ctx = slot.authorize_external_setting_read(
                &host_reg,
                &control_reg,
                &self.inner.clock_guard,
                peer,
                grant_id,
            )?;
            // Phase 2: validate incoming cursor after object visibility check.
            let page = self.page_cursor(scope, cursor, &mut profile_inner, grant_ctx)?;
            let entry = profile_inner
                .settings
                .get(&setting_id)
                .ok_or(NexusError::Forbidden)?;
            // 有序索引以原始 16 字节标识排序。跳过前页末项，最多复制请求条数并探测一项。
            let start = page
                .after_id
                .map_or(Unbounded, |id| Excluded(ModelEntryId::from_bytes(id)));
            let mut snapshot = Vec::with_capacity(max_items + 1);
            for (_, model) in entry.models.range((start, Unbounded)).take(max_items + 1) {
                snapshot.push(external_model_projection(model));
            }
            (page, snapshot)
        };

        // Phase 3: lock-outside pagination in strict ascending 16-byte ID order within 12 KiB budget.
        let (items, has_more) = fit_models_page(setting_id, snapshot, max_items)?;
        let next = if has_more {
            let last = items.last().expect("non-final page has at least one item");
            Some((
                SettingId::from_bytes(random_id()?).to_base64url(),
                *last.model_entry_id.as_bytes(),
            ))
        } else {
            None
        };

        // Phase 4: pre-send re-verification of authorization, object visibility, and model rev.
        let next_cursor = {
            let profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
            // 先取配置锁，再取游标锁，最终取时包含等待两把锁的时间。
            let mut table = self
                .inner
                .cursors
                .lock()
                .map_err(|_| NexusError::Unavailable)?;
            let recheck = slot.authorize_external_setting_read(
                &host_reg,
                &control_reg,
                &self.inner.clock_guard,
                peer,
                grant_id,
            )?;
            table.finish_page(
                page,
                &profile_inner,
                self.inner.control_runtime_id,
                recheck,
                next,
            )?
        };

        Ok(ExternalSettingModelsPage {
            setting_id,
            items,
            next_cursor,
        })
    }

    /// Executes `CreateSetting` on a bound connection (`Contracts/0/settings.md`, tag 5).
    ///
    /// Shares the grant's `highWater` and 8-slot receipt pool with credential writes and
    /// is independent of temporary credential write pause (`external_writes_allowed`).
    #[allow(clippy::too_many_arguments)]
    pub fn create_setting(
        &self,
        conn_id: u64,
        target: &TargetAddress,
        grant_id: GrantId,
        seq: u64,
        if_rev: u64,
        label: DisplayLabel,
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
            .mac_create_setting(target, grant_id, seq, if_rev, &label)?;
        let candidate_setting_id = random_id()?;
        let slot = self
            .slot_in_profile(&target.profile_id, target.slot_id)
            .map_err(|_| NexusError::Forbidden)?;
        let profile = self
            .inner
            .profiles
            .get(&target.profile_id)
            .ok_or(NexusError::Forbidden)?;
        let host_reg = self.inner.host_gate.register_control_linked()?;
        let control_reg = self.inner.control_gate.register()?;

        let mut profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let res = slot.external_setting_write_with(
            &host_reg,
            &control_reg,
            &self.inner.clock_guard,
            peer,
            grant_id,
            seq,
            if_rev,
            WriteMethodKind::CreateSetting,
            mac,
            processing_deadline_ms,
            &mut *profile_inner,
            |pi, owner_id, receipt| {
                verify_setting_receipt_access(
                    pi,
                    target.slot_id,
                    self.inner.control_runtime_id,
                    grant_id,
                    owner_id,
                    receipt,
                )
            },
            |_pi, owner_id| {
                if owner_id.is_none() {
                    return Err(NexusError::Forbidden);
                }
                Ok(())
            },
            |pi, owner_id, rev_matches| {
                let owner_id = owner_id.ok_or(NexusError::Forbidden)?;
                // Step 5 (`settings.md`): check draft & settingId hard quotas BEFORE Step 6 CAS conflict!
                if pi.draft_count_for_grant(self.inner.control_runtime_id, grant_id)
                    >= keynexus_types::limits::MAX_DRAFTS_PER_GRANT
                    || !self.inner.issued_setting_ids.has_capacity()
                {
                    return Err(NexusError::LimitExceeded);
                }
                if !rev_matches {
                    return Ok((OperationOutcome::Conflict, None, None));
                }
                let new_setting_id = SettingId::from_bytes(
                    self.inner
                        .issued_setting_ids
                        .issue_with_candidate(candidate_setting_id)
                        .map_err(|_| NexusError::LimitExceeded)?,
                );
                let (setting_id, setting_rev) = pi.create_external_draft(
                    target.slot_id,
                    self.inner.control_runtime_id,
                    grant_id,
                    owner_id,
                    new_setting_id,
                    label.clone(),
                )?;
                Ok((
                    OperationOutcome::CreateSetting {
                        setting_id,
                        setting_rev,
                    },
                    None,
                    Some(setting_id),
                ))
            },
        )?;
        drop(profile_inner);
        self.inner.subscriptions.notify_change();
        Ok(res)
    }

    /// Executes `CopySetting` on a bound connection (`Contracts/0/settings.md`, tag 6).
    ///
    /// Copies safe non-secret fields and model definitions only (zero keys, zero slot/binding
    /// reference, zero ACLs, zero `use` authority, `catalogEvidence = unverified`).
    #[allow(clippy::too_many_arguments)]
    pub fn copy_setting(
        &self,
        conn_id: u64,
        target: &TargetAddress,
        grant_id: GrantId,
        seq: u64,
        if_rev: u64,
        source_setting_id: SettingId,
        if_setting_rev: u64,
        label: DisplayLabel,
        processing_deadline_ms: Option<u64>,
    ) -> Result<OperationQueryResult, NexusError> {
        self.inner.require_ready()?;
        if seq == 0 || if_setting_rev == u64::MAX {
            return Err(NexusError::InvalidArgument);
        }
        let peer = self.verify_bound_connection(conn_id, target, grant_id)?;
        let mac = self.inner.mac_key.mac_copy_setting(
            target,
            grant_id,
            seq,
            if_rev,
            source_setting_id,
            if_setting_rev,
            &label,
        )?;
        let candidate_setting_id = random_id()?;
        let slot = self
            .slot_in_profile(&target.profile_id, target.slot_id)
            .map_err(|_| NexusError::Forbidden)?;
        let profile = self
            .inner
            .profiles
            .get(&target.profile_id)
            .ok_or(NexusError::Forbidden)?;
        let host_reg = self.inner.host_gate.register_control_linked()?;
        let control_reg = self.inner.control_gate.register()?;

        // Prepare bounded model snapshot & fresh modelEntryIds completely OUTSIDE slot lock
        // and dual commit permits (`04-protocol.md` §3).
        let snapshot_models = {
            let pi = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
            pi.settings.get(&source_setting_id).and_then(|src| {
                if src.setting_rev == if_setting_rev
                    && ProfileInner::check_copy_budget(src, &label).is_ok()
                {
                    Some(src.models.values().cloned().collect::<Vec<_>>())
                } else {
                    None
                }
            })
        };
        let mut prepared_entry = if let Some(models) = snapshot_models {
            Some(ProfileInner::build_prepared_copy_entry(
                target.slot_id,
                self.inner.control_runtime_id,
                grant_id,
                OwnerId::from_bytes([0u8; 16]),
                SettingId::from_bytes(candidate_setting_id),
                label.clone(),
                models,
            )?)
        } else {
            None
        };

        let mut profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let res = slot.external_setting_write_with(
            &host_reg,
            &control_reg,
            &self.inner.clock_guard,
            peer,
            grant_id,
            seq,
            if_rev,
            WriteMethodKind::CopySetting,
            mac,
            processing_deadline_ms,
            &mut *profile_inner,
            |pi, owner_id, receipt| {
                verify_setting_receipt_access(
                    pi,
                    target.slot_id,
                    self.inner.control_runtime_id,
                    grant_id,
                    owner_id,
                    receipt,
                )
            },
            |pi, owner_id| {
                let owner_id = owner_id.ok_or(NexusError::Forbidden)?;
                let src = pi
                    .settings
                    .get(&source_setting_id)
                    .ok_or(NexusError::Forbidden)?;
                if !pi.can_copy_setting(
                    target.slot_id,
                    self.inner.control_runtime_id,
                    grant_id,
                    Some(owner_id),
                    src,
                ) {
                    return Err(NexusError::Forbidden);
                }
                Ok(())
            },
            |pi, owner_id, rev_matches| {
                let owner_id = owner_id.ok_or(NexusError::Forbidden)?;
                // Step 5 (`settings.md`): check draft/settingId hard quotas & copy budget BEFORE Step 6 CAS conflict!
                if pi.draft_count_for_grant(self.inner.control_runtime_id, grant_id)
                    >= keynexus_types::limits::MAX_DRAFTS_PER_GRANT
                    || !self.inner.issued_setting_ids.has_capacity()
                {
                    return Err(NexusError::LimitExceeded);
                }
                let src = pi
                    .settings
                    .get(&source_setting_id)
                    .ok_or(NexusError::Forbidden)?;
                ProfileInner::check_copy_budget(src, &label)?;
                if !rev_matches || src.setting_rev != if_setting_rev {
                    return Ok((OperationOutcome::Conflict, Some(source_setting_id), None));
                }
                if prepared_entry.is_none() {
                    return Err(NexusError::Busy);
                }
                let committed_setting_id = SettingId::from_bytes(
                    self.inner
                        .issued_setting_ids
                        .issue_with_candidate(candidate_setting_id)
                        .map_err(|_| NexusError::LimitExceeded)?,
                );
                match pi.commit_prepared_copy_external_setting(
                    target.slot_id,
                    self.inner.control_runtime_id,
                    grant_id,
                    owner_id,
                    committed_setting_id,
                    source_setting_id,
                    if_setting_rev,
                    &label,
                    &mut prepared_entry,
                )? {
                    Some((setting_id, setting_rev)) => Ok((
                        OperationOutcome::CopySetting {
                            setting_id,
                            setting_rev,
                        },
                        Some(source_setting_id),
                        Some(setting_id),
                    )),
                    None => Ok((OperationOutcome::Conflict, Some(source_setting_id), None)),
                }
            },
        )?;
        drop(profile_inner);
        self.inner.subscriptions.notify_change();
        Ok(res)
    }

    /// Executes `UpdateOwnSetting` on a bound connection (`Contracts/0/settings.md`, tag 7).
    ///
    /// Owner-only with `ifRev` + `ifSettingRev` CAS. Never mutates slot `rev`, `credentialRev`,
    /// binding, or user selection.
    #[allow(clippy::too_many_arguments)]
    pub fn update_own_setting(
        &self,
        conn_id: u64,
        target: &TargetAddress,
        grant_id: GrantId,
        seq: u64,
        if_rev: u64,
        setting_id: SettingId,
        if_setting_rev: u64,
        change: SettingChange,
        processing_deadline_ms: Option<u64>,
    ) -> Result<OperationQueryResult, NexusError> {
        self.inner.require_ready()?;
        if seq == 0 || if_setting_rev == u64::MAX {
            return Err(NexusError::InvalidArgument);
        }
        change.validate()?;
        let peer = self.verify_bound_connection(conn_id, target, grant_id)?;
        let mac = self.inner.mac_key.mac_update_own_setting(
            target,
            grant_id,
            seq,
            if_rev,
            setting_id,
            if_setting_rev,
            &change,
        )?;
        let slot = self
            .slot_in_profile(&target.profile_id, target.slot_id)
            .map_err(|_| NexusError::Forbidden)?;
        let profile = self
            .inner
            .profiles
            .get(&target.profile_id)
            .ok_or(NexusError::Forbidden)?;
        let host_reg = self.inner.host_gate.register_control_linked()?;
        let control_reg = self.inner.control_gate.register()?;

        let candidate_model_id = if matches!(change, SettingChange::AddModel { .. }) {
            Some(random_id()?)
        } else {
            None
        };
        let mut profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let res = slot.external_setting_write_with_expired_check(
            &host_reg,
            &control_reg,
            &self.inner.clock_guard,
            peer,
            grant_id,
            seq,
            if_rev,
            WriteMethodKind::UpdateOwnSetting,
            mac,
            processing_deadline_ms,
            &mut *profile_inner,
            |pi, owner_id, receipt| {
                verify_setting_receipt_access(
                    pi,
                    target.slot_id,
                    self.inner.control_runtime_id,
                    grant_id,
                    owner_id,
                    receipt,
                )
            },
            |pi, owner_id, is_expired_retry| {
                let entry = pi.settings.get(&setting_id).ok_or(NexusError::Forbidden)?;
                if !pi.can_edit_setting(target.slot_id, owner_id, entry) {
                    return Err(NexusError::Forbidden);
                }
                // For expired `seq <= highWater` retries, ownership/edit access to `setting_id`
                // suffices so retrying an expired `RemoveModel` returns `OUTCOME_EXPIRED` rather
                // than `FORBIDDEN` after the model was already removed (`04-protocol.md` §5 #4).
                if is_expired_retry {
                    return Ok(());
                }
                match &change {
                    SettingChange::RenameModel { model_entry_id, .. }
                    | SettingChange::SetModelEnabled { model_entry_id, .. }
                    | SettingChange::RemoveModel { model_entry_id } => {
                        if !entry.models.contains_key(model_entry_id) {
                            return Err(NexusError::Forbidden);
                        }
                    }
                    SettingChange::AddModel { operations, .. } => {
                        if let Some(binding) = &entry.binding {
                            if !binding.allowed_operations.contains_all(*operations) {
                                return Err(NexusError::OperationNotAllowed);
                            }
                        }
                    }
                    SettingChange::Rename { .. } => {}
                }
                Ok(())
            },
            |pi, owner_id, rev_matches| {
                let owner_id = owner_id.ok_or(NexusError::Forbidden)?;
                if !rev_matches {
                    return Ok((OperationOutcome::Conflict, Some(setting_id), None));
                }
                match pi.update_external_own_setting(
                    target.slot_id,
                    owner_id,
                    setting_id,
                    if_setting_rev,
                    &change,
                    candidate_model_id,
                )? {
                    Some((setting_rev, added_model_entry_id)) => Ok((
                        OperationOutcome::UpdateOwnSetting {
                            setting_id,
                            setting_rev,
                            added_model_entry_id,
                        },
                        Some(setting_id),
                        None,
                    )),
                    None => Ok((OperationOutcome::Conflict, Some(setting_id), None)),
                }
            },
        )?;
        drop(profile_inner);
        self.inner.subscriptions.notify_change();
        Ok(res)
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
        let host_reg = self.inner.host_gate.register_control_linked()?;
        let control_reg = self.inner.control_gate.register()?;
        // `05-security.md` §4: fail closed if organization requires durable audit without a durable sink.
        // 回调受两级登记覆盖，宿主与控制期的同步停机都会检查宿主回调作用域。
        self.inner
            .audit_log
            .verify_external_get_key_policy(&self.inner.host_gate)?;
        let read_id_candidate = random_id()?;
        slot.approve_external_key_read_with(
            &host_reg,
            &control_reg,
            &self.inner.clock_guard,
            self.inner.control_runtime_id,
            grant_id,
            expected_policy_rev,
            expected_credential_rev,
            || {
                self.inner
                    .issued_read_ids
                    .issue_with_candidate(read_id_candidate)
                    .map(ReadId::from_bytes)
                    .map_err(|err| match err {
                        NexusError::CapacityExhausted => NexusError::LimitExceeded,
                        other => other,
                    })
            },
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
    /// and records the "permitted return" audit event. A successful read retains the
    /// connection's single request slot until cancelled or dropped after output cleanup.
    /// An expired connection closes without consuming a still-valid approval.
    pub fn commit_get_key(
        &self,
        conn_id: u64,
        target: &TargetAddress,
        grant_id: GrantId,
        read_id: ReadId,
        expected_credential_rev: u64,
    ) -> Result<PreparedExternalKeyRead, NexusError> {
        self.commit_get_key_with_deadline(
            conn_id,
            target,
            grant_id,
            read_id,
            expected_credential_rev,
            None,
        )
    }

    /// First `GetKey` fence enforcing `processing_deadline_ms` at Priority 5 inside the slot lock
    /// (preserving valid approvals on `Busy`, `Contracts/0/get-key.md`).
    pub fn commit_get_key_with_deadline(
        &self,
        conn_id: u64,
        target: &TargetAddress,
        grant_id: GrantId,
        read_id: ReadId,
        expected_credential_rev: u64,
        processing_deadline_ms: Option<u64>,
    ) -> Result<PreparedExternalKeyRead, NexusError> {
        self.commit_bound_key_read(
            conn_id,
            target,
            grant_id,
            read_id,
            expected_credential_rev,
            processing_deadline_ms,
            None,
        )
    }

    /// <summary>将本次读取关联到原请求，保留类型化入口未指定线协议编号的语义。</summary>
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit_bound_key_read(
        &self,
        conn_id: u64,
        target: &TargetAddress,
        grant_id: GrantId,
        read_id: ReadId,
        expected_credential_rev: u64,
        processing_deadline_ms: Option<u64>,
        request_id: Option<u64>,
    ) -> Result<PreparedExternalKeyRead, NexusError> {
        let started = std::time::Instant::now();
        self.inner.require_ready()?;
        let slot = self
            .slot_in_profile(&target.profile_id, target.slot_id)
            .map_err(|_| NexusError::Forbidden)?;
        let host_reg = self.inner.host_gate.register_control_linked()?;
        let control_reg = self.inner.control_gate.register()?;
        // `05-security.md` §4: enforce durable audit policy before consuming approval.
        self.inner
            .audit_log
            .verify_external_get_key_policy(&self.inner.host_gate)?;

        let read_lease = self.inner.external_key_read_pool.try_reserve().ok();
        let audit_lease = self.inner.audit_pool.try_reserve().ok();

        let (mut prepared, audit_cred_rev) = {
            let mut coord = self
                .inner
                .coordinator
                .lock()
                .map_err(|_| NexusError::Unavailable)?;
            let entry = coord
                .bound_connections
                .get_mut(&conn_id)
                .ok_or(NexusError::Forbidden)?;
            let peer = entry.verified_peer(target, grant_id)?;
            // 线请求已取得派发机会。类型化调用只能使用空闲连接或未派发的守卫。
            // 仍交由槽锁内先核对授权，再报告名额不足，保留有效批准。
            let lease = if request_id.is_none() && entry.request_state == RequestState::Dispatched {
                None
            } else {
                entry.read_slot.try_reserve().ok()
            };
            let result = slot.commit_external_key_read_on_connection(
                host_reg,
                control_reg,
                &self.inner.clock_guard,
                conn_id,
                peer,
                grant_id,
                read_id,
                expected_credential_rev,
                read_lease,
                audit_lease,
                processing_deadline_ms,
                Some(KeyReadConnection {
                    deadline_ms: entry.idle_deadline_ms.min(entry.bound_max_deadline_ms),
                    request_id,
                    lease,
                }),
            );
            let (prepared, audit_event, audit_lease) = match result {
                Err(NexusError::ConnectionClosed) => {
                    // 等待槽锁期间也可能到期。此时没有应答可发，立即归还连接。
                    coord.bound_connections.remove(&conn_id);
                    coord.bound_timeouts_reaped = coord.bound_timeouts_reaped.saturating_add(1);
                    return Err(NexusError::ConnectionClosed);
                }
                other => other?,
            };
            if entry.request_state == RequestState::Reserved {
                entry.request_state = RequestState::Dispatched;
            }
            let cred_rev = audit_event.credential_rev;
            coord.record_audit_event(audit_event, audit_lease);
            (prepared, cred_rev)
        };
        // Forward non-secret host audit event outside all locks (zero readId, zero secret).
        // If durable audit is required and sink persistence fails, zeroize prepared secret and fail closed.
        let event = HostAuditEvent {
            host_run_id: self.inner.host_run_id,
            instance_id: Some(self.inner.control_runtime_id.instance_id),
            slot_id: Some(target.slot_id),
            actor: HostAuditActor::ControlGrant(grant_id),
            action: HostAuditAction::GetKeyPermittedReturn,
            rev: None,
            credential_rev: Some(audit_cred_rev),
            outcome: HostAuditOutcome::Ok,
            elapsed_us: started.elapsed().as_micros() as u64,
        };
        if let Err(err) = self
            .inner
            .audit_log
            .record_external_get_key_event(&self.inner.host_gate, event)
        {
            prepared.cancel_and_clear();
            return Err(err);
        }
        Ok(prepared)
    }

    /// Second `GetKey` send-admission fence right before TLS handoff (`Contracts/0/get-key.md` §4).
    ///
    /// On any failure, zeroizes the secret buffer, disconnects the bound connection, keeps
    /// the approval consumed, and returns [`NexusError::ConnectionClosed`]. On success,
    /// retain `prepared` until the caller has handed off and cleared `out`.
    pub fn handoff_get_key<const N: usize>(
        &self,
        target: &TargetAddress,
        prepared: &mut PreparedExternalKeyRead,
        out: &mut RevealBuffer<N>,
    ) -> Result<usize, NexusError> {
        out.clear();
        if prepared.control_runtime_id() != self.inner.control_runtime_id {
            prepared.cancel_and_clear();
            return Err(NexusError::ConnectionClosed);
        }
        let conn_id = prepared.connection_id();
        let grant_id = prepared.grant_id();
        let slot = self.slot_in_profile(&target.profile_id, target.slot_id);
        let Ok(mut coord) = self.inner.coordinator.lock() else {
            prepared.cancel_and_clear();
            return Err(NexusError::ConnectionClosed);
        };
        let res = slot
            .map_err(|_| NexusError::ConnectionClosed)
            .and_then(|slot| {
                slot.handoff_external_key_read(
                    &self.inner.clock_guard,
                    prepared,
                    coord.bound_peer(conn_id, target, grant_id).is_ok(),
                    out,
                )
            });
        if res.is_err() {
            coord.bound_connections.remove(&conn_id);
            prepared.cancel_and_clear();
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
        Ok(coord
            .audit_events
            .drain(..)
            .map(|(event, _lease)| event)
            .collect())
    }

    /// <summary>按先入先出顺序将取钥审计事件追加到已有缓冲，返回本次移出的条数。</summary>
    ///
    /// 仅使用剩余容量，不扩容、不覆盖旧内容。未移出的事件保留原顺序及额度。
    /// 缓冲已满或队列为空返回零。协调锁不可用时返回错误，两侧内容均不变。
    pub fn drain_key_read_audit_events_into(
        &self,
        out: &mut Vec<KeyReadAuditEvent>,
    ) -> Result<usize, NexusError> {
        let mut coord = self
            .inner
            .coordinator
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        let count = (out.capacity() - out.len()).min(coord.audit_events.len());
        // 先将事件交给接收缓冲，再逐个归还对应的预留名额。
        for (event, _lease) in coord.audit_events.drain(..count) {
            out.push(event);
        }
        Ok(count)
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

    pub(crate) fn is_prebind_connection(&self, conn_id: u64) -> bool {
        self.inner
            .coordinator
            .lock()
            .map(|c| c.prebind_connections.contains_key(&conn_id))
            .unwrap_or(false)
    }

    pub(crate) fn is_bound_connection(&self, conn_id: u64) -> bool {
        self.inner
            .coordinator
            .lock()
            .map(|c| c.bound_connections.contains_key(&conn_id))
            .unwrap_or(false)
    }

    /// <summary>出队后复核运行期、目标和时限，在连接锁内消费本次派发机会。</summary>
    pub(crate) fn claim_guarded_wire_request(
        &self,
        guard: &BoundRequestGuard,
        request_id: u64,
        target: &TargetAddress,
        grant_id: GrantId,
    ) -> Result<(), NexusError> {
        // Connection numbers are local to a control epoch. Never act on a foreign guard.
        if !Arc::ptr_eq(&self.inner, &guard.inner) {
            return Err(NexusError::ConnectionClosed);
        }
        self.inner.require_ready()?;
        let mut coord = self
            .inner
            .coordinator
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        let sample = self.inner.clock_guard.sample_verified()?;
        self.inner.require_ready()?;
        coord.reap_expired(sample);
        let entry = coord.advance_wire_id(guard.conn_id, request_id)?;
        if entry.request_state != RequestState::Reserved {
            return Err(NexusError::Busy);
        }
        entry.request_state = RequestState::Dispatched;
        if guard.target != *target || guard.grant_id != grant_id {
            return Err(NexusError::Forbidden);
        }
        if guard
            .processing_deadline_ms
            .is_some_and(|deadline| !sample.is_before(deadline))
        {
            return Err(NexusError::Busy);
        }
        Ok(())
    }

    /// <summary>在解析首帧前跟踪任务，取时异常或超时按预绑定提交规则清退。</summary>
    pub(crate) fn check_prebind_not_expired(
        &self,
        conn_id: u64,
    ) -> Result<BindingRegistration, NexusError> {
        let registration = self.register_binding(conn_id)?;
        let coord = self
            .inner
            .coordinator
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        // A failed clock cannot drive a later timeout sweep. Release this prebind now.
        self.commit_prebind(
            coord,
            conn_id,
            &registration.host,
            &registration.control,
            false,
        )?;
        Ok(registration)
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
        coord.bound_peer(conn_id, target, grant_id)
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
            .find(|entry| entry.source_slot_id == Some(slot_id))
            .and_then(|entry| entry.binding.clone()))
    }
}

/// Re-checks current per-object permissions for retained setting-write receipts on
/// `GetOperation` and historical `seq <= highWater` retries (`Contracts/0/settings.md`,
/// `Contracts/0/write-recovery.md`).
fn verify_setting_receipt_access(
    profile_inner: &ProfileInner,
    scope_slot_id: SlotId,
    control_runtime: ControlRuntimeId,
    grant_id: GrantId,
    owner_id: Option<OwnerId>,
    receipt: &OperationReceipt,
) -> Result<(), NexusError> {
    match receipt.method {
        WriteMethodKind::CreateSetting => {
            if let Some(created_id) = receipt.created_setting_id {
                let created = profile_inner
                    .settings
                    .get(&created_id)
                    .ok_or(NexusError::Forbidden)?;
                if profile_inner
                    .setting_visibility_for(
                        scope_slot_id,
                        control_runtime,
                        grant_id,
                        owner_id,
                        created,
                    )
                    .is_none()
                {
                    return Err(NexusError::Forbidden);
                }
            }
            Ok(())
        }
        WriteMethodKind::CopySetting => {
            let source_id = receipt.source_setting_id.ok_or(NexusError::Forbidden)?;
            let source = profile_inner
                .settings
                .get(&source_id)
                .ok_or(NexusError::Forbidden)?;
            if !profile_inner.can_copy_setting(
                scope_slot_id,
                control_runtime,
                grant_id,
                owner_id,
                source,
            ) {
                return Err(NexusError::Forbidden);
            }
            if let Some(created_id) = receipt.created_setting_id {
                let created = profile_inner
                    .settings
                    .get(&created_id)
                    .ok_or(NexusError::Forbidden)?;
                if profile_inner
                    .setting_visibility_for(
                        scope_slot_id,
                        control_runtime,
                        grant_id,
                        owner_id,
                        created,
                    )
                    .is_none()
                {
                    return Err(NexusError::Forbidden);
                }
            }
            Ok(())
        }
        WriteMethodKind::UpdateOwnSetting => {
            let target_id = receipt.source_setting_id.ok_or(NexusError::Forbidden)?;
            let entry = profile_inner
                .settings
                .get(&target_id)
                .ok_or(NexusError::Forbidden)?;
            if !profile_inner.can_edit_setting(scope_slot_id, owner_id, entry) {
                return Err(NexusError::Forbidden);
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Computes exact compact JSON string byte length including surrounding quotes.
fn json_string_bytes(s: &str) -> usize {
    let mut len = 2; // opening and closing quotes
    for ch in s.chars() {
        len += match ch {
            '"' | '\\' | '\x08' | '\x0c' | '\n' | '\r' | '\t' => 2,
            c if (c as u32) < 0x20 => 6,
            c => c.len_utf8(),
        };
    }
    len
}

fn decimal_u64_len(mut v: u64) -> usize {
    if v == 0 {
        return 1;
    }
    let mut len = 0;
    while v > 0 {
        len += 1;
        v /= 10;
    }
    len
}

fn setting_projection_json_bytes(item: &ExternalSettingProjection) -> usize {
    // {"settingId":"<22>","settingRev":"<d>","ownerRelation":"...","bindingId":null|"<22>",
    //  "credentialRelation":"...","label":"...","providerId":null|"...",
    //  "endpointId":null|"..."}
    let base_keys = r#"{"settingId":"","settingRev":"","ownerRelation":"","bindingId":,"credentialRelation":"","label":,"providerId":,"endpointId":}"#.len();
    let setting_id = 22;
    let setting_rev = decimal_u64_len(item.setting_rev);
    let owner_rel = item.owner_relation.as_wire_str().len();
    let binding_id = if item.binding_id.is_some() { 24 } else { 4 };
    let cred_rel = item.credential_relation.as_wire_str().len();
    let label = json_string_bytes(item.label.as_str());
    let provider_id = item
        .provider_id
        .as_ref()
        .map_or(4, |p| json_string_bytes(p.as_str()));
    let endpoint_id = item
        .endpoint_id
        .as_ref()
        .map_or(4, |e| json_string_bytes(e.as_str()));
    base_keys
        + setting_id
        + setting_rev
        + owner_rel
        + binding_id
        + cred_rel
        + label
        + provider_id
        + endpoint_id
}

fn model_projection_json_bytes(item: &ExternalModelProjection) -> usize {
    // {"modelEntryId":"<22>","providerModelId":"...","label":"...","operations":[...],
    //  "enabled":true|false,"catalogEvidence":"..."}
    let base_keys = r#"{"modelEntryId":"","providerModelId":,"label":,"operations":[],"enabled":,"catalogEvidence":""}"#.len();
    let model_id = 22;
    let provider_model_id = json_string_bytes(item.provider_model_id.as_str());
    let label = json_string_bytes(item.label.as_str());
    let ops = item.operations.canonical_operations();
    let ops_bytes: usize = ops
        .iter()
        .enumerate()
        .map(|(idx, op)| (if idx > 0 { 1 } else { 0 }) + 2 + op.as_wire_str().len())
        .sum();
    let enabled = if item.enabled { 4 } else { 5 };
    let evidence = item.catalog_evidence.as_wire_str().len();
    base_keys + model_id + provider_model_id + label + ops_bytes + enabled + evidence
}

/// <summary>复用有序快照作为结果，在条数或编码预算边界处截断，下一页从最后保留项继续。</summary>
fn fit_page<T>(
    mut remaining: Vec<T>,
    max_items: usize,
    wrapper_null: usize,
    wrapper_cursor: usize,
    item_json_bytes: impl Fn(&T) -> usize,
) -> Result<(Vec<T>, bool), NexusError> {
    let total = remaining.len();
    let mut items_bytes = 0usize;

    for (idx, item) in remaining.iter().enumerate() {
        if idx >= max_items {
            remaining.truncate(idx);
            return Ok((remaining, true));
        }
        let item_bytes = item_json_bytes(item);
        let sep = usize::from(idx != 0);
        let has_following = idx + 1 < total;
        let wrapper = if has_following {
            wrapper_cursor
        } else {
            wrapper_null
        };
        if wrapper + items_bytes + sep + item_bytes > MAX_PAGE_RESULT_BYTES {
            if idx == 0 {
                return Err(NexusError::LimitExceeded);
            }
            remaining.truncate(idx);
            return Ok((remaining, true));
        }
        items_bytes += sep + item_bytes;
    }
    Ok((remaining, false))
}

fn fit_settings_page(
    remaining: Vec<ExternalSettingProjection>,
    max_items: usize,
) -> Result<(Vec<ExternalSettingProjection>, bool), NexusError> {
    // Wrapper: {"items":[...],"nextCursor":null|"<22>"}
    fit_page(
        remaining,
        max_items,
        r#"{"items":[],"nextCursor":null}"#.len(),
        r#"{"items":[],"nextCursor":"0123456789012345678901"}"#.len(),
        setting_projection_json_bytes,
    )
}

fn fit_models_page(
    _setting_id: SettingId,
    remaining: Vec<ExternalModelProjection>,
    max_items: usize,
) -> Result<(Vec<ExternalModelProjection>, bool), NexusError> {
    // Wrapper: {"settingId":"<22>","items":[...],"nextCursor":null|"<22>"}
    fit_page(
        remaining,
        max_items,
        r#"{"settingId":"0123456789012345678901","items":[],"nextCursor":null}"#.len(),
        r#"{"settingId":"0123456789012345678901","items":[],"nextCursor":"0123456789012345678901"}"#
            .len(),
        model_projection_json_bytes,
    )
}

fn validate_binding_disclosure_text(text: &str) -> Result<(), NexusError> {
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

fn validate_binding_disclosure(disclosure: &BindingDisclosureSpec) -> Result<(), NexusError> {
    validate_binding_disclosure_text(&disclosure.audience)?;
    if let Some(scope) = &disclosure.scope {
        validate_binding_disclosure_text(scope)?;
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

/// RAII guard enforcing at most one in-flight request per bound control connection
/// (`04-protocol.md` §7, `07-validation.md` G18).
///
/// Holds both host and control runtime registrations for the duration of request handling
/// and clears the guard's reservation automatically upon drop. A prepared read
/// continues to occupy the connection independently until its own cleanup.
pub struct BoundRequestGuard {
    inner: Arc<ControlRuntimeInner>,
    conn_id: u64,
    target: TargetAddress,
    grant_id: GrantId,
    peer: VerifiedPeerIdentity,
    processing_deadline_ms: Option<u64>,
    _control_reg: Registration,
    _host_reg: Registration,
    released: bool,
}

impl BoundRequestGuard {
    #[must_use]
    pub const fn conn_id(&self) -> u64 {
        self.conn_id
    }

    #[must_use]
    pub const fn target(&self) -> &TargetAddress {
        &self.target
    }

    #[must_use]
    pub const fn grant_id(&self) -> GrantId {
        self.grant_id
    }

    #[must_use]
    pub const fn peer(&self) -> VerifiedPeerIdentity {
        self.peer
    }

    #[must_use]
    pub const fn processing_deadline_ms(&self) -> Option<u64> {
        self.processing_deadline_ms
    }

    /// Checks conservatively whether this request's server processing deadline has elapsed.
    pub fn is_deadline_exceeded(&self) -> Result<bool, NexusError> {
        match self.processing_deadline_ms {
            Some(deadline_ms) => {
                let sample = self.inner.clock_guard.sample_verified()?;
                Ok(!sample.is_before(deadline_ms))
            }
            None => Ok(false),
        }
    }

    /// Explicitly completes the in-flight request and releases its registrations.
    pub fn finish(mut self) {
        self.release_slot();
        drop(self);
    }

    fn release_slot(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        if let Ok(mut coord) = self.inner.coordinator.lock() {
            if let Some(entry) = coord.bound_connections.get_mut(&self.conn_id) {
                if entry.grant_id == self.grant_id {
                    entry.request_state = RequestState::Idle;
                }
            }
        }
    }
}

impl Drop for BoundRequestGuard {
    fn drop(&mut self) {
        self.release_slot();
    }
}

struct QueuedControlRequest<T> {
    conn_id: u64,
    target: TargetAddress,
    grant_id: GrantId,
    processing_deadline_ms: Option<u64>,
    payload: T,
}

/// Bounded per-grant fair round-robin scheduler for ready bound control requests
/// (`07-validation.md` G18).
///
/// Guarantees:
/// - At most `MAX_BOUND_CONNECTIONS` queued entries (at most one ready request per bound grant).
/// - Strict per-grant round-robin progression: a noisy grant polling continuously or holding a
///   full 8-entry receipt pool cannot starve other bound grants.
/// - Requests whose server processing deadline expires while queued are dropped cleanly without
///   entering admission or consuming write sequence numbers.
pub struct ControlFairScheduler<T> {
    // 最多十二项。按授权查找有界，队列本身是唯一的所有权和轮转次序来源。
    ring: VecDeque<QueuedControlRequest<T>>,
    expired_dropped: u64,
    disconnected_dropped: u64,
}

impl<T> Default for ControlFairScheduler<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> ControlFairScheduler<T> {
    /// <summary>构造时一次预留全部请求位置。载荷按值存放，大对象可由调用方传入句柄。</summary>
    #[must_use]
    pub fn new() -> Self {
        Self {
            ring: VecDeque::with_capacity(MAX_BOUND_CONNECTIONS),
            expired_dropped: 0,
            disconnected_dropped: 0,
        }
    }

    /// <summary>调度器由调用方持有。只在调用外部时钟时借用两级登记，队列自身不占用在途名额。</summary>
    fn sample(control: &ControlRuntime) -> Result<keynexus_core::ClockSample, NexusError> {
        control.inner.require_ready()?;
        let _host = control.inner.host_gate.register_control_linked()?;
        let _control = control.inner.control_gate.register()?;
        // 不持协调锁取时。展开时沿用连接时钟的失信处理，正常返回也须复核回调发出的停止。
        let sample = control.connection_sample()?;
        control.inner.require_ready()?;
        Ok(sample)
    }

    /// Enqueues a ready request for a bound `(conn_id, target, grant_id)` at the tail of the
    /// per-grant round-robin ring.
    /// <summary>取时登记不足时返回容量错误。排队不是准入，取得守卫时仍核对绑定和期限。</summary>
    pub fn enqueue(
        &mut self,
        control: &ControlRuntime,
        conn_id: u64,
        target: TargetAddress,
        grant_id: GrantId,
        processing_deadline_ms: Option<u64>,
        payload: T,
    ) -> Result<(), NexusError> {
        control.inner.require_ready()?;
        let existing = self.ring.iter().position(|req| req.grant_id == grant_id);
        // 有取时、拒绝重复项或清理旧项的可能时，先核对调用方，避免错误目标触发这些操作。
        // 普通无期限入队只需在最后决定处核对一次。
        if processing_deadline_ms.is_some()
            || existing.is_some()
            || self.ring.len() >= MAX_BOUND_CONNECTIONS
        {
            control.verify_bound_connection(conn_id, &target, grant_id)?;
        }
        if let Some(deadline_ms) = processing_deadline_ms {
            let sample = Self::sample(control)?;
            if !sample.is_before(deadline_ms) {
                self.expired_dropped = self.expired_dropped.saturating_add(1);
                return Err(NexusError::Busy);
            }
        }
        if let Some(index) = existing {
            // `verify_bound_connection` above proved `conn_id` is currently bound to `grant_id`.
            // Because each grant allows at most one bound connection, any queued entry from a
            // different `conn_id` belongs to a disconnected prior connection and can be pruned.
            if self.ring[index].conn_id == conn_id {
                return Err(NexusError::Busy);
            }
            self.disconnected_dropped = self.disconnected_dropped.saturating_add(1);
            self.ring.remove(index);
        } else if self.ring.len() >= MAX_BOUND_CONNECTIONS {
            self.prune_inactive_entries(control)?;
            if self.ring.len() >= MAX_BOUND_CONNECTIONS {
                return Err(NexusError::Busy);
            }
        }
        // 取时和旧载荷析构都能执行外部代码。锁外完成后，在同一连接快照上复核绑定和停止。
        let coord = control
            .inner
            .coordinator
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        control.inner.require_ready()?;
        coord.bound_peer(conn_id, &target, grant_id)?;
        drop(coord);
        self.ring.push_back(QueuedControlRequest {
            conn_id,
            target,
            grant_id,
            processing_deadline_ms,
            payload,
        });
        Ok(())
    }

    /// <summary>先标记再删除。复用同一读数，任何取时或协调错误都保留原队列和计数。</summary>
    fn prune_inactive_entries(&mut self, control: &ControlRuntime) -> Result<(), NexusError> {
        // None 保留，Some(false) 表示已断开，Some(true) 表示到期。
        let mut removals = [None; MAX_BOUND_CONNECTIONS];
        let mut cached_sample = None;
        for (index, req) in self.ring.iter().enumerate() {
            match control.verify_bound_connection(req.conn_id, &req.target, req.grant_id) {
                Err(NexusError::Forbidden | NexusError::ConnectionClosed) => {
                    removals[index] = Some(false);
                    continue;
                }
                Err(err) => return Err(err),
                Ok(_) => {}
            }
            if let Some(deadline_ms) = req.processing_deadline_ms {
                let sample = match cached_sample {
                    Some(s) => s,
                    None => {
                        let s = Self::sample(control)?;
                        cached_sample = Some(s);
                        s
                    }
                };
                if !sample.is_before(deadline_ms) {
                    removals[index] = Some(true);
                }
            }
        }
        // 倒序删除不改变尚未处理的下标，保留所有幸存者的轮转顺序。析构不持协调锁。
        for index in (0..self.ring.len()).rev() {
            if let Some(is_expired) = removals[index] {
                if is_expired {
                    self.expired_dropped = self.expired_dropped.saturating_add(1);
                } else {
                    self.disconnected_dropped = self.disconnected_dropped.saturating_add(1);
                }
                self.ring.remove(index);
            }
        }
        Ok(())
    }

    /// Dequeues the next ready request in strict per-grant round-robin order and acquires its
    /// [`BoundRequestGuard`].
    ///
    /// Expired or disconnected entries encountered during rotation are dropped and counted without
    /// starving subsequent ready grants.
    /// <summary>每次至多一圈。失败时尚未交付的队首仍归队列，调用方可取消取回。</summary>
    pub fn dequeue_next(
        &mut self,
        control: &ControlRuntime,
    ) -> Result<Option<(BoundRequestGuard, T)>, NexusError> {
        control.inner.require_ready()?;
        for _ in 0..self.ring.len() {
            // 仅借用队首。即使外部时钟展开，也无需分配、补插或重新构造载荷。
            let req = &self.ring[0];
            if let Some(deadline_ms) = req.processing_deadline_ms {
                if !Self::sample(control)?.is_before(deadline_ms) {
                    self.expired_dropped = self.expired_dropped.saturating_add(1);
                    self.ring.pop_front();
                    continue;
                }
            }
            match control.begin_bound_request(
                req.conn_id,
                req.target.clone(),
                req.grant_id,
                req.processing_deadline_ms,
            ) {
                Ok(guard) => return Ok(Some((guard, self.ring.pop_front().unwrap().payload))),
                Err(NexusError::Forbidden | NexusError::ConnectionClosed) => {
                    self.disconnected_dropped = self.disconnected_dropped.saturating_add(1);
                    self.ring.pop_front();
                }
                Err(NexusError::Busy) => {
                    // Either processing deadline elapsed right at the boundary, or the connection
                    // still has an active guard; re-check deadline before deciding to drop vs defer.
                    let expired = match req.processing_deadline_ms {
                        Some(deadline_ms) => !Self::sample(control)?.is_before(deadline_ms),
                        None => false,
                    };
                    if expired {
                        self.expired_dropped = self.expired_dropped.saturating_add(1);
                        self.ring.pop_front();
                    } else {
                        self.ring.rotate_left(1);
                    }
                }
                Err(err) => {
                    // Runtime stopping, capacity exhaustion, or clock fault: preserve entry at
                    // the head of the ring before returning the error.
                    return Err(err);
                }
            }
        }
        Ok(None)
    }

    /// Cancels and returns any queued request associated with `conn_id` (e.g. on disconnect).
    pub fn cancel_connection(&mut self, conn_id: u64) -> Option<T> {
        // 跨控制期复用队列时连接编号可能相同，沿用原索引按授权编号取最小项的行为。
        let (index, _) = self
            .ring
            .iter()
            .enumerate()
            .filter(|(_, req)| req.conn_id == conn_id)
            .min_by_key(|(_, req)| req.grant_id)?;
        Some(self.ring.remove(index)?.payload)
    }

    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.ring.len()
    }

    #[must_use]
    pub const fn expired_dropped_count(&self) -> u64 {
        self.expired_dropped
    }

    #[must_use]
    pub const fn disconnected_dropped_count(&self) -> u64 {
        self.disconnected_dropped
    }
}

#[cfg(test)]
mod setting_page_tests {
    use super::*;
    use keynexus_core::ClockSample;
    use keynexus_types::SourceIntentState;

    /// <summary>每个用例独占一个空目录，初始授权与目录的所有者一致。</summary>
    fn page_fixture() -> (
        ProfileDirectory,
        ControlRuntimeId,
        CursorScope,
        ExternalSettingGrantContext,
    ) {
        let runtime = ControlRuntimeId {
            instance_id: InstanceId::from_bytes([1; 16]),
            epoch: EpochId::from_bytes([2; 16]),
        };
        let slot = SlotId::from_bytes([3; 16]);
        let grant = GrantId::from_bytes([4; 16]);
        let profile_id = ProfileId::new("work").unwrap();
        let directory = ProfileDirectory::new(
            HostRunId::from_bytes([5; 16]),
            profile_id.clone(),
            DisplayLabel::new("Work").unwrap(),
            BTreeMap::new(),
            SourceIntentState::Unselected,
            0,
        );
        let scope = CursorScope {
            target: TargetAddress {
                instance_id: runtime.instance_id,
                epoch: runtime.epoch,
                profile_id,
                slot_id: slot,
            },
            grant_id: grant,
            query: CursorQueryScope::ListSettings,
        };
        let first = ExternalSettingGrantContext {
            owner_id: Some(OwnerId::from_bytes([6; 16])),
            grant_deadline_ms: 1_000,
            sample: ClockSample::exact(1),
        };
        directory
            .inner
            .lock()
            .unwrap()
            .observe_grant_owner(runtime, grant, slot, first.owner_id);
        (directory, runtime, scope, first)
    }

    /// <summary>两次续页先后提交。迟到的一方不能消费后继，也不能移除复用旧令牌的新链。</summary>
    #[test]
    fn late_page_preserves_successor_and_reused_token() {
        let (directory, runtime, scope, grant) = page_fixture();
        let profile = directory.inner.lock().unwrap();
        let visible_rev = scope
            .visible_rev(&profile, runtime, grant.owner_id)
            .unwrap();
        let page = |previous| PageCursor {
            scope: scope.clone(),
            visible_rev,
            previous,
            after_id: None,
            deadline_ms: 1_000,
        };
        let mut table = CursorTable::new();
        let old = || Some((String::from("old"), [1; 16]));
        table
            .finish_page(page(None), &profile, runtime, grant, old())
            .unwrap();
        let id = table.by_token["old"].chain_id;
        let pending = || page(Some(("old", id)));
        table
            .finish_page(
                pending(),
                &profile,
                runtime,
                grant,
                Some((String::from("next"), [2; 16])),
            )
            .unwrap();
        assert_eq!(
            table.finish_page(pending(), &profile, runtime, grant, None),
            Err(NexusError::CursorStale)
        );
        // 旧令牌已消费。第二条链有相同的令牌文本，但链号必须不同。
        table
            .finish_page(page(None), &profile, runtime, grant, old())
            .unwrap();
        let other = table.by_token["old"].chain_id;
        assert_ne!(id, other);
        let hidden = ExternalSettingGrantContext {
            owner_id: None,
            ..grant
        };
        assert_eq!(
            table.finish_page(pending(), &profile, runtime, hidden, None),
            Err(NexusError::Forbidden)
        );
        assert_eq!(
            table.finish_page(pending(), &profile, runtime, grant, None),
            Err(NexusError::CursorStale)
        );
        // 实际完成两条仍有效的链，避免只凭表的长度判定未误删。
        for cursor in [("next", id), ("old", other)] {
            assert_eq!(
                table.finish_page(page(Some(cursor)), &profile, runtime, grant, None),
                Ok(None)
            );
        }
        assert!(table.by_token.is_empty());
    }

    /// <summary>在锁外组页期间改变所有者。首页不签发新链，续页只能回收原链，不能返回准备好的内容。</summary>
    #[test]
    fn owner_change_during_page_preparation_discards_both_first_and_later_pages() {
        let (directory, runtime, scope, first) = page_fixture();
        let slot = scope.target.slot_id;
        let grant = scope.grant_id;
        let mut table = CursorTable::new();
        let mut profile = directory.inner.lock().unwrap();
        let visible_rev = scope
            .visible_rev(&profile, runtime, first.owner_id)
            .unwrap();
        let page = |previous| PageCursor {
            scope: scope.clone(),
            visible_rev,
            previous,
            after_id: None,
            deadline_ms: 1_000,
        };
        let next = || Some((String::from("later"), [9; 16]));
        let token = table
            .finish_page(page(None), &profile, runtime, first, next())
            .unwrap()
            .unwrap();
        let chain = table.by_token[&token].chain_id;
        let pending = page(Some((token.as_str(), chain)));
        let pending_first = page(None);
        let changed = ExternalSettingGrantContext {
            owner_id: Some(OwnerId::from_bytes([7; 16])),
            ..first
        };
        profile.observe_grant_owner(runtime, grant, slot, changed.owner_id);
        assert_eq!(
            table.finish_page(pending_first, &profile, runtime, changed, next()),
            Err(NexusError::Busy)
        );
        assert_eq!(table.by_token.len(), 1);
        profile.observe_grant_owner(runtime, grant, slot, first.owner_id);
        assert_eq!(
            table.finish_page(pending, &profile, runtime, first, None),
            Err(NexusError::CursorStale)
        );
        assert!(table.by_token.is_empty());

        // 末值是不可再签发的标记，之后的可见更新也不能回绕到旧值。
        let owner = first.owner_id.unwrap();
        profile
            .owner_visible_revs
            .insert((slot, owner), u64::MAX - 1);
        for _ in 0..2 {
            profile.bump_visible_rev_for_setting(
                SettingId::from_bytes([8; 16]),
                slot,
                SettingOwner::Controller(owner),
            );
            assert!(
                scope
                    .visible_rev(&profile, runtime, first.owner_id)
                    .unwrap()
                    .exhausted()
            );
        }
        assert_ne!(
            scope.visible_rev(&profile, runtime, first.owner_id),
            Some(visible_rev)
        );
    }
}

/// <summary>分别占满宿主控制组和控制期。登记不足时不取时，第二级失败也不残留第一级登记。</summary>
#[cfg(test)]
#[test]
fn reaper_rejects_full_groups_before_sampling() {
    use keynexus_core::ManualClock;
    use keynexus_types::{ApplicationId, limits::MAX_HOST_CONTROL_REGISTRATIONS};

    let mut builder = crate::NexusBuilder::new(ApplicationId::new("reaper").unwrap());
    builder
        .register_profile(
            ProfileId::new("local").unwrap(),
            DisplayLabel::new("本地").unwrap(),
        )
        .unwrap();
    let host = builder.start_local().unwrap().runtime;
    let clock = ManualClock::new(1_000);
    let ctrl = host
        .start_control(ControlStartConfig {
            clock: clock.clone(),
            server_ca_der: vec![0x30, 1],
            server_leaf_sha256: CertFingerprint::from_bytes([3; 32]),
            registry_label: None,
        })
        .unwrap();
    ctrl.mark_listener_ready(ctrl.control_runtime_id()).unwrap();
    ctrl.accept_connection().unwrap();
    // 若越过登记失败继续取时，故障会永久锁存，下一轮将无法恢复。
    clock.set_faulted(true);
    let full_host: [_; MAX_HOST_CONTROL_REGISTRATIONS] =
        std::array::from_fn(|_| ctrl.inner.host_gate.register_control_linked().unwrap());
    assert_eq!(
        ctrl.reap_expired_connections(),
        Err(NexusError::CapacityExhausted)
    );
    assert_eq!(ctrl.active_registrations(), 0);
    drop(full_host);
    let full_epoch: [_; MAX_CONTROL_REGISTRATIONS] =
        std::array::from_fn(|_| ctrl.inner.control_gate.register().unwrap());
    assert_eq!(
        ctrl.reap_expired_connections(),
        Err(NexusError::CapacityExhausted)
    );
    assert_eq!(host.active_registrations(), 0);
    assert_eq!(ctrl.prebind_connection_count(), 1);
    assert!(!ctrl.is_clock_faulted());
    drop(full_epoch);
    clock.set_faulted(false);
    clock.advance(CONTROL_PREBIND_TIMEOUT_MS);
    assert_eq!(ctrl.reap_expired_connections(), Ok((1, 0)));
    host.stop(ShutdownDeadline::from_millis(0)).unwrap();
}

/// <summary>覆盖最终双许可之后、就绪复核之前的确定性停止，不依赖线程调度。</summary>
#[cfg(test)]
mod bound_request_commit_tests {
    use super::*;
    use crate::{LocalSettingSpec, ModelSpec, NexusBuilder};
    use keynexus_core::ManualClock;
    use keynexus_types::{
        AllowedOperations, ApplicationId, AuthMode, BindingId, CanonicalDestination, EndpointId,
        OperationKind, ProviderModelId, SlotVisibility,
    };
    use std::sync::mpsc::{Receiver, channel};
    use std::time::Duration;

    /// <summary>建立带公开受管槽的宿主与已就绪控制期，不启动传输或真实端点。</summary>
    fn fixture() -> (
        Arc<crate::LocalNexusRuntime>,
        ControlRuntime,
        ProfileId,
        SlotId,
    ) {
        let mut builder = NexusBuilder::new(ApplicationId::new("final-permit-host").unwrap());
        let profile = builder
            .register_profile(
                ProfileId::new("main").unwrap(),
                DisplayLabel::new("Main Profile").unwrap(),
            )
            .unwrap();
        let managed = builder
            .register_local_setting(
                &profile,
                LocalSettingSpec {
                    label: DisplayLabel::new("Managed Slot").unwrap(),
                    slot_label: Some(SlotLabel::new("managed-primary").unwrap()),
                    binding: ProviderBinding {
                        binding_id: BindingId::from_bytes([0x51; 16]),
                        provider_id: ProviderId::new("openai").unwrap(),
                        endpoint_id: EndpointId::new("primary").unwrap(),
                        destination: CanonicalDestination::parse_https(
                            "https://api.example.test/v1",
                        )
                        .unwrap(),
                        auth_mode: AuthMode::ApiKey,
                        allowed_operations: AllowedOperations::single(
                            OperationKind::OpenAiChatCompletions,
                        ),
                    },
                    access_policy: SlotAccessPolicy {
                        visibility: SlotVisibility::Public,
                        discover: true,
                        pair: true,
                        inspect: true,
                        preview_config: true,
                        get_key: true,
                        write_credential: true,
                        write_config: true,
                    },
                    initial_models: vec![ModelSpec {
                        provider_model_id: ProviderModelId::new("gpt-synthetic-1").unwrap(),
                        label: DisplayLabel::new("Synthetic 1").unwrap(),
                        operations: AllowedOperations::single(OperationKind::OpenAiChatCompletions),
                        enabled: true,
                    }],
                },
            )
            .unwrap();
        let started = builder.start_local().unwrap();
        let host = Arc::new(started.runtime);
        let ctrl = host
            .start_control(ControlStartConfig {
                clock: ManualClock::new(1_000),
                server_ca_der: vec![0x30, 0x82, 0x01, 0x55],
                server_leaf_sha256: CertFingerprint::from_bytes([0x55; 32]),
                registry_label: None,
            })
            .unwrap();
        ctrl.mark_listener_ready(ctrl.control_runtime_id()).unwrap();
        (host, ctrl, profile, managed.slot_id)
    }

    /// <summary>完成合成授权与绑定，返回后续请求所需的身份、目标和连接。</summary>
    fn approve_bound(
        ctrl: &ControlRuntime,
        profile: &ProfileId,
        slot: SlotId,
    ) -> (GrantId, u64, VerifiedPeerIdentity, TargetAddress) {
        let runtime = ctrl.control_runtime_id();
        let offer = PairingOffer {
            offer_id: OfferId::from_bytes([0x56; 16]),
            instance_id: runtime.instance_id,
            epoch: runtime.epoch,
            client_ca_der: vec![0x30, 0x56],
            client_leaf_sha256: CertFingerprint::from_bytes([0x57; 32]),
        };
        let pending = ctrl
            .import_pairing_offer(
                profile,
                slot,
                offer.clone(),
                GrantCapabilities::empty(),
                60_000,
                None,
            )
            .unwrap();
        let (_, material) = ctrl.approve_grant(&pending).unwrap();
        let grant = material.approval.grant_id;
        let conn = ctrl.accept_connection().unwrap();
        let peer = VerifiedPeerIdentity {
            instance_id: runtime.instance_id,
            epoch: runtime.epoch,
            client_leaf_sha256: offer.client_leaf_sha256,
        };
        let target = TargetAddress {
            instance_id: runtime.instance_id,
            epoch: runtime.epoch,
            profile_id: profile.clone(),
            slot_id: slot,
        };
        ctrl.bind_target(conn, Some(peer), target.clone(), grant)
            .unwrap();
        (grant, conn, peer, target)
    }

    /// <summary>构造不含秘密的合成线帧，编号用于验证拒绝路径不消费请求。</summary>
    fn request_frame(target: &TargetAddress, grant: GrantId, request_id: u64) -> Vec<u8> {
        let body = format!(
            r#"{{"id":"{request_id}","method":"GetSlot","instanceId":"{}","epoch":"{}","profileId":"{}","slotId":"{}","grantId":"{}","params":{{}}}}"#,
            target.instance_id.to_base64url(),
            target.epoch.to_base64url(),
            target.profile_id.as_str(),
            target.slot_id.to_base64url(),
            grant.to_base64url(),
        );
        crate::wire::encode_frame_bytes(body.as_bytes()).unwrap()
    }

    /// <summary>安装一次性观测，先回报两级许可计数，再按指定来源非阻塞请求停止。</summary>
    fn install_probe(
        ctrl: &ControlRuntime,
        host: Arc<crate::LocalNexusRuntime>,
        stop_host: bool,
    ) -> Receiver<(usize, usize)> {
        let (sender, receiver) = channel();
        let epoch = ctrl.clone();
        *ctrl.inner.final_bound_request_probe.lock().unwrap() = Some(Box::new(move || {
            let permits = (
                epoch.inner.host_gate.active_permits(),
                epoch.inner.control_gate.active_permits(),
            );
            let _ = sender.send(permits);
            if stop_host {
                host.request_stop();
            } else {
                epoch.request_stop();
            }
        }));
        receiver
    }

    /// <summary>读取非秘密绑定状态，供拒绝前后比较编号和请求占位。</summary>
    fn request_snapshot(ctrl: &ControlRuntime, conn: u64) -> (u64, bool) {
        let coord = ctrl.inner.coordinator.lock().unwrap();
        let entry = coord.bound_connections.get(&conn).unwrap();
        (entry.last_request_id, entry.has_in_flight_request())
    }

    /// <summary>先核对观测点的两级许可，再允许外层判断结果，避免错误码差异掩盖调用顺序。</summary>
    fn assert_observed_after_dual_permits(observed: Receiver<(usize, usize)>) {
        assert_eq!(
            observed.recv_timeout(Duration::from_secs(10)).unwrap(),
            (1, 1),
            "观测必须发生在宿主与控制期双许可均已取得之后"
        );
    }

    /// <summary>验证最终提交栅栏：先取得双许可，再复核停止，失败后保持编号、水位并允许排空。</summary>
    fn check_stop_after_dual_permits(stop_host: bool, wire: bool) {
        let (host, ctrl, profile, slot) = fixture();
        let (grant, conn, peer, target) = approve_bound(&ctrl, &profile, slot);
        let deadlines_before = ctrl.bound_connection_deadlines(conn).unwrap();
        let marks_before = ctrl.resource_watermarks().unwrap();
        let request_before = request_snapshot(&ctrl, conn);
        let observed = install_probe(&ctrl, Arc::clone(&host), stop_host);

        if wire {
            let frame = request_frame(&target, grant, 1);
            let action = ctrl.dispatch_wire_frame(conn, Some(peer), &frame);
            assert_observed_after_dual_permits(observed);
            let crate::wire::WireDispatchAction::SendFrame(reply) = action else {
                panic!("停止后的线帧不得发布守卫、载荷或改成其他关闭结果");
            };
            let reply = String::from_utf8_lossy(&reply);
            assert!(
                reply.contains(r#""code":"UNAVAILABLE""#),
                "实际应答 {reply}"
            );
        } else {
            let result = ctrl.begin_bound_request(conn, target, grant, None);
            assert_observed_after_dual_permits(observed);
            assert_eq!(result.err(), Some(NexusError::Unavailable));
        }

        assert_eq!(
            ctrl.bound_connection_deadlines(conn),
            Some(deadlines_before)
        );
        assert_eq!(request_snapshot(&ctrl, conn), request_before);
        assert_eq!(ctrl.in_flight_bound_request_count(), 0);
        assert_eq!(ctrl.active_registrations(), 0);
        assert_eq!(host.active_registrations(), 0);
        assert_eq!(ctrl.inner.host_gate.active_permits(), 0);
        assert_eq!(ctrl.inner.control_gate.active_permits(), 0);
        assert_eq!(ctrl.resource_watermarks().unwrap(), marks_before);
        assert_eq!(ctrl.lifecycle_state(), RuntimeLifecycleState::Draining);
        assert_eq!(
            host.lifecycle_state(),
            if stop_host {
                RuntimeLifecycleState::Draining
            } else {
                RuntimeLifecycleState::Serving
            }
        );

        host.stop(ShutdownDeadline::from_millis(500)).unwrap();
        assert_eq!(ctrl.lifecycle_state(), RuntimeLifecycleState::Stopped);
        assert_eq!(host.lifecycle_state(), RuntimeLifecycleState::Stopped);
        assert_eq!(ctrl.active_registrations(), 0);
        assert_eq!(host.active_registrations(), 0);
        assert_eq!(
            ctrl.resource_watermarks().unwrap().bound_connections.in_use,
            0
        );
    }

    /// <summary>控制期停止落在最终双许可之后时，直接与线协议请求均不得发布。</summary>
    #[test]
    fn control_stop_after_dual_permits_rejects_direct_and_wire_publish() {
        for wire in [false, true] {
            check_stop_after_dual_permits(false, wire);
        }
    }

    /// <summary>整体宿主停止落在最终双许可之后时，直接与线协议请求均不得发布。</summary>
    #[test]
    fn host_stop_after_dual_permits_rejects_direct_and_wire_publish() {
        for wire in [false, true] {
            check_stop_after_dual_permits(true, wire);
        }
    }
}
