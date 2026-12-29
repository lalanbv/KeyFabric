use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LockResult, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Instant;

use keynexus_types::limits::{
    CLOSED_REV, CONFIRMATION_WINDOW_MS, KEY_READ_APPROVAL_WINDOW_MS, MAX_API_KEY_LEN,
    MAX_GRANT_TTL_MS, MAX_GRANTS_PER_SLOT, MAX_LEASE_TTL_MS, MIN_GRANT_TTL_MS, MIN_LEASE_TTL_MS,
    OPERATION_RETENTION_MS,
};
use keynexus_types::{
    AcquireMode, AdmissionRecord, ApplicationId, ApprovedGrantMaterial, AuthGeneration,
    AutoRecoveryApprovalId, BindingId, CertFingerprint, ConfirmationTicketId, ControlRuntimeId,
    DisplayLabel, ExternalSlotSnapshot, GrantCapabilities, GrantId, GrantSummary, HostRunId,
    KeyReadApprovalToken, KeyReadAuditEvent, LeaseId, LeaseProjection, NexusError, OfferId,
    OperationOutcome, OperationQueryResult, OwnerId, ReadId, SecretRefId, SettingId,
    SlotAccessPolicy, SlotId, SlotSnapshot, SlotSpec, SlotStateKind, SlotVisibility, TargetAddress,
    VerifiedPeerIdentity, VersionLabel,
};

use crate::clock::{ClockSample, ControlClockGuard};
use crate::control::{
    ActiveLease, ConfirmationMatch, ExternalSettingGrantContext, ExternalWriteCommand,
    KeyReadConnection, OnboardingWindow, OperationReceipt, PendingConfirmationInfo,
    PendingKeyReadApproval, PendingSlotConfirmation, PreparedExternalKeyRead,
    PreparedGrantApproval, RetiredGrants, SlotControlState, SlotGrantRecord,
    has_any_current_write_permission, method_permitted_ignoring_pause, validate_lease_ttl_ms,
};
use crate::crypto::{WriteMethodKind, constant_time_eq_32};
use crate::gate::{CommitPermit, Registration, RuntimeGate, acquire_dual_permits};
use crate::pool::{BoundedPool, PoolLease};
use crate::secret::{AuthBuffer, RevealBuffer, SecretBuffer, SecretInput};
#[cfg(test)]
use crate::tests::admission_stages::{Point, mark};

/// Lightweight zero-allocation proof of the verified destination bound to an attempt.
///
/// Constructed by the trusted host/transport boundary before invoking [`SlotCore::admit_auth_into`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedDestinationRef {
    pub host_run_id: HostRunId,
    pub slot_id: SlotId,
    pub binding_id: BindingId,
}

/// Control context passed into slot admission or local reveal when a slot may hold a `Leased`
/// value or when a setting's `use` authority explicitly depends on a grant on this same slot.
#[derive(Clone, Copy)]
pub struct ControlAdmissionContext<'a> {
    pub control_registration: &'a Registration,
    pub control_runtime: ControlRuntimeId,
    pub clock: &'a ControlClockGuard,
    /// When `Some`, admission additionally verifies that this exact grant exists on this slot
    /// in `control_runtime` and has not expired (`15` §使用权在发送时单独检查).
    pub required_use_grant: Option<GrantId>,
}

/// <summary>在宿主替换目录或探测记录期间保留同一把槽锁和本次决定所需的短许可。</summary>
/// <remarks>只允许有界内存提交。不得等待、分配、执行回调或再次进入槽位。
/// 字段按声明顺序释放，先归还许可、再解锁，最后销毁本次结算的过期授权。</remarks>
#[must_use = "完成发布后才能释放槽锁和短许可"]
pub struct CatalogCommitGuard<'a> {
    _control: Option<CommitPermit<'a>>,
    _host: CommitPermit<'a>,
    inner: RwLockWriteGuard<'a, SlotInner>,
    _retired: RetiredGrants,
}

/// <summary>在原槽锁和两级短许可内完成连接转池。持有期间只允许有界内存判定及更新。</summary>
#[must_use = "安装连接截止后才能释放授权守卫"]
pub struct BindTargetCommitGuard<'a> {
    _guard: CatalogCommitGuard<'a>,
    sample: ClockSample,
}

impl BindTargetCommitGuard<'_> {
    /// <summary>用授权决定的同一次采样核对预绑定截止并起算绑定窗口。</summary>
    #[must_use]
    pub fn sample(&self) -> ClockSample {
        self.sample
    }
}

/// <summary>持有槽锁和本次决定需要的短许可，只公开已核验的凭证版本。</summary>
/// <remarks>限定在提交回合状态的临界区使用。持有期间禁止等待、分配、回调和再次进入槽位。</remarks>
#[must_use = "回合状态提交后才能释放守卫"]
pub struct TurnCommitGuard<'a> {
    _guard: CatalogCommitGuard<'a>,
    credential_rev: u64,
}

impl TurnCommitGuard<'_> {
    /// <summary>返回同一次授权和租约结算后仍有效的源凭证版本。</summary>
    #[must_use]
    pub const fn credential_rev(&self) -> u64 {
        self.credential_rev
    }
}

/// Single-use admission fence for one host-prepared dispatch attempt.
#[derive(Default)]
pub struct AttemptAdmission {
    revision: AtomicU64,
    deadline: Option<Instant>,
}

impl AttemptAdmission {
    /// <summary>为单次尝试设置本地处理截止时刻。到点后拒绝新准入，不撤回已交接的结果。</summary>
    ///
    /// 这是额外的耗时上限。租约和依赖授权始终使用各自的控制时钟复核。
    #[must_use]
    pub fn with_deadline(deadline: Instant) -> Self {
        Self {
            revision: AtomicU64::new(0),
            deadline: Some(deadline),
        }
    }

    /// <summary>返回本地处理期限，未限制耗时的尝试返回空值。取消不改变原期限。</summary>
    #[must_use]
    pub const fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    /// Cancels the attempt; an admission that already won cannot be retracted.
    pub fn cancel(&self) {
        self.revision.store(CLOSED_REV, Ordering::Release);
    }

    /// <summary>封闭尝试并返回是否首次封闭，用于把结果提交与显式取消排成唯一顺序。</summary>
    ///
    /// 返回真只表示此前未取消。已经准入的请求可能已交接，调用者仍须清理其资源。
    #[must_use]
    pub fn try_close(&self) -> bool {
        self.revision.swap(CLOSED_REV, Ordering::AcqRel) != CLOSED_REV
    }

    /// Reports whether this attempt has been cancelled.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.revision.load(Ordering::Acquire) == CLOSED_REV
    }

    /// Returns the version admitted by this attempt if it has not since been cancelled.
    #[must_use]
    pub fn admitted_rev(&self) -> Option<u64> {
        match self.revision.load(Ordering::Acquire) {
            0 | CLOSED_REV => None,
            revision => Some(revision),
        }
    }

    fn commit(&self, revision: u64) -> Result<(), NexusError> {
        // 先检查是否已取消或已准入，再检查超时，避免取消/重放与截止点竞态时误报 Busy。
        match self.revision.load(Ordering::Acquire) {
            0 => {}
            CLOSED_REV => return Err(NexusError::Forbidden),
            _ => return Err(NexusError::AlreadyExists),
        }
        // 等待槽锁与核验授权也计入尝试耗时。普通请求跳过取时，超时不修改准入观测。
        if self.deadline.is_some_and(|end| Instant::now() >= end) {
            return Err(NexusError::Busy);
        }
        self.revision
            .compare_exchange(0, revision, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
            .map_err(|state| {
                if state == CLOSED_REV {
                    NexusError::Forbidden
                } else {
                    NexusError::AlreadyExists
                }
            })
    }
}

/// Host application metadata included in `GetSlot` wire projections (`Contracts/0/slot-snapshot.md`).
#[derive(Clone, Debug)]
pub struct HostSlotMetadata {
    pub application_id: ApplicationId,
    pub display_name: Option<DisplayLabel>,
    pub application_version: Option<VersionLabel>,
    pub keynexus_sdk_version: Option<VersionLabel>,
}

struct SlotWriteGuard {
    flag: Arc<AtomicBool>,
}

impl Drop for SlotWriteGuard {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Release);
    }
}

/// Lock-free prepared local credential write holding a bounded pool reservation.
///
/// Cleared automatically on commit, conflict, error, or drop.
pub struct PreparedLocalSet {
    host_run_id: HostRunId,
    slot_id: SlotId,
    if_rev: u64,
    secret: SecretBuffer,
    _pool_lease: PoolLease,
    _slot_guard: SlotWriteGuard,
}

impl PreparedLocalSet {
    /// Returns the target host runtime identifier captured at preparation time.
    #[must_use]
    pub const fn host_run_id(&self) -> HostRunId {
        self.host_run_id
    }

    /// Returns the target slot identifier captured at preparation time.
    #[must_use]
    pub const fn slot_id(&self) -> SlotId {
        self.slot_id
    }

    /// Returns the expected `rev` captured at preparation time.
    #[must_use]
    pub const fn if_rev(&self) -> u64 {
        self.if_rev
    }

    /// Explicitly clears the prepared secret bytes.
    pub fn clear(&mut self) {
        self.secret.clear();
    }

    #[cfg(test)]
    pub(crate) fn secret_is_zeroed(&self) -> bool {
        self.secret.is_empty() && self.secret.raw_bytes_for_test().iter().all(|&b| b == 0)
    }
}

struct RecoveryFence {
    approval_id: AutoRecoveryApprovalId,
    current: bool,
}

/// <summary>将槽数据按 128 字节对齐，减少共享读取时锁计数更新对数据缓存的干扰。</summary>
/// <remarks>仅用于内部布局。锁实现和缓存行大小因平台而异，正确性不依赖字段偏移。</remarks>
#[repr(align(128))]
struct SlotInner {
    state: SlotStateKind,
    rev: u64,
    policy_rev: u64,
    credential_rev: Option<u64>,
    last_admitted_credential_rev: Option<u64>,
    access_policy: SlotAccessPolicy,
    organization_allows: bool,
    organization_key_read_epoch: u64,
    external_writes_allowed: bool,
    recovery_fence: Option<RecoveryFence>,
    local_saved_ref: Option<SecretRefId>,
    shutdown_finalized: bool,
    external_writes_control_runtime: Option<ControlRuntimeId>,
    change_seq: u64,
    secret: SecretBuffer,
    control: SlotControlState,
}

impl SlotInner {
    fn new(access_policy: SlotAccessPolicy) -> Self {
        Self {
            state: SlotStateKind::Blocked,
            rev: 0,
            policy_rev: 0,
            credential_rev: None,
            last_admitted_credential_rev: None,
            access_policy,
            organization_allows: true,
            organization_key_read_epoch: 0,
            external_writes_allowed: false,
            recovery_fence: None,
            local_saved_ref: None,
            shutdown_finalized: false,
            external_writes_control_runtime: None,
            change_seq: 0,
            secret: SecretBuffer::empty(),
            control: SlotControlState::new(),
        }
    }

    fn require_open(&self) -> Result<(), NexusError> {
        if self.state == SlotStateKind::Closed || self.rev == CLOSED_REV {
            return Err(NexusError::Closed);
        }
        Ok(())
    }

    fn clear_active_value(&mut self) {
        self.secret.clear();
        self.credential_rev = None;
        self.local_saved_ref = None;
    }

    fn invalidate_recovery(&mut self) {
        if let Some(fence) = &mut self.recovery_fence {
            fence.current = false;
        }
    }

    fn enter_closed(&mut self, retired: &mut RetiredGrants) {
        self.invalidate_recovery();
        self.clear_active_value();
        self.access_policy = SlotAccessPolicy::private();
        self.external_writes_allowed = false;
        self.external_writes_control_runtime = None;
        self.control.active_lease = None;
        self.control.pending_confirmation = None;
        self.control.drain_grants_into(retired);
        self.state = SlotStateKind::Closed;
        self.rev = CLOSED_REV;
        self.change_seq = self.change_seq.saturating_add(1);
    }

    fn advance_rev(&mut self, retired: &mut RetiredGrants) -> Result<u64, NexusError> {
        self.require_open()?;
        let next = self.rev + 1;
        if next == CLOSED_REV {
            self.enter_closed(retired);
            return Err(NexusError::Unavailable);
        }
        self.rev = next;
        self.change_seq = self.change_seq.saturating_add(1);
        Ok(next)
    }

    /// Lazily settles expired grants and/or active lease using a single clock sample.
    ///
    /// Advances `rev` at most once per sample when any grant or lease expired (`04-protocol.md` §3).
    /// Non-holder grant expiry never clears the active lease or active value.
    fn settle_expired(
        &mut self,
        sample: ClockSample,
        retired: &mut RetiredGrants,
    ) -> Result<(), NexusError> {
        self.require_open()?;
        let mut state_changed = false;
        let mut active_lease_invalidated = false;

        let holder_grant_id = self.control.active_lease.map(|lease| lease.grant_id);
        if let Some(lease) = self.control.active_lease {
            if !sample.is_before(lease.deadline_ms) {
                active_lease_invalidated = true;
            }
        }

        for slot in &mut self.control.grants {
            let expired = slot
                .as_ref()
                .is_some_and(|grant| !sample.is_before(grant.deadline_ms));
            if expired {
                if let Some(grant) = slot.take() {
                    if holder_grant_id == Some(grant.grant_id) {
                        active_lease_invalidated = true;
                    }
                    retired.push(grant);
                    state_changed = true;
                }
            }
        }

        if active_lease_invalidated {
            self.clear_active_value();
            self.control.active_lease = None;
            if self.state == SlotStateKind::Leased {
                self.state = SlotStateKind::Blocked;
            }
            self.control.clear_all_pending_key_reads();
            state_changed = true;
        }

        if state_changed {
            self.advance_rev(retired)?;
            self.control.pending_confirmation = None;
        }

        // Prune expired pending key reads without advancing `rev`.
        for grant in self.control.grants.iter_mut().flatten() {
            if grant
                .pending_key_read
                .is_some_and(|kr| !sample.is_before(kr.deadline_ms))
            {
                grant.pending_key_read = None;
            }
        }

        // Prune expired or rev-mismatched pending confirmation without advancing `rev`.
        if self.control.pending_confirmation.is_some_and(|pending| {
            !sample.is_before(pending.deadline_ms) || pending.rev != self.rev
        }) {
            self.control.pending_confirmation = None;
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn external_key_read_allowed(
        &self,
        control_runtime: ControlRuntimeId,
        grant_id: GrantId,
        client_leaf: CertFingerprint,
        policy_rev: u64,
        credential_rev: u64,
        organization_key_read_epoch: u64,
        deadline_ms: u64,
        sample: ClockSample,
    ) -> bool {
        if self.state == SlotStateKind::Closed || self.rev == CLOSED_REV {
            return false;
        }
        if !matches!(self.access_policy.visibility, SlotVisibility::Public)
            || !self.access_policy.get_key
            || !self.organization_allows
            || self.organization_key_read_epoch == CLOSED_REV
        {
            return false;
        }
        if self.policy_rev != policy_rev || self.credential_rev != Some(credential_rev) {
            return false;
        }
        if organization_key_read_epoch == CLOSED_REV
            || self.organization_key_read_epoch != organization_key_read_epoch
        {
            return false;
        }
        if !sample.is_before(deadline_ms) {
            return false;
        }
        if let Some(lease) = self.control.active_lease {
            if !sample.is_before(lease.deadline_ms) {
                return false;
            }
        }
        self.control.grants.iter().flatten().any(|grant| {
            grant.control_runtime == control_runtime
                && grant.grant_id == grant_id
                && grant.client_leaf_sha256 == client_leaf
                && grant.capabilities.get_key
                && sample.is_before(grant.deadline_ms)
        })
    }
}

/// Stack-allocated list of `(control_runtime, grant_id)` pairs revoked during `BlockAndDisarm`
/// or `CloseSlot` so the host can clean up cursors and object ACLs outside the slot lock with
/// zero heap allocation.
pub type RevokedSlotGrants = [Option<(ControlRuntimeId, GrantId)>; MAX_GRANTS_PER_SLOT];

/// <summary>槽状态只存一份。普通只读查询和已观测的本地准入可共享读取，变更仍独占提交。</summary>
struct SlotLock {
    state: RwLock<SlotInner>,
    pending_writers: AtomicUsize,
    admission: Mutex<()>,
}

impl SlotLock {
    /// <summary>在构造阶段初始化实际使用的两种锁，避免将首次初始化推迟到准入时。</summary>
    fn new(state: SlotInner) -> Self {
        let lock = Self {
            state: RwLock::new(state),
            pending_writers: AtomicUsize::new(0),
            admission: Mutex::new(()),
        };
        // Touch the mutex once during cold-path construction so platforms whose
        // `std::sync::Mutex` lazily allocates an immovable OS lock on first use
        // (e.g. macOS) never allocate on the first hot-path admission.
        drop(lock.admission.lock());
        drop(lock.state.read());
        drop(lock.state.write());
        lock
    }

    /// <summary>先登记独占意图，取得写锁后才撤销。多个写者间不能提前开放新的共享读取。</summary>
    fn lock(&self) -> LockResult<RwLockWriteGuard<'_, SlotInner>> {
        self.pending_writers.fetch_add(1, Ordering::AcqRel);
        let guard = self.state.write();
        self.pending_writers.fetch_sub(1, Ordering::Release);
        guard
    }

    /// <summary>看到独占请求就让行。只尝试一次，状态判定始终以槽锁为准。</summary>
    fn try_shared(&self) -> Option<RwLockReadGuard<'_, SlotInner>> {
        if self.pending_writers.load(Ordering::Acquire) != 0 {
            return None;
        }
        self.state.try_read().ok()
    }

    /// <summary>只在锁内复制普通查询的值字段。遇到竞争或锁失信时沿用原独占入口及错误。</summary>
    fn inspect<T>(&self, fields: fn(&SlotInner) -> T) -> Result<T, NexusError> {
        if let Some(inner) = self.try_shared() {
            return Ok(fields(&inner));
        }
        // 与普通准入共用排队入口，避免每名读者都登记独占意图。等待时不持有槽锁或短许可。
        // 排到后只复核一次。已有写者时仍走独占顺序，写入和急停不经过此队列。
        let _queue = self.admission.lock().map_err(|_| NexusError::Unavailable)?;
        if let Some(inner) = self.try_shared() {
            return Ok(fields(&inner));
        }
        let inner = self.lock().map_err(|_| NexusError::Unavailable)?;
        Ok(fields(&inner))
    }

    /// <summary>仅共享已成功观测过的当前本地版本。看到独占请求就让行，状态判定始终以槽锁为准。</summary>
    fn try_repeated_admission(&self) -> Option<RwLockReadGuard<'_, SlotInner>> {
        #[cfg(test)]
        mark(Point::BeforeShared);
        let inner = self.try_shared()?;
        #[cfg(test)]
        mark(Point::Holding);
        // 首次观测与轮换会修改观测版本或变更序号，只能在独占路径提交。
        if inner.state == SlotStateKind::Baseline
            && inner.rev != CLOSED_REV
            && inner.credential_rev.is_some()
            && inner.last_admitted_credential_rev == inner.credential_rev
        {
            Some(inner)
        } else {
            None
        }
    }
}

/// Authoritative per-slot state core protected by a short per-slot lock.
///
/// All mutating and reading paths operate on fixed-capacity buffers without
/// performing I/O, callbacks, or heap allocations inside the slot lock.
pub struct SlotCore {
    host_run_id: HostRunId,
    slot_id: SlotId,
    spec: SlotSpec,
    host_gate: Arc<RuntimeGate>,
    write_in_flight: Arc<AtomicBool>,
    inner: SlotLock,
}

impl SlotCore {
    /// Creates a new local slot in `Blocked` state at `rev = 0`.
    pub fn new(
        host_run_id: HostRunId,
        slot_id: SlotId,
        spec: SlotSpec,
        host_gate: Arc<RuntimeGate>,
    ) -> Result<Self, NexusError> {
        spec.access_policy.validate()?;
        let policy = spec.access_policy;
        Ok(Self {
            host_run_id,
            slot_id,
            spec,
            host_gate,
            write_in_flight: Arc::new(AtomicBool::new(false)),
            inner: SlotLock::new(SlotInner::new(policy)),
        })
    }

    /// Returns the owning host runtime identifier.
    #[must_use]
    pub const fn host_run_id(&self) -> HostRunId {
        self.host_run_id
    }

    /// Returns this slot's opaque identifier.
    #[must_use]
    pub const fn slot_id(&self) -> SlotId {
        self.slot_id
    }

    /// Returns this slot's immutable registration spec.
    #[must_use]
    pub const fn spec(&self) -> &SlotSpec {
        &self.spec
    }

    /// Updates the host's organization policy switch for this slot (trusted local control).
    ///
    /// On transition to `false`, closes temporary external credential writes (advancing `rev` if
    /// the gate changed), retires pending confirmations and key-read approvals, and invalidates
    /// auto recovery. The internal read epoch rejects and clears prepared responses at their next
    /// handoff fence, including after the policy is re-enabled.
    pub fn set_organization_allows(
        &self,
        registration: &Registration,
        allowed: bool,
    ) -> Result<(), NexusError> {
        if !registration.belongs_to(&self.host_gate) {
            return Err(NexusError::WrongTarget);
        }
        let mut retired = RetiredGrants::new();
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = registration.try_permit()?;
        inner.require_open()?;
        if inner.organization_allows && !allowed {
            inner.organization_key_read_epoch = inner.organization_key_read_epoch.saturating_add(1);
        }
        inner.organization_allows = allowed;
        if !allowed {
            inner.invalidate_recovery();
            inner.control.pending_confirmation = None;
            inner.control.clear_all_pending_key_reads();
            if inner.external_writes_allowed {
                let _ = inner.advance_rev(&mut retired)?;
                inner.external_writes_allowed = false;
                inner.external_writes_control_runtime = None;
            }
        }
        drop(_permit);
        drop(inner);
        drop(retired);
        Ok(())
    }

    /// Prepares a local write outside the slot lock, reserving both the host write
    /// preparation pool (max 8) and the per-slot single-preparation guard.
    pub fn prepare_local_set(
        &self,
        if_rev: u64,
        input: SecretInput<'_>,
        write_pool: &Arc<BoundedPool>,
    ) -> Result<PreparedLocalSet, NexusError> {
        let pool_lease = write_pool.try_reserve()?;
        if self
            .write_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(NexusError::CapacityExhausted);
        }
        let slot_guard = SlotWriteGuard {
            flag: Arc::clone(&self.write_in_flight),
        };
        Ok(PreparedLocalSet {
            host_run_id: self.host_run_id,
            slot_id: self.slot_id,
            if_rev,
            secret: SecretBuffer::from_input(input),
            _pool_lease: pool_lease,
            _slot_guard: slot_guard,
        })
    }

    /// Commits a prepared local credential write (`SetLocal`).
    ///
    /// Consumes `prepared`, zeroizes its secret bytes on every path, and immediately
    /// releases its host write-pool and per-slot preparation reservations.
    /// When the slot is currently `Leased`, ends the active lease and pauses external
    /// writes while keeping valid grants and their receipts intact (`04-protocol.md` §3).
    pub fn set_local(
        &self,
        registration: &Registration,
        prepared: PreparedLocalSet,
    ) -> Result<u64, NexusError> {
        self.set_local_inner(registration, prepared, None, None)
    }

    /// Applies the exact immutable saved reference and optionally restores its recovery fence.
    pub fn set_local_saved(
        &self,
        registration: &Registration,
        prepared: PreparedLocalSet,
        saved_ref: SecretRefId,
        recovered_approval_id: Option<AutoRecoveryApprovalId>,
    ) -> Result<u64, NexusError> {
        self.set_local_inner(
            registration,
            prepared,
            Some(saved_ref),
            recovered_approval_id,
        )
    }

    fn set_local_inner(
        &self,
        registration: &Registration,
        mut prepared: PreparedLocalSet,
        saved_ref: Option<SecretRefId>,
        recovered_approval_id: Option<AutoRecoveryApprovalId>,
    ) -> Result<u64, NexusError> {
        let decision =
            self.commit_prepared_set(registration, &prepared, saved_ref, recovered_approval_id);
        prepared.clear();
        decision
    }

    fn commit_prepared_set(
        &self,
        registration: &Registration,
        prepared: &PreparedLocalSet,
        saved_ref: Option<SecretRefId>,
        recovered_approval_id: Option<AutoRecoveryApprovalId>,
    ) -> Result<u64, NexusError> {
        if !registration.belongs_to(&self.host_gate) {
            return Err(NexusError::WrongTarget);
        }
        if prepared.host_run_id != self.host_run_id || prepared.slot_id != self.slot_id {
            return Err(NexusError::WrongTarget);
        }
        let mut retired = RetiredGrants::new();
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = registration.try_permit()?;
        inner.require_open()?;
        if !inner.organization_allows {
            return Err(NexusError::Forbidden);
        }
        if prepared.if_rev != inner.rev {
            return Err(NexusError::Conflict);
        }
        if prepared.secret.is_empty() {
            return Err(NexusError::InvalidSecretLength);
        }
        if recovered_approval_id.is_some()
            && (inner.recovery_fence.is_some()
                || inner.external_writes_allowed
                || inner.state != SlotStateKind::Blocked)
        {
            return Err(NexusError::Forbidden);
        }
        let rev = inner.advance_rev(&mut retired)?;
        inner.invalidate_recovery();
        if let Some(approval_id) = recovered_approval_id {
            inner.recovery_fence = Some(RecoveryFence {
                approval_id,
                current: true,
            });
        }
        inner.secret.copy_from_secret(&prepared.secret);
        inner.state = SlotStateKind::Baseline;
        inner.credential_rev = Some(rev);
        inner.local_saved_ref = saved_ref;
        inner.external_writes_allowed = false;
        inner.external_writes_control_runtime = None;
        inner.control.active_lease = None;
        inner.control.pending_confirmation = None;
        inner.control.clear_all_pending_key_reads();
        Ok(rev)
    }

    /// Clears a local baseline value or fences an already-blocked slot (`ClearLocal`).
    ///
    /// Advances `rev` even when already `Blocked` so earlier prepared `SetLocal` calls
    /// fail CAS (`04-protocol.md` §3, G17). Rejects `Leased` with [`NexusError::Conflict`].
    pub fn clear_local(&self, registration: &Registration, if_rev: u64) -> Result<u64, NexusError> {
        if !registration.belongs_to(&self.host_gate) {
            return Err(NexusError::WrongTarget);
        }
        let mut retired = RetiredGrants::new();
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = registration.try_permit()?;
        inner.require_open()?;
        if if_rev != inner.rev || inner.state == SlotStateKind::Leased {
            return Err(NexusError::Conflict);
        }
        Self::commit_clear_local(&mut inner, &mut retired)
    }

    /// Retires a matching saved value (any local value if `saved_ref` is `None`) or
    /// fences an empty slot. Never clears an external lease.
    pub fn clear_local_for_storage(
        &self,
        registration: &Registration,
        saved_ref: Option<SecretRefId>,
    ) -> Result<(), NexusError> {
        if !registration.belongs_to(&self.host_gate) {
            return Err(NexusError::WrongTarget);
        }
        let mut retired = RetiredGrants::new();
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = registration.try_permit()?;
        if inner.state == SlotStateKind::Blocked
            || (inner.state == SlotStateKind::Baseline
                && (saved_ref.is_none() || inner.local_saved_ref == saved_ref))
        {
            Self::commit_clear_local(&mut inner, &mut retired)?;
        }
        Ok(())
    }

    fn commit_clear_local(
        inner: &mut SlotInner,
        retired: &mut RetiredGrants,
    ) -> Result<u64, NexusError> {
        let rev = inner.advance_rev(retired)?;
        inner.invalidate_recovery();
        inner.clear_active_value();
        inner.state = SlotStateKind::Blocked;
        inner.external_writes_allowed = false;
        inner.external_writes_control_runtime = None;
        inner.control.pending_confirmation = None;
        inner.control.clear_all_pending_key_reads();
        Ok(rev)
    }

    /// Unconditional emergency stop (`BlockAndDisarm`).
    ///
    /// Never waits on control queues, ordinary registration pools, external clocks, or I/O.
    /// Closes all external switches, revokes all grants, clears any active value/lease,
    /// enters `Blocked`, and advances `rev` even when already `Blocked` (`04-protocol.md` §3).
    pub fn block_and_disarm(&self) -> Result<u64, NexusError> {
        self.disarm(true).map(|(rev, _)| rev)
    }

    /// Emergency stop returning the stack-allocated list of revoked `(control_runtime, grant_id)`
    /// entries so the host can clean up cursors and object ACLs lock-outside.
    pub fn block_and_disarm_returning_grants(
        &self,
    ) -> Result<(u64, RevokedSlotGrants), NexusError> {
        self.disarm(true)
    }

    /// Performs final host cleanup after all registered work drains, preserving evidence for
    /// a subsequent durable clean exit. Unlike an explicit emergency stop this does not
    /// revoke a valid recovery approval by itself.
    pub fn clear_for_host_shutdown(&self) -> Result<u64, NexusError> {
        if !self.host_gate.is_drained() {
            return Err(NexusError::RuntimeDraining);
        }
        self.disarm(false).map(|(rev, _)| rev)
    }

    fn disarm(&self, invalidate_recovery: bool) -> Result<(u64, RevokedSlotGrants), NexusError> {
        let mut retired = RetiredGrants::new();
        let rev = {
            let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
            if inner.shutdown_finalized {
                return if invalidate_recovery {
                    Err(NexusError::RuntimeStopped)
                } else {
                    Ok((inner.rev, [None; MAX_GRANTS_PER_SLOT]))
                };
            }
            inner.require_open()?;
            let rev = inner.advance_rev(&mut retired)?;
            if !invalidate_recovery {
                inner.shutdown_finalized = true;
            }
            if invalidate_recovery {
                inner.invalidate_recovery();
            }
            inner.clear_active_value();
            let private = SlotAccessPolicy::private();
            if inner.access_policy != private {
                inner.access_policy = private;
                inner.policy_rev = rev;
            }
            inner.external_writes_allowed = false;
            inner.external_writes_control_runtime = None;
            inner.control.active_lease = None;
            inner.control.pending_confirmation = None;
            inner.control.drain_grants_into(&mut retired);
            inner.state = SlotStateKind::Blocked;
            rev
        };
        let revoked_ids = retired.collect_ids();
        drop(retired);
        Ok((rev, revoked_ids))
    }

    /// Permanently terminates this slot (`CloseSlot`), clearing secrets/grants and entering `Closed`.
    pub fn close_slot(&self) -> Result<(), NexusError> {
        self.close_slot_returning_grants().map(|_| ())
    }

    /// Permanently terminates this slot (`CloseSlot`), returning revoked grant IDs for
    /// lock-outside cursor and object-ACL cleanup.
    pub fn close_slot_returning_grants(&self) -> Result<RevokedSlotGrants, NexusError> {
        self.close_slot_inner(None)
    }

    /// <summary>目录已在配置锁下核对所有引用，取得槽锁后才申请本宿主的提交许可。</summary>
    /// <remarks>登记不属本宿主、停机先行或槽已关闭时不修改槽。成功后由宿主在锁外清理返回的授权。
    /// 紧急关槽仍走原入口，不依赖登记、时钟或控制状态。</remarks>
    pub fn close_slot_for_catalog(
        &self,
        registration: &Registration,
    ) -> Result<RevokedSlotGrants, NexusError> {
        if !registration.belongs_to(&self.host_gate) {
            return Err(NexusError::WrongTarget);
        }
        self.close_slot_inner(Some(registration))
    }

    /// <summary>两种关槽只在是否需要宿主许可上有差异。许可和槽锁均在销毁被撤授权之前归还。</summary>
    fn close_slot_inner(
        &self,
        registration: Option<&Registration>,
    ) -> Result<RevokedSlotGrants, NexusError> {
        let mut retired = RetiredGrants::new();
        {
            let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
            if inner.shutdown_finalized {
                return Err(NexusError::RuntimeStopped);
            }
            inner.require_open()?;
            let _permit = registration.map(Registration::try_permit).transpose()?;
            inner.enter_closed(&mut retired);
        }
        let revoked_ids = retired.collect_ids();
        drop(retired);
        Ok(revoked_ids)
    }

    /// Atomically updates the slot's access policy (`SetAccessPolicy`).
    pub fn set_access_policy(
        &self,
        registration: &Registration,
        if_rev: u64,
        policy: SlotAccessPolicy,
    ) -> Result<u64, NexusError> {
        policy.validate()?;
        if !registration.belongs_to(&self.host_gate) {
            return Err(NexusError::WrongTarget);
        }
        let mut retired = RetiredGrants::new();
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = registration.try_permit()?;
        inner.require_open()?;
        if inner.rev != if_rev {
            return Err(NexusError::Conflict);
        }
        if inner.access_policy == policy {
            return Ok(inner.rev);
        }
        let rev = inner.advance_rev(&mut retired)?;
        inner.access_policy = policy;
        inner.policy_rev = rev;
        inner.control.pending_confirmation = None;
        inner.control.clear_all_pending_key_reads();
        if !policy.allows_external_credential_write() {
            inner.external_writes_allowed = false;
            inner.external_writes_control_runtime = None;
        }
        Ok(rev)
    }

    /// Pauses temporary external credential writes without revoking grants (`PauseExternal`).
    pub fn pause_external(
        &self,
        registration: &Registration,
        if_rev: u64,
    ) -> Result<u64, NexusError> {
        if !registration.belongs_to(&self.host_gate) {
            return Err(NexusError::WrongTarget);
        }
        let mut retired = RetiredGrants::new();
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = registration.try_permit()?;
        inner.require_open()?;
        if inner.rev != if_rev {
            return Err(NexusError::Conflict);
        }
        if !inner.external_writes_allowed {
            return Ok(inner.rev);
        }
        let rev = inner.advance_rev(&mut retired)?;
        inner.external_writes_allowed = false;
        inner.external_writes_control_runtime = None;
        inner.control.pending_confirmation = None;
        Ok(rev)
    }

    /// Enables temporary external credential writes when control is ready and policy allows (`AllowExternal`).
    pub fn allow_external(
        &self,
        registration: &Registration,
        if_rev: u64,
        control_ready: bool,
    ) -> Result<u64, NexusError> {
        self.allow_external_inner(registration, None, if_rev, control_ready, None)
    }

    /// Enables external credential writes under the host and control commit fences.
    ///
    /// The control registration keeps a concurrent stop request from overtaking this
    /// slot-local decision, and the association prevents late cleanup from an older epoch
    /// from disabling a newer epoch's gate.
    pub fn allow_external_with_control(
        &self,
        host_registration: &Registration,
        control_registration: &Registration,
        if_rev: u64,
        control_ready: bool,
        control_runtime: ControlRuntimeId,
    ) -> Result<u64, NexusError> {
        self.allow_external_inner(
            host_registration,
            Some(control_registration),
            if_rev,
            control_ready,
            Some(control_runtime),
        )
    }

    fn allow_external_inner(
        &self,
        host_registration: &Registration,
        control_registration: Option<&Registration>,
        if_rev: u64,
        control_ready: bool,
        control_runtime: Option<ControlRuntimeId>,
    ) -> Result<u64, NexusError> {
        if !host_registration.belongs_to(&self.host_gate) {
            return Err(NexusError::WrongTarget);
        }
        let mut retired = RetiredGrants::new();
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let (_host_permit, _control_permit) =
            if let Some(control_registration) = control_registration {
                let (host_permit, control_permit) =
                    acquire_dual_permits(host_registration, control_registration)?;
                (host_permit, Some(control_permit))
            } else {
                (host_registration.try_permit()?, None)
            };
        inner.require_open()?;
        if inner.rev != if_rev {
            return Err(NexusError::Conflict);
        }
        if !control_ready {
            return Err(NexusError::Unavailable);
        }
        if !inner.organization_allows || !inner.access_policy.allows_external_credential_write() {
            return Err(NexusError::Forbidden);
        }
        if inner.recovery_fence.is_some() {
            return Err(NexusError::Forbidden);
        }
        if inner.external_writes_allowed {
            return Ok(inner.rev);
        }
        let rev = inner.advance_rev(&mut retired)?;
        inner.external_writes_allowed = true;
        inner.external_writes_control_runtime = control_runtime;
        inner.control.pending_confirmation = None;
        Ok(rev)
    }

    /// Fences external writes for an exact applied local version before the host records approval.
    pub fn fence_auto_recovery(
        &self,
        registration: &Registration,
        approval_id: AutoRecoveryApprovalId,
        saved_ref: SecretRefId,
    ) -> Result<(), NexusError> {
        if !registration.belongs_to(&self.host_gate) {
            return Err(NexusError::WrongTarget);
        }
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = registration.try_permit()?;
        inner.require_open()?;
        if inner.state != SlotStateKind::Baseline
            || inner.external_writes_allowed
            || !inner.organization_allows
        {
            return Err(NexusError::Forbidden);
        }
        if inner.local_saved_ref != Some(saved_ref) {
            return Err(NexusError::Conflict);
        }
        if let Some(fence) = &inner.recovery_fence {
            return if fence.approval_id == approval_id && fence.current {
                Ok(())
            } else {
                Err(NexusError::Conflict)
            };
        }
        inner.recovery_fence = Some(RecoveryFence {
            approval_id,
            current: true,
        });
        Ok(())
    }

    /// Checks whether the matching approval has survived all local invalidations.
    pub fn auto_recovery_is_current(
        &self,
        approval_id: AutoRecoveryApprovalId,
    ) -> Result<bool, NexusError> {
        let inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        Ok(inner
            .recovery_fence
            .as_ref()
            .is_some_and(|fence| fence.approval_id == approval_id && fence.current))
    }

    /// Releases only the matching recovery fence after the durable result is confirmed.
    pub fn release_auto_recovery_fence(
        &self,
        approval_id: AutoRecoveryApprovalId,
    ) -> Result<(), NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        if inner
            .recovery_fence
            .as_ref()
            .is_some_and(|fence| fence.approval_id == approval_id)
        {
            inner.recovery_fence = None;
        }
        Ok(())
    }

    /// Trusted local revocation of one grant (`RemoveGrant`) without requiring a valid clock (`04-protocol.md` §3).
    ///
    /// Returns `(rev, removed)` where `rev` advances only when `expected_grant_id` was present.
    /// Clears the active value and enters `Blocked` ONLY if the revoked grant held the active lease.
    pub fn remove_grant(&self, expected_grant_id: GrantId) -> Result<(u64, bool), NexusError> {
        let mut retired = RetiredGrants::new();
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        inner.require_open()?;
        let pos = inner.control.grants.iter().position(|entry| {
            entry
                .as_ref()
                .is_some_and(|grant| grant.grant_id == expected_grant_id)
        });
        let Some(idx) = pos else {
            return Ok((inner.rev, false));
        };
        let rev = inner.advance_rev(&mut retired)?;
        if let Some(removed) = inner.control.grants[idx].take() {
            retired.push(removed);
        }
        inner.control.pending_confirmation = None;
        if inner
            .control
            .active_lease
            .is_some_and(|lease| lease.grant_id == expected_grant_id)
        {
            inner.clear_active_value();
            inner.control.active_lease = None;
            inner.state = SlotStateKind::Blocked;
            inner.control.clear_all_pending_key_reads();
        }
        Ok((rev, true))
    }

    /// Sets an optional host-local UI display name for a grant (never exposed on wire).
    pub fn set_grant_host_display_name(
        &self,
        grant_id: GrantId,
        display_name: Option<String>,
    ) -> Result<(), NexusError> {
        let _old = {
            let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
            inner.require_open()?;
            let grant = inner
                .control
                .grants
                .iter_mut()
                .flatten()
                .find(|g| g.grant_id == grant_id)
                .ok_or(NexusError::NotFound)?;
            std::mem::replace(&mut grant.host_display_name, display_name)
        };
        Ok(())
    }

    /// Associates or updates a trusted host [`OwnerId`] on an existing grant (`15` §多 KeyScout 共享与独立编辑).
    pub fn set_grant_owner_id(
        &self,
        grant_id: GrantId,
        owner_id: Option<OwnerId>,
    ) -> Result<(), NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        inner.require_open()?;
        let grant = inner
            .control
            .grants
            .iter_mut()
            .flatten()
            .find(|g| g.grant_id == grant_id)
            .ok_or(NexusError::NotFound)?;
        grant.owner_id = owner_id;
        Ok(())
    }

    /// Clears all control-epoch grants, pending confirmations, read approvals, and active leases
    /// belonging to `control_runtime` after the control commit fence is sealed (`27-runtime-lifecycle-contract.md`).
    ///
    /// Preserves `Baseline` values, `access_policy`, and monotonic `rev`.
    pub fn clear_control_epoch(&self, control_runtime: ControlRuntimeId) -> Result<(), NexusError> {
        let mut retired = RetiredGrants::new();
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        if inner.state == SlotStateKind::Closed || inner.rev == CLOSED_REV {
            return Ok(());
        }
        let mut changed = false;

        if inner.external_writes_allowed
            && inner
                .external_writes_control_runtime
                .is_none_or(|owner| owner == control_runtime)
        {
            inner.external_writes_allowed = false;
            inner.external_writes_control_runtime = None;
            changed = true;
        }
        if inner
            .control
            .pending_confirmation
            .is_some_and(|c| c.control_runtime == control_runtime)
        {
            inner.control.pending_confirmation = None;
        }
        for slot in &mut inner.control.grants {
            if slot
                .as_ref()
                .is_some_and(|g| g.control_runtime == control_runtime)
            {
                if let Some(grant) = slot.take() {
                    retired.push(grant);
                    changed = true;
                }
            }
        }
        if inner
            .control
            .active_lease
            .is_some_and(|lease| lease.control_runtime == control_runtime)
        {
            inner.clear_active_value();
            inner.control.active_lease = None;
            inner.state = SlotStateKind::Blocked;
            changed = true;
        }
        if changed {
            let _ = inner.advance_rev(&mut retired);
        }
        Ok(())
    }

    /// Returns true if this slot is currently open, organization-allowed, `Public`, and has
    /// `discover == true`.
    #[must_use]
    pub fn is_discoverable_public(&self) -> bool {
        let Ok(inner) = self.inner.lock() else {
            return false;
        };
        inner.state != SlotStateKind::Closed
            && inner.rev != CLOSED_REV
            && !inner.shutdown_finalized
            && inner.organization_allows
            && matches!(inner.access_policy.visibility, SlotVisibility::Public)
            && inner.access_policy.discover
    }

    /// Returns the trusted host-only list of live grants on this slot (`10-multi-control.md`).
    pub fn list_grants(
        &self,
        control_runtime: ControlRuntimeId,
        clock: &ControlClockGuard,
    ) -> Result<Vec<GrantSummary>, NexusError> {
        let mut retired = RetiredGrants::new();
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        inner.require_open()?;
        let sample = clock.sample_verified()?;
        inner.settle_expired(sample, &mut retired)?;
        let active_holder = inner.control.active_lease.map(|l| l.grant_id);
        let mut list = Vec::new();
        for grant in inner.control.grants.iter().flatten() {
            if grant.control_runtime == control_runtime && sample.is_before(grant.deadline_ms) {
                list.push(GrantSummary {
                    grant_id: grant.grant_id,
                    client_leaf_sha256: grant.client_leaf_sha256,
                    capabilities: grant.capabilities,
                    remaining_ms: sample.remaining_ms(grant.deadline_ms),
                    holds_active_lease: active_holder == Some(grant.grant_id),
                    pending_key_read: grant.pending_key_read.is_some(),
                    host_display_name: grant.host_display_name.clone(),
                });
            }
        }
        Ok(list)
    }

    /// Zero-allocation count of currently live, unexpired grants for `control_runtime`.
    pub fn active_grant_count(
        &self,
        control_runtime: ControlRuntimeId,
        clock: &ControlClockGuard,
    ) -> Result<usize, NexusError> {
        let mut retired = RetiredGrants::new();
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        inner.require_open()?;
        let sample = clock.sample_verified()?;
        inner.settle_expired(sample, &mut retired)?;
        let count = inner
            .control
            .grants
            .iter()
            .flatten()
            .filter(|g| g.control_runtime == control_runtime && sample.is_before(g.deadline_ms))
            .count();
        drop(inner);
        drop(retired);
        Ok(count)
    }

    /// Zero-allocation conservative count of retained grants for `control_runtime` without
    /// consulting the monotonic clock (fallback for UI impact summaries when the clock is faulted).
    pub fn retained_grant_count(
        &self,
        control_runtime: ControlRuntimeId,
    ) -> Result<usize, NexusError> {
        let inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        if inner.state == SlotStateKind::Closed || inner.rev == CLOSED_REV {
            return Ok(0);
        }
        Ok(inner
            .control
            .grants
            .iter()
            .flatten()
            .filter(|g| g.control_runtime == control_runtime)
            .count())
    }

    /// Opens a bounded 60-second local pairing confirmation window on this slot (`Contracts/0/pairing.md`).
    ///
    /// Rejects with [`NexusError::Busy`] while an unexpired confirmation occupies this slot.
    #[allow(clippy::too_many_arguments)]
    pub fn open_pairing_confirmation(
        &self,
        host_reg: &Registration,
        control_reg: &Registration,
        clock: &ControlClockGuard,
        control_runtime: ControlRuntimeId,
        ticket: ConfirmationTicketId,
        offer_id: OfferId,
        client_leaf_sha256: CertFingerprint,
        capabilities: GrantCapabilities,
        grant_ttl_ms: u64,
        binding_confirmed: bool,
    ) -> Result<PendingConfirmationInfo, NexusError> {
        self.open_pairing_confirmation_with_root(
            host_reg,
            control_reg,
            clock,
            control_runtime,
            ticket,
            offer_id,
            client_leaf_sha256,
            capabilities,
            grant_ttl_ms,
            binding_confirmed,
            None,
        )
    }

    /// <summary>建立确认时同时固定可信提议的根证书及绑定说明摘要。旧入口仅匹配未携带根证书的批准。</summary>
    #[allow(clippy::too_many_arguments)]
    pub fn open_pairing_confirmation_with_root(
        &self,
        host_reg: &Registration,
        control_reg: &Registration,
        clock: &ControlClockGuard,
        control_runtime: ControlRuntimeId,
        ticket: ConfirmationTicketId,
        offer_id: OfferId,
        client_leaf_sha256: CertFingerprint,
        capabilities: GrantCapabilities,
        grant_ttl_ms: u64,
        binding_confirmed: bool,
        pairing_sha256: Option<[u8; 32]>,
    ) -> Result<PendingConfirmationInfo, NexusError> {
        capabilities.validate()?;
        if !(MIN_GRANT_TTL_MS..=MAX_GRANT_TTL_MS).contains(&grant_ttl_ms) {
            return Err(NexusError::InvalidArgument);
        }
        if !host_reg.belongs_to(&self.host_gate) {
            return Err(NexusError::WrongTarget);
        }
        let mut retired = RetiredGrants::new();
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let (_h, _c) = acquire_dual_permits(host_reg, control_reg)?;
        inner.require_open()?;
        let sample = clock.sample_verified()?;
        inner.settle_expired(sample, &mut retired)?;
        if !inner.organization_allows {
            return Err(NexusError::Forbidden);
        }
        if inner
            .control
            .pending_confirmation
            .is_some_and(|pending| pending.control_runtime != control_runtime)
        {
            inner.control.pending_confirmation = None;
        }
        if inner.control.pending_confirmation.is_some() {
            return Err(NexusError::Busy);
        }
        let deadline_ms = clock.deadline_after(sample, CONFIRMATION_WINDOW_MS)?;
        if !sample.is_before(deadline_ms) {
            return Err(NexusError::Forbidden);
        }
        let rev = inner.rev;
        inner.control.pending_confirmation = Some(PendingSlotConfirmation {
            ticket,
            control_runtime,
            offer_id,
            client_leaf_sha256,
            pairing_sha256,
            rev,
            deadline_ms,
            grant_ttl_ms,
            capabilities,
            binding_confirmed,
        });
        Ok(PendingConfirmationInfo {
            ticket,
            observed_rev: rev,
            deadline_ms,
        })
    }

    /// Cancels a pending pairing confirmation only if it matches the exact ticket and epoch.
    pub fn cancel_pairing_confirmation(
        &self,
        control_runtime: ControlRuntimeId,
        ticket: ConfirmationTicketId,
    ) -> Result<bool, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        if inner.control.pending_confirmation.is_some_and(|pending| {
            pending.ticket == ticket && pending.control_runtime == control_runtime
        }) {
            inner.control.pending_confirmation = None;
            return Ok(true);
        }
        Ok(false)
    }

    /// Pre-checks that `expected` matches an unexpired pending confirmation and current slot
    /// policy/capacity before the host allocates an epoch `grantId` (`Contracts/0/runtime-budgets.md`).
    pub fn precheck_pending_confirmation(
        &self,
        clock: &ControlClockGuard,
        expected: ConfirmationMatch,
        identity_unused: bool,
    ) -> Result<(), NexusError> {
        self.precheck_pending_confirmation_with_root(clock, expected, identity_unused, None)
    }

    /// <summary>在预留授权编号前核对根证书及绑定说明摘要。冒用原票据的材料不能清退原确认。</summary>
    pub fn precheck_pending_confirmation_with_root(
        &self,
        clock: &ControlClockGuard,
        expected: ConfirmationMatch,
        identity_unused: bool,
        pairing_sha256: Option<[u8; 32]>,
    ) -> Result<(), NexusError> {
        let mut retired = RetiredGrants::new();
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        inner.require_open()?;
        let sample = clock.sample_verified()?;
        inner.settle_expired(sample, &mut retired)?;
        let Some(pending) = inner.control.pending_confirmation else {
            return Err(NexusError::Forbidden);
        };
        if !expected.matches(&pending) || pending.pairing_sha256 != pairing_sha256 {
            return Err(NexusError::Forbidden);
        }
        if !inner.organization_allows
            || !inner.access_policy.pair
            || !expected.capabilities.allowed_by_policy(inner.access_policy)
            || (expected.capabilities.requires_binding_confirmation()
                && !expected.binding_confirmed)
            || !identity_unused
        {
            inner.control.pending_confirmation = None;
            return Err(NexusError::Forbidden);
        }
        if inner.control.find_free_grant_index().is_none() {
            return Err(NexusError::LimitExceeded);
        }
        let grant_deadline = clock.deadline_after(sample, expected.grant_ttl_ms)?;
        if !sample.is_before(grant_deadline) {
            clock.latch_fault();
            return Err(NexusError::ClockFault);
        }
        Ok(())
    }

    /// Atomically commits an approved grant from a pending local confirmation (`ApproveGrant`).
    ///
    /// Caller must hold the pairing coordinator lock before entering this method to enforce
    /// `pairing coordinator -> (profile) -> single slot -> dual permits (Host -> Control)` ordering
    /// and check per-epoch used `offerId` / `clientLeafSha256` records.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_approved_grant(
        &self,
        host_reg: &Registration,
        control_reg: &Registration,
        clock: &ControlClockGuard,
        expected: ConfirmationMatch,
        identity_unused: bool,
        used_capacity_available: bool,
        prepared: PreparedGrantApproval,
    ) -> Result<u64, NexusError> {
        if !host_reg.belongs_to(&self.host_gate) {
            return Err(NexusError::WrongTarget);
        }
        // 最终提交只信任准备对象绑定的摘要，不能依赖调用方传给预检的值。
        let pairing_sha256 = prepared.pairing_sha256;
        let mut retired = RetiredGrants::new();
        let mut prepared_slot = Some(prepared);
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let (_h, _c) = acquire_dual_permits(host_reg, control_reg)?;
        inner.require_open()?;
        let sample = clock.sample_verified()?;
        inner.settle_expired(sample, &mut retired)?;

        let Some(pending) = inner.control.pending_confirmation else {
            return Err(NexusError::Forbidden);
        };
        if !expected.matches(&pending) || pending.pairing_sha256 != pairing_sha256 {
            return Err(NexusError::Forbidden);
        }

        if !inner.organization_allows
            || !inner.access_policy.pair
            || !expected.capabilities.allowed_by_policy(inner.access_policy)
            || (expected.capabilities.requires_binding_confirmation()
                && !expected.binding_confirmed)
            || !identity_unused
        {
            inner.control.pending_confirmation = None;
            return Err(NexusError::Forbidden);
        }

        if !used_capacity_available {
            return Err(NexusError::LimitExceeded);
        }

        let Some(free_idx) = inner.control.find_free_grant_index() else {
            return Err(NexusError::LimitExceeded);
        };

        let grant_deadline = clock.deadline_after(sample, expected.grant_ttl_ms)?;
        if !sample.is_before(grant_deadline) {
            clock.latch_fault();
            return Err(NexusError::ClockFault);
        }

        let rev = inner.advance_rev(&mut retired)?;
        let prepared = prepared_slot.take().expect("prepared grant present");
        inner.control.pending_confirmation = None;
        inner.control.grants[free_idx] = Some(SlotGrantRecord {
            control_runtime: expected.control_runtime,
            grant_id: prepared.grant_id,
            owner_id: prepared.owner_id,
            client_leaf_sha256: expected.client_leaf_sha256,
            capabilities: expected.capabilities,
            deadline_ms: grant_deadline,
            high_water: 0,
            receipts: prepared.receipts,
            pending_key_read: None,
            client_ca_der: prepared.client_ca_der,
            original_material: prepared.material,
            host_display_name: None,
            _grant_pool_lease: prepared.grant_pool_lease,
        });
        Ok(rev)
    }

    /// Directly commits an initial grant on a newly created onboarding slot inside `ApproveConfigTargets`.
    ///
    /// Used atomically when a brand-new slot is being onboarded per row (`04-protocol.md` §1).
    #[allow(clippy::too_many_arguments)]
    pub fn commit_initial_onboarding_grant(
        &self,
        host_reg: &Registration,
        control_reg: &Registration,
        clock: &ControlClockGuard,
        control_runtime: ControlRuntimeId,
        client_leaf_sha256: CertFingerprint,
        capabilities: GrantCapabilities,
        grant_ttl_ms: u64,
        binding_confirmed: bool,
        prepared: PreparedGrantApproval,
    ) -> Result<u64, NexusError> {
        // 兼容直接提交单个新槽的旧入口。宿主批量审核使用下方的同一窗口入口。
        self.commit_initial_onboarding_grant_in_window(
            host_reg,
            control_reg,
            &mut OnboardingWindow {
                clock,
                deadline_ms: None,
            },
            control_runtime,
            client_leaf_sha256,
            capabilities,
            grant_ttl_ms,
            binding_confirmed,
            prepared,
        )
    }

    /// <summary>持有新槽锁及两级短许可时复核批次。到期返回 Forbidden，销毁未提交的准备对象，不发布授权或推进版本。</summary>
    #[allow(clippy::too_many_arguments)]
    pub fn commit_initial_onboarding_grant_in_window(
        &self,
        host_reg: &Registration,
        control_reg: &Registration,
        window: &mut OnboardingWindow<'_>,
        control_runtime: ControlRuntimeId,
        client_leaf_sha256: CertFingerprint,
        capabilities: GrantCapabilities,
        grant_ttl_ms: u64,
        binding_confirmed: bool,
        prepared: PreparedGrantApproval,
    ) -> Result<u64, NexusError> {
        capabilities.validate()?;
        if !(MIN_GRANT_TTL_MS..=MAX_GRANT_TTL_MS).contains(&grant_ttl_ms) {
            return Err(NexusError::InvalidArgument);
        }
        if !host_reg.belongs_to(&self.host_gate) {
            return Err(NexusError::WrongTarget);
        }
        let mut retired = RetiredGrants::new();
        let mut prepared_slot = Some(prepared);
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let (_h, _c) = acquire_dual_permits(host_reg, control_reg)?;
        inner.require_open()?;
        let sample = window.sample_for_commit()?;
        let clock = window.clock;
        inner.settle_expired(sample, &mut retired)?;

        if !inner.organization_allows
            || !inner.access_policy.pair
            || !capabilities.allowed_by_policy(inner.access_policy)
            || (capabilities.requires_binding_confirmation() && !binding_confirmed)
        {
            return Err(NexusError::Forbidden);
        }
        let Some(free_idx) = inner.control.find_free_grant_index() else {
            return Err(NexusError::LimitExceeded);
        };
        let grant_deadline = clock.deadline_after(sample, grant_ttl_ms)?;
        if !sample.is_before(grant_deadline) {
            clock.latch_fault();
            return Err(NexusError::ClockFault);
        }
        let rev = inner.advance_rev(&mut retired)?;
        let prepared = prepared_slot.take().expect("prepared grant present");
        inner.control.grants[free_idx] = Some(SlotGrantRecord {
            control_runtime,
            grant_id: prepared.grant_id,
            owner_id: prepared.owner_id,
            client_leaf_sha256,
            capabilities,
            deadline_ms: grant_deadline,
            high_water: 0,
            receipts: prepared.receipts,
            pending_key_read: None,
            client_ca_der: prepared.client_ca_der,
            original_material: prepared.material,
            host_display_name: None,
            _grant_pool_lease: prepared.grant_pool_lease,
        });
        Ok(rev)
    }

    /// Re-fetches the original approval material for a lost trusted-channel reply (`Contracts/0/pairing.md`).
    ///
    /// Never creates a new grant or extends TTL; verifies grant validity and current policy.
    pub fn redeliver_grant_material(
        &self,
        host_reg: &Registration,
        control_reg: &Registration,
        clock: &ControlClockGuard,
        control_runtime: ControlRuntimeId,
        grant_id: GrantId,
    ) -> Result<ApprovedGrantMaterial, NexusError> {
        if !host_reg.belongs_to(&self.host_gate) {
            return Err(NexusError::WrongTarget);
        }
        let mut retired = RetiredGrants::new();
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let (h_permit, c_permit) = acquire_dual_permits(host_reg, control_reg)?;
        inner.require_open()?;
        let sample = clock.sample_verified()?;
        inner.settle_expired(sample, &mut retired)?;
        if !inner.organization_allows {
            return Err(NexusError::Forbidden);
        }
        let Some(idx) = inner.control.find_grant_index(control_runtime, grant_id) else {
            return Err(NexusError::Forbidden);
        };
        let grant = inner.control.grants[idx].as_ref().unwrap();
        if !sample.is_before(grant.deadline_ms)
            || !grant.capabilities.allowed_by_policy(inner.access_policy)
        {
            return Err(NexusError::Forbidden);
        }
        let material_arc = Arc::clone(&grant.original_material);
        // 在释放双短许可与槽锁后再深拷贝材料，避免锁内堆分配。
        drop((c_permit, h_permit));
        drop(inner);
        drop(retired);
        Ok((*material_arc).clone())
    }

    /// <summary>仅为当前有效授权提供握手信任根。按同一采样结算已到期的授权和租约。</summary>
    /// <remarks>配对开关仅限制新授权。握手后仍须单独核对绑定目标与各方法权限。</remarks>
    pub fn client_ca_for_handshake(
        &self,
        host_reg: &Registration,
        control_reg: &Registration,
        clock: &ControlClockGuard,
        control_runtime: ControlRuntimeId,
        grant_id: GrantId,
        leaf: CertFingerprint,
    ) -> Option<Arc<[u8]>> {
        if !host_reg.belongs_to(&self.host_gate) {
            return None;
        }
        let mut retired = RetiredGrants::new();
        let mut inner = self.inner.lock().ok()?;
        let (_host, _control) = acquire_dual_permits(host_reg, control_reg).ok()?;
        inner.require_open().ok()?;
        if !inner.organization_allows {
            return None;
        }
        // 用保守上界结算后再定位原授权，避免下一次采样误差收窄时恢复已失效的身份。
        let sample = clock.sample_verified().ok()?;
        inner.settle_expired(sample, &mut retired).ok()?;
        let index = inner.control.find_grant_index(control_runtime, grant_id)?;
        let grant = inner.control.grants[index].as_ref()?;
        if grant.client_leaf_sha256 != leaf {
            return None;
        }
        grant.client_ca_der.clone()
    }

    /// Authorizes a `BindTarget` first request against exact `(control_runtime, peer, grant_id)`.
    pub fn authorize_bind_target(
        &self,
        host_reg: &Registration,
        control_reg: &Registration,
        clock: &ControlClockGuard,
        peer: VerifiedPeerIdentity,
        grant_id: GrantId,
    ) -> Result<(), NexusError> {
        self.begin_bind_target_commit(host_reg, control_reg, clock, peer, grant_id)
            .map(drop)
    }

    /// <summary>锁内复核对端及授权，成功时把本次决定的样本和保护范围交给连接表提交方。</summary>
    pub fn begin_bind_target_commit<'a>(
        &'a self,
        host_reg: &'a Registration,
        control_reg: &'a Registration,
        clock: &ControlClockGuard,
        peer: VerifiedPeerIdentity,
        grant_id: GrantId,
    ) -> Result<BindTargetCommitGuard<'a>, NexusError> {
        if !host_reg.belongs_to(&self.host_gate) {
            return Err(NexusError::WrongTarget);
        }
        let mut retired = RetiredGrants::new();
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        if inner.state == SlotStateKind::Closed
            || inner.rev == CLOSED_REV
            || !inner.organization_allows
        {
            return Err(NexusError::Forbidden);
        }
        // 取时不持短许可。适配器异常时先释放未变更的槽锁，再由调用方撤回连接表暂存。
        let sample = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            clock.sample_verified()
        })) {
            Ok(sample) => sample?,
            Err(payload) => {
                clock.latch_fault();
                drop(inner);
                std::panic::resume_unwind(payload);
            }
        };
        let (host, control) = acquire_dual_permits(host_reg, control_reg)?;
        if clock.is_faulted() {
            return Err(NexusError::ClockFault);
        }
        inner.settle_expired(sample, &mut retired)?;
        let ok = inner.control.grants.iter().flatten().any(|grant| {
            grant.control_runtime == peer.control_runtime()
                && grant.grant_id == grant_id
                && grant.client_leaf_sha256 == peer.client_leaf_sha256
                && sample.is_before(grant.deadline_ms)
        });
        if !ok {
            return Err(NexusError::Forbidden);
        }
        Ok(BindTargetCommitGuard {
            _guard: CatalogCommitGuard {
                _control: Some(control),
                _host: host,
                inner,
                _retired: retired,
            },
            sample,
        })
    }

    /// External `GetSlot` projection (`Contracts/0/slot-snapshot.md`).
    pub fn external_get_slot(
        &self,
        host_reg: &Registration,
        control_reg: &Registration,
        clock: &ControlClockGuard,
        peer: VerifiedPeerIdentity,
        grant_id: GrantId,
        host_meta: &HostSlotMetadata,
    ) -> Result<ExternalSlotSnapshot, NexusError> {
        if !host_reg.belongs_to(&self.host_gate) {
            return Err(NexusError::WrongTarget);
        }
        let mut retired = RetiredGrants::new();
        let (
            state,
            rev,
            policy_rev,
            credential_rev,
            last_admitted_credential_rev,
            capabilities,
            external_writes_allowed,
            lease,
        ) = {
            let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
            let (_h, _c) = acquire_dual_permits(host_reg, control_reg)?;
            if inner.state == SlotStateKind::Closed || inner.rev == CLOSED_REV {
                return Err(NexusError::Forbidden);
            }
            if !inner.organization_allows {
                return Err(NexusError::Forbidden);
            }
            let sample = clock.sample_verified()?;
            inner.settle_expired(sample, &mut retired)?;
            let Some(idx) = inner
                .control
                .find_grant_index(peer.control_runtime(), grant_id)
            else {
                return Err(NexusError::Forbidden);
            };
            let grant = inner.control.grants[idx].as_ref().unwrap();
            if grant.client_leaf_sha256 != peer.client_leaf_sha256
                || !sample.is_before(grant.deadline_ms)
                || !inner.access_policy.inspect
                || !grant.capabilities.inspect
            {
                return Err(NexusError::Forbidden);
            }
            let lease = if inner.state == SlotStateKind::Leased {
                inner.control.active_lease.map(|active| {
                    let remaining_ms = sample
                        .remaining_ms(active.deadline_ms)
                        .min(MAX_LEASE_TTL_MS);
                    if active.grant_id == grant_id {
                        LeaseProjection::SelfLease {
                            lease_id: active.lease_id,
                            remaining_ms,
                        }
                    } else {
                        LeaseProjection::OtherLease { remaining_ms }
                    }
                })
            } else {
                None
            };
            (
                inner.state,
                inner.rev,
                inner.policy_rev,
                inner.credential_rev,
                inner.last_admitted_credential_rev,
                grant.capabilities,
                inner.external_writes_allowed
                    && inner.organization_allows
                    && inner.access_policy.allows_external_credential_write(),
                lease,
            )
        };
        drop(retired);
        Ok(ExternalSlotSnapshot {
            instance_id: peer.instance_id,
            epoch: peer.epoch,
            profile_id: self.spec.profile_id.clone(),
            slot_id: self.slot_id,
            application_id: host_meta.application_id.clone(),
            display_name: host_meta.display_name.clone(),
            application_version: host_meta.application_version.clone(),
            keynexus_sdk_version: host_meta.keynexus_sdk_version.clone(),
            slot_label: self.spec.slot_label.clone(),
            provider_id: self.spec.provider_id.clone(),
            endpoint_id: self.spec.endpoint_id.clone(),
            auth_mode: self.spec.auth_mode,
            state,
            rev,
            policy_rev,
            credential_rev,
            last_admitted_credential_rev,
            capabilities,
            external_writes_allowed,
            lease,
        })
    }

    /// Authorizes an external setting read/preview (`ListSettings`, `PreviewConfig`,
    /// `ListSettingModels`) under `profile lock -> single slot lock -> dual permits`.
    pub fn authorize_external_setting_read(
        &self,
        host_reg: &Registration,
        control_reg: &Registration,
        clock: &ControlClockGuard,
        peer: VerifiedPeerIdentity,
        grant_id: GrantId,
    ) -> Result<ExternalSettingGrantContext, NexusError> {
        if !host_reg.belongs_to(&self.host_gate) {
            return Err(NexusError::WrongTarget);
        }
        let mut retired = RetiredGrants::new();
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let (_h, _c) = acquire_dual_permits(host_reg, control_reg)?;
        if inner.state == SlotStateKind::Closed || inner.rev == CLOSED_REV {
            return Err(NexusError::Forbidden);
        }
        if !inner.organization_allows {
            return Err(NexusError::Forbidden);
        }
        let sample = clock.sample_verified()?;
        inner.settle_expired(sample, &mut retired)?;
        let Some(idx) = inner
            .control
            .find_grant_index(peer.control_runtime(), grant_id)
        else {
            return Err(NexusError::Forbidden);
        };
        let grant = inner.control.grants[idx].as_ref().unwrap();
        if grant.client_leaf_sha256 != peer.client_leaf_sha256
            || !sample.is_before(grant.deadline_ms)
            || !inner.access_policy.inspect
            || !inner.access_policy.preview_config
            || !grant.capabilities.inspect
            || !grant.capabilities.preview_config
        {
            return Err(NexusError::Forbidden);
        }
        Ok(ExternalSettingGrantContext {
            owner_id: grant.owner_id,
            grant_deadline_ms: grant.deadline_ms,
            sample,
        })
    }

    /// Authoritative external credential write (`Acquire`, `Rotate`, `Renew`, `Release`).
    ///
    /// Enforces exact error priority from `Contracts/0/credential-responses.md` and
    /// bounded per-grant `seq` / 8-slot receipt pool semantics from `04-protocol.md` §5.
    #[allow(clippy::too_many_arguments)]
    pub fn external_credential_write(
        &self,
        host_reg: &Registration,
        control_reg: &Registration,
        clock: &ControlClockGuard,
        peer: VerifiedPeerIdentity,
        grant_id: GrantId,
        seq: u64,
        if_rev: u64,
        request_mac: [u8; 32],
        processing_deadline_ms: Option<u64>,
        command: ExternalWriteCommand,
    ) -> Result<OperationQueryResult, NexusError> {
        self.external_credential_write_with(
            host_reg,
            control_reg,
            clock,
            peer,
            grant_id,
            seq,
            if_rev,
            request_mac,
            processing_deadline_ms,
            command,
            |_, _| Ok(()),
        )
    }

    /// Authoritative external credential write with a caller-supplied historical receipt
    /// permission re-check (for mixed credential + setting write sequences on the same grant).
    #[allow(clippy::too_many_arguments)]
    pub fn external_credential_write_with<F>(
        &self,
        host_reg: &Registration,
        control_reg: &Registration,
        clock: &ControlClockGuard,
        peer: VerifiedPeerIdentity,
        grant_id: GrantId,
        seq: u64,
        if_rev: u64,
        request_mac: [u8; 32],
        processing_deadline_ms: Option<u64>,
        command: ExternalWriteCommand,
        check_receipt_access: F,
    ) -> Result<OperationQueryResult, NexusError>
    where
        F: FnMut(Option<OwnerId>, &OperationReceipt) -> Result<(), NexusError>,
    {
        let preset_lease = match &command {
            ExternalWriteCommand::Acquire { lease_id, .. } => Some(*lease_id),
            _ => None,
        };
        self.external_credential_write_with_lease_issuer(
            host_reg,
            control_reg,
            clock,
            peer,
            grant_id,
            seq,
            if_rev,
            request_mac,
            processing_deadline_ms,
            command,
            true,
            || preset_lease.ok_or(NexusError::InvalidArgument),
            check_receipt_access,
        )
    }

    /// Authoritative external credential write that checks epoch `leaseId` hard quota at
    /// Priority 4 (after auth, retained retry, pause, `seq`, deadline, and receipt pool)
    /// and invokes `issue_lease_id` ONLY when Step 5 actually commits a new `Acquire` lease
    /// (`Contracts/0/credential-responses.md`, `Contracts/0/runtime-budgets.md`).
    #[allow(clippy::too_many_arguments)]
    pub fn external_credential_write_with_lease_issuer<FLease, FReceipt>(
        &self,
        host_reg: &Registration,
        control_reg: &Registration,
        clock: &ControlClockGuard,
        peer: VerifiedPeerIdentity,
        grant_id: GrantId,
        seq: u64,
        if_rev: u64,
        request_mac: [u8; 32],
        processing_deadline_ms: Option<u64>,
        mut command: ExternalWriteCommand,
        lease_id_capacity_available: bool,
        mut issue_lease_id: FLease,
        mut check_receipt_access: FReceipt,
    ) -> Result<OperationQueryResult, NexusError>
    where
        FLease: FnMut() -> Result<LeaseId, NexusError>,
        FReceipt: FnMut(Option<OwnerId>, &OperationReceipt) -> Result<(), NexusError>,
    {
        if seq == 0 {
            command.clear_secret();
            return Err(NexusError::InvalidArgument);
        }
        match &command {
            ExternalWriteCommand::Acquire { ttl_ms, secret, .. } => {
                if validate_lease_ttl_ms(*ttl_ms).is_err() || secret.is_empty() {
                    command.clear_secret();
                    return Err(NexusError::InvalidArgument);
                }
            }
            ExternalWriteCommand::Rotate { secret, .. } => {
                if secret.is_empty() {
                    command.clear_secret();
                    return Err(NexusError::InvalidArgument);
                }
            }
            ExternalWriteCommand::Renew { ttl_ms, .. } => {
                if validate_lease_ttl_ms(*ttl_ms).is_err() {
                    return Err(NexusError::InvalidArgument);
                }
            }
            ExternalWriteCommand::Release { .. } => {}
        }
        if !host_reg.belongs_to(&self.host_gate) {
            command.clear_secret();
            return Err(NexusError::WrongTarget);
        }

        let mut retired = RetiredGrants::new();
        let result = {
            let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
            let (_h, _c) = acquire_dual_permits(host_reg, control_reg)?;
            if inner.state == SlotStateKind::Closed || inner.rev == CLOSED_REV {
                return Err(NexusError::Forbidden);
            }
            if !inner.organization_allows {
                return Err(NexusError::Forbidden);
            }
            let sample = clock.sample_verified()?;
            inner.settle_expired(sample, &mut retired)?;

            let Some(grant_idx) = inner
                .control
                .find_grant_index(peer.control_runtime(), grant_id)
            else {
                return Err(NexusError::Forbidden);
            };
            {
                let grant = inner.control.grants[grant_idx].as_ref().unwrap();
                if grant.client_leaf_sha256 != peer.client_leaf_sha256
                    || !sample.is_before(grant.deadline_ms)
                {
                    return Err(NexusError::Forbidden);
                }
            }

            let method = command.method();
            let policy = inner.access_policy;
            let (high_water, capabilities, grant_deadline, owner_id) = {
                let grant = inner.control.grants[grant_idx].as_mut().unwrap();
                grant.prune_expired_receipts(sample);
                (
                    grant.high_water,
                    grant.capabilities,
                    grant.deadline_ms,
                    grant.owner_id,
                )
            };

            // Step 3: Historical / retry sequence (`seq <= high_water`).
            if seq <= high_water {
                let existing = inner.control.grants[grant_idx]
                    .as_ref()
                    .unwrap()
                    .find_receipt(seq);
                if let Some(receipt) = existing {
                    if !method_permitted_ignoring_pause(policy, capabilities, receipt.method) {
                        return Err(NexusError::Forbidden);
                    }
                    if receipt.method.is_setting_write() {
                        check_receipt_access(owner_id, &receipt)?;
                    }
                    if receipt.method == method && constant_time_eq_32(&receipt.mac, &request_mac) {
                        return Ok(OperationQueryResult::Complete {
                            seq,
                            outcome: receipt.outcome,
                        });
                    }
                    return Err(NexusError::SeqReuse);
                }
                if !method_permitted_ignoring_pause(policy, capabilities, method) {
                    return Err(NexusError::Forbidden);
                }
                return Err(NexusError::OutcomeExpired);
            }

            // Step 4: New write (`seq > high_water`).
            if !method_permitted_ignoring_pause(policy, capabilities, method) {
                return Err(NexusError::Forbidden);
            }
            if !inner.external_writes_allowed {
                return Err(NexusError::Unavailable);
            }
            let Some(expected_next) = high_water.checked_add(1) else {
                return Err(NexusError::LimitExceeded);
            };
            if seq != expected_next {
                return Err(NexusError::SeqGap);
            }
            if processing_deadline_ms.is_some_and(|dl| !sample.is_before(dl)) {
                return Err(NexusError::Busy);
            }
            let Some(free_receipt_idx) = inner.control.grants[grant_idx]
                .as_ref()
                .unwrap()
                .find_free_receipt_index()
            else {
                return Err(NexusError::Busy);
            };
            if matches!(command, ExternalWriteCommand::Acquire { .. })
                && !lease_id_capacity_available
            {
                return Err(NexusError::LimitExceeded);
            }

            let receipt_expiry = clock
                .deadline_after(sample, OPERATION_RETENTION_MS)?
                .min(grant_deadline);

            // Step 5: Business CAS, lease, and TTL preconditions (accepted; Conflict consumes `seq`).
            let outcome = match &command {
                ExternalWriteCommand::Acquire {
                    mode,
                    ttl_ms,
                    secret,
                    ..
                } => {
                    let mode_ok = match mode {
                        AcquireMode::Unleased => {
                            matches!(
                                inner.state,
                                SlotStateKind::Blocked | SlotStateKind::Baseline
                            )
                        }
                        AcquireMode::Replace => {
                            inner.state == SlotStateKind::Leased
                                && inner
                                    .control
                                    .active_lease
                                    .is_some_and(|active| active.grant_id != grant_id)
                        }
                    };
                    let effective_dl = clock
                        .deadline_after(sample, u64::from(*ttl_ms))?
                        .min(grant_deadline);
                    let ttl_ok = sample.remaining_ms(effective_dl) >= MIN_LEASE_TTL_MS;
                    if if_rev != inner.rev || !mode_ok || !ttl_ok {
                        OperationOutcome::Conflict
                    } else {
                        let new_lease_id = issue_lease_id()?;
                        let rev = inner.advance_rev(&mut retired)?;
                        inner.secret.copy_from_secret(secret);
                        inner.state = SlotStateKind::Leased;
                        inner.credential_rev = Some(rev);
                        inner.control.active_lease = Some(ActiveLease {
                            control_runtime: peer.control_runtime(),
                            grant_id,
                            lease_id: new_lease_id,
                            deadline_ms: effective_dl,
                        });
                        inner.control.pending_confirmation = None;
                        inner.control.clear_all_pending_key_reads();
                        OperationOutcome::Acquire {
                            rev,
                            lease_id: new_lease_id,
                        }
                    }
                }
                ExternalWriteCommand::Rotate { lease_id, secret } => {
                    let lease_ok = inner.state == SlotStateKind::Leased
                        && inner.control.active_lease.is_some_and(|active| {
                            active.control_runtime == peer.control_runtime()
                                && active.grant_id == grant_id
                                && active.lease_id == *lease_id
                        });
                    if if_rev != inner.rev || !lease_ok {
                        OperationOutcome::Conflict
                    } else {
                        let rev = inner.advance_rev(&mut retired)?;
                        inner.secret.copy_from_secret(secret);
                        inner.credential_rev = Some(rev);
                        inner.control.pending_confirmation = None;
                        inner.control.clear_all_pending_key_reads();
                        OperationOutcome::Rotate { rev }
                    }
                }
                ExternalWriteCommand::Renew { lease_id, ttl_ms } => {
                    let matching_lease = inner.control.active_lease.filter(|active| {
                        inner.state == SlotStateKind::Leased
                            && active.control_runtime == peer.control_runtime()
                            && active.grant_id == grant_id
                            && active.lease_id == *lease_id
                    });
                    let new_dl = clock.deadline_after(sample, u64::from(*ttl_ms))?;
                    let valid_renewal = matching_lease.is_some_and(|active| {
                        if_rev == inner.rev
                            && new_dl > active.deadline_ms
                            && new_dl <= grant_deadline
                    });
                    if !valid_renewal {
                        OperationOutcome::Conflict
                    } else {
                        let rev = inner.advance_rev(&mut retired)?;
                        if let Some(active) = inner.control.active_lease.as_mut() {
                            active.deadline_ms = new_dl;
                        }
                        inner.control.pending_confirmation = None;
                        OperationOutcome::Renew { rev }
                    }
                }
                ExternalWriteCommand::Release { lease_id } => {
                    let lease_ok = inner.state == SlotStateKind::Leased
                        && inner.control.active_lease.is_some_and(|active| {
                            active.control_runtime == peer.control_runtime()
                                && active.grant_id == grant_id
                                && active.lease_id == *lease_id
                        });
                    if if_rev != inner.rev || !lease_ok {
                        OperationOutcome::Conflict
                    } else {
                        let rev = inner.advance_rev(&mut retired)?;
                        inner.clear_active_value();
                        inner.control.active_lease = None;
                        inner.state = SlotStateKind::Blocked;
                        inner.control.pending_confirmation = None;
                        inner.control.clear_all_pending_key_reads();
                        OperationOutcome::Release { rev }
                    }
                }
            };

            let grant = inner.control.grants[grant_idx].as_mut().unwrap();
            grant.high_water = seq;
            grant.store_receipt(
                free_receipt_idx,
                OperationReceipt {
                    seq,
                    method,
                    mac: request_mac,
                    outcome,
                    source_setting_id: None,
                    created_setting_id: None,
                    expires_ms: receipt_expiry,
                },
            );

            Ok(OperationQueryResult::Complete { seq, outcome })
        };
        command.clear_secret();
        drop(retired);
        result
    }

    /// Authoritative external setting write (`CreateSetting`, `CopySetting`, `UpdateOwnSetting`)
    /// sharing the same per-grant `highWater` and 8-slot receipt pool as credential writes
    /// (`Contracts/0/settings.md`, `Contracts/0/write-recovery.md`).
    ///
    /// Caller MUST hold the profile lock before invoking this method to uphold strict
    /// `profile lock -> single slot lock -> dual permits (Host -> Control)` ordering.
    #[allow(clippy::too_many_arguments)]
    pub fn external_setting_write_with<C, FCheckReceipt, FCheckNew, FApply>(
        &self,
        host_reg: &Registration,
        control_reg: &Registration,
        clock: &ControlClockGuard,
        peer: VerifiedPeerIdentity,
        grant_id: GrantId,
        seq: u64,
        if_rev: u64,
        method: WriteMethodKind,
        request_mac: [u8; 32],
        processing_deadline_ms: Option<u64>,
        ctx: &mut C,
        check_receipt_access: FCheckReceipt,
        mut check_new_access: FCheckNew,
        apply: FApply,
    ) -> Result<OperationQueryResult, NexusError>
    where
        FCheckReceipt: FnMut(&C, Option<OwnerId>, &OperationReceipt) -> Result<(), NexusError>,
        FCheckNew: FnMut(&C, Option<OwnerId>) -> Result<(), NexusError>,
        FApply:
            FnMut(
                &mut C,
                Option<OwnerId>,
                bool,
            )
                -> Result<(OperationOutcome, Option<SettingId>, Option<SettingId>), NexusError>,
    {
        self.external_setting_write_with_expired_check(
            host_reg,
            control_reg,
            clock,
            peer,
            grant_id,
            seq,
            if_rev,
            method,
            request_mac,
            processing_deadline_ms,
            ctx,
            check_receipt_access,
            |c, owner, _is_expired| check_new_access(c, owner),
            apply,
        )
    }

    /// Authoritative external setting write distinguishing expired `seq <= highWater` permission
    /// checks from new-write object preconditions (so an expired `UpdateOwnSetting(removeModel)`
    /// retry returns `OUTCOME_EXPIRED` instead of `FORBIDDEN` after the model was already removed).
    #[allow(clippy::too_many_arguments)]
    pub fn external_setting_write_with_expired_check<C, FCheckReceipt, FCheckAccess, FApply>(
        &self,
        host_reg: &Registration,
        control_reg: &Registration,
        clock: &ControlClockGuard,
        peer: VerifiedPeerIdentity,
        grant_id: GrantId,
        seq: u64,
        if_rev: u64,
        method: WriteMethodKind,
        request_mac: [u8; 32],
        processing_deadline_ms: Option<u64>,
        ctx: &mut C,
        mut check_receipt_access: FCheckReceipt,
        mut check_access: FCheckAccess,
        mut apply: FApply,
    ) -> Result<OperationQueryResult, NexusError>
    where
        FCheckReceipt: FnMut(&C, Option<OwnerId>, &OperationReceipt) -> Result<(), NexusError>,
        FCheckAccess: FnMut(&C, Option<OwnerId>, bool) -> Result<(), NexusError>,
        FApply:
            FnMut(
                &mut C,
                Option<OwnerId>,
                bool,
            )
                -> Result<(OperationOutcome, Option<SettingId>, Option<SettingId>), NexusError>,
    {
        if seq == 0 || !method.is_setting_write() {
            return Err(NexusError::InvalidArgument);
        }
        if !host_reg.belongs_to(&self.host_gate) {
            return Err(NexusError::WrongTarget);
        }

        let mut retired = RetiredGrants::new();
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let (_h, _c) = acquire_dual_permits(host_reg, control_reg)?;
        if inner.state == SlotStateKind::Closed || inner.rev == CLOSED_REV {
            return Err(NexusError::Forbidden);
        }
        if !inner.organization_allows {
            return Err(NexusError::Forbidden);
        }
        let sample = clock.sample_verified()?;
        inner.settle_expired(sample, &mut retired)?;

        let Some(grant_idx) = inner
            .control
            .find_grant_index(peer.control_runtime(), grant_id)
        else {
            return Err(NexusError::Forbidden);
        };
        {
            let grant = inner.control.grants[grant_idx].as_ref().unwrap();
            if grant.client_leaf_sha256 != peer.client_leaf_sha256
                || !sample.is_before(grant.deadline_ms)
            {
                return Err(NexusError::Forbidden);
            }
        }

        let policy = inner.access_policy;
        let current_rev = inner.rev;
        let (high_water, capabilities, grant_deadline, owner_id) = {
            let grant = inner.control.grants[grant_idx].as_mut().unwrap();
            grant.prune_expired_receipts(sample);
            (
                grant.high_water,
                grant.capabilities,
                grant.deadline_ms,
                grant.owner_id,
            )
        };

        // Step 4 (`settings.md`): Retained original write (`seq <= high_water`).
        if seq <= high_water {
            let existing = inner.control.grants[grant_idx]
                .as_ref()
                .unwrap()
                .find_receipt(seq);
            if let Some(receipt) = existing {
                if !method_permitted_ignoring_pause(policy, capabilities, receipt.method) {
                    return Err(NexusError::Forbidden);
                }
                if receipt.method.is_setting_write() {
                    check_receipt_access(ctx, owner_id, &receipt)?;
                }
                if receipt.method == method && constant_time_eq_32(&receipt.mac, &request_mac) {
                    return Ok(OperationQueryResult::Complete {
                        seq,
                        outcome: receipt.outcome,
                    });
                }
                return Err(NexusError::SeqReuse);
            }
            if !method_permitted_ignoring_pause(policy, capabilities, method) {
                return Err(NexusError::Forbidden);
            }
            check_access(ctx, owner_id, true)?;
            return Err(NexusError::OutcomeExpired);
        }

        // Step 5 (`settings.md`): Unaccepted new write (`seq > high_water`).
        // Note: temporary credential write pause (`external_writes_allowed`) does NOT block
        // setting writes (`15-visibility-getkey-sharing-hotreload.md`, `write-recovery.md`).
        if !method_permitted_ignoring_pause(policy, capabilities, method) {
            return Err(NexusError::Forbidden);
        }
        check_access(ctx, owner_id, false)?;

        let Some(expected_next) = high_water.checked_add(1) else {
            return Err(NexusError::LimitExceeded);
        };
        if seq != expected_next {
            return Err(NexusError::SeqGap);
        }
        if processing_deadline_ms.is_some_and(|dl| !sample.is_before(dl)) {
            return Err(NexusError::Busy);
        }
        let Some(free_receipt_idx) = inner.control.grants[grant_idx]
            .as_ref()
            .unwrap()
            .find_free_receipt_index()
        else {
            return Err(NexusError::Busy);
        };
        let receipt_expiry = clock
            .deadline_after(sample, OPERATION_RETENTION_MS)?
            .min(grant_deadline);

        // Step 6 (`settings.md`): Apply business mutation (or record CAS Conflict and consume seq).
        // Setting edits never mutate slot `rev`, `credentialRev`, or binding.
        let (outcome, source_setting_id, created_setting_id) =
            apply(ctx, owner_id, if_rev == current_rev)?;

        let grant = inner.control.grants[grant_idx].as_mut().unwrap();
        grant.high_water = seq;
        grant.store_receipt(
            free_receipt_idx,
            OperationReceipt {
                seq,
                method,
                mac: request_mac,
                outcome,
                source_setting_id,
                created_setting_id,
                expires_ms: receipt_expiry,
            },
        );

        Ok(OperationQueryResult::Complete { seq, outcome })
    }

    /// External `GetOperation(seq)` query scoped strictly to the calling grant (`04-protocol.md` §5).
    pub fn external_get_operation(
        &self,
        host_reg: &Registration,
        control_reg: &Registration,
        clock: &ControlClockGuard,
        peer: VerifiedPeerIdentity,
        grant_id: GrantId,
        seq: u64,
    ) -> Result<OperationQueryResult, NexusError> {
        self.external_get_operation_with(
            host_reg,
            control_reg,
            clock,
            peer,
            grant_id,
            seq,
            |_, _| Ok(()),
        )
    }

    /// External `GetOperation(seq)` query with per-object permission re-verification for retained
    /// setting-write receipts (`Contracts/0/settings.md`, `Contracts/0/write-recovery.md`).
    #[allow(clippy::too_many_arguments)]
    pub fn external_get_operation_with<F>(
        &self,
        host_reg: &Registration,
        control_reg: &Registration,
        clock: &ControlClockGuard,
        peer: VerifiedPeerIdentity,
        grant_id: GrantId,
        seq: u64,
        mut check_receipt_access: F,
    ) -> Result<OperationQueryResult, NexusError>
    where
        F: FnMut(Option<OwnerId>, &OperationReceipt) -> Result<(), NexusError>,
    {
        if seq == 0 {
            return Err(NexusError::InvalidArgument);
        }
        if !host_reg.belongs_to(&self.host_gate) {
            return Err(NexusError::WrongTarget);
        }
        let mut retired = RetiredGrants::new();
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let (_h, _c) = acquire_dual_permits(host_reg, control_reg)?;
        if inner.state == SlotStateKind::Closed || inner.rev == CLOSED_REV {
            return Err(NexusError::Forbidden);
        }
        if !inner.organization_allows {
            return Err(NexusError::Forbidden);
        }
        let sample = clock.sample_verified()?;
        inner.settle_expired(sample, &mut retired)?;

        let Some(grant_idx) = inner
            .control
            .find_grant_index(peer.control_runtime(), grant_id)
        else {
            return Err(NexusError::Forbidden);
        };
        let policy = inner.access_policy;
        let grant = inner.control.grants[grant_idx].as_mut().unwrap();
        if grant.client_leaf_sha256 != peer.client_leaf_sha256
            || !sample.is_before(grant.deadline_ms)
        {
            return Err(NexusError::Forbidden);
        }
        grant.prune_expired_receipts(sample);

        if seq <= grant.high_water {
            if let Some(receipt) = grant.find_receipt(seq) {
                if !method_permitted_ignoring_pause(policy, grant.capabilities, receipt.method) {
                    return Err(NexusError::Forbidden);
                }
                if receipt.method.is_setting_write() {
                    check_receipt_access(grant.owner_id, &receipt)?;
                }
                Ok(OperationQueryResult::Complete {
                    seq,
                    outcome: receipt.outcome,
                })
            } else {
                if !has_any_current_write_permission(policy, grant.capabilities) {
                    return Err(NexusError::Forbidden);
                }
                Ok(OperationQueryResult::OutcomeExpired { seq })
            }
        } else {
            if !has_any_current_write_permission(policy, grant.capabilities) {
                return Err(NexusError::Forbidden);
            }
            if grant.high_water.checked_add(1) == Some(seq) {
                Ok(OperationQueryResult::NotSeen { seq })
            } else {
                Err(NexusError::SeqGap)
            }
        }
    }

    /// Trusted host approval for one single-use external `GetKey` delivery (`ApproveKeyRead`).
    #[allow(clippy::too_many_arguments)]
    pub fn approve_external_key_read(
        &self,
        host_reg: &Registration,
        control_reg: &Registration,
        clock: &ControlClockGuard,
        control_runtime: ControlRuntimeId,
        grant_id: GrantId,
        read_id: ReadId,
        expected_policy_rev: u64,
        expected_credential_rev: u64,
    ) -> Result<KeyReadApprovalToken, NexusError> {
        self.approve_external_key_read_with(
            host_reg,
            control_reg,
            clock,
            control_runtime,
            grant_id,
            expected_policy_rev,
            expected_credential_rev,
            || Ok(read_id),
        )
    }

    /// Trusted host approval for one single-use external `GetKey` delivery that invokes
    /// `issue_read_id` ONLY after all policy, version, grant, and busy checks pass so
    /// rejected attempts never burn epoch `issued_read_ids` (`Contracts/0/runtime-budgets.md`).
    #[allow(clippy::too_many_arguments)]
    pub fn approve_external_key_read_with<FReadId>(
        &self,
        host_reg: &Registration,
        control_reg: &Registration,
        clock: &ControlClockGuard,
        control_runtime: ControlRuntimeId,
        grant_id: GrantId,
        expected_policy_rev: u64,
        expected_credential_rev: u64,
        mut issue_read_id: FReadId,
    ) -> Result<KeyReadApprovalToken, NexusError>
    where
        FReadId: FnMut() -> Result<ReadId, NexusError>,
    {
        if !host_reg.belongs_to(&self.host_gate) {
            return Err(NexusError::WrongTarget);
        }
        let mut retired = RetiredGrants::new();
        let read_id = {
            let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
            let (_h, _c) = acquire_dual_permits(host_reg, control_reg)?;
            inner.require_open()?;
            let sample = clock.sample_verified()?;
            inner.settle_expired(sample, &mut retired)?;

            if !matches!(inner.access_policy.visibility, SlotVisibility::Public)
                || !inner.access_policy.get_key
                || !inner.organization_allows
                || inner.organization_key_read_epoch == CLOSED_REV
            {
                return Err(NexusError::Forbidden);
            }
            if inner.policy_rev != expected_policy_rev {
                return Err(NexusError::Conflict);
            }
            let organization_key_read_epoch = inner.organization_key_read_epoch;
            let current_cred = inner.credential_rev.ok_or(NexusError::NoCurrentValue)?;
            if current_cred != expected_credential_rev {
                return Err(NexusError::Conflict);
            }
            let lease_deadline = inner
                .control
                .active_lease
                .map(|lease| lease.deadline_ms)
                .unwrap_or(u64::MAX);

            let Some(grant_idx) = inner.control.find_grant_index(control_runtime, grant_id) else {
                return Err(NexusError::Forbidden);
            };
            let grant = inner.control.grants[grant_idx].as_mut().unwrap();
            if !grant.capabilities.get_key || !sample.is_before(grant.deadline_ms) {
                return Err(NexusError::Forbidden);
            }
            if grant
                .pending_key_read
                .is_some_and(|pending| sample.is_before(pending.deadline_ms))
            {
                return Err(NexusError::Busy);
            }

            let approval_deadline = clock
                .deadline_after(sample, KEY_READ_APPROVAL_WINDOW_MS)?
                .min(grant.deadline_ms)
                .min(lease_deadline);
            if !sample.is_before(approval_deadline) {
                return Err(NexusError::Forbidden);
            }

            let read_id = issue_read_id()?;
            grant.pending_key_read = Some(PendingKeyReadApproval {
                read_id,
                client_leaf_sha256: grant.client_leaf_sha256,
                policy_rev: expected_policy_rev,
                credential_rev: expected_credential_rev,
                organization_key_read_epoch,
                deadline_ms: approval_deadline,
            });
            read_id
        };
        drop(retired);
        Ok(KeyReadApprovalToken {
            target: TargetAddress {
                instance_id: control_runtime.instance_id,
                epoch: control_runtime.epoch,
                profile_id: self.spec.profile_id.clone(),
                slot_id: self.slot_id,
            },
            grant_id,
            read_id,
            expected_policy_rev,
            expected_credential_rev,
        })
    }

    /// Cancels a pending `GetKey` approval on one grant (trusted local host action).
    pub fn cancel_external_key_read(
        &self,
        control_runtime: ControlRuntimeId,
        grant_id: GrantId,
        read_id: ReadId,
    ) -> Result<bool, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let Some(idx) = inner.control.find_grant_index(control_runtime, grant_id) else {
            return Ok(false);
        };
        let grant = inner.control.grants[idx].as_mut().unwrap();
        if grant
            .pending_key_read
            .is_some_and(|pending| pending.read_id == read_id)
        {
            grant.pending_key_read = None;
            return Ok(true);
        }
        Ok(false)
    }

    /// First `GetKey` fence: checks auth & approval BEFORE capacity, then atomically consumes
    /// the approval, copies the current secret into a dedicated buffer, and records the audit event.
    ///
    /// Returns `Err(NexusError::Busy)` without consuming the valid approval if `read_pool_lease`
    /// or `audit_pool_lease` could not be reserved (`Contracts/0/get-key.md` priority 4 -> 5).
    #[allow(clippy::too_many_arguments)]
    pub fn commit_external_key_read(
        &self,
        host_reg: Registration,
        control_reg: Registration,
        clock: &ControlClockGuard,
        connection_id: u64,
        peer: VerifiedPeerIdentity,
        grant_id: GrantId,
        read_id: ReadId,
        expected_credential_rev: u64,
        read_pool_lease: Option<PoolLease>,
        audit_pool_lease: Option<PoolLease>,
    ) -> Result<(PreparedExternalKeyRead, KeyReadAuditEvent, PoolLease), NexusError> {
        self.commit_external_key_read_with_deadline(
            host_reg,
            control_reg,
            clock,
            connection_id,
            peer,
            grant_id,
            read_id,
            expected_credential_rev,
            read_pool_lease,
            audit_pool_lease,
            None,
        )
    }

    /// First `GetKey` fence enforcing `processing_deadline_ms` at Priority 5 inside the slot lock
    /// (after Priority 4 authorization/approval checks, preserving valid approvals on `Busy`).
    #[allow(clippy::too_many_arguments)]
    pub fn commit_external_key_read_with_deadline(
        &self,
        host_reg: Registration,
        control_reg: Registration,
        clock: &ControlClockGuard,
        connection_id: u64,
        peer: VerifiedPeerIdentity,
        grant_id: GrantId,
        read_id: ReadId,
        expected_credential_rev: u64,
        read_pool_lease: Option<PoolLease>,
        audit_pool_lease: Option<PoolLease>,
        processing_deadline_ms: Option<u64>,
    ) -> Result<(PreparedExternalKeyRead, KeyReadAuditEvent, PoolLease), NexusError> {
        self.commit_external_key_read_on_connection(
            host_reg,
            control_reg,
            clock,
            connection_id,
            peer,
            grant_id,
            read_id,
            expected_credential_rev,
            read_pool_lease,
            audit_pool_lease,
            processing_deadline_ms,
            None,
        )
    }

    /// <summary>在原槽锁内用同一次时钟采样核对连接与批准，成功才消费批准。</summary>
    /// <remarks>宿主传入绑定约束并持有连接锁。无连接池的旧入口保留原调用约定。
    /// 连接到期返回 ConnectionClosed，名额不足返回 Busy，两者均不消费有效批准。</remarks>
    #[allow(clippy::too_many_arguments)]
    pub fn commit_external_key_read_on_connection(
        &self,
        host_reg: Registration,
        control_reg: Registration,
        clock: &ControlClockGuard,
        connection_id: u64,
        peer: VerifiedPeerIdentity,
        grant_id: GrantId,
        read_id: ReadId,
        expected_credential_rev: u64,
        read_pool_lease: Option<PoolLease>,
        audit_pool_lease: Option<PoolLease>,
        processing_deadline_ms: Option<u64>,
        connection: Option<KeyReadConnection>,
    ) -> Result<(PreparedExternalKeyRead, KeyReadAuditEvent, PoolLease), NexusError> {
        if expected_credential_rev == 0 || expected_credential_rev == CLOSED_REV {
            return Err(NexusError::InvalidArgument);
        }
        if !host_reg.belongs_to(&self.host_gate) {
            return Err(NexusError::WrongTarget);
        }
        let profile_id = self.spec.profile_id.clone();
        let mut retired = RetiredGrants::new();
        let mut read_pool_lease = read_pool_lease;
        let mut audit_pool_lease = audit_pool_lease;
        let (
            approval,
            recorded_at_ms,
            organization_key_read_epoch,
            buffer,
            read_lease,
            audit_lease,
        ) = {
            let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
            let (_h, _c) = acquire_dual_permits(&host_reg, &control_reg)?;
            if inner.state == SlotStateKind::Closed || inner.rev == CLOSED_REV {
                return Err(NexusError::Forbidden);
            }
            let sample = clock.sample_verified()?;
            if connection
                .as_ref()
                .is_some_and(|c| !sample.is_before(c.deadline_ms))
            {
                return Err(NexusError::ConnectionClosed);
            }
            inner.settle_expired(sample, &mut retired)?;

            let Some(grant_idx) = inner
                .control
                .find_grant_index(peer.control_runtime(), grant_id)
            else {
                return Err(NexusError::Forbidden);
            };
            let approval = inner.control.grants[grant_idx]
                .as_ref()
                .and_then(|g| g.pending_key_read)
                .ok_or(NexusError::Forbidden)?;

            // Priority 4: authorization & approval match BEFORE capacity/audit/deadline busy checks.
            if approval.read_id != read_id
                || approval.credential_rev != expected_credential_rev
                || approval.client_leaf_sha256 != peer.client_leaf_sha256
                || !inner.external_key_read_allowed(
                    peer.control_runtime(),
                    grant_id,
                    peer.client_leaf_sha256,
                    approval.policy_rev,
                    approval.credential_rev,
                    approval.organization_key_read_epoch,
                    approval.deadline_ms,
                    sample,
                )
            {
                return Err(NexusError::Forbidden);
            }

            // Priority 5: temporary buffer / audit quota / processing deadline preserves valid approval!
            if read_pool_lease.is_none()
                || audit_pool_lease.is_none()
                || connection.as_ref().is_some_and(|c| c.lease.is_none())
                || processing_deadline_ms.is_some_and(|dl| !sample.is_before(dl))
            {
                return Err(NexusError::Busy);
            }

            let mut buffer = RevealBuffer::<MAX_API_KEY_LEN>::new();
            buffer.write_from_secret(&inner.secret)?;

            // Commit point: consume approval atomically with copy & audit creation.
            inner.control.grants[grant_idx]
                .as_mut()
                .unwrap()
                .pending_key_read = None;

            (
                approval,
                sample.earliest_ms(),
                inner.organization_key_read_epoch,
                buffer,
                read_pool_lease.take().expect("checked present"),
                audit_pool_lease.take().expect("checked present"),
            )
        };
        drop(retired);
        // 第二次准入仍在槽锁内采样，连接和批准任一先到期都必须拒绝发送。
        let (original_deadline_ms, request_id, connection_lease) = match connection {
            Some(c) => (
                approval.deadline_ms.min(c.deadline_ms),
                c.request_id,
                c.lease,
            ),
            None => (approval.deadline_ms, None, None),
        };
        let prepared = PreparedExternalKeyRead {
            control_runtime: peer.control_runtime(),
            slot_id: self.slot_id,
            grant_id,
            read_id,
            connection_id,
            request_id,
            connection_lease,
            client_leaf_sha256: peer.client_leaf_sha256,
            policy_rev: approval.policy_rev,
            credential_rev: approval.credential_rev,
            organization_key_read_epoch,
            original_deadline_ms,
            buffer,
            available: true,
            read_pool_lease: Some(read_lease),
            registrations: Some((control_reg, host_reg)),
        };
        let audit = KeyReadAuditEvent {
            target: TargetAddress {
                instance_id: peer.instance_id,
                epoch: peer.epoch,
                profile_id,
                slot_id: self.slot_id,
            },
            grant_id,
            client_leaf_sha256: peer.client_leaf_sha256,
            policy_rev: approval.policy_rev,
            credential_rev: approval.credential_rev,
            recorded_at_ms,
        };
        Ok((prepared, audit, audit_lease))
    }

    /// Second `GetKey` send-admission fence executed right before TLS handoff (`Contracts/0/get-key.md` §4).
    ///
    /// Re-acquires the slot lock and dual permits, verifies exact original connection,
    /// policy, organization policy, grant, versions, and the ORIGINAL approval deadline
    /// (unaffected by lease renewal). On any failure, zeroizes the secret buffer and returns
    /// [`NexusError::ConnectionClosed`] without restoring the consumed approval.
    pub fn handoff_external_key_read<const N: usize>(
        &self,
        clock: &ControlClockGuard,
        prepared: &mut PreparedExternalKeyRead,
        connection_still_bound: bool,
        out: &mut RevealBuffer<N>,
    ) -> Result<usize, NexusError> {
        out.clear();
        if !prepared.available {
            prepared.buffer.clear();
            return Err(NexusError::ConnectionClosed);
        }
        prepared.available = false;

        let Some((control_reg, host_reg)) = prepared.registrations.as_ref() else {
            prepared.buffer.clear();
            return Err(NexusError::ConnectionClosed);
        };
        if !host_reg.belongs_to(&self.host_gate)
            || prepared.slot_id != self.slot_id
            || !connection_still_bound
        {
            prepared.buffer.clear();
            return Err(NexusError::ConnectionClosed);
        }

        let mut retired = RetiredGrants::new();
        let copied = {
            let Ok(mut inner) = self.inner.lock() else {
                prepared.buffer.clear();
                return Err(NexusError::ConnectionClosed);
            };
            let Ok((_h, _c)) = acquire_dual_permits(host_reg, control_reg) else {
                prepared.buffer.clear();
                return Err(NexusError::ConnectionClosed);
            };
            let Ok(sample) = clock.sample_verified() else {
                prepared.buffer.clear();
                return Err(NexusError::ConnectionClosed);
            };
            if inner.settle_expired(sample, &mut retired).is_err() {
                prepared.buffer.clear();
                return Err(NexusError::ConnectionClosed);
            }

            if !inner.external_key_read_allowed(
                prepared.control_runtime,
                prepared.grant_id,
                prepared.client_leaf_sha256,
                prepared.policy_rev,
                prepared.credential_rev,
                prepared.organization_key_read_epoch,
                prepared.original_deadline_ms,
                sample,
            ) {
                prepared.buffer.clear();
                return Err(NexusError::ConnectionClosed);
            }

            let res = SecretInput::from_bytes(prepared.buffer.as_bytes())
                .and_then(|_| out.copy_from_reveal(&prepared.buffer))
                .map_err(|_| NexusError::ConnectionClosed);
            prepared.buffer.clear();
            res
        };
        drop(retired);
        copied
    }

    /// Trusted local key reveal into a dedicated [`RevealBuffer`].
    ///
    /// Always clears `out` before any check. Does not advance `rev` or `last_admitted_credential_rev`.
    pub fn get_key_into<const N: usize>(
        &self,
        registration: &Registration,
        view_pool: &Arc<BoundedPool>,
        expected_credential_rev: u64,
        out: &mut RevealBuffer<N>,
    ) -> Result<usize, NexusError> {
        self.get_key_into_with_control(registration, None, view_pool, expected_credential_rev, out)
    }

    /// Trusted local key reveal supporting both `Baseline` (host-only) and `Leased` (requiring control context).
    pub fn get_key_into_with_control<const N: usize>(
        &self,
        registration: &Registration,
        control_ctx: Option<ControlAdmissionContext<'_>>,
        view_pool: &Arc<BoundedPool>,
        expected_credential_rev: u64,
        out: &mut RevealBuffer<N>,
    ) -> Result<usize, NexusError> {
        out.clear();
        // `04-protocol.md` §4 & `Contracts/0/get-key.md` §2:
        // Require capacity >= MAX_API_KEY_LEN (4096 B) upfront so local reveal never discloses
        // actual key length and never touches locks/view_pool when the caller buffer is too short.
        if N < MAX_API_KEY_LEN {
            return Err(NexusError::BufferTooSmall);
        }
        if !registration.belongs_to(&self.host_gate) {
            return Err(NexusError::WrongTarget);
        }
        let _view_lease = view_pool.try_reserve()?;
        let mut retired = RetiredGrants::new();
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        inner.require_open()?;
        match inner.state {
            SlotStateKind::Baseline => {
                let _permit = registration.try_permit()?;
                let current = inner.credential_rev.ok_or(NexusError::NoCurrentValue)?;
                if current != expected_credential_rev {
                    return Err(NexusError::Conflict);
                }
                out.write_from_secret(&inner.secret)
            }
            SlotStateKind::Leased => {
                let ctx = control_ctx.ok_or(NexusError::Unavailable)?;
                let (_h, _c) = acquire_dual_permits(registration, ctx.control_registration)?;
                let sample = ctx.clock.sample_verified()?;
                inner.settle_expired(sample, &mut retired)?;
                if inner.state != SlotStateKind::Leased {
                    return Err(NexusError::NoCurrentValue);
                }
                if inner
                    .control
                    .active_lease
                    .is_none_or(|lease| lease.control_runtime != ctx.control_runtime)
                {
                    return Err(NexusError::WrongTarget);
                }
                let current = inner.credential_rev.ok_or(NexusError::NoCurrentValue)?;
                if current != expected_credential_rev {
                    return Err(NexusError::Conflict);
                }
                out.write_from_secret(&inner.secret)
            }
            SlotStateKind::Blocked => {
                let _permit = registration.try_permit()?;
                Err(NexusError::NoCurrentValue)
            }
            SlotStateKind::Closed => Err(NexusError::Closed),
        }
    }

    /// Verifies live credential availability and optional grant-dependent `use` authority at
    /// conversation turn open or tool registration without copying secret bytes or advancing
    /// `last_admitted_credential_rev` (`21-conversation-continuity.md` §3.3).
    pub fn verify_turn_credential_state(
        &self,
        registration: &Registration,
        control_ctx: Option<ControlAdmissionContext<'_>>,
        verified: VerifiedDestinationRef,
    ) -> Result<u64, NexusError> {
        Ok(self
            .lock_for_turn_commit(registration, control_ctx, verified)?
            .credential_rev())
    }

    /// <summary>在同一槽锁内核验有效凭证和依赖授权，直到宿主完成开轮、同意或工具登记。</summary>
    /// <remarks>不复制凭证或更新准入观测。依赖授权或外部租约时必须传入原控制期的上下文。</remarks>
    pub fn lock_for_turn_commit<'a>(
        &'a self,
        registration: &'a Registration,
        control_ctx: Option<ControlAdmissionContext<'a>>,
        verified: VerifiedDestinationRef,
    ) -> Result<TurnCommitGuard<'a>, NexusError> {
        let guard = self.lock_observation(registration, control_ctx, verified, true)?;
        let credential_rev = guard
            .inner
            .credential_rev
            .ok_or(NexusError::NoCurrentValue)?;
        Ok(TurnCommitGuard {
            _guard: guard,
            credential_rev,
        })
    }

    /// <summary>为目录或探测的最终发布核对槽身份、组织策略、授权及原凭证代际。</summary>
    /// <remarks>只接受本槽凭证或无钥查询。共享设置的调用者须提供精确的依赖授权。
    /// 返回的守卫必须覆盖实际写入，失败时不产生准入观测，也不复制凭证。</remarks>
    pub fn lock_for_catalog_commit<'a>(
        &'a self,
        registration: &'a Registration,
        control_ctx: Option<ControlAdmissionContext<'a>>,
        verified: VerifiedDestinationRef,
        generation: AuthGeneration,
    ) -> Result<CatalogCommitGuard<'a>, NexusError> {
        let expected = match generation {
            AuthGeneration::NexusCredentialRev(rev) => Some(rev),
            AuthGeneration::Unauthenticated => None,
            _ => return Err(NexusError::WrongTarget),
        };
        let guard =
            self.lock_observation(registration, control_ctx, verified, expected.is_some())?;
        if expected.is_some() && guard.inner.credential_rev != expected {
            return Err(NexusError::Conflict);
        }
        Ok(guard)
    }

    /// <summary>无钥查询仅在依赖授权时取控制许可，认证查询还需结算当前租约。</summary>
    fn lock_observation<'a>(
        &'a self,
        registration: &'a Registration,
        control_ctx: Option<ControlAdmissionContext<'a>>,
        verified: VerifiedDestinationRef,
        requires_credential: bool,
    ) -> Result<CatalogCommitGuard<'a>, NexusError> {
        if !registration.belongs_to(&self.host_gate)
            || verified.host_run_id != self.host_run_id
            || verified.slot_id != self.slot_id
        {
            return Err(NexusError::WrongTarget);
        }
        if verified.binding_id != self.spec.binding_id {
            return Err(NexusError::DestinationMismatch);
        }

        let mut retired = RetiredGrants::new();
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        inner.require_open()?;
        let required_grant = control_ctx.and_then(|ctx| ctx.required_use_grant);
        let leased = requires_credential && inner.state == SlotStateKind::Leased;
        let (host, control) = if required_grant.is_some() || leased {
            let ctx = control_ctx.ok_or(NexusError::Unavailable)?;
            let (host, control) = acquire_dual_permits(registration, ctx.control_registration)?;
            // 授权与租约在同一时钟样本上结算。过期授权的析构留到许可和槽锁释放后。
            let sample = ctx.clock.sample_verified()?;
            inner.settle_expired(sample, &mut retired)?;
            if let Some(id) = required_grant {
                let live = inner
                    .control
                    .find_grant_index(ctx.control_runtime, id)
                    .and_then(|index| inner.control.grants[index].as_ref())
                    .is_some_and(|grant| sample.is_before(grant.deadline_ms));
                if !live || !inner.organization_allows {
                    return Err(NexusError::Forbidden);
                }
            }
            (host, Some(control))
        } else {
            (registration.try_permit()?, None)
        };

        if requires_credential && inner.state == SlotStateKind::Blocked {
            return Err(NexusError::NoCurrentValue);
        }
        if !inner.organization_allows {
            return Err(NexusError::Forbidden);
        }
        if leased {
            let lease = inner
                .control
                .active_lease
                .ok_or(NexusError::NoCurrentValue)?;
            if Some(lease.control_runtime) != control_ctx.map(|ctx| ctx.control_runtime) {
                return Err(NexusError::WrongTarget);
            }
        }
        if requires_credential && inner.credential_rev.is_none() {
            return Err(NexusError::NoCurrentValue);
        }
        Ok(CatalogCommitGuard {
            _control: control,
            _host: host,
            inner,
            _retired: retired,
        })
    }

    /// Non-secret verification that a required `use`-dependent control grant is still live and
    /// unexpired on this slot, without requiring an active credential value (`16-provider-catalog.md`).
    pub fn verify_grant_active(
        &self,
        registration: &Registration,
        control_ctx: ControlAdmissionContext<'_>,
    ) -> Result<(), NexusError> {
        if !registration.belongs_to(&self.host_gate) {
            return Err(NexusError::WrongTarget);
        }
        if control_ctx.required_use_grant.is_none() {
            return Err(NexusError::InvalidArgument);
        }
        let verified = VerifiedDestinationRef {
            host_run_id: self.host_run_id,
            slot_id: self.slot_id,
            binding_id: self.spec.binding_id,
        };
        let _guard = self.lock_observation(registration, Some(control_ctx), verified, false)?;
        Ok(())
    }

    /// Hot-path credential admission into a caller-owned [`AuthBuffer`] for local `Baseline` slots.
    ///
    /// Performs zero heap allocations on both success and failure in initialized builds.
    pub fn admit_auth_into<const N: usize>(
        &self,
        registration: &Registration,
        verified: VerifiedDestinationRef,
        expected_credential_rev: Option<u64>,
        out: &mut AuthBuffer<N>,
    ) -> Result<AdmissionRecord, NexusError> {
        self.admit_auth_into_with_control(
            registration,
            None,
            verified,
            expected_credential_rev,
            out,
        )
    }

    /// Hot-path credential admission supporting both local `Baseline` (no control dependency)
    /// and externally `Leased` slots (`Host -> Control` dual permits + final clock sample).
    ///
    /// Performs zero heap allocations on initialized local and leased paths.
    pub fn admit_auth_into_with_control<const N: usize>(
        &self,
        registration: &Registration,
        control_ctx: Option<ControlAdmissionContext<'_>>,
        verified: VerifiedDestinationRef,
        expected_credential_rev: Option<u64>,
        out: &mut AuthBuffer<N>,
    ) -> Result<AdmissionRecord, NexusError> {
        let (record, _observation_changed) = self.admit_auth_inner(
            registration,
            control_ctx,
            verified,
            expected_credential_rev,
            None,
            out,
        )?;
        #[cfg(test)]
        mark(Point::Returned);
        Ok(record)
    }

    /// Admits auth for either `Baseline` or `Leased` slots and additionally returns
    /// `observation_changed = true` ONLY when `last_admitted_credential_rev` transitioned.
    pub fn admit_auth_with_observation_into<const N: usize>(
        &self,
        registration: &Registration,
        control_ctx: Option<ControlAdmissionContext<'_>>,
        verified: VerifiedDestinationRef,
        expected_credential_rev: Option<u64>,
        out: &mut AuthBuffer<N>,
    ) -> Result<(AdmissionRecord, bool), NexusError> {
        self.admit_auth_inner(
            registration,
            control_ctx,
            verified,
            expected_credential_rev,
            None,
            out,
        )
    }

    /// Admits exactly one successful copy for this attempt and orders cancellation at the slot fence.
    /// A missing prepared credential version cannot match a later installed credential.
    pub fn admit_attempt_auth_into<const N: usize>(
        &self,
        registration: &Registration,
        control_ctx: Option<ControlAdmissionContext<'_>>,
        verified: VerifiedDestinationRef,
        expected_credential_rev: Option<u64>,
        attempt: &AttemptAdmission,
        out: &mut AuthBuffer<N>,
    ) -> Result<AdmissionRecord, NexusError> {
        let (record, _observation_changed) = self.admit_attempt_auth_with_observation_into(
            registration,
            control_ctx,
            verified,
            expected_credential_rev,
            attempt,
            out,
        )?;
        Ok(record)
    }

    /// Same as [`Self::admit_attempt_auth_into`], additionally returning `observation_changed = true`
    /// ONLY when `last_admitted_credential_rev` actually transitioned (`15-visibility-getkey-sharing-hotreload.md`).
    pub fn admit_attempt_auth_with_observation_into<const N: usize>(
        &self,
        registration: &Registration,
        control_ctx: Option<ControlAdmissionContext<'_>>,
        verified: VerifiedDestinationRef,
        expected_credential_rev: Option<u64>,
        attempt: &AttemptAdmission,
        out: &mut AuthBuffer<N>,
    ) -> Result<(AdmissionRecord, bool), NexusError> {
        self.admit_auth_inner(
            registration,
            control_ctx,
            verified,
            Some(expected_credential_rev.unwrap_or(0)),
            Some(attempt),
            out,
        )
    }

    /// <summary>先清空输出并核对目标，按槽状态和授权依赖选择准入路径，许可覆盖最终复制。</summary>
    fn admit_auth_inner<const N: usize>(
        &self,
        registration: &Registration,
        control_ctx: Option<ControlAdmissionContext<'_>>,
        verified: VerifiedDestinationRef,
        expected_credential_rev: Option<u64>,
        attempt: Option<&AttemptAdmission>,
        out: &mut AuthBuffer<N>,
    ) -> Result<(AdmissionRecord, bool), NexusError> {
        out.clear();
        if !registration.belongs_to(&self.host_gate) {
            return Err(NexusError::WrongTarget);
        }
        if verified.host_run_id != self.host_run_id || verified.slot_id != self.slot_id {
            return Err(NexusError::WrongTarget);
        }
        if verified.binding_id != self.spec.binding_id {
            return Err(NexusError::DestinationMismatch);
        }

        let mut retired = RetiredGrants::new();
        // 有授权依赖时必须走双许可和到期结算。其余准入在一次共享尝试失败后串行复核，
        // 让同一版本只需一个读者独占发布。排队时不持有状态锁或短许可，写者无需经过此门。
        let _admission;
        if control_ctx.is_none_or(|ctx| ctx.required_use_grant.is_none()) {
            let shared = if let Some(inner) = self.inner.try_repeated_admission() {
                Some(inner)
            } else {
                _admission = self
                    .inner
                    .admission
                    .lock()
                    .map_err(|_| NexusError::Unavailable)?;
                self.inner.try_repeated_admission()
            };
            if let Some(inner) = shared {
                let _permit = registration.try_permit()?;
                if !inner.organization_allows {
                    return Err(NexusError::Forbidden);
                }
                let record = self.copy_auth(&inner, expected_credential_rev, attempt, out)?;
                #[cfg(test)]
                mark(Point::Copied);
                return Ok((record, false));
            }
        }
        // 读取失败或尚未观测时不保留任何状态。重新加锁后检查关槽、租约、授权和目标版本。
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        if inner.state == SlotStateKind::Closed || inner.rev == CLOSED_REV {
            return Err(NexusError::Closed);
        }

        // If this dispatch relies on a grant-dependent `use` authority on THIS canonical
        // source slot, acquire `Host -> Control` dual permits and verify the exact grant
        // before admitting either `Baseline` or `Leased` credentials (`15` §使用权在发送时单独检查).
        if let Some(ctx) = control_ctx {
            if let Some(req_grant_id) = ctx.required_use_grant {
                let (_h, _c) = acquire_dual_permits(registration, ctx.control_registration)?;
                let sample = ctx.clock.sample_verified()?;
                inner.settle_expired(sample, &mut retired)?;
                if inner.state == SlotStateKind::Closed || inner.rev == CLOSED_REV {
                    return Err(NexusError::Closed);
                }
                let grant_valid = inner
                    .control
                    .find_grant_index(ctx.control_runtime, req_grant_id)
                    .and_then(|idx| inner.control.grants[idx].as_ref())
                    .is_some_and(|grant| sample.is_before(grant.deadline_ms));
                if !grant_valid || !inner.organization_allows {
                    return Err(NexusError::Forbidden);
                }
                match inner.state {
                    SlotStateKind::Baseline => {}
                    SlotStateKind::Leased => match inner.control.active_lease {
                        Some(active) if active.control_runtime == ctx.control_runtime => {}
                        Some(_) => return Err(NexusError::WrongTarget),
                        None => return Err(NexusError::NoCurrentValue),
                    },
                    SlotStateKind::Blocked => return Err(NexusError::NoCurrentValue),
                    SlotStateKind::Closed => return Err(NexusError::Closed),
                }
                return self.commit_auth_copy(&mut inner, expected_credential_rev, attempt, out);
            }
        }

        match inner.state {
            SlotStateKind::Baseline => {
                let _permit = registration.try_permit()?;
                if !inner.organization_allows {
                    return Err(NexusError::Forbidden);
                }
                self.commit_auth_copy(&mut inner, expected_credential_rev, attempt, out)
            }
            SlotStateKind::Leased => {
                let ctx = control_ctx.ok_or(NexusError::Unavailable)?;
                let (_h, _c) = acquire_dual_permits(registration, ctx.control_registration)?;
                let sample = ctx.clock.sample_verified()?;
                inner.settle_expired(sample, &mut retired)?;
                if inner.state != SlotStateKind::Leased {
                    return Err(NexusError::NoCurrentValue);
                }
                if !inner.organization_allows {
                    return Err(NexusError::Forbidden);
                }
                match inner.control.active_lease {
                    None => Err(NexusError::NoCurrentValue),
                    Some(active_lease) if active_lease.control_runtime != ctx.control_runtime => {
                        Err(NexusError::WrongTarget)
                    }
                    Some(_) => {
                        self.commit_auth_copy(&mut inner, expected_credential_rev, attempt, out)
                    }
                }
            }
            SlotStateKind::Blocked => {
                let _permit = registration.try_permit()?;
                Err(NexusError::NoCurrentValue)
            }
            SlotStateKind::Closed => Err(NexusError::Closed),
        }
    }

    /// <summary>独占槽锁内先完成交付，只在成功观测到不同版本时推进一次变更序号。</summary>
    fn commit_auth_copy<const N: usize>(
        &self,
        inner: &mut SlotInner,
        expected_credential_rev: Option<u64>,
        attempt: Option<&AttemptAdmission>,
        out: &mut AuthBuffer<N>,
    ) -> Result<(AdmissionRecord, bool), NexusError> {
        let record = self.copy_auth(inner, expected_credential_rev, attempt, out)?;
        let current = record.credential_rev;
        let observation_changed = inner.last_admitted_credential_rev != Some(current);
        if observation_changed {
            inner.last_admitted_credential_rev = Some(current);
            inner.change_seq = inner.change_seq.saturating_add(1);
        }
        Ok((record, observation_changed))
    }

    /// <summary>同一槽锁与短许可内核对版本和写入容量。仅成功交付产生记录，调用者负责首次观测。</summary>
    fn copy_auth<const N: usize>(
        &self,
        inner: &SlotInner,
        expected_credential_rev: Option<u64>,
        attempt: Option<&AttemptAdmission>,
        out: &mut AuthBuffer<N>,
    ) -> Result<AdmissionRecord, NexusError> {
        let current = inner.credential_rev.ok_or(NexusError::NoCurrentValue)?;
        if expected_credential_rev.is_some_and(|expected| expected != current) {
            return Err(NexusError::Conflict);
        }
        if let Some(attempt) = attempt {
            if inner.secret.is_empty() {
                return Err(NexusError::NoCurrentValue);
            }
            if inner.secret.len() > N {
                return Err(NexusError::BufferTooSmall);
            }
            attempt.commit(current)?;
        }
        let len = out.write_from_secret(&inner.secret)?;
        Ok(AdmissionRecord {
            host_run_id: self.host_run_id,
            slot_id: self.slot_id,
            credential_rev: current,
            len,
        })
    }

    /// Returns the slot's current `(state, credential_rev)` without cloning snapshot metadata.
    /// <summary>两项取自同一份槽状态，不结算到期或记录首次准入。</summary>
    pub fn state_and_credential_rev(&self) -> Result<(SlotStateKind, Option<u64>), NexusError> {
        self.inner
            .inspect(|inner| (inner.state, inner.credential_rev))
    }

    /// Returns a non-secret public snapshot of this slot's current authoritative state.
    /// <summary>同一次持锁复制全部动态字段，解锁后再取得不可变标签引用。快照不授予发送资格。</summary>
    pub fn snapshot(&self) -> Result<SlotSnapshot, NexusError> {
        let (
            state,
            rev,
            policy_rev,
            credential_rev,
            last_admitted_credential_rev,
            external_writes_allowed,
            access_policy,
            change_seq,
        ) = self.inner.inspect(|inner| {
            (
                inner.state,
                inner.rev,
                inner.policy_rev,
                inner.credential_rev,
                inner.last_admitted_credential_rev,
                inner.external_writes_allowed && inner.organization_allows,
                inner.access_policy,
                inner.change_seq,
            )
        })?;
        Ok(SlotSnapshot {
            host_run_id: self.host_run_id,
            profile_id: self.spec.profile_id.clone(),
            slot_id: self.slot_id,
            binding_id: self.spec.binding_id,
            provider_id: self.spec.provider_id.clone(),
            endpoint_id: self.spec.endpoint_id.clone(),
            slot_label: self.spec.slot_label.clone(),
            auth_mode: self.spec.auth_mode,
            state,
            rev,
            policy_rev,
            credential_rev,
            last_admitted_credential_rev,
            external_writes_allowed,
            access_policy,
            change_seq,
        })
    }

    /// <summary>测试中持有一次真实的共享观测，便于核对并行读取和排队的写者。</summary>
    #[cfg(test)]
    pub(crate) fn shared_admission_for_test(&self) -> Option<impl Drop + '_> {
        self.inner.try_repeated_admission()
    }

    /// <summary>仅供测试等待独占入口登记完成，避免通过延时推测线程次序。</summary>
    #[cfg(test)]
    pub(crate) fn pending_writers_for_test(&self) -> usize {
        self.inner.pending_writers.load(Ordering::Acquire)
    }

    /// <summary>测试时核对查询已经过准入排队入口，锁失信不算排队。</summary>
    #[cfg(test)]
    pub(crate) fn observation_queued_for_test(&self) -> bool {
        matches!(
            self.inner.admission.try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        )
    }

    /// <summary>测试时非阻塞检查提交守卫是否仍持有槽锁，不需要延迟或安排线程竞争。</summary>
    #[cfg(test)]
    pub(crate) fn locked_for_test(&self) -> bool {
        matches!(
            self.inner.state.try_write(),
            Err(std::sync::TryLockError::WouldBlock)
        )
    }

    /// Test-only helper to verify the `u64::MAX` revision ceiling transition without
    /// stepping `2^64 - 1` times.
    #[cfg(test)]
    pub(crate) fn set_rev_for_ceiling_test(&self, rev: u64) {
        let mut inner = self.inner.lock().unwrap();
        inner.rev = rev;
    }

    /// <summary>仅在单元测试中跳到倒数第二个可用代际，后续转换仍由组织策略入口执行。</summary>
    #[cfg(test)]
    pub(crate) fn approach_read_epoch_ceiling_for_test(&self) {
        self.inner.lock().unwrap().organization_key_read_epoch = u64::MAX - 2;
    }

    #[cfg(test)]
    pub(crate) fn secret_is_zeroed_for_test(&self) -> bool {
        let inner = self.inner.lock().unwrap();
        inner.secret.is_empty() && inner.secret.raw_bytes_for_test().iter().all(|&b| b == 0)
    }
}
