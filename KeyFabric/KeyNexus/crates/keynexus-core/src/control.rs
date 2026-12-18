use std::sync::Arc;

use keynexus_types::limits::{MAX_API_KEY_LEN, MAX_GRANTS_PER_SLOT, MAX_RECEIPTS_PER_GRANT};
use keynexus_types::{
    AcquireMode, ApprovedGrantMaterial, CertFingerprint, ConfirmationTicketId, ControlRuntimeId,
    GrantCapabilities, GrantId, LeaseId, NexusError, OfferId, OperationOutcome, OwnerId, ReadId,
    SettingId, SlotAccessPolicy,
};

use crate::clock::{ClockSample, ControlClockGuard};
use crate::crypto::WriteMethodKind;
use crate::gate::Registration;
use crate::pool::PoolLease;
use crate::secret::{RevealBuffer, SecretBuffer};

/// Metadata returned when a local pairing confirmation window is opened on a slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PendingConfirmationInfo {
    pub ticket: ConfirmationTicketId,
    pub observed_rev: u64,
    pub deadline_ms: u64,
}

/// Active external lease held by one grant on a slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ActiveLease {
    pub(crate) control_runtime: ControlRuntimeId,
    pub(crate) grant_id: GrantId,
    pub(crate) lease_id: LeaseId,
    pub(crate) deadline_ms: u64,
}

/// Pending local pairing confirmation (at most one per slot, 60s window).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PendingSlotConfirmation {
    pub(crate) ticket: ConfirmationTicketId,
    pub(crate) control_runtime: ControlRuntimeId,
    pub(crate) offer_id: OfferId,
    pub(crate) client_leaf_sha256: CertFingerprint,
    pub(crate) pairing_sha256: Option<[u8; 32]>,
    pub(crate) rev: u64,
    pub(crate) deadline_ms: u64,
    pub(crate) grant_ttl_ms: u64,
    pub(crate) capabilities: GrantCapabilities,
    pub(crate) binding_confirmed: bool,
}

/// Single retained operation receipt inside a writable grant's 8-slot pool.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OperationReceipt {
    pub seq: u64,
    pub method: WriteMethodKind,
    pub(crate) mac: [u8; 32],
    pub outcome: OperationOutcome,
    /// Original source setting ID (for `CopySetting`) or edited setting ID (for `UpdateOwnSetting`).
    pub source_setting_id: Option<SettingId>,
    /// Newly created draft setting ID (for successful `CreateSetting` / `CopySetting`).
    pub created_setting_id: Option<SettingId>,
    pub(crate) expires_ms: u64,
}

/// Authorized grant context returned after verifying a setting read/preview request on a slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExternalSettingGrantContext {
    pub owner_id: Option<OwnerId>,
    pub grant_deadline_ms: u64,
    pub sample: ClockSample,
}

/// Single-use external `GetKey` approval bound to `(target, peer, grant, policyRev, credentialRev)`.
///
/// Organization-policy changes retire approvals through the slot-local read epoch without
/// publishing a wire or snapshot revision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PendingKeyReadApproval {
    pub(crate) read_id: ReadId,
    pub(crate) client_leaf_sha256: CertFingerprint,
    pub(crate) policy_rev: u64,
    pub(crate) credential_rev: u64,
    /// <summary>使组织禁止前签发的批准在策略恢复后仍保持失效。</summary>
    pub(crate) organization_key_read_epoch: u64,
    pub(crate) deadline_ms: u64,
}

/// <summary>本机确认票据核对的六项披露字段。借用导入或最终批准中的原始值。</summary>
pub struct PairingDisclosure<'a> {
    pub audience: &'a str,
    pub dialect: &'a keynexus_types::ProviderId,
    pub api_version: Option<&'a keynexus_types::VersionLabel>,
    pub auth_scheme: keynexus_types::AuthScheme,
    pub scope: Option<&'a str>,
    pub tls_boundary: keynexus_types::TlsBoundary,
}

/// <summary>在锁外绑定原根证书与已校验的披露字段。摘要仅在本地确认期间使用，不上协议。</summary>
#[must_use]
pub fn pairing_material_digest(der: &[u8], disclosure: Option<PairingDisclosure<'_>>) -> [u8; 32] {
    // 根和每个字段独占固定长度位置。存在位区分缺省值与空串，避免相邻字段拼接歧义。
    let mut input = [0u8; 32 + 6 * 33];
    input[..32].copy_from_slice(&crate::sha256(der));
    if let Some(spec) = disclosure {
        let fields = [
            Some(spec.audience),
            Some(spec.dialect.as_str()),
            spec.api_version.map(keynexus_types::VersionLabel::as_str),
            Some(spec.auth_scheme.as_wire_str()),
            spec.scope,
            Some(spec.tls_boundary.as_wire_str()),
        ];
        for (item, field) in input[32..].chunks_exact_mut(33).zip(fields) {
            if let Some(text) = field {
                item[0] = 1;
                item[1..].copy_from_slice(&crate::sha256(text.as_bytes()));
            }
        }
    }
    crate::sha256(&input)
}

/// <summary>一批已由可信宿主逐行核准的建档请求共用的提交窗口。窗口只借用原控制期时钟，不可复制或续期。</summary>
pub struct OnboardingWindow<'a> {
    pub(crate) clock: &'a ControlClockGuard,
    pub(crate) deadline_ms: Option<u64>,
}

impl<'a> OnboardingWindow<'a> {
    /// <summary>从首个采样下界起算六十秒。采样失信或溢出返回 ClockFault，已跨过截止返回 Forbidden。</summary>
    pub fn start(clock: &'a ControlClockGuard) -> Result<Self, NexusError> {
        let sample = clock.sample_verified()?;
        let deadline =
            clock.deadline_after(sample, keynexus_types::limits::CONFIRMATION_WINDOW_MS)?;
        if !sample.is_before(deadline) {
            return Err(NexusError::Forbidden);
        }
        Ok(Self {
            clock,
            deadline_ms: Some(deadline),
        })
    }

    /// <summary>确认与授权起算复用同一最终采样。观察到过期后永久失效，禁止区间收窄时放行余行。</summary>
    pub(crate) fn sample_for_commit(&mut self) -> Result<ClockSample, NexusError> {
        let sample = self.clock.sample_verified()?;
        if self
            .deadline_ms
            .is_some_and(|deadline| !sample.is_before(deadline))
        {
            // 有效时间下界非负，因此零截止不可能重新通过。
            self.deadline_ms = Some(0);
            return Err(NexusError::Forbidden);
        }
        Ok(sample)
    }
}

/// Lock-outside prepared resources for atomically approving a grant inside a slot lock.
pub struct PreparedGrantApproval {
    pub(crate) client_ca_der: Option<Arc<[u8]>>,
    pub(crate) pairing_sha256: Option<[u8; 32]>,
    pub(crate) grant_id: GrantId,
    pub(crate) owner_id: Option<OwnerId>,
    pub(crate) material: Arc<ApprovedGrantMaterial>,
    pub(crate) receipts: Option<Box<[Option<OperationReceipt>; MAX_RECEIPTS_PER_GRANT]>>,
    pub(crate) grant_pool_lease: PoolLease,
}

impl PreparedGrantApproval {
    /// <summary>在槽锁外保留已验证提议的公开根证书。未提供证书的旧入口不能用于握手查询。</summary>
    pub fn with_client_ca_der(mut self, der: &[u8]) -> Result<Self, NexusError> {
        if der.is_empty() || der.len() > keynexus_types::limits::MAX_CA_DER_BYTES {
            return Err(NexusError::InvalidArgument);
        }
        // 在批准协调锁外从实际保留的材料计算，最终提交只比较固定长度摘要。
        let disclosure =
            self.material
                .binding_confirmation
                .as_ref()
                .map(|spec| PairingDisclosure {
                    audience: &spec.audience,
                    dialect: &spec.dialect,
                    api_version: spec.api_version.as_ref(),
                    auth_scheme: spec.auth_scheme,
                    scope: spec.scope.as_deref(),
                    tls_boundary: spec.tls_boundary,
                });
        self.pairing_sha256 = Some(pairing_material_digest(der, disclosure));
        self.client_ca_der = Some(Arc::from(der));
        Ok(self)
    }

    /// Prepares grant storage and retains the instance-wide grant pool reservation outside any lock.
    #[must_use]
    pub fn new(
        grant_id: GrantId,
        material: ApprovedGrantMaterial,
        grant_pool_lease: PoolLease,
    ) -> Self {
        Self::with_owner(grant_id, None, material, grant_pool_lease)
    }

    /// Prepares grant storage associated with a trusted host [`OwnerId`] (`15` §多 KeyScout 共享与独立编辑).
    #[must_use]
    pub fn with_owner(
        grant_id: GrantId,
        owner_id: Option<OwnerId>,
        material: ApprovedGrantMaterial,
        grant_pool_lease: PoolLease,
    ) -> Self {
        let receipts = if material.approval.capabilities.allows_write_operations() {
            Some(Box::new([None; MAX_RECEIPTS_PER_GRANT]))
        } else {
            None
        };
        Self {
            grant_id,
            owner_id,
            client_ca_der: None,
            pairing_sha256: None,
            material: Arc::new(material),
            receipts,
            grant_pool_lease,
        }
    }
}

/// One live authorization grant stored inline inside a slot's fixed-capacity table.
pub(crate) struct SlotGrantRecord {
    pub(crate) client_ca_der: Option<Arc<[u8]>>,
    pub(crate) control_runtime: ControlRuntimeId,
    pub(crate) grant_id: GrantId,
    pub(crate) owner_id: Option<OwnerId>,
    pub(crate) client_leaf_sha256: CertFingerprint,
    pub(crate) capabilities: GrantCapabilities,
    pub(crate) deadline_ms: u64,
    pub(crate) high_water: u64,
    pub(crate) receipts: Option<Box<[Option<OperationReceipt>; MAX_RECEIPTS_PER_GRANT]>>,
    pub(crate) pending_key_read: Option<PendingKeyReadApproval>,
    pub(crate) original_material: Arc<ApprovedGrantMaterial>,
    pub(crate) host_display_name: Option<String>,
    pub(crate) _grant_pool_lease: PoolLease,
}

impl SlotGrantRecord {
    pub(crate) fn prune_expired_receipts(&mut self, sample: ClockSample) {
        if let Some(pool) = self.receipts.as_deref_mut() {
            for slot in pool.iter_mut() {
                if slot.is_some_and(|r| !sample.is_before(r.expires_ms)) {
                    *slot = None;
                }
            }
        }
    }

    pub(crate) fn find_receipt(&self, seq: u64) -> Option<OperationReceipt> {
        let pool = self.receipts.as_deref()?;
        pool.iter().flatten().find(|r| r.seq == seq).copied()
    }

    pub(crate) fn find_free_receipt_index(&self) -> Option<usize> {
        let pool = self.receipts.as_deref()?;
        pool.iter().position(Option::is_none)
    }

    pub(crate) fn store_receipt(&mut self, index: usize, receipt: OperationReceipt) {
        if let Some(pool) = self.receipts.as_deref_mut() {
            pool[index] = Some(receipt);
        }
    }
}

/// Fixed-capacity per-slot control state held inside `SlotInner`.
pub(crate) struct SlotControlState {
    pub(crate) active_lease: Option<ActiveLease>,
    pub(crate) pending_confirmation: Option<PendingSlotConfirmation>,
    pub(crate) grants: [Option<SlotGrantRecord>; MAX_GRANTS_PER_SLOT],
}

/// Fixed-size array of retired grants dropped outside the slot lock and commit permit.
///
/// Uses an outer `Option` so hot paths that retire zero grants pay only a single discriminant
/// check on construction and drop, with zero stack zero-fill and zero heap allocation.
pub(crate) struct RetiredGrants {
    items: Option<([Option<SlotGrantRecord>; MAX_GRANTS_PER_SLOT], usize)>,
}

impl RetiredGrants {
    #[inline]
    pub(crate) const fn new() -> Self {
        Self { items: None }
    }

    #[cold]
    pub(crate) fn push(&mut self, grant: SlotGrantRecord) {
        if self.items.is_none() {
            self.items = Some(([const { None }; MAX_GRANTS_PER_SLOT], 0));
        }
        let (items, len) = self.items.as_mut().expect("initialized above");
        debug_assert!(*len < MAX_GRANTS_PER_SLOT);
        if *len < MAX_GRANTS_PER_SLOT {
            items[*len] = Some(grant);
            *len += 1;
        }
    }

    pub(crate) fn collect_ids(&self) -> [Option<(ControlRuntimeId, GrantId)>; MAX_GRANTS_PER_SLOT] {
        let mut out = [None; MAX_GRANTS_PER_SLOT];
        if let Some((items, len)) = &self.items {
            for (dst, src) in out.iter_mut().zip(items[..*len].iter()) {
                if let Some(grant) = src {
                    *dst = Some((grant.control_runtime, grant.grant_id));
                }
            }
        }
        out
    }
}

impl SlotControlState {
    pub(crate) fn new() -> Self {
        Self {
            active_lease: None,
            pending_confirmation: None,
            grants: [const { None }; MAX_GRANTS_PER_SLOT],
        }
    }

    pub(crate) fn clear_all_pending_key_reads(&mut self) {
        for grant in self.grants.iter_mut().flatten() {
            grant.pending_key_read = None;
        }
    }

    pub(crate) fn drain_grants_into(&mut self, retired: &mut RetiredGrants) {
        for slot in &mut self.grants {
            if let Some(grant) = slot.take() {
                retired.push(grant);
            }
        }
    }

    pub(crate) fn find_grant_index(
        &self,
        control_runtime: ControlRuntimeId,
        grant_id: GrantId,
    ) -> Option<usize> {
        self.grants.iter().position(|entry| {
            entry.as_ref().is_some_and(|grant| {
                grant.control_runtime == control_runtime && grant.grant_id == grant_id
            })
        })
    }

    pub(crate) fn find_free_grant_index(&self) -> Option<usize> {
        self.grants.iter().position(Option::is_none)
    }
}

/// Typed, lock-outside validated external credential write command.
pub enum ExternalWriteCommand {
    Acquire {
        mode: AcquireMode,
        ttl_ms: u32,
        lease_id: LeaseId,
        secret: SecretBuffer,
    },
    Rotate {
        lease_id: LeaseId,
        secret: SecretBuffer,
    },
    Renew {
        lease_id: LeaseId,
        ttl_ms: u32,
    },
    Release {
        lease_id: LeaseId,
    },
}

impl ExternalWriteCommand {
    /// Returns the canonical method tag corresponding to this command.
    #[must_use]
    pub const fn method(&self) -> WriteMethodKind {
        match self {
            Self::Acquire { .. } => WriteMethodKind::Acquire,
            Self::Rotate { .. } => WriteMethodKind::Rotate,
            Self::Renew { .. } => WriteMethodKind::Renew,
            Self::Release { .. } => WriteMethodKind::Release,
        }
    }

    /// Explicitly zeroizes any secret buffer held by this command.
    pub fn clear_secret(&mut self) {
        match self {
            Self::Acquire { secret, .. } | Self::Rotate { secret, .. } => secret.clear(),
            Self::Renew { .. } | Self::Release { .. } => {}
        }
    }
}

/// <summary>由宿主在原连接锁内提供的取钥约束，覆盖批准消费和发送准入。</summary>
pub struct KeyReadConnection {
    /// <summary>空闲截止与绝对截止中的较早值，后续活动不得延长本次读取。</summary>
    pub deadline_ms: u64,
    /// <summary>线协议的原请求编号，直接调用类型化接口时为空。</summary>
    pub request_id: Option<u64>,
    /// <summary>原连接预留的读取名额，缺少时在授权核对后拒绝。</summary>
    pub lease: Option<PoolLease>,
}

/// Dedicated in-flight external `GetKey` response held between first commit and
/// second pre-TLS send-admission fence (`Contracts/0/get-key.md`).
///
/// Zeroizes the internal buffer on drop and then releases the read capacity and registrations.
/// After successful admission, retain this handle until the caller-owned output has been handed
/// off and cleared. Organization denial retires this handle at the next handoff fence, even if
/// the policy is re-enabled before the fence. `cancel_and_clear` releases registrations after
/// discarding a read.
pub struct PreparedExternalKeyRead {
    pub(crate) control_runtime: ControlRuntimeId,
    pub(crate) slot_id: keynexus_types::SlotId,
    pub(crate) grant_id: GrantId,
    pub(crate) read_id: ReadId,
    pub(crate) connection_id: u64,
    pub(crate) request_id: Option<u64>,
    pub(crate) connection_lease: Option<PoolLease>,
    pub(crate) client_leaf_sha256: CertFingerprint,
    pub(crate) policy_rev: u64,
    pub(crate) credential_rev: u64,
    /// <summary>组织禁止时推进的内部代际，防止恢复后交付旧读取。</summary>
    pub(crate) organization_key_read_epoch: u64,
    pub(crate) original_deadline_ms: u64,
    pub(crate) buffer: RevealBuffer<MAX_API_KEY_LEN>,
    pub(crate) available: bool,
    pub(crate) read_pool_lease: Option<PoolLease>,
    // Tuple fields are dropped in declaration order: control before host.
    pub(crate) registrations: Option<(Registration, Registration)>,
}

impl PreparedExternalKeyRead {
    /// Returns the original control epoch serving this read.
    #[must_use]
    pub const fn control_runtime_id(&self) -> ControlRuntimeId {
        self.control_runtime
    }

    /// Returns the bound connection identifier for this in-flight `GetKey`.
    #[must_use]
    pub const fn connection_id(&self) -> u64 {
        self.connection_id
    }

    /// <summary>返回本次读取的原请求编号，后续忙碌应答不改变关联。</summary>
    #[must_use]
    pub const fn wire_request_id(&self) -> Option<u64> {
        self.request_id
    }

    /// Returns the grant identifier for this in-flight `GetKey`.
    #[must_use]
    pub const fn grant_id(&self) -> GrantId {
        self.grant_id
    }

    /// Returns the single-use `readId` consumed by this read.
    #[must_use]
    pub const fn read_id(&self) -> ReadId {
        self.read_id
    }

    /// Returns the credential revision captured at commit time.
    #[must_use]
    pub const fn credential_rev(&self) -> u64 {
        self.credential_rev
    }

    /// Returns true if this prepared read has not yet crossed the handoff fence.
    #[must_use]
    pub const fn is_available(&self) -> bool {
        self.available
    }

    /// Explicitly zeroizes and invalidates this prepared read without handoff.
    pub fn cancel_and_clear(&mut self) {
        self.available = false;
        self.buffer.clear();
        self.read_pool_lease = None;
        // 先清除明文，再允许下一请求进入。重复清理不会归还其他读取的名额。
        self.connection_lease = None;
        self.registrations = None;
    }
}

impl Drop for PreparedExternalKeyRead {
    fn drop(&mut self) {
        self.cancel_and_clear();
    }
}

/// Checks whether the current slot policy and grant capabilities permit `method`
/// (independent of temporary `external_writes_allowed` pause).
pub(crate) const fn method_permitted_ignoring_pause(
    policy: SlotAccessPolicy,
    capabilities: GrantCapabilities,
    method: WriteMethodKind,
) -> bool {
    let base_cred_write =
        policy.inspect && policy.write_credential && capabilities.inspect && capabilities.write;
    let base_setting_write = policy.inspect
        && policy.preview_config
        && policy.write_config
        && capabilities.inspect
        && capabilities.preview_config
        && capabilities.edit_own_settings;
    match method {
        WriteMethodKind::Acquire | WriteMethodKind::Rotate | WriteMethodKind::Release => {
            base_cred_write
        }
        WriteMethodKind::Renew => base_cred_write && capabilities.renew,
        WriteMethodKind::CreateSetting
        | WriteMethodKind::CopySetting
        | WriteMethodKind::UpdateOwnSetting => base_setting_write,
    }
}

/// Checks whether the grant currently has any applicable write permission for `GetOperation`
/// (`notSeen` / `outcomeExpired` checks, independent of temporary write pause).
pub(crate) const fn has_any_current_write_permission(
    policy: SlotAccessPolicy,
    capabilities: GrantCapabilities,
) -> bool {
    let cred_write =
        policy.inspect && policy.write_credential && capabilities.inspect && capabilities.write;
    let setting_write = policy.inspect
        && policy.preview_config
        && policy.write_config
        && capabilities.inspect
        && capabilities.preview_config
        && capabilities.edit_own_settings;
    cred_write || setting_write
}

/// Exact confirmation match parameters supplied by the host pairing coordinator.
#[derive(Clone, Copy, Debug)]
pub struct ConfirmationMatch {
    pub ticket: ConfirmationTicketId,
    pub control_runtime: ControlRuntimeId,
    pub offer_id: OfferId,
    pub client_leaf_sha256: CertFingerprint,
    pub expected_rev: u64,
    pub grant_ttl_ms: u64,
    pub capabilities: GrantCapabilities,
    pub binding_confirmed: bool,
}

impl ConfirmationMatch {
    pub(crate) fn matches(&self, pending: &PendingSlotConfirmation) -> bool {
        self.ticket == pending.ticket
            && self.control_runtime == pending.control_runtime
            && self.offer_id == pending.offer_id
            && self.client_leaf_sha256 == pending.client_leaf_sha256
            && self.expected_rev == pending.rev
            && self.grant_ttl_ms == pending.grant_ttl_ms
            && self.capabilities == pending.capabilities
            && self.binding_confirmed == pending.binding_confirmed
    }
}

/// Validates a control lease TTL range (`1000..=900_000` ms).
pub const fn validate_lease_ttl_ms(ttl_ms: u32) -> Result<(), NexusError> {
    let value = ttl_ms as u64;
    if value < keynexus_types::limits::MIN_LEASE_TTL_MS
        || value > keynexus_types::limits::MAX_LEASE_TTL_MS
    {
        return Err(NexusError::InvalidArgument);
    }
    Ok(())
}
