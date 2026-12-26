use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Instant;

use keynexus_core::{
    BoundedPool, ControlAdmissionContext, PoolLease, Registration, SlotCore, VerifiedDestinationRef,
};
use keynexus_types::limits::MAX_MEMBERS_PER_ROUTE_GROUP;
#[cfg(feature = "control")]
use keynexus_types::limits::{
    MAX_COPY_MODELS, MAX_COPY_TYPED_BYTES, MAX_DRAFTS_PER_GRANT, MAX_ISSUED_SLOT_IDS_PER_HOST,
};
use keynexus_types::{
    AllowedOperations, AuthGeneration, BindingId, BlockedConfirmationReason, CanonicalDestination,
    CatalogEvidence, ControlRuntimeId, ConversationLeaf, DisplayLabel, GrantId, HostRunId,
    ModelEntryId, NexusError, OperationKind, OwnerId, ProfileId, ProjectionApplyState,
    ProviderBinding, ProviderModelId, RouteGroupId, RouteGroupMember, RouteGroupSnapshot,
    RouteMemberUseId, SelectedSource, SettingId, SettingObjectAcl, SettingOwner,
    SettingUseAuthority, ShutdownDeadline, SlotId, SourceIntentRecord, SourceIntentState, SwitchId,
    UseAuthId,
};
#[cfg(feature = "control")]
use keynexus_types::{
    CredentialRelation, ExternalModelProjection, ExternalSettingProjection, OwnerRelation,
    SettingChange,
};

use crate::id_gen::{IssuedIdRegistry, random_id};

/// Specification for registering or adding a model entry on a setting.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelSpec {
    pub provider_model_id: ProviderModelId,
    pub label: DisplayLabel,
    pub operations: AllowedOperations,
    pub enabled: bool,
}

impl ModelSpec {
    /// Validates that `operations` is non-empty and within `binding.allowed_operations`.
    pub fn validate_against(&self, binding: &ProviderBinding) -> Result<(), NexusError> {
        if self.operations.is_empty() {
            return Err(NexusError::InvalidArgument);
        }
        if !binding.allowed_operations.contains_all(self.operations) {
            return Err(NexusError::OperationNotAllowed);
        }
        Ok(())
    }
}

/// Non-secret snapshot of one configured model entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelEntrySnapshot {
    pub model_entry_id: ModelEntryId,
    pub provider_model_id: ProviderModelId,
    pub label: DisplayLabel,
    pub operations: AllowedOperations,
    pub enabled: bool,
    pub catalog_evidence: CatalogEvidence,
    pub host_blocked_for_any_op: bool,
}

/// Non-secret snapshot of one local or external setting object.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SettingSnapshot {
    pub host_run_id: HostRunId,
    pub profile_id: ProfileId,
    pub setting_id: SettingId,
    /// Target slot defining the management scope for this setting.
    pub managed_scope_slot_id: SlotId,
    /// Canonical credential slot referenced for dispatch (`None` for unbound drafts).
    pub slot_id: Option<SlotId>,
    /// Approved provider binding (`None` for unbound drafts).
    pub binding: Option<ProviderBinding>,
    pub owner: SettingOwner,
    pub use_authority: Option<SettingUseAuthority>,
    pub label: DisplayLabel,
    pub setting_rev: u64,
    pub dispatch_rev: u64,
    pub projection_state: ProjectionApplyState,
    pub local_disabled: bool,
    pub models: Vec<ModelEntrySnapshot>,
}

/// Immutable non-secret active projection record for one setting (`Contracts/0/runtime-budgets.md`).
///
/// When superseded while active readers still hold a [`SettingProjectionLease`], a bounded
/// retired-projection [`PoolLease`] is attached so the retired budget stays occupied until the
/// last reader drops (RT-04).
pub(crate) struct ActiveSettingProjection {
    pub(crate) dispatch_rev: u64,
    retired_lease: Mutex<Option<PoolLease>>,
}

impl ActiveSettingProjection {
    pub(crate) fn new(dispatch_rev: u64) -> Arc<Self> {
        Arc::new(Self {
            dispatch_rev,
            retired_lease: Mutex::new(None),
        })
    }

    pub(crate) fn attach_retired_lease(&self, lease: PoolLease) {
        if let Ok(mut slot) = self.retired_lease.lock() {
            *slot = Some(lease);
        }
    }
}

/// Non-secret reader lease pinning one immutable setting projection version (`RT-04`).
///
/// Dropping the last lease for a superseded projection automatically returns its slot to
/// the host's bounded retired-projection pool (`MAX_RETIRED_PROJECTIONS = 8`).
#[derive(Clone)]
pub struct SettingProjectionLease {
    pub(crate) host_run_id: HostRunId,
    pub(crate) setting_id: SettingId,
    pub(crate) projection: Arc<ActiveSettingProjection>,
}

impl SettingProjectionLease {
    #[must_use]
    pub const fn host_run_id(&self) -> HostRunId {
        self.host_run_id
    }

    #[must_use]
    pub const fn setting_id(&self) -> SettingId {
        self.setting_id
    }

    #[must_use]
    pub fn dispatch_rev(&self) -> u64 {
        self.projection.dispatch_rev
    }
}

/// Single-use build ticket for lock-outside setting projection preparation
/// (`15-visibility-getkey-sharing-hotreload.md` §通知与热更新).
pub struct SettingProjectionBuildTicket {
    pub(crate) host_run_id: HostRunId,
    pub(crate) profile_id: ProfileId,
    pub(crate) setting_id: SettingId,
    pub(crate) expected_dispatch_rev: u64,
    pub(crate) task_seq: u64,
    pub(crate) _build_lease: PoolLease,
    pub(crate) _registration: Registration,
}

impl SettingProjectionBuildTicket {
    #[must_use]
    pub const fn host_run_id(&self) -> HostRunId {
        self.host_run_id
    }

    #[must_use]
    pub fn profile_id(&self) -> &ProfileId {
        &self.profile_id
    }

    #[must_use]
    pub const fn setting_id(&self) -> SettingId {
        self.setting_id
    }

    #[must_use]
    pub const fn expected_dispatch_rev(&self) -> u64 {
        self.expected_dispatch_rev
    }

    #[must_use]
    pub const fn task_seq(&self) -> u64 {
        self.task_seq
    }
}

/// Explicit host selection specification (`13-native-ai-onboarding.md` §7).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SelectionSpec {
    pub profile_id: ProfileId,
    pub setting_id: SettingId,
    pub model_entry_id: Option<ModelEntryId>,
    pub operation: OperationKind,
}

/// Authoritative active KeyNexus target selected by the host user.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SelectedTarget {
    pub setting_id: SettingId,
    pub model_entry_id: ModelEntryId,
    pub operation: OperationKind,
}

/// Non-secret snapshot of a profile's current user selection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SelectionSnapshot {
    pub host_run_id: HostRunId,
    pub profile_id: ProfileId,
    pub selection_rev: u64,
    pub selected: Option<SelectedTarget>,
}

#[derive(Clone)]
pub(crate) struct ModelEntry {
    pub(crate) model_entry_id: ModelEntryId,
    pub(crate) provider_model_id: ProviderModelId,
    pub(crate) label: DisplayLabel,
    pub(crate) operations: AllowedOperations,
    pub(crate) enabled: bool,
    pub(crate) catalog_evidence: CatalogEvidence,
}

pub(crate) struct SettingEntry {
    pub(crate) setting_id: SettingId,
    pub(crate) managed_scope_slot_id: SlotId,
    pub(crate) source_slot_id: Option<SlotId>,
    pub(crate) binding: Option<ProviderBinding>,
    pub(crate) owner: SettingOwner,
    pub(crate) use_authority: Option<SettingUseAuthority>,
    #[cfg_attr(not(feature = "control"), allow(dead_code))]
    pub(crate) created_by_grant: Option<(ControlRuntimeId, GrantId)>,
    pub(crate) label: DisplayLabel,
    pub(crate) setting_rev: u64,
    pub(crate) dispatch_rev: u64,
    pub(crate) projection_state: ProjectionApplyState,
    pub(crate) active_projection: Arc<ActiveSettingProjection>,
    pub(crate) models_visible_rev: u64,
    pub(crate) local_disabled: bool,
    pub(crate) storage_blocked: bool,
    pub(crate) models: BTreeMap<ModelEntryId, ModelEntry>,
    pub(crate) issued_models: IssuedIdRegistry,
}

impl SettingEntry {
    /// Constructs a normal bound setting with independent local `use` authority.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_bound(
        setting_id: SettingId,
        slot_id: SlotId,
        binding: ProviderBinding,
        owner: SettingOwner,
        label: DisplayLabel,
        models: BTreeMap<ModelEntryId, ModelEntry>,
        issued_models: IssuedIdRegistry,
    ) -> Result<Self, NexusError> {
        Ok(Self {
            setting_id,
            managed_scope_slot_id: slot_id,
            source_slot_id: Some(slot_id),
            binding: Some(binding),
            owner,
            use_authority: Some(SettingUseAuthority::IndependentLocal {
                use_auth_id: UseAuthId::from_bytes(random_id()?),
            }),
            created_by_grant: None,
            label,
            setting_rev: 0,
            dispatch_rev: 0,
            projection_state: ProjectionApplyState::Applied,
            active_projection: ActiveSettingProjection::new(0),
            models_visible_rev: 0,
            local_disabled: false,
            storage_blocked: false,
            models,
            issued_models,
        })
    }

    /// Constructs a non-secret wire projection for `ListSettings` / `PreviewConfig`
    /// (`Contracts/0/settings.md`).
    #[cfg(feature = "control")]
    pub(crate) fn external_projection(
        &self,
        target_slot_id: SlotId,
        owner_relation: OwnerRelation,
    ) -> ExternalSettingProjection {
        match &self.binding {
            Some(binding) => {
                let credential_relation = if self.source_slot_id == Some(target_slot_id) {
                    CredentialRelation::Target
                } else {
                    CredentialRelation::None
                };
                ExternalSettingProjection {
                    setting_id: self.setting_id,
                    setting_rev: self.setting_rev,
                    owner_relation,
                    binding_id: Some(binding.binding_id),
                    credential_relation,
                    label: self.label.clone(),
                    provider_id: Some(binding.provider_id.clone()),
                    endpoint_id: Some(binding.endpoint_id.clone()),
                }
            }
            None => ExternalSettingProjection {
                setting_id: self.setting_id,
                setting_rev: self.setting_rev,
                owner_relation,
                binding_id: None,
                credential_relation: CredentialRelation::None,
                label: self.label.clone(),
                provider_id: None,
                endpoint_id: None,
            },
        }
    }
}

#[derive(Clone, Eq, PartialEq, Hash)]
pub(crate) struct HostModelBlockKey {
    pub(crate) binding_id: BindingId,
    pub(crate) provider_model_id: ProviderModelId,
    pub(crate) operation: OperationKind,
}

impl ProfileInner {
    /// Zero-allocation check whether `(binding_id, provider_model_id, operation)` is host-blocked.
    pub(crate) fn is_model_host_blocked(
        &self,
        binding_id: BindingId,
        provider_model_id: &ProviderModelId,
        operation: OperationKind,
    ) -> bool {
        if self.host_model_blocks.is_empty() {
            return false;
        }
        self.host_model_blocks.iter().any(|k| {
            k.binding_id == binding_id
                && k.operation == operation
                && k.provider_model_id.as_str() == provider_model_id.as_str()
        })
    }
}

/// Resolved non-secret dispatch target verified under the profile lock.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ResolvedDispatch {
    pub(crate) setting_id: SettingId,
    pub(crate) model_entry_id: ModelEntryId,
    pub(crate) provider_model_id: ProviderModelId,
    pub(crate) slot_id: SlotId,
    pub(crate) binding_id: BindingId,
    pub(crate) destination: CanonicalDestination,
    pub(crate) operation: OperationKind,
    pub(crate) selection_rev: u64,
    pub(crate) dispatch_rev: u64,
    pub(crate) use_authority: SettingUseAuthority,
}

/// RAII token tracking one active dispatch inside a single profile so scoped source switching
/// can drain in-flight legacy or managed dispatches without blocking unrelated profiles.
pub(crate) struct ProfileDispatchToken {
    profile: Arc<ProfileDirectory>,
}

impl ProfileDispatchToken {
    pub(crate) fn new(profile: Arc<ProfileDirectory>) -> Self {
        Self { profile }
    }
}

impl Drop for ProfileDispatchToken {
    fn drop(&mut self) {
        if let Ok(mut inner) = self.profile.inner.lock() {
            debug_assert!(inner.in_flight_dispatches >= 1);
            inner.in_flight_dispatches = inner.in_flight_dispatches.saturating_sub(1);
            if inner.in_flight_dispatches == 0 {
                self.profile.dispatch_drained.notify_all();
            }
        }
    }
}

pub(crate) struct RouteGroupEntry {
    pub(crate) group_id: RouteGroupId,
    pub(crate) route_rev: u64,
    pub(crate) members: Vec<RouteGroupMember>,
}

impl RouteGroupEntry {
    pub(crate) fn snapshot(&self) -> RouteGroupSnapshot {
        RouteGroupSnapshot {
            group_id: self.group_id,
            route_rev: self.route_rev,
            members: self.members.clone(),
        }
    }

    pub(crate) fn top_member(&self) -> Option<RouteGroupMember> {
        self.members.iter().min_by_key(|m| m.priority).copied()
    }

    pub(crate) fn find_member(&self, member_use_id: RouteMemberUseId) -> Option<RouteGroupMember> {
        self.members
            .iter()
            .find(|m| m.member_use_id == member_use_id)
            .copied()
    }
}

/// <summary>同一授权的目录变更和所有者关联分别计数。记录只用于废止分页，不能决定权限。</summary>
#[derive(Default)]
struct GrantVisibility {
    shared_rev: u64,
    #[cfg(feature = "control")]
    owner_id: Option<OwnerId>,
    #[cfg(feature = "control")]
    owner_rev: u64,
}

/// <summary>记录本次连续查看的起点。撤销后删除，重新授予时从该授权的共享目录取得新版本。</summary>
#[derive(Default)]
struct ObjectView {
    acl: SettingObjectAcl,
    #[cfg(feature = "control")]
    since_rev: u64,
}

/// <summary>分页逐项比较投影版本和查看依据，不能用两个独立计数的和代替它们。</summary>
#[cfg(feature = "control")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PageVersion {
    Settings { owned: u64, shared: u64, owner: u64 },
    OwnedModels { models: u64, owner: u64 },
    SharedModels { models: u64, view: u64 },
}

#[cfg(feature = "control")]
impl PageVersion {
    /// <summary>末值只标记耗尽。停止该范围的分页，仍允许撤权和无关范围的读取。</summary>
    pub(crate) fn exhausted(self) -> bool {
        match self {
            Self::Settings {
                owned,
                shared,
                owner,
            } => [owned, shared, owner].contains(&u64::MAX),
            Self::OwnedModels { models, owner } => models == u64::MAX || owner == u64::MAX,
            Self::SharedModels { models, view } => models == u64::MAX || view == u64::MAX,
        }
    }
}

pub(crate) struct ProfileInner {
    pub(crate) label: DisplayLabel,
    pub(crate) selection_rev: u64,
    pub(crate) source_state: SourceIntentState,
    pub(crate) previous_before_switch: Option<SourceIntentState>,
    /// <summary>只在运行期保存切换开始时的目标派发版本。原有和无钥路径没有受管版本。</summary>
    pending_dispatch_rev: Option<u64>,
    /// <summary>登记初始来源或恢复来源时预留当前配置，不持有目录锁跨后端调用。</summary>
    pub(crate) source_snapshot_busy: bool,
    /// <summary>未确认的耐久写入独立于用户选择。仅确认持久化后才解除派发阻断。</summary>
    pub(crate) source_write_required: bool,
    pub(crate) in_flight_dispatches: usize,
    pub(crate) settings: BTreeMap<SettingId, SettingEntry>,
    /// Independent host-level dispatch blocks keyed by `(bindingId, providerModelId, operation)`.
    /// Cannot be bypassed by toggling `enabled` or deleting/re-adding the same model (`15` & G17).
    pub(crate) host_model_blocks: HashSet<HostModelBlockKey>,
    /// Per-grant, per-object non-owner ACLs scoped strictly to one control epoch.
    object_acls: BTreeMap<(ControlRuntimeId, GrantId, SettingId), ObjectView>,
    /// Visible-catalog generation per `(managed_scope_slot_id, OwnerId)` for owner-visible edits.
    pub(crate) owner_visible_revs: BTreeMap<(SlotId, OwnerId), u64>,
    /// Visible-catalog generation per `(control_runtime, grant_id, managed_scope_slot_id)` for
    /// shared-object visibility and ACL changes. Combined with `owner_visible_revs` so invisible
    /// objects never advance a caller's visible projection generation (`Contracts/0/settings.md`).
    grant_visibility: BTreeMap<(ControlRuntimeId, GrantId, SlotId), GrantVisibility>,
    /// Host-approved route groups for controlled `FollowRouteGroup` conversations (`21` §3.2).
    pub(crate) route_groups: BTreeMap<RouteGroupId, RouteGroupEntry>,
}

impl ProfileInner {
    /// Deletes a single setting row (`17-multi-config-catalog.md` §4):
    /// blocks & removes the setting, clears its ACLs, advances visible generations of affected
    /// grants, preserves user selection intent without switching, and never cascades to other settings.
    /// <summary>调用者持有目录锁和配置锁。短许可仅覆盖移除，清理索引后将整行交给调用者在锁外释放。</summary>
    pub(crate) fn delete_setting(
        &mut self,
        reg: &Registration,
        setting_id: SettingId,
    ) -> Result<SettingEntry, NexusError> {
        let entry = {
            let _permit = reg.try_permit()?;
            self.settings
                .remove(&setting_id)
                .ok_or(NexusError::NotFound)?
        };
        self.bump_visible_rev_for_setting(setting_id, entry.managed_scope_slot_id, entry.owner);
        self.object_acls.retain(|&(_, _, sid), _| sid != setting_id);
        Ok(entry)
    }

    /// <summary>切换时核对受管目标的可用性。锁外写入期间重新授权或停用后再启用都会推进派发版本。</summary>
    fn switch_dispatch_rev(&self, target: &SelectedSource) -> Result<Option<u64>, NexusError> {
        let SelectedSource::Nexus {
            setting_id,
            model_entry_id,
            operation,
        } = target
        else {
            return Ok(None);
        };
        let leaf = ConversationLeaf {
            setting_id: *setting_id,
            model_entry_id: *model_entry_id,
            operation: *operation,
        };
        Ok(Some(resolve_leaf_ref_in_profile(self, leaf)?.dispatch_rev))
    }

    /// <summary>排空和发布使用同一个目标核验条件，拒绝迟到的切换及发生过变化的受管目标。</summary>
    fn checked_switch_target(&self, switch_id: SwitchId) -> Result<&SelectedSource, NexusError> {
        let SourceIntentState::PendingSwitch {
            switch_id: current,
            target,
        } = &self.source_state
        else {
            return Err(NexusError::Conflict);
        };
        if *current != switch_id || self.switch_dispatch_rev(target)? != self.pending_dispatch_rev {
            return Err(NexusError::Conflict);
        }
        Ok(target)
    }

    /// <summary>同一配置一次只能登记、恢复或切换一个来源。检查和预约共用配置锁。</summary>
    pub(crate) fn ensure_source_idle(&self) -> Result<(), NexusError> {
        if self.source_snapshot_busy
            || matches!(self.source_state, SourceIntentState::PendingSwitch { .. })
        {
            return Err(NexusError::Busy);
        }
        Ok(())
    }

    /// <summary>登记期间返回忙。未知结果经用户改选后仍需确认耐久写入。</summary>
    pub(crate) fn check_source_dispatch(&self) -> Result<(), NexusError> {
        if self.source_snapshot_busy {
            return Err(NexusError::Busy);
        }
        if self.source_write_required
            && !matches!(self.source_state, SourceIntentState::PendingSwitch { .. })
        {
            return Err(NexusError::Forbidden);
        }
        Ok(())
    }

    /// <summary>切换中断且旧派发尚未排空时，直接确认或清空不能绕过排空。</summary>
    fn ensure_selection_editable(&self) -> Result<(), NexusError> {
        self.ensure_source_idle()?;
        if self.in_flight_dispatches != 0
            && matches!(
                self.source_state,
                SourceIntentState::BlockedPendingConfirmation { .. }
            )
        {
            return Err(NexusError::Busy);
        }
        Ok(())
    }

    pub(crate) fn selected_nexus_target(&self) -> Option<SelectedTarget> {
        match &self.source_state {
            SourceIntentState::Active(SelectedSource::Nexus {
                setting_id,
                model_entry_id,
                operation,
            }) => Some(SelectedTarget {
                setting_id: *setting_id,
                model_entry_id: *model_entry_id,
                operation: *operation,
            }),
            _ => None,
        }
    }

    pub(crate) fn validate_source(&self, source: &SelectedSource) -> Result<(), NexusError> {
        match source {
            SelectedSource::Existing(_) | SelectedSource::NoAuth(_) => Ok(()),
            SelectedSource::Nexus {
                setting_id,
                model_entry_id,
                operation,
            } => {
                let entry = self.settings.get(setting_id).ok_or(NexusError::NotFound)?;
                let binding = entry.binding.as_ref().ok_or(NexusError::Forbidden)?;
                if entry.source_slot_id.is_none() || entry.use_authority.is_none() {
                    return Err(NexusError::Forbidden);
                }
                if !binding.allowed_operations.contains(*operation) {
                    return Err(NexusError::OperationNotAllowed);
                }
                let model = entry
                    .models
                    .get(model_entry_id)
                    .ok_or(NexusError::NoModelSelected)?;
                if !model.operations.contains(*operation) {
                    return Err(NexusError::OperationNotAllowed);
                }
                Ok(())
            }
        }
    }

    /// Returns the `OwnerRelation` if `setting` is in `scope_slot_id` and visible to the caller.
    #[cfg(feature = "control")]
    pub(crate) fn setting_visibility_for(
        &self,
        scope_slot_id: SlotId,
        control_runtime: ControlRuntimeId,
        grant_id: GrantId,
        grant_owner_id: Option<OwnerId>,
        setting: &SettingEntry,
    ) -> Option<OwnerRelation> {
        if setting.managed_scope_slot_id != scope_slot_id {
            return None;
        }
        if let Some(oid) = grant_owner_id {
            if setting.owner == SettingOwner::Controller(oid) {
                return Some(OwnerRelation::SelfOwned);
            }
        }
        if self
            .object_acls
            .get(&(control_runtime, grant_id, setting.setting_id))
            .is_some_and(|view| view.acl.can_view)
        {
            return Some(OwnerRelation::Shared);
        }
        None
    }

    /// Returns true if the caller may copy `setting` inside `scope_slot_id` (`view` + `copy`).
    #[cfg(feature = "control")]
    pub(crate) fn can_copy_setting(
        &self,
        scope_slot_id: SlotId,
        control_runtime: ControlRuntimeId,
        grant_id: GrantId,
        grant_owner_id: Option<OwnerId>,
        setting: &SettingEntry,
    ) -> bool {
        if setting.managed_scope_slot_id != scope_slot_id {
            return false;
        }
        if let Some(oid) = grant_owner_id {
            if setting.owner == SettingOwner::Controller(oid) {
                return true;
            }
        }
        self.object_acls
            .get(&(control_runtime, grant_id, setting.setting_id))
            .is_some_and(|view| view.acl.can_view && view.acl.can_copy)
    }

    /// Returns true if the caller owns `setting` inside `scope_slot_id` (required for `UpdateOwnSetting`).
    #[cfg(feature = "control")]
    pub(crate) fn can_edit_setting(
        &self,
        scope_slot_id: SlotId,
        grant_owner_id: Option<OwnerId>,
        setting: &SettingEntry,
    ) -> bool {
        setting.managed_scope_slot_id == scope_slot_id
            && grant_owner_id.is_some_and(|oid| setting.owner == SettingOwner::Controller(oid))
    }

    /// <summary>只在配置锁内登记已核验的所有者。首次分页与之后的本地改派共用同一条记录。</summary>
    #[cfg(feature = "control")]
    pub(crate) fn observe_grant_owner(
        &mut self,
        control_runtime: ControlRuntimeId,
        grant_id: GrantId,
        slot_id: SlotId,
        owner_id: Option<OwnerId>,
    ) {
        let visibility = self
            .grant_visibility
            .entry((control_runtime, grant_id, slot_id))
            .or_default();
        if visibility.owner_id != owner_id {
            visibility.owner_id = owner_id;
            visibility.owner_rev = visibility.owner_rev.saturating_add(1);
        }
    }

    /// Returns the combined visible-list generation for `ListSettings` on `(control_runtime, grant_id, scope_slot_id)`.
    /// <summary>目录包含自有和共享两部分。模型页只依赖本对象的模型及其当前查看依据。</summary>
    #[cfg(feature = "control")]
    pub(crate) fn page_version(
        &self,
        scope_slot_id: SlotId,
        control_runtime: ControlRuntimeId,
        grant_id: GrantId,
        grant_owner_id: Option<OwnerId>,
        setting_id: Option<SettingId>,
    ) -> Option<PageVersion> {
        let grant = self
            .grant_visibility
            .get(&(control_runtime, grant_id, scope_slot_id))?;
        if grant.owner_id != grant_owner_id {
            return None;
        }
        let Some(id) = setting_id else {
            let owned = grant_owner_id
                .and_then(|oid| self.owner_visible_revs.get(&(scope_slot_id, oid)).copied())
                .unwrap_or(0);
            return Some(PageVersion::Settings {
                owned,
                shared: grant.shared_rev,
                owner: grant.owner_rev,
            });
        };
        let setting = self.settings.get(&id)?;
        let models = setting.models_visible_rev;
        match self.setting_visibility_for(
            scope_slot_id,
            control_runtime,
            grant_id,
            grant_owner_id,
            setting,
        )? {
            OwnerRelation::SelfOwned => Some(PageVersion::OwnedModels {
                models,
                owner: grant.owner_rev,
            }),
            OwnerRelation::Shared => {
                let view = self.object_acls.get(&(control_runtime, grant_id, id))?;
                Some(PageVersion::SharedModels {
                    models,
                    view: view.since_rev,
                })
            }
        }
    }

    /// Advances visible-list generations ONLY for grants that can currently see `setting_id`.
    pub(crate) fn bump_visible_rev_for_setting(
        &mut self,
        setting_id: SettingId,
        scope_slot_id: SlotId,
        owner: SettingOwner,
    ) {
        if let SettingOwner::Controller(oid) = owner {
            let entry = self
                .owner_visible_revs
                .entry((scope_slot_id, oid))
                .or_insert(0);
            *entry = entry.saturating_add(1);
        }
        // 更新同一授权下可见的目录，避免在提交锁内另建共享者列表。
        for (&(ctrl, gid, sid), view) in &self.object_acls {
            if sid == setting_id && view.acl.can_view {
                let grant = self
                    .grant_visibility
                    .entry((ctrl, gid, scope_slot_id))
                    .or_default();
                grant.shared_rev = grant.shared_rev.saturating_add(1);
            }
        }
    }

    /// Counts currently active unbound drafts created by `(control_runtime, grant_id)`.
    #[cfg(feature = "control")]
    pub(crate) fn draft_count_for_grant(
        &self,
        control_runtime: ControlRuntimeId,
        grant_id: GrantId,
    ) -> usize {
        self.settings
            .values()
            .filter(|s| {
                s.binding.is_none() && s.created_by_grant == Some((control_runtime, grant_id))
            })
            .count()
    }

    /// Estimates the typed byte size of copying `source` with `new_label` for `CopySetting`
    /// (`17-multi-config-catalog.md` §5: max 128 models & 64 KiB typed input).
    #[cfg(feature = "control")]
    pub(crate) fn check_copy_budget(
        source: &SettingEntry,
        new_label: &DisplayLabel,
    ) -> Result<(), NexusError> {
        if source.models.len() > MAX_COPY_MODELS {
            return Err(NexusError::LimitExceeded);
        }
        let mut typed_bytes: usize = 64 + new_label.as_str().len();
        for model in source.models.values() {
            typed_bytes = typed_bytes
                .saturating_add(48)
                .saturating_add(model.provider_model_id.as_str().len())
                .saturating_add(model.label.as_str().len())
                .saturating_add(model.operations.len() * 24);
            if typed_bytes > MAX_COPY_TYPED_BYTES {
                return Err(NexusError::LimitExceeded);
            }
        }
        Ok(())
    }

    /// Creates a new independent draft setting owned by `owner_id` inside `scope_slot_id`
    /// (`CreateSetting`). Enforces `MAX_DRAFTS_PER_GRANT`.
    #[cfg(feature = "control")]
    pub(crate) fn create_external_draft(
        &mut self,
        scope_slot_id: SlotId,
        control_runtime: ControlRuntimeId,
        grant_id: GrantId,
        owner_id: OwnerId,
        setting_id: SettingId,
        label: DisplayLabel,
    ) -> Result<(SettingId, u64), NexusError> {
        if self.draft_count_for_grant(control_runtime, grant_id) >= MAX_DRAFTS_PER_GRANT {
            return Err(NexusError::LimitExceeded);
        }
        if self.settings.contains_key(&setting_id) {
            return Err(NexusError::AlreadyExists);
        }
        let entry = SettingEntry {
            setting_id,
            managed_scope_slot_id: scope_slot_id,
            source_slot_id: None,
            binding: None,
            owner: SettingOwner::Controller(owner_id),
            use_authority: None,
            created_by_grant: Some((control_runtime, grant_id)),
            label,
            setting_rev: 0,
            dispatch_rev: 0,
            projection_state: ProjectionApplyState::Applied,
            active_projection: ActiveSettingProjection::new(0),
            models_visible_rev: 0,
            local_disabled: false,
            storage_blocked: false,
            models: BTreeMap::new(),
            issued_models: IssuedIdRegistry::new(MAX_ISSUED_SLOT_IDS_PER_HOST),
        };
        self.settings.insert(setting_id, entry);
        self.bump_visible_rev_for_setting(
            setting_id,
            scope_slot_id,
            SettingOwner::Controller(owner_id),
        );
        Ok((setting_id, 0))
    }

    /// Copies safe non-secret fields and model definitions from `source_setting_id` into an
    /// independent draft owned by `owner_id` (`CopySetting`).
    ///
    /// Copies ZERO keys, ZERO slot/binding references, ZERO ACLs, ZERO `use` authority, and resets
    /// all copied models' `catalog_evidence` to [`CatalogEvidence::Unverified`].
    /// Commits a lock-outside prepared setting copy (`04-protocol.md` §3: never clone whole
    /// model catalogs or call `getrandom` inside slot lock / dual commit permits).
    ///
    /// Returns `Ok(None)` when `ifSettingRev` conflicts (consumes `seq`).
    #[cfg(feature = "control")]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit_prepared_copy_external_setting(
        &mut self,
        scope_slot_id: SlotId,
        control_runtime: ControlRuntimeId,
        grant_id: GrantId,
        owner_id: OwnerId,
        committed_setting_id: SettingId,
        source_setting_id: SettingId,
        if_setting_rev: u64,
        label: &DisplayLabel,
        prepared_entry: &mut Option<SettingEntry>,
    ) -> Result<Option<(SettingId, u64)>, NexusError> {
        if self.draft_count_for_grant(control_runtime, grant_id) >= MAX_DRAFTS_PER_GRANT {
            return Err(NexusError::LimitExceeded);
        }
        let source = self
            .settings
            .get(&source_setting_id)
            .ok_or(NexusError::Forbidden)?;
        if !self.can_copy_setting(
            scope_slot_id,
            control_runtime,
            grant_id,
            Some(owner_id),
            source,
        ) {
            return Err(NexusError::Forbidden);
        }
        Self::check_copy_budget(source, label)?;
        if source.setting_rev != if_setting_rev {
            // Accepted write whose `ifSettingRev` CAS failed -> Conflict (consumes seq).
            return Ok(None);
        }
        let mut entry = prepared_entry.take().ok_or(NexusError::Busy)?;
        entry.setting_id = committed_setting_id;
        entry.owner = SettingOwner::Controller(owner_id);
        if self.settings.contains_key(&committed_setting_id) {
            return Err(NexusError::AlreadyExists);
        }
        self.settings.insert(committed_setting_id, entry);
        self.bump_visible_rev_for_setting(
            committed_setting_id,
            scope_slot_id,
            SettingOwner::Controller(owner_id),
        );
        Ok(Some((committed_setting_id, 0)))
    }

    /// Builds a lock-outside prepared [`SettingEntry`] from a bounded snapshot of source models
    /// (`04-protocol.md` §3).
    #[cfg(feature = "control")]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn build_prepared_copy_entry(
        scope_slot_id: SlotId,
        control_runtime: ControlRuntimeId,
        grant_id: GrantId,
        owner_id: OwnerId,
        new_setting_id: SettingId,
        label: DisplayLabel,
        source_models: Vec<ModelEntry>,
    ) -> Result<SettingEntry, NexusError> {
        let issued_models = IssuedIdRegistry::new(MAX_ISSUED_SLOT_IDS_PER_HOST);
        let mut copied_models = BTreeMap::new();
        for model in source_models {
            let new_model_id = ModelEntryId::from_bytes(
                issued_models
                    .issue()
                    .map_err(|_| NexusError::LimitExceeded)?,
            );
            copied_models.insert(
                new_model_id,
                ModelEntry {
                    model_entry_id: new_model_id,
                    provider_model_id: model.provider_model_id,
                    label: model.label,
                    operations: model.operations,
                    enabled: model.enabled,
                    catalog_evidence: CatalogEvidence::Unverified,
                },
            );
        }
        Ok(SettingEntry {
            setting_id: new_setting_id,
            managed_scope_slot_id: scope_slot_id,
            source_slot_id: None,
            binding: None,
            owner: SettingOwner::Controller(owner_id),
            use_authority: None,
            created_by_grant: Some((control_runtime, grant_id)),
            label,
            setting_rev: 0,
            dispatch_rev: 0,
            projection_state: ProjectionApplyState::Applied,
            active_projection: ActiveSettingProjection::new(0),
            models_visible_rev: 0,
            local_disabled: false,
            storage_blocked: false,
            models: copied_models,
            issued_models,
        })
    }

    /// Applies an owner-authorized `UpdateOwnSetting` change with `settingRev` CAS.
    ///
    /// Returns `Ok(None)` when `ifSettingRev` conflicts (consumes `seq`).
    /// Never mutates slot `rev`, `credentialRev`, binding, or user selection.
    #[cfg(feature = "control")]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn update_external_own_setting(
        &mut self,
        scope_slot_id: SlotId,
        owner_id: OwnerId,
        setting_id: SettingId,
        if_setting_rev: u64,
        change: &SettingChange,
        candidate_model_id: Option<[u8; 16]>,
    ) -> Result<Option<(u64, Option<ModelEntryId>)>, NexusError> {
        change.validate()?;
        let Some(entry) = self.settings.get(&setting_id) else {
            return Err(NexusError::Forbidden);
        };
        if !self.can_edit_setting(scope_slot_id, Some(owner_id), entry) {
            return Err(NexusError::Forbidden);
        }
        // Check model ownership / binding capability before accepting conflict or mutation.
        match change {
            SettingChange::AddModel { operations, .. } => {
                if let Some(binding) = &entry.binding {
                    if !binding.allowed_operations.contains_all(*operations) {
                        return Err(NexusError::OperationNotAllowed);
                    }
                }
            }
            SettingChange::RenameModel { model_entry_id, .. }
            | SettingChange::SetModelEnabled { model_entry_id, .. }
            | SettingChange::RemoveModel { model_entry_id } => {
                if !entry.models.contains_key(model_entry_id) {
                    return Err(NexusError::Forbidden);
                }
            }
            SettingChange::Rename { .. } => {}
        }

        if entry.setting_rev != if_setting_rev {
            return Ok(None);
        }

        let entry = self.settings.get_mut(&setting_id).unwrap();
        let next_rev = bump_rev(entry.setting_rev)?;
        let owner = entry.owner;
        let mut added_model_id = None;

        match change {
            SettingChange::Rename { label } => {
                entry.label = label.clone();
                entry.setting_rev = next_rev;
            }
            SettingChange::AddModel {
                provider_model_id,
                label,
                operations,
            } => {
                let raw_model_id = match candidate_model_id {
                    Some(cand) => entry.issued_models.issue_with_candidate(cand),
                    None => entry.issued_models.issue(),
                }
                .map_err(|_| NexusError::LimitExceeded)?;
                let model_id = ModelEntryId::from_bytes(raw_model_id);
                entry.models.insert(
                    model_id,
                    ModelEntry {
                        model_entry_id: model_id,
                        provider_model_id: provider_model_id.clone(),
                        label: label.clone(),
                        operations: *operations,
                        enabled: true,
                        catalog_evidence: CatalogEvidence::Unverified,
                    },
                );
                entry.setting_rev = next_rev;
                entry.models_visible_rev = entry.models_visible_rev.saturating_add(1);
                added_model_id = Some(model_id);
            }
            SettingChange::RenameModel {
                model_entry_id,
                label,
            } => {
                let model = entry
                    .models
                    .get_mut(model_entry_id)
                    .ok_or(NexusError::Forbidden)?;
                model.label = label.clone();
                entry.setting_rev = next_rev;
                entry.models_visible_rev = entry.models_visible_rev.saturating_add(1);
            }
            SettingChange::SetModelEnabled {
                model_entry_id,
                enabled,
            } => {
                let next_dispatch = bump_rev(entry.dispatch_rev)?;
                let model = entry
                    .models
                    .get_mut(model_entry_id)
                    .ok_or(NexusError::Forbidden)?;
                model.enabled = *enabled;
                entry.setting_rev = next_rev;
                entry.dispatch_rev = next_dispatch;
                entry.models_visible_rev = entry.models_visible_rev.saturating_add(1);
            }
            SettingChange::RemoveModel { model_entry_id } => {
                let next_dispatch = bump_rev(entry.dispatch_rev)?;
                entry.models.remove(model_entry_id);
                entry.setting_rev = next_rev;
                entry.dispatch_rev = next_dispatch;
                entry.models_visible_rev = entry.models_visible_rev.saturating_add(1);
            }
        }

        self.bump_visible_rev_for_setting(setting_id, scope_slot_id, owner);
        Ok(Some((next_rev, added_model_id)))
    }
}

/// Per-profile authoritative directory, source-intent state machine, and scoped drain tracker.
pub(crate) struct ProfileDirectory {
    pub(crate) host_run_id: HostRunId,
    pub(crate) profile_id: ProfileId,
    pub(crate) inner: Mutex<ProfileInner>,
    pub(crate) dispatch_drained: Condvar,
}

impl ProfileDirectory {
    pub(crate) fn new(
        host_run_id: HostRunId,
        profile_id: ProfileId,
        label: DisplayLabel,
        settings: BTreeMap<SettingId, SettingEntry>,
        initial_source_state: SourceIntentState,
        initial_selection_rev: u64,
    ) -> Self {
        let inner = Mutex::new(ProfileInner {
            label,
            selection_rev: initial_selection_rev,
            source_state: initial_source_state,
            previous_before_switch: None,
            pending_dispatch_rev: None,
            source_snapshot_busy: false,
            source_write_required: false,
            in_flight_dispatches: 0,
            settings,
            host_model_blocks: HashSet::new(),
            object_acls: BTreeMap::new(),
            owner_visible_revs: BTreeMap::new(),
            grant_visibility: BTreeMap::new(),
            route_groups: BTreeMap::new(),
        });
        drop(inner.lock());
        Self {
            host_run_id,
            profile_id,
            inner,
            dispatch_drained: crate::shutdown::shutdown_signal(),
        }
    }

    pub(crate) fn profile_label(&self) -> Result<DisplayLabel, NexusError> {
        let inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        Ok(inner.label.clone())
    }

    /// Transitions a setting into `PendingApply` (advancing `dispatch_rev` and immediately
    /// blocking new dispatch on this setting while sibling settings stay live) and reserves
    /// one slot from `build_pool` (`MAX_CONCURRENT_PROJECTION_BUILDS = 4`).
    pub(crate) fn begin_setting_projection_update(
        &self,
        reg: &Registration,
        setting_id: SettingId,
        build_pool: &Arc<BoundedPool>,
        task_seq: u64,
    ) -> Result<(u64, PoolLease), NexusError> {
        let build_lease = build_pool.try_reserve().map_err(|_| NexusError::Busy)?;
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = reg.try_permit()?;
        let entry = inner
            .settings
            .get_mut(&setting_id)
            .ok_or(NexusError::NotFound)?;
        let next_dispatch_rev = bump_rev(entry.dispatch_rev)?;
        entry.dispatch_rev = next_dispatch_rev;
        entry.projection_state = ProjectionApplyState::PendingApply {
            expected_dispatch_rev: next_dispatch_rev,
            task_seq,
        };
        Ok((next_dispatch_rev, build_lease))
    }

    /// Publishes a built setting projection if `(setting_id, expected_dispatch_rev, task_seq)`
    /// still matches the setting's current `PendingApply` state.
    ///
    /// If active readers hold [`SettingProjectionLease`] references to the superseded projection,
    /// reserves a slot from `retired_pool` (`MAX_RETIRED_PROJECTIONS = 8`) and attaches it so the
    /// slot is returned when the last reader drops (RT-04). When `retired_pool` is full, returns
    /// `NexusError::Busy` while leaving the setting safely blocked in `PendingApply`.
    pub(crate) fn publish_setting_projection(
        &self,
        reg: &Registration,
        setting_id: SettingId,
        expected_dispatch_rev: u64,
        task_seq: u64,
        retired_pool: &Arc<BoundedPool>,
    ) -> Result<u64, NexusError> {
        let new_proj = ActiveSettingProjection::new(expected_dispatch_rev);
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let permit = reg.try_permit()?;
        let entry = inner
            .settings
            .get_mut(&setting_id)
            .ok_or(NexusError::NotFound)?;
        match entry.projection_state {
            ProjectionApplyState::PendingApply {
                expected_dispatch_rev: exp,
                task_seq: seq,
            } if exp == expected_dispatch_rev
                && seq == task_seq
                && entry.dispatch_rev == expected_dispatch_rev => {}
            _ => return Err(NexusError::Conflict),
        }
        // Only consume retired-projection budget when external readers still pin the old Arc.
        if Arc::strong_count(&entry.active_projection) > 1 {
            let retired_lease = retired_pool.try_reserve().map_err(|_| NexusError::Busy)?;
            entry.active_projection.attach_retired_lease(retired_lease);
        }
        let old_proj = core::mem::replace(&mut entry.active_projection, new_proj);
        entry.projection_state = ProjectionApplyState::Applied;
        drop(permit);
        drop(inner);
        drop(old_proj);
        Ok(expected_dispatch_rev)
    }

    /// Marks a setting as requiring host/client restart (`NeedsRestart`), advancing `dispatch_rev`
    /// and blocking managed hot-dispatch without changing user selection (`15` §通知与热更新).
    pub(crate) fn mark_setting_projection_needs_restart(
        &self,
        reg: &Registration,
        setting_id: SettingId,
    ) -> Result<u64, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = reg.try_permit()?;
        let entry = inner
            .settings
            .get_mut(&setting_id)
            .ok_or(NexusError::NotFound)?;
        let next_dispatch_rev = bump_rev(entry.dispatch_rev)?;
        entry.dispatch_rev = next_dispatch_rev;
        entry.projection_state = ProjectionApplyState::NeedsRestart {
            required_dispatch_rev: next_dispatch_rev,
        };
        Ok(next_dispatch_rev)
    }

    /// Marks a setting's apply state as `Unknown`, blocking managed hot-dispatch until reconciled.
    pub(crate) fn mark_setting_projection_unknown(
        &self,
        reg: &Registration,
        setting_id: SettingId,
    ) -> Result<u64, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = reg.try_permit()?;
        let entry = inner
            .settings
            .get_mut(&setting_id)
            .ok_or(NexusError::NotFound)?;
        let next_dispatch_rev = bump_rev(entry.dispatch_rev)?;
        entry.dispatch_rev = next_dispatch_rev;
        entry.projection_state = ProjectionApplyState::Unknown;
        Ok(next_dispatch_rev)
    }

    /// Acquires a non-secret reader lease pinning the setting's current active projection (RT-04).
    pub(crate) fn acquire_setting_projection_lease(
        &self,
        setting_id: SettingId,
    ) -> Result<SettingProjectionLease, NexusError> {
        let inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let entry = inner
            .settings
            .get(&setting_id)
            .ok_or(NexusError::NotFound)?;
        Ok(SettingProjectionLease {
            host_run_id: self.host_run_id,
            setting_id,
            projection: Arc::clone(&entry.active_projection),
        })
    }

    pub(crate) fn setting_snapshot(
        &self,
        setting_id: SettingId,
    ) -> Result<SettingSnapshot, NexusError> {
        let inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let entry = inner
            .settings
            .get(&setting_id)
            .ok_or(NexusError::NotFound)?;
        Ok(snapshot_setting(
            self.host_run_id,
            &self.profile_id,
            entry,
            &inner.host_model_blocks,
        ))
    }

    pub(crate) fn list_settings(&self) -> Result<Vec<SettingSnapshot>, NexusError> {
        let inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        Ok(inner
            .settings
            .values()
            .map(|entry| {
                snapshot_setting(
                    self.host_run_id,
                    &self.profile_id,
                    entry,
                    &inner.host_model_blocks,
                )
            })
            .collect())
    }

    pub(crate) fn selection_snapshot(&self) -> Result<SelectionSnapshot, NexusError> {
        let inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        Ok(SelectionSnapshot {
            host_run_id: self.host_run_id,
            profile_id: self.profile_id.clone(),
            selection_rev: inner.selection_rev,
            selected: inner.selected_nexus_target(),
        })
    }

    pub(crate) fn source_intent_record(&self) -> Result<SourceIntentRecord, NexusError> {
        let inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        Ok(SourceIntentRecord {
            profile_id: self.profile_id.clone(),
            selection_rev: inner.selection_rev,
            state: inner.source_state.clone(),
        })
    }

    pub(crate) fn in_flight_dispatches(&self) -> usize {
        self.inner
            .lock()
            .map(|i| i.in_flight_dispatches)
            .unwrap_or(0)
    }

    pub(crate) fn rename_setting(
        &self,
        reg: &Registration,
        setting_id: SettingId,
        if_setting_rev: u64,
        new_label: DisplayLabel,
    ) -> Result<u64, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = reg.try_permit()?;
        let entry = inner
            .settings
            .get_mut(&setting_id)
            .ok_or(NexusError::NotFound)?;
        if entry.setting_rev != if_setting_rev {
            return Err(NexusError::Conflict);
        }
        let next_rev = bump_rev(entry.setting_rev)?;
        let scope_slot_id = entry.managed_scope_slot_id;
        let owner = entry.owner;
        entry.label = new_label;
        entry.setting_rev = next_rev;
        inner.bump_visible_rev_for_setting(setting_id, scope_slot_id, owner);
        // Renaming a setting intentionally does NOT advance `dispatch_rev` (`15` §通知与热更新).
        Ok(next_rev)
    }

    pub(crate) fn add_model(
        &self,
        reg: &Registration,
        setting_id: SettingId,
        if_setting_rev: u64,
        spec: ModelSpec,
    ) -> Result<(ModelEntryId, u64), NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = reg.try_permit()?;
        let entry = inner
            .settings
            .get_mut(&setting_id)
            .ok_or(NexusError::NotFound)?;
        if entry.setting_rev != if_setting_rev {
            return Err(NexusError::Conflict);
        }
        if spec.operations.is_empty() {
            return Err(NexusError::InvalidArgument);
        }
        if let Some(binding) = &entry.binding {
            spec.validate_against(binding)?;
        }
        let model_entry_id = ModelEntryId::from_bytes(entry.issued_models.issue()?);
        let next_rev = bump_rev(entry.setting_rev)?;
        let scope_slot_id = entry.managed_scope_slot_id;
        let owner = entry.owner;
        entry.models.insert(
            model_entry_id,
            ModelEntry {
                model_entry_id,
                provider_model_id: spec.provider_model_id,
                label: spec.label,
                operations: spec.operations,
                enabled: spec.enabled,
                catalog_evidence: CatalogEvidence::Unverified,
            },
        );
        entry.setting_rev = next_rev;
        entry.models_visible_rev = entry.models_visible_rev.saturating_add(1);
        inner.bump_visible_rev_for_setting(setting_id, scope_slot_id, owner);
        Ok((model_entry_id, next_rev))
    }

    pub(crate) fn rename_model(
        &self,
        reg: &Registration,
        setting_id: SettingId,
        if_setting_rev: u64,
        model_entry_id: ModelEntryId,
        new_label: DisplayLabel,
    ) -> Result<u64, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = reg.try_permit()?;
        let entry = inner
            .settings
            .get_mut(&setting_id)
            .ok_or(NexusError::NotFound)?;
        if entry.setting_rev != if_setting_rev {
            return Err(NexusError::Conflict);
        }
        let next_rev = bump_rev(entry.setting_rev)?;
        let scope_slot_id = entry.managed_scope_slot_id;
        let owner = entry.owner;
        let model = entry
            .models
            .get_mut(&model_entry_id)
            .ok_or(NexusError::NotFound)?;
        model.label = new_label;
        entry.setting_rev = next_rev;
        entry.models_visible_rev = entry.models_visible_rev.saturating_add(1);
        inner.bump_visible_rev_for_setting(setting_id, scope_slot_id, owner);
        // Renaming a model does NOT advance `dispatch_rev`.
        Ok(next_rev)
    }

    pub(crate) fn set_model_enabled(
        &self,
        reg: &Registration,
        setting_id: SettingId,
        if_setting_rev: u64,
        model_entry_id: ModelEntryId,
        enabled: bool,
    ) -> Result<u64, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = reg.try_permit()?;
        let entry = inner
            .settings
            .get_mut(&setting_id)
            .ok_or(NexusError::NotFound)?;
        if entry.setting_rev != if_setting_rev {
            return Err(NexusError::Conflict);
        }
        let next_rev = bump_rev(entry.setting_rev)?;
        let next_dispatch = bump_rev(entry.dispatch_rev)?;
        let scope_slot_id = entry.managed_scope_slot_id;
        let owner = entry.owner;
        let model = entry
            .models
            .get_mut(&model_entry_id)
            .ok_or(NexusError::NotFound)?;
        model.enabled = enabled;
        entry.setting_rev = next_rev;
        entry.dispatch_rev = next_dispatch;
        entry.models_visible_rev = entry.models_visible_rev.saturating_add(1);
        inner.bump_visible_rev_for_setting(setting_id, scope_slot_id, owner);
        Ok(next_rev)
    }

    pub(crate) fn remove_model(
        &self,
        reg: &Registration,
        setting_id: SettingId,
        if_setting_rev: u64,
        model_entry_id: ModelEntryId,
    ) -> Result<u64, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = reg.try_permit()?;
        let entry = inner
            .settings
            .get_mut(&setting_id)
            .ok_or(NexusError::NotFound)?;
        if entry.setting_rev != if_setting_rev {
            return Err(NexusError::Conflict);
        }
        if !entry.models.contains_key(&model_entry_id) {
            return Err(NexusError::NotFound);
        }
        let next_rev = bump_rev(entry.setting_rev)?;
        let next_dispatch = bump_rev(entry.dispatch_rev)?;
        let scope_slot_id = entry.managed_scope_slot_id;
        let owner = entry.owner;
        entry.models.remove(&model_entry_id);
        entry.setting_rev = next_rev;
        entry.dispatch_rev = next_dispatch;
        entry.models_visible_rev = entry.models_visible_rev.saturating_add(1);
        inner.bump_visible_rev_for_setting(setting_id, scope_slot_id, owner);
        // Intentionally keeps `inner.source_state` untouched so user intent is never silently switched.
        Ok(next_rev)
    }

    pub(crate) fn set_model_catalog_evidence(
        &self,
        reg: &Registration,
        setting_id: SettingId,
        model_entry_id: ModelEntryId,
        evidence: CatalogEvidence,
    ) -> Result<(), NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = reg.try_permit()?;
        let entry = inner
            .settings
            .get_mut(&setting_id)
            .ok_or(NexusError::NotFound)?;
        let model = entry
            .models
            .get_mut(&model_entry_id)
            .ok_or(NexusError::NotFound)?;
        model.catalog_evidence = evidence;
        entry.models_visible_rev = entry.models_visible_rev.saturating_add(1);
        // Catalog evidence never alters dispatch_rev or grants dispatch authorization.
        Ok(())
    }

    pub(crate) fn set_host_model_block(
        &self,
        reg: &Registration,
        setting_id: SettingId,
        provider_model_id: ProviderModelId,
        operation: OperationKind,
        blocked: bool,
    ) -> Result<u64, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = reg.try_permit()?;
        let binding_id = inner
            .settings
            .get(&setting_id)
            .ok_or(NexusError::NotFound)?
            .binding
            .as_ref()
            .ok_or(NexusError::Forbidden)?
            .binding_id;

        // Pre-validate dispatch_rev ceiling across ALL sibling settings sharing `binding_id`
        // so the block commits atomically and invalidates in-flight attempts/probes on every
        // sibling setting (`15-visibility-getkey-sharing-hotreload.md` §通知与热更新).
        for entry in inner.settings.values() {
            if entry
                .binding
                .as_ref()
                .is_some_and(|b| b.binding_id == binding_id)
            {
                let _ = bump_rev(entry.dispatch_rev)?;
            }
        }

        let mut target_next_dispatch = 0;
        for (sid, entry) in &mut inner.settings {
            if entry
                .binding
                .as_ref()
                .is_some_and(|b| b.binding_id == binding_id)
            {
                let next_dispatch = bump_rev(entry.dispatch_rev)?;
                entry.dispatch_rev = next_dispatch;
                if *sid == setting_id {
                    target_next_dispatch = next_dispatch;
                }
            }
        }
        let key = HostModelBlockKey {
            binding_id,
            provider_model_id,
            operation,
        };
        if blocked {
            inner.host_model_blocks.insert(key);
        } else {
            inner.host_model_blocks.remove(&key);
        }
        Ok(target_next_dispatch)
    }

    pub(crate) fn set_setting_disabled(
        &self,
        reg: &Registration,
        setting_id: SettingId,
        disabled: bool,
    ) -> Result<u64, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = reg.try_permit()?;
        let entry = inner
            .settings
            .get_mut(&setting_id)
            .ok_or(NexusError::NotFound)?;
        if !disabled && entry.storage_blocked {
            return Err(NexusError::Forbidden);
        }
        let next_dispatch = bump_rev(entry.dispatch_rev)?;
        entry.local_disabled = disabled;
        entry.dispatch_rev = next_dispatch;
        Ok(next_dispatch)
    }

    /// Host-approved binding & `use` attachment for a setting or unbound draft (`15` §多 KeyScout 共享与独立编辑).
    ///
    /// Caller verifies that `source_slot_id` belongs to THIS profile and has `binding.binding_id`.
    /// <summary>配置锁下先完成模型和版本检查，再在来源槽的短许可内一次替换绑定与使用权。</summary>
    pub(crate) fn approve_setting_binding_and_use(
        &self,
        reg: &Registration,
        setting_id: SettingId,
        binding: ProviderBinding,
        slot: &SlotCore,
        use_auth_id: UseAuthId,
        control: Option<ControlAdmissionContext<'_>>,
    ) -> Result<(u64, SettingUseAuthority), NexusError> {
        // 只记录最终核验使用的同一控制期和授权，避免验证与写回分别指定依赖。
        let use_authority = match control {
            None => SettingUseAuthority::IndependentLocal { use_auth_id },
            Some(context) => SettingUseAuthority::GrantDependent {
                use_auth_id,
                control_runtime: context.control_runtime,
                grant_id: context.required_use_grant.ok_or(NexusError::Forbidden)?,
            },
        };
        let source_slot_id = slot.slot_id();
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let entry = inner
            .settings
            .get_mut(&setting_id)
            .ok_or(NexusError::NotFound)?;
        // 本地设置允许由可信宿主改绑。控制器只能复用本管理目标的规范槽。
        if matches!(entry.owner, SettingOwner::Controller(_))
            && entry.managed_scope_slot_id != source_slot_id
        {
            return Err(NexusError::WrongTarget);
        }
        for model in entry.models.values() {
            if !binding.allowed_operations.contains_all(model.operations) {
                return Err(NexusError::OperationNotAllowed);
            }
        }
        let next_dispatch = bump_rev(entry.dispatch_rev)?;
        let scope_slot_id = entry.managed_scope_slot_id;
        let owner = entry.owner;
        let previous = {
            let _guard = slot.lock_for_catalog_commit(
                reg,
                control,
                VerifiedDestinationRef {
                    host_run_id: self.host_run_id,
                    slot_id: source_slot_id,
                    binding_id: binding.binding_id,
                },
                AuthGeneration::Unauthenticated,
            )?;
            entry.source_slot_id = Some(source_slot_id);
            entry.use_authority = Some(use_authority);
            entry.dispatch_rev = next_dispatch;
            entry.binding.replace(binding)
        };
        // 归还槽锁和短许可后再释放原绑定、更新分页。配置锁仍隔离同一行的读写。
        drop(previous);
        inner.bump_visible_rev_for_setting(setting_id, scope_slot_id, owner);
        Ok((next_dispatch, use_authority))
    }

    /// Host-approved revocation of a setting's runtime `use` authority without touching unrelated
    /// settings or the canonical slot (`15` §使用权在发送时单独检查).
    pub(crate) fn revoke_setting_use(
        &self,
        reg: &Registration,
        setting_id: SettingId,
    ) -> Result<u64, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = reg.try_permit()?;
        let entry = inner
            .settings
            .get_mut(&setting_id)
            .ok_or(NexusError::NotFound)?;
        let next_dispatch = bump_rev(entry.dispatch_rev)?;
        entry.use_authority = None;
        entry.dispatch_rev = next_dispatch;
        Ok(next_dispatch)
    }

    /// Grants, updates, or revokes a non-owner per-grant object ACL (`view` / `copy`) on `setting_id`.
    /// <summary>按对象的管理槽复核授权。新行先预留空记录，失败时丢弃，不推进分页或留下共享权限。</summary>
    pub(crate) fn set_setting_object_acl(
        &self,
        reg: &Registration,
        grant: (ControlRuntimeId, GrantId),
        setting_id: SettingId,
        acl: SettingObjectAcl,
        control: Option<ControlAdmissionContext<'_>>,
        resolve: impl FnOnce(SlotId) -> Result<Arc<SlotCore>, NexusError>,
    ) -> Result<(), NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let scope = inner
            .settings
            .get(&setting_id)
            .ok_or(NexusError::NotFound)?
            .managed_scope_slot_id;
        let key = (grant.0, grant.1, setting_id);
        let visibility = (grant.0, grant.1, scope);
        let next_rev = inner
            .grant_visibility
            .get(&visibility)
            .map_or(1, |entry| entry.shared_rev.saturating_add(1));
        if acl.is_empty() {
            // 撤权不取控制资源。短许可内只清标记，归还许可后再移除树节点。
            let Some(view) = inner.object_acls.get_mut(&key) else {
                return Ok(());
            };
            {
                let _permit = reg.try_permit()?;
                view.acl = acl;
            }
            inner.object_acls.remove(&key);
        } else {
            let control = control.ok_or(NexusError::Forbidden)?;
            if control.control_runtime != grant.0 || control.required_use_grant != Some(grant.1) {
                return Err(NexusError::Forbidden);
            }
            let slot = resolve(scope)?;
            let verified = VerifiedDestinationRef {
                host_run_id: self.host_run_id,
                slot_id: scope,
                binding_id: slot.spec().binding_id,
            };
            let view = inner.object_acls.entry(key).or_default();
            let already_visible = view.acl.can_view;
            match slot.lock_for_catalog_commit(
                reg,
                Some(control),
                verified,
                AuthGeneration::Unauthenticated,
            ) {
                Ok(_guard) => {
                    view.acl = acl;
                    #[cfg(feature = "control")]
                    if !already_visible {
                        view.since_rev = next_rev;
                    }
                }
                Err(err) => {
                    if !already_visible {
                        inner.object_acls.remove(&key);
                    }
                    return Err(err);
                }
            }
            // 复制权不参与只读投影。仅更改复制权时，原查看和分页仍连续有效。
            if already_visible {
                return Ok(());
            }
        }
        // 仍在同一配置锁内，必要的新版本记录在归还槽锁及短许可后分配。
        inner
            .grant_visibility
            .entry(visibility)
            .or_default()
            .shared_rev = next_rev;
        Ok(())
    }

    /// Clears all per-grant ACLs and shared visible-rev entries for a stopped control epoch.
    #[cfg(feature = "control")]
    pub(crate) fn clear_control_epoch_acls(
        &self,
        control_runtime: ControlRuntimeId,
    ) -> Result<(), NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        inner
            .object_acls
            .retain(|&(ctrl, _, _), _| ctrl != control_runtime);
        inner
            .grant_visibility
            .retain(|&(ctrl, _, _), _| ctrl != control_runtime);
        Ok(())
    }

    /// Clears per-grant ACLs for one removed grant.
    #[cfg(feature = "control")]
    pub(crate) fn clear_grant_acls(&self, control_runtime: ControlRuntimeId, grant_id: GrantId) {
        if let Ok(mut inner) = self.inner.lock() {
            inner
                .object_acls
                .retain(|&(ctrl, gid, _), _| !(ctrl == control_runtime && gid == grant_id));
            inner
                .grant_visibility
                .retain(|&(ctrl, gid, _), _| !(ctrl == control_runtime && gid == grant_id));
        }
    }

    /// Checks settings referencing `slot_id` before closing the canonical slot
    /// (`17-multi-config-catalog.md` §4).
    /// <summary>配置锁从核对依赖一直保留到关槽与撤权结束。任一版本耗尽或关槽失败时目录保持原样。</summary>
    pub(crate) fn close_canonical_slot(
        &self,
        reg: &Registration,
        slot: &SlotCore,
        force_revoke_dependents: bool,
    ) -> Result<(usize, keynexus_core::slot::RevokedSlotGrants), NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        // 先检查所有版本。保存行引用和计算结果，持有槽锁与短许可时无需扫描或分配。
        let mut dependents = Vec::new();
        for entry in inner.settings.values_mut() {
            if entry.source_slot_id != Some(slot.slot_id()) || entry.use_authority.is_none() {
                continue;
            }
            if !force_revoke_dependents {
                return Err(NexusError::Conflict);
            }
            let next = bump_rev(entry.dispatch_rev)?;
            dependents.push((entry, next));
        }
        // 配置锁已阻止新引用和派发。关槽是最后一个可能失败的步骤，成功后只需写回已核对的行。
        let revoked = slot.close_slot_for_catalog(reg)?;
        let count = dependents.len();
        for (entry, next) in dependents {
            entry.use_authority = None;
            entry.local_disabled = true;
            entry.dispatch_rev = next;
        }
        Ok((count, revoked))
    }

    /// Registers a host-approved route group with initial leaves in priority order (`21` §3.2).
    pub(crate) fn register_route_group(
        &self,
        reg: &Registration,
        leaves: Vec<ConversationLeaf>,
    ) -> Result<RouteGroupSnapshot, NexusError> {
        if leaves.is_empty() || leaves.len() > MAX_MEMBERS_PER_ROUTE_GROUP {
            return Err(NexusError::InvalidArgument);
        }
        let mut seen = HashSet::with_capacity(leaves.len());
        for leaf in &leaves {
            if !seen.insert(*leaf) {
                return Err(NexusError::InvalidArgument);
            }
        }
        // 锁外预先生成全部随机标识与成员容器，避免在配置锁和短许可内做熵系统调用。
        let group_id = RouteGroupId::from_bytes(random_id()?);
        let mut members = Vec::with_capacity(leaves.len());
        for (idx, leaf) in leaves.into_iter().enumerate() {
            members.push(RouteGroupMember {
                member_use_id: RouteMemberUseId::from_bytes(random_id()?),
                leaf,
                priority: idx as u32,
            });
        }
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = reg.try_permit()?;
        if inner.route_groups.len() >= keynexus_types::limits::MAX_ROUTE_GROUPS_PER_PROFILE {
            return Err(NexusError::LimitExceeded);
        }
        for member in &members {
            let _ = resolve_leaf_ref_in_profile(&inner, member.leaf)?;
        }
        let entry = RouteGroupEntry {
            group_id,
            route_rev: 0,
            members,
        };
        let snap = entry.snapshot();
        inner.route_groups.insert(group_id, entry);
        Ok(snap)
    }

    /// Publishes a pure preference/priority reorder on a route group: advances `route_rev` while
    /// preserving every existing `RouteMemberUseId` so active turns pinned to a member can finish
    /// their tool round-trips while new user turns pick the new top member (`21` §3.2, §3.4).
    pub(crate) fn reorder_route_group_preferences(
        &self,
        reg: &Registration,
        group_id: RouteGroupId,
        ordered_member_use_ids: &[RouteMemberUseId],
    ) -> Result<RouteGroupSnapshot, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = reg.try_permit()?;
        let group = inner
            .route_groups
            .get_mut(&group_id)
            .ok_or(NexusError::NotFound)?;
        if ordered_member_use_ids.len() != group.members.len() {
            return Err(NexusError::InvalidArgument);
        }
        let mut reordered = Vec::with_capacity(group.members.len());
        let mut seen = HashSet::with_capacity(group.members.len());
        for (idx, &id) in ordered_member_use_ids.iter().enumerate() {
            if !seen.insert(id) {
                return Err(NexusError::InvalidArgument);
            }
            let mut m = group
                .members
                .iter()
                .find(|m| m.member_use_id == id)
                .copied()
                .ok_or(NexusError::NotFound)?;
            m.priority = idx as u32;
            reordered.push(m);
        }
        let next_rev = bump_rev(group.route_rev)?;
        group.members = reordered;
        group.route_rev = next_rev;
        Ok(group.snapshot())
    }

    /// Removes a member from a route group, permanently invalidating its `RouteMemberUseId`
    /// so active turns bound to that member are immediately blocked (`21` §3.2).
    pub(crate) fn remove_route_group_member(
        &self,
        reg: &Registration,
        group_id: RouteGroupId,
        member_use_id: RouteMemberUseId,
    ) -> Result<RouteGroupSnapshot, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = reg.try_permit()?;
        let group = inner
            .route_groups
            .get_mut(&group_id)
            .ok_or(NexusError::NotFound)?;
        let pos = group
            .members
            .iter()
            .position(|m| m.member_use_id == member_use_id)
            .ok_or(NexusError::NotFound)?;
        let next_rev = bump_rev(group.route_rev)?;
        group.members.remove(pos);
        group.route_rev = next_rev;
        Ok(group.snapshot())
    }

    /// Adds a member leaf to an existing route group, always minting a fresh `RouteMemberUseId`
    /// so re-adding a previously removed leaf NEVER revives an old turn's invalidated ID (`21` §3.2).
    pub(crate) fn add_route_group_member(
        &self,
        reg: &Registration,
        group_id: RouteGroupId,
        leaf: ConversationLeaf,
        priority: u32,
    ) -> Result<(RouteMemberUseId, RouteGroupSnapshot), NexusError> {
        let member_use_id = RouteMemberUseId::from_bytes(random_id()?);
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = reg.try_permit()?;
        let _ = resolve_leaf_ref_in_profile(&inner, leaf)?;
        let group = inner
            .route_groups
            .get_mut(&group_id)
            .ok_or(NexusError::NotFound)?;
        if group.members.iter().any(|m| m.leaf == leaf) {
            return Err(NexusError::AlreadyExists);
        }
        if group.members.len() >= MAX_MEMBERS_PER_ROUTE_GROUP {
            return Err(NexusError::LimitExceeded);
        }
        let next_rev = bump_rev(group.route_rev)?;
        group.members.push(RouteGroupMember {
            member_use_id,
            leaf,
            priority,
        });
        group.members.sort_by_key(|m| m.priority);
        group.route_rev = next_rev;
        Ok((member_use_id, group.snapshot()))
    }

    pub(crate) fn route_group_snapshot(
        &self,
        group_id: RouteGroupId,
    ) -> Result<RouteGroupSnapshot, NexusError> {
        let inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        inner
            .route_groups
            .get(&group_id)
            .map(RouteGroupEntry::snapshot)
            .ok_or(NexusError::NotFound)
    }

    pub(crate) fn confirm_selection(
        &self,
        reg: &Registration,
        expected_selection_rev: u64,
        spec: SelectionSpec,
    ) -> Result<SelectionSnapshot, NexusError> {
        if spec.profile_id != self.profile_id {
            return Err(NexusError::WrongTarget);
        }
        let model_entry_id = spec.model_entry_id.ok_or(NexusError::NoModelSelected)?;
        let source = SelectedSource::Nexus {
            setting_id: spec.setting_id,
            model_entry_id,
            operation: spec.operation,
        };
        let record = self.confirm_source_selection(reg, expected_selection_rev, source)?;
        Ok(SelectionSnapshot {
            host_run_id: self.host_run_id,
            profile_id: self.profile_id.clone(),
            selection_rev: record.selection_rev,
            selected: Some(SelectedTarget {
                setting_id: spec.setting_id,
                model_entry_id,
                operation: spec.operation,
            }),
        })
    }

    pub(crate) fn confirm_source_selection(
        &self,
        reg: &Registration,
        expected_selection_rev: u64,
        source: SelectedSource,
    ) -> Result<SourceIntentRecord, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = reg.try_permit()?;
        inner.ensure_selection_editable()?;
        if inner.selection_rev != expected_selection_rev {
            return Err(NexusError::Conflict);
        }
        inner.validate_source(&source)?;
        let next_selection_rev = bump_rev(inner.selection_rev)?;
        inner.selection_rev = next_selection_rev;
        inner.source_state = SourceIntentState::Active(source);
        inner.previous_before_switch = None;
        Ok(SourceIntentRecord {
            profile_id: self.profile_id.clone(),
            selection_rev: next_selection_rev,
            state: inner.source_state.clone(),
        })
    }

    pub(crate) fn clear_selection(
        &self,
        reg: &Registration,
        expected_selection_rev: u64,
    ) -> Result<SelectionSnapshot, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = reg.try_permit()?;
        inner.ensure_selection_editable()?;
        if inner.selection_rev != expected_selection_rev {
            return Err(NexusError::Conflict);
        }
        let next_selection_rev = bump_rev(inner.selection_rev)?;
        inner.selection_rev = next_selection_rev;
        inner.source_state = SourceIntentState::Unselected;
        inner.previous_before_switch = None;
        Ok(SelectionSnapshot {
            host_run_id: self.host_run_id,
            profile_id: self.profile_id.clone(),
            selection_rev: next_selection_rev,
            selected: None,
        })
    }

    /// Starts a scoped source switch on THIS profile (`14-existing-app-integration.md` §4).
    pub(crate) fn begin_source_switch(
        &self,
        reg: &Registration,
        expected_selection_rev: u64,
        switch_id: SwitchId,
        target: SelectedSource,
    ) -> Result<SourceIntentRecord, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        inner.ensure_source_idle()?;
        if inner.selection_rev != expected_selection_rev {
            return Err(NexusError::Conflict);
        }
        // 无法分配下一选择版本时，不登记一个注定无法完成的切换。
        bump_rev(inner.selection_rev)?;
        let dispatch_rev = inner.switch_dispatch_rev(&target)?;
        let permit = reg.try_permit()?;
        let previous = std::mem::replace(
            &mut inner.source_state,
            SourceIntentState::PendingSwitch { switch_id, target },
        );
        inner.pending_dispatch_rev = dispatch_rev;
        inner.previous_before_switch = Some(previous);
        drop(permit);
        Ok(SourceIntentRecord {
            profile_id: self.profile_id.clone(),
            selection_rev: inner.selection_rev,
            state: inner.source_state.clone(),
        })
    }

    /// Waits up to `deadline` for in-flight dispatches on THIS profile to drain, then commits
    /// the pending switch atomically and advances `selection_rev`.
    pub(crate) fn complete_source_switch(
        &self,
        host_gate: &keynexus_core::RuntimeGate,
        reg: &Registration,
        switch_id: SwitchId,
        deadline: ShutdownDeadline,
    ) -> Result<SourceIntentRecord, NexusError> {
        let proposed =
            self.drain_source_switch_for_durable_commit(host_gate, reg, switch_id, deadline)?;
        self.finalize_durable_source_switch(reg, switch_id, proposed.selection_rev, false)
    }

    /// Drains in-flight dispatches on THIS profile while KEEPING `source_state == PendingSwitch`
    /// so new dispatches remain blocked until the caller durably persists the finalized `Active`
    /// intent off-lock (`14-existing-app-integration.md` §4, `18-implementation-review.md` §4).
    pub(crate) fn drain_source_switch_for_durable_commit(
        &self,
        host_gate: &keynexus_core::RuntimeGate,
        reg: &Registration,
        switch_id: SwitchId,
        deadline: ShutdownDeadline,
    ) -> Result<SourceIntentRecord, NexusError> {
        let until = Instant::now().checked_add(deadline.as_duration());
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;

        loop {
            if host_gate.is_stop_requested() {
                return Err(NexusError::RuntimeStopping);
            }
            match &inner.source_state {
                SourceIntentState::PendingSwitch {
                    switch_id: active_id,
                    ..
                } if *active_id == switch_id => {}
                _ => return Err(NexusError::Conflict),
            }
            if inner.in_flight_dispatches == 0 {
                break;
            }
            let remaining = match until {
                Some(end) => end.saturating_duration_since(Instant::now()),
                None => deadline.as_duration(),
            };
            if remaining.is_zero() {
                return Err(NexusError::ShutdownTimeout);
            }
            let (next_guard, timeout) = self
                .dispatch_drained
                .wait_timeout(inner, remaining)
                .map_err(|_| NexusError::Unavailable)?;
            inner = next_guard;
            if host_gate.is_stop_requested() {
                return Err(NexusError::RuntimeStopping);
            }
            if timeout.timed_out() && inner.in_flight_dispatches > 0 {
                return Err(NexusError::ShutdownTimeout);
            }
        }

        let target = inner.checked_switch_target(switch_id)?.clone();
        let profile_id = self.profile_id.clone();
        let _permit = reg.try_permit()?;
        let next_selection_rev = bump_rev(inner.selection_rev)?;
        Ok(SourceIntentRecord {
            profile_id,
            selection_rev: next_selection_rev,
            state: SourceIntentState::Active(target),
        })
    }

    /// Opens new dispatches by transitioning `PendingSwitch -> Active(target)` after the
    /// finalized intent has been durably persisted (`14-existing-app-integration.md` §4).
    pub(crate) fn finalize_durable_source_switch(
        &self,
        reg: &Registration,
        switch_id: SwitchId,
        expected_next_selection_rev: u64,
        durable: bool,
    ) -> Result<SourceIntentRecord, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let target = inner.checked_switch_target(switch_id)?.clone();
        let permit = reg.try_permit()?;
        if inner.in_flight_dispatches != 0 {
            return Err(NexusError::Busy);
        }
        let next_selection_rev = bump_rev(inner.selection_rev)?;
        if next_selection_rev != expected_next_selection_rev {
            return Err(NexusError::Conflict);
        }
        inner.selection_rev = next_selection_rev;
        inner.source_state = SourceIntentState::Active(target);
        // 分步完成的运行态切换没有持久化回执，不得解除先前的耐久阻断。
        if durable {
            inner.source_write_required = false;
        }
        inner.previous_before_switch = None;
        inner.pending_dispatch_rev = None;
        drop(permit);
        Ok(SourceIntentRecord {
            profile_id: self.profile_id.clone(),
            selection_rev: next_selection_rev,
            state: inner.source_state.clone(),
        })
    }

    pub(crate) fn abort_source_switch_if_uncommitted(
        &self,
        switch_id: SwitchId,
    ) -> Result<SourceIntentRecord, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        match &inner.source_state {
            SourceIntentState::PendingSwitch {
                switch_id: active_id,
                ..
            } if *active_id == switch_id => {}
            _ => return Err(NexusError::Conflict),
        }
        let restored = inner
            .previous_before_switch
            .take()
            .unwrap_or(SourceIntentState::Unselected);
        inner.source_state = restored;
        inner.pending_dispatch_rev = None;
        Ok(SourceIntentRecord {
            profile_id: self.profile_id.clone(),
            selection_rev: inner.selection_rev,
            state: inner.source_state.clone(),
        })
    }

    /// <summary>只收尾当前切换。终态已落盘或回执未知时保留选择版本，禁止后续确认复用该版本。</summary>
    pub(crate) fn mark_source_switch_unknown(
        &self,
        switch_id: SwitchId,
        reserved_rev: Option<u64>,
        durable: bool,
    ) -> Result<SourceIntentRecord, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let target = match &inner.source_state {
            SourceIntentState::PendingSwitch {
                switch_id: active_id,
                target,
            } if *active_id == switch_id => target.clone(),
            _ => return Err(NexusError::Conflict),
        };
        if let Some(rev) = reserved_rev {
            if bump_rev(inner.selection_rev)? != rev {
                return Err(NexusError::Conflict);
            }
            inner.selection_rev = rev;
        }
        inner.previous_before_switch = None;
        inner.pending_dispatch_rev = None;
        inner.source_write_required |= durable;
        inner.source_state = SourceIntentState::BlockedPendingConfirmation {
            reason: BlockedConfirmationReason::SwitchOutcomeUnknown,
            last_intended: Some(target),
        };
        Ok(SourceIntentRecord {
            profile_id: self.profile_id.clone(),
            selection_rev: inner.selection_rev,
            state: inner.source_state.clone(),
        })
    }

    pub(crate) fn block_pending_confirmation(
        &self,
        reason: BlockedConfirmationReason,
    ) -> Result<SourceIntentRecord, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let last_intended = match &inner.source_state {
            SourceIntentState::Active(src) => Some(src.clone()),
            SourceIntentState::PendingSwitch { target, .. } => Some(target.clone()),
            SourceIntentState::BlockedPendingConfirmation { last_intended, .. } => {
                last_intended.clone()
            }
            SourceIntentState::Unselected => None,
        };
        inner.previous_before_switch = None;
        inner.pending_dispatch_rev = None;
        inner.source_state = SourceIntentState::BlockedPendingConfirmation {
            reason,
            last_intended,
        };
        Ok(SourceIntentRecord {
            profile_id: self.profile_id.clone(),
            selection_rev: inner.selection_rev,
            state: inner.source_state.clone(),
        })
    }

    /// <summary>只在恢复预留内应用启动记录。持久切换和直接恢复统一执行重启确认规则。</summary>
    pub(crate) fn apply_restored_source_intent(
        &self,
        reg: &Registration,
        state: SourceIntentState,
        selection_rev: u64,
    ) -> Result<SourceIntentRecord, NexusError> {
        if selection_rev == u64::MAX {
            return Err(NexusError::InvalidArgument);
        }
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        if inner.in_flight_dispatches > 0
            || matches!(inner.source_state, SourceIntentState::PendingSwitch { .. })
        {
            return Err(NexusError::Busy);
        }
        // 旧待办恢复时即使已转为待确认，也不能覆盖用户后来确认的选择或借用它的版本。
        if selection_rev < inner.selection_rev {
            return Err(NexusError::Conflict);
        }
        // 启动恢复仅可在尚未选择时开放来源。旧快照不能改写当前选择、解除阻断或冒用更高版本。
        let pristine =
            inner.selection_rev == 0 && inner.source_state == SourceIntentState::Unselected;
        if !pristine
            && !matches!(state, SourceIntentState::BlockedPendingConfirmation { .. })
            && (inner.selection_rev != selection_rev || inner.source_state != state)
        {
            return Err(NexusError::Conflict);
        }
        // Never blindly resume an Active source that no longer validates against this startup's
        // registered entries/bindings/operations; fail closed into BlockedPendingConfirmation.
        // 持久恢复或备份事务可能已把受管目标转为重启待确认。仍要核对原目标，不能覆盖未决切换的原因。
        let effective_state = match state {
            SourceIntentState::Active(src)
            | SourceIntentState::BlockedPendingConfirmation {
                reason: BlockedConfirmationReason::RestartRequiresConfirmation,
                last_intended: Some(src @ SelectedSource::Nexus { .. }),
            } if inner.validate_source(&src).is_err() => {
                SourceIntentState::BlockedPendingConfirmation {
                    reason: BlockedConfirmationReason::CorruptedOrIncompleteIntent,
                    last_intended: Some(src),
                }
            }
            other => other,
        };
        // 直接传入的受管目标先核实目录身份，再按重启规则阻断。缺失目标仍报告记录不完整。
        let restored = SourceIntentRecord {
            profile_id: self.profile_id.clone(),
            selection_rev,
            state: effective_state,
        }
        .into_post_restart_state();
        let permit = reg.try_permit()?;
        inner.previous_before_switch = None;
        inner.selection_rev = selection_rev;
        inner.source_state = restored;
        drop(permit);
        Ok(SourceIntentRecord {
            profile_id: self.profile_id.clone(),
            selection_rev: inner.selection_rev,
            state: inner.source_state.clone(),
        })
    }

    pub(crate) fn acquire_dispatch_source(
        self: &Arc<Self>,
    ) -> Result<
        (
            u64,
            SelectedSource,
            Option<ResolvedDispatch>,
            ProfileDispatchToken,
        ),
        NexusError,
    > {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        inner.check_source_dispatch()?;
        let source = match &inner.source_state {
            SourceIntentState::Active(src) => src.clone(),
            SourceIntentState::PendingSwitch { .. } => return Err(NexusError::Busy),
            SourceIntentState::BlockedPendingConfirmation { .. } => {
                return Err(NexusError::Forbidden);
            }
            SourceIntentState::Unselected => return Err(NexusError::NoModelSelected),
        };
        let resolved = match &source {
            SelectedSource::Nexus { .. } => Some(resolve_current_selection(&inner)?),
            SelectedSource::Existing(_) | SelectedSource::NoAuth(_) => None,
        };
        inner.in_flight_dispatches = inner
            .in_flight_dispatches
            .checked_add(1)
            .ok_or(NexusError::CapacityExhausted)?;
        let selection_rev = inner.selection_rev;
        Ok((
            selection_rev,
            source,
            resolved,
            ProfileDispatchToken {
                profile: Arc::clone(self),
            },
        ))
    }

    pub(crate) fn acquire_nexus_dispatch_for_prepare(
        self: &Arc<Self>,
    ) -> Result<(ResolvedDispatch, ProfileDispatchToken), NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        inner.check_source_dispatch()?;
        match &inner.source_state {
            SourceIntentState::Active(SelectedSource::Nexus { .. }) => {}
            SourceIntentState::PendingSwitch { .. } => return Err(NexusError::Busy),
            SourceIntentState::BlockedPendingConfirmation { .. } => {
                return Err(NexusError::Forbidden);
            }
            SourceIntentState::Unselected
            | SourceIntentState::Active(SelectedSource::Existing(_))
            | SourceIntentState::Active(SelectedSource::NoAuth(_)) => {
                return Err(NexusError::NoModelSelected);
            }
        }
        let resolved = resolve_current_selection(&inner)?;
        inner.in_flight_dispatches = inner
            .in_flight_dispatches
            .checked_add(1)
            .ok_or(NexusError::CapacityExhausted)?;
        Ok((
            resolved,
            ProfileDispatchToken {
                profile: Arc::clone(self),
            },
        ))
    }
}

pub(crate) struct ResolvedDispatchRef<'a> {
    pub(crate) setting_id: SettingId,
    pub(crate) model_entry_id: ModelEntryId,
    pub(crate) provider_model_id: &'a ProviderModelId,
    pub(crate) slot_id: SlotId,
    pub(crate) binding_id: BindingId,
    pub(crate) destination: &'a CanonicalDestination,
    pub(crate) operation: OperationKind,
    pub(crate) selection_rev: u64,
    pub(crate) dispatch_rev: u64,
    pub(crate) use_authority: SettingUseAuthority,
}

impl ResolvedDispatchRef<'_> {
    pub(crate) fn to_owned(&self) -> ResolvedDispatch {
        ResolvedDispatch {
            setting_id: self.setting_id,
            model_entry_id: self.model_entry_id,
            provider_model_id: self.provider_model_id.clone(),
            slot_id: self.slot_id,
            binding_id: self.binding_id,
            destination: self.destination.clone(),
            operation: self.operation,
            selection_rev: self.selection_rev,
            dispatch_rev: self.dispatch_rev,
            use_authority: self.use_authority,
        }
    }
}

pub(crate) fn resolve_leaf_ref_in_profile(
    inner: &ProfileInner,
    leaf: ConversationLeaf,
) -> Result<ResolvedDispatchRef<'_>, NexusError> {
    let entry = inner
        .settings
        .get(&leaf.setting_id)
        .ok_or(NexusError::NotFound)?;
    if entry.local_disabled || entry.storage_blocked {
        return Err(NexusError::Forbidden);
    }
    if !matches!(entry.projection_state, ProjectionApplyState::Applied) {
        return Err(NexusError::Unavailable);
    }
    let binding = entry.binding.as_ref().ok_or(NexusError::Forbidden)?;
    let source_slot_id = entry.source_slot_id.ok_or(NexusError::Forbidden)?;
    let use_authority = entry.use_authority.ok_or(NexusError::Forbidden)?;
    if !binding.allowed_operations.contains(leaf.operation) {
        return Err(NexusError::OperationNotAllowed);
    }
    let model = entry
        .models
        .get(&leaf.model_entry_id)
        .ok_or(NexusError::NoModelSelected)?;
    if !model.enabled {
        return Err(NexusError::ModelDisabled);
    }
    if !model.operations.contains(leaf.operation) {
        return Err(NexusError::OperationNotAllowed);
    }
    if inner.is_model_host_blocked(binding.binding_id, &model.provider_model_id, leaf.operation) {
        return Err(NexusError::ModelDisabled);
    }
    Ok(ResolvedDispatchRef {
        setting_id: entry.setting_id,
        model_entry_id: model.model_entry_id,
        provider_model_id: &model.provider_model_id,
        slot_id: source_slot_id,
        binding_id: binding.binding_id,
        destination: &binding.destination,
        operation: leaf.operation,
        selection_rev: inner.selection_rev,
        dispatch_rev: entry.dispatch_rev,
        use_authority,
    })
}

pub(crate) fn resolve_current_selection_ref(
    inner: &ProfileInner,
) -> Result<ResolvedDispatchRef<'_>, NexusError> {
    inner.check_source_dispatch()?;
    let selected = inner
        .selected_nexus_target()
        .ok_or(NexusError::NoModelSelected)?;
    resolve_leaf_ref_in_profile(
        inner,
        ConversationLeaf {
            setting_id: selected.setting_id,
            model_entry_id: selected.model_entry_id,
            operation: selected.operation,
        },
    )
}

pub(crate) fn resolve_leaf_in_profile(
    inner: &ProfileInner,
    leaf: ConversationLeaf,
) -> Result<ResolvedDispatch, NexusError> {
    resolve_leaf_ref_in_profile(inner, leaf).map(|resolved| resolved.to_owned())
}

pub(crate) fn resolve_current_selection(
    inner: &ProfileInner,
) -> Result<ResolvedDispatch, NexusError> {
    resolve_current_selection_ref(inner).map(|resolved| resolved.to_owned())
}

#[cfg(feature = "control")]
pub(crate) fn external_model_projection(model: &ModelEntry) -> ExternalModelProjection {
    ExternalModelProjection {
        model_entry_id: model.model_entry_id,
        provider_model_id: model.provider_model_id.clone(),
        label: model.label.clone(),
        operations: model.operations,
        enabled: model.enabled,
        catalog_evidence: model.catalog_evidence,
    }
}

fn snapshot_setting(
    host_run_id: HostRunId,
    profile_id: &ProfileId,
    entry: &SettingEntry,
    host_blocks: &HashSet<HostModelBlockKey>,
) -> SettingSnapshot {
    let binding_id = entry.binding.as_ref().map(|b| b.binding_id);
    let models = entry
        .models
        .values()
        .map(|model| {
            let blocked = binding_id.is_some_and(|bid| {
                host_blocks
                    .iter()
                    .any(|k| k.binding_id == bid && k.provider_model_id == model.provider_model_id)
            });
            ModelEntrySnapshot {
                model_entry_id: model.model_entry_id,
                provider_model_id: model.provider_model_id.clone(),
                label: model.label.clone(),
                operations: model.operations,
                enabled: model.enabled,
                catalog_evidence: model.catalog_evidence,
                host_blocked_for_any_op: blocked,
            }
        })
        .collect();
    SettingSnapshot {
        host_run_id,
        profile_id: profile_id.clone(),
        setting_id: entry.setting_id,
        managed_scope_slot_id: entry.managed_scope_slot_id,
        slot_id: entry.source_slot_id,
        binding: entry.binding.clone(),
        owner: entry.owner,
        use_authority: entry.use_authority,
        label: entry.label.clone(),
        setting_rev: entry.setting_rev,
        dispatch_rev: entry.dispatch_rev,
        projection_state: entry.projection_state,
        local_disabled: entry.local_disabled,
        models,
    }
}

fn bump_rev(current: u64) -> Result<u64, NexusError> {
    let next = current.checked_add(1).ok_or(NexusError::Unavailable)?;
    if next == u64::MAX {
        return Err(NexusError::Unavailable);
    }
    Ok(next)
}
