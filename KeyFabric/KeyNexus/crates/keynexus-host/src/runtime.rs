use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, RwLock};
#[cfg(feature = "control")]
use std::sync::{Mutex, TryLockError};

use keynexus_core::{
    AuthBuffer, BoundedPool, ControlAdmissionContext, HostSlotMetadata, Registration, RevealBuffer,
    RuntimeGate, SecretInput, SlotCore, VerifiedDestinationRef,
};
use keynexus_types::limits::{
    MAX_CONCURRENT_PROJECTION_BUILDS, MAX_ISSUED_SLOT_IDS_PER_HOST, MAX_RETIRED_PROJECTIONS,
    MAX_SLOTS_PER_HOST, MAX_TOOL_ACTIONS_PER_TURN,
};
use keynexus_types::{
    AdmissionRecord, ApplicationId, AttemptId, AuthGeneration, BlockedConfirmationReason,
    CanonicalDestination, CatalogCompleteness, CatalogEvidence, CatalogIsolationKey,
    CatalogPageDraft, CatalogQueryScope, CatalogSnapshot, CatalogSourceKind, CatalogSourceRef,
    CatalogTaskId, ConditionalTurnTicket, ConditionalTurnTicketId, ControlRuntimeId,
    ConversationId, ConversationLeaf, ConversationTargetMode, ConversationUiState, DisplayLabel,
    EgressNetworkPolicy, GrantId, GrantPolicyImpact, GrantSummary, HostAuditAction, HostAuditActor,
    HostAuditEvent, HostAuditOutcome, HostResourceWatermarks, HostRunId, MigrationContextPolicy,
    MigrationProposal, MigrationProposalId, ModelEntryId, NexusError, OperationKind, OwnerId,
    PolicyChangeImpact, PreparedRouteProjection, ProbeEvidence, ProbeKind, ProbeResultCode,
    ProbeTaskId, ProfileId, ProjectionApplyState, ProviderBinding, ProviderModelId, RouteDraft,
    RouteEntryState, RouteGroupId, RouteGroupSnapshot, RouteId, RouteInstallReceipt,
    RouteLeafTarget, RouteMemberUseId, RouteProjectionSnapshot, RouteProjectionTicket,
    RouteTicketId, RuntimeLifecycleState, SelectedSource, SettingId, SettingObjectAcl,
    SettingOwner, SettingUseAuthority, ShutdownDeadline, SlotAccessPolicy, SlotDependencySummary,
    SlotId, SlotSnapshot, SlotSpec, SlotStateKind, SourceIntentRecord, SourceIntentState, SwitchId,
    ToolActionId, ToolActionOutcome, TurnBindingSnapshot, TurnBlockedReason, TurnId, TurnState,
    UpstreamPageToken, UseAuthId, VersionLabel,
};
#[cfg(feature = "control")]
use keynexus_types::{EpochId, InstanceId};

use crate::audit::{BoundedHostAuditLog, HostAuditSink};
use crate::builder::{LocalSettingSpec, RegisteredLocalSetting};
use crate::catalog::{
    ActiveProbeState, CatalogManager, CatalogPageAttempt, CatalogRefreshTicket, ProbeAttempt,
    ProbeTicket,
};
#[cfg(feature = "control")]
use crate::control::{ControlRuntime, ControlRuntimeInner, ControlStartConfig};
use crate::conversation::{
    ActiveTurnState, CommittedTargetIdentity, ConversationManager, ConversationManagerInner,
    TurnRecipient, TurnStepPin, TurnStepToken, TurnTool, next_conversation_rev,
};
use crate::directory::{
    ModelEntry, ModelSpec, ProfileDirectory, ProfileInner, ResolvedDispatchRef, SelectionSnapshot,
    SelectionSpec, SettingEntry, SettingProjectionBuildTicket, SettingProjectionLease,
    SettingSnapshot, resolve_current_selection_ref, resolve_leaf_in_profile,
    resolve_leaf_ref_in_profile,
};
use crate::dispatch::{
    AdmittedDispatch, DialedConnectionEvidence, DispatchedRoute, ExistingDispatchHandle,
    NoAuthDispatchHandle, PreparedAttempt, PreparedControlAttempt, SourceSwitchHandle,
    VerifiedConnection,
};
use crate::id_gen::{IssuedIdRegistry, next_attempt_bytes, random_id};
use crate::plugin::{
    AttemptCancellationProbe, ExternalCallbackHandle, HostPluginAdapter, PluginAdmissionOutcome,
    PluginAdmissionRequest, PluginCancellationToken, RequestAdmitter, validate_plugin_boundary,
};
use crate::routing::{
    ApprovedLeafDependency, PendingRouteIntent, PreparedRouteAttempt, RouteManager, RouteRecord,
    validate_and_compile_draft,
};
use crate::shutdown::{ShutdownCompletion, for_each_shutdown_slot};
use crate::subscription::{Subscription, SubscriptionHub};

/// <summary>显式指定目标与采用工作区默认值有不同的版本约束。</summary>
enum ConversationSource<'a> {
    Explicit(ConversationTargetMode),
    Workspace(&'a SelectionSnapshot),
}

/// <summary>在同一配置锁下解析本次候选和已应用的组版本。组首选只影响新一轮。</summary>
struct TurnCandidate<'a> {
    target: ResolvedDispatchRef<'a>,
    group_id: Option<RouteGroupId>,
    route_rev: Option<u64>,
    member_use_id: Option<RouteMemberUseId>,
}

impl<'a> TurnCandidate<'a> {
    /// <summary>提议、批准、应用和开轮共享解析规则，禁止悄悄切到组内其他成员。</summary>
    fn resolve(
        profile: &'a ProfileInner,
        mode: ConversationTargetMode,
    ) -> Result<Self, NexusError> {
        let (leaf, group_id, route_rev, member_use_id) = match mode {
            ConversationTargetMode::FixedLeaf(leaf) => (leaf, None, None, None),
            ConversationTargetMode::FollowRouteGroup { group_id } => {
                let group = profile
                    .route_groups
                    .get(&group_id)
                    .ok_or(NexusError::NotFound)?;
                let top = group.top_member().ok_or(NexusError::NoModelSelected)?;
                (
                    top.leaf,
                    Some(group_id),
                    Some(group.route_rev),
                    Some(top.member_use_id),
                )
            }
        };
        Ok(Self {
            target: resolve_leaf_ref_in_profile(profile, leaf)?,
            group_id,
            route_rev,
            member_use_id,
        })
    }

    /// <summary>后续模型步骤与工具登记核对原叶子和成员身份，纯偏好重排只更新准备版本。</summary>
    fn pinned(
        profile: &'a ProfileInner,
        binding: &TurnBindingSnapshot,
    ) -> Result<Self, NexusError> {
        let leaf = ConversationLeaf {
            setting_id: binding.setting_id,
            model_entry_id: binding.model_entry_id,
            operation: binding.operation,
        };
        let route_rev = match (binding.route_group_id, binding.route_member_use_id) {
            (None, None) => None,
            (Some(gid), Some(mid)) => {
                // 普通重排保留本轮资格，移除后同名重加不能代替原成员。
                let group = profile
                    .route_groups
                    .get(&gid)
                    .ok_or(NexusError::Forbidden)?;
                if group.find_member(mid).map(|member| member.leaf) != Some(leaf) {
                    return Err(NexusError::Forbidden);
                }
                Some(group.route_rev)
            }
            _ => return Err(NexusError::Forbidden),
        };
        let target = resolve_leaf_ref_in_profile(profile, leaf)?;
        if target.dispatch_rev != binding.dispatch_rev
            || target.use_authority.use_auth_id() != binding.use_auth_id
            || target.slot_id != binding.slot_id
            || target.binding_id != binding.binding_id
            || target.provider_model_id != &binding.provider_model_id
            || target.destination != &binding.destination
        {
            return Err(NexusError::Conflict);
        }
        Ok(Self {
            target,
            group_id: binding.route_group_id,
            route_rev,
            member_use_id: binding.route_member_use_id,
        })
    }

    /// <summary>把槽内核验的凭证版本与本次解析绑定，不保存认证字节或对话数据。</summary>
    fn recipient(&self, credential_rev: u64) -> TurnRecipient {
        TurnRecipient {
            identity: CommittedTargetIdentity {
                setting_id: self.target.setting_id,
                model_entry_id: self.target.model_entry_id,
                operation: self.target.operation,
                binding_id: self.target.binding_id,
                slot_id: self.target.slot_id,
                credential_rev,
            },
            dispatch_rev: self.target.dispatch_rev,
            use_auth_id: self.target.use_authority.use_auth_id(),
            route_group_id: self.group_id,
            route_rev: self.route_rev,
            member_use_id: self.member_use_id,
        }
    }
}

/// <summary>持有回合核验需要的槽引用与控制登记，生命周期覆盖槽内短许可。</summary>
struct TurnSlot {
    slot: Arc<SlotCore>,
    verified: VerifiedDestinationRef,
    control: Option<TurnControl>,
}

type TurnControl = (
    ControlRuntimeId,
    Registration,
    Arc<keynexus_core::ControlClockGuard>,
    Option<GrantId>,
);

impl TurnSlot {
    /// <summary>提交前做最后一次取时和授权判断。调用方保留守卫直至回合变更生效。</summary>
    fn lock<'a>(
        &'a self,
        host: &'a Registration,
    ) -> Result<keynexus_core::slot::TurnCommitGuard<'a>, NexusError> {
        let ctx =
            self.control
                .as_ref()
                .map(|(runtime, reg, clock, grant)| ControlAdmissionContext {
                    control_registration: reg,
                    control_runtime: *runtime,
                    clock,
                    required_use_grant: *grant,
                });
        self.slot.lock_for_turn_commit(host, ctx, self.verified)
    }
}

/// <summary>初始登记和启动恢复共用的单配置预留。只保留配置引用，后端调用期间不持业务锁。</summary>
pub(crate) struct SourceSnapshotGuard<'a> {
    runtime: &'a LocalNexusRuntime,
    profile: &'a ProfileDirectory,
}

impl SourceSnapshotGuard<'_> {
    /// <summary>在预留的配置上发布恢复结果，不接受调用方另行指定的配置。</summary>
    pub(crate) fn apply(
        &self,
        state: SourceIntentState,
        selection_rev: u64,
    ) -> Result<SourceIntentRecord, NexusError> {
        let reg = self.runtime.host_gate.register()?;
        let record = self
            .profile
            .apply_restored_source_intent(&reg, state, selection_rev)?;
        self.runtime.subscriptions.notify_change();
        Ok(record)
    }

    /// <summary>在预留释放前更新本配置的耐久阻断。用户改选不改变这一位。</summary>
    pub(crate) fn set_write_required(&self, required: bool) -> Result<(), NexusError> {
        let mut inner = self
            .profile
            .inner
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        inner.source_write_required = required;
        Ok(())
    }

    /// <summary>存储操作无法核实时保留原意图，明确改选后仍须等待耐久写入。</summary>
    pub(crate) fn block_unconfirmed(
        &self,
        reason: BlockedConfirmationReason,
    ) -> Result<SourceIntentRecord, NexusError> {
        self.set_write_required(true)?;
        self.block(reason)
    }

    /// <summary>记录不完整时保留该配置原有意图，等待用户确认。</summary>
    pub(crate) fn block(
        &self,
        reason: BlockedConfirmationReason,
    ) -> Result<SourceIntentRecord, NexusError> {
        let record = self.profile.block_pending_confirmation(reason)?;
        self.runtime.subscriptions.notify_change();
        Ok(record)
    }
}

impl Drop for SourceSnapshotGuard<'_> {
    /// <summary>无论读写是否成功都释放名额，允许同一配置再次尝试。</summary>
    fn drop(&mut self) {
        if let Ok(mut inner) = self.profile.inner.lock() {
            inner.source_snapshot_busy = false;
        }
    }
}

/// Authoritative KeyNexus host runtime (`KF-09` local loop + optional `KF-10` control epoch).
///
/// Manages profiles, multi-config settings, explicit selection, local credential
/// slots, non-secret subscriptions, verified dispatch admission, optional external
/// control epochs, and two-phase graceful shutdown.
pub struct LocalNexusRuntime {
    host_run_id: HostRunId,
    host_meta: HostSlotMetadata,
    host_gate: Arc<RuntimeGate>,
    write_pool: Arc<BoundedPool>,
    view_pool: Arc<BoundedPool>,
    attempt_pool: Arc<BoundedPool>,
    projection_build_pool: Arc<BoundedPool>,
    retired_projection_pool: Arc<BoundedPool>,
    next_projection_task_seq: AtomicU64,
    subscriptions: Arc<SubscriptionHub>,
    audit_log: Arc<BoundedHostAuditLog>,
    issued_slot_ids: Arc<IssuedIdRegistry>,
    issued_setting_ids: Arc<IssuedIdRegistry>,
    #[cfg(feature = "control")]
    issued_instance_ids: IssuedIdRegistry,
    #[cfg(feature = "control")]
    issued_epoch_ids: IssuedIdRegistry,
    slots: Arc<RwLock<BTreeMap<SlotId, Arc<SlotCore>>>>,
    slot_bindings: Arc<RwLock<BTreeMap<SlotId, ProviderBinding>>>,
    profiles: Arc<BTreeMap<ProfileId, Arc<ProfileDirectory>>>,
    #[cfg(feature = "control")]
    active_control: Arc<Mutex<Option<Arc<ControlRuntimeInner>>>>,
    #[cfg(feature = "control")]
    control_start: Mutex<()>,
    shutdown: ShutdownCompletion,
    conversations: Arc<ConversationManager>,
    catalogs: Arc<CatalogManager>,
    routes: Arc<RouteManager>,
}

impl LocalNexusRuntime {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        host_run_id: HostRunId,
        host_meta: HostSlotMetadata,
        host_gate: Arc<RuntimeGate>,
        write_pool: Arc<BoundedPool>,
        view_pool: Arc<BoundedPool>,
        attempt_pool: Arc<BoundedPool>,
        subscriptions: Arc<SubscriptionHub>,
        issued_slot_ids: Arc<IssuedIdRegistry>,
        issued_setting_ids: Arc<IssuedIdRegistry>,
        #[cfg(feature = "control")] issued_instance_ids: IssuedIdRegistry,
        #[cfg(feature = "control")] issued_epoch_ids: IssuedIdRegistry,
        slots: Arc<RwLock<BTreeMap<SlotId, Arc<SlotCore>>>>,
        slot_bindings: Arc<RwLock<BTreeMap<SlotId, ProviderBinding>>>,
        profiles: Arc<BTreeMap<ProfileId, Arc<ProfileDirectory>>>,
    ) -> Self {
        #[cfg(feature = "control")]
        let active_control = {
            let m = Arc::new(Mutex::new(None));
            drop(m.lock());
            m
        };
        Self {
            host_run_id,
            host_meta,
            audit_log: BoundedHostAuditLog::new(Arc::clone(&host_gate)),
            host_gate,
            write_pool,
            view_pool,
            attempt_pool,
            projection_build_pool: BoundedPool::new(MAX_CONCURRENT_PROJECTION_BUILDS),
            retired_projection_pool: BoundedPool::new(MAX_RETIRED_PROJECTIONS),
            next_projection_task_seq: AtomicU64::new(1),
            catalogs: CatalogManager::new(Arc::clone(&subscriptions)),
            subscriptions,
            issued_slot_ids,
            issued_setting_ids,
            #[cfg(feature = "control")]
            issued_instance_ids,
            #[cfg(feature = "control")]
            issued_epoch_ids,
            slots,
            slot_bindings,
            profiles,
            #[cfg(feature = "control")]
            active_control,
            #[cfg(feature = "control")]
            control_start: Mutex::new(()),
            shutdown: ShutdownCompletion::default(),
            conversations: ConversationManager::new(),
            routes: RouteManager::new(),
        }
    }

    /// Returns this runtime's unique `hostRunId`.
    #[must_use]
    pub const fn host_run_id(&self) -> HostRunId {
        self.host_run_id
    }

    /// Returns the host application identifier.
    #[must_use]
    pub fn application_id(&self) -> &ApplicationId {
        &self.host_meta.application_id
    }

    /// Returns the optional host application version label.
    #[must_use]
    pub fn application_version(&self) -> Option<&VersionLabel> {
        self.host_meta.application_version.as_ref()
    }

    /// Returns the current lifecycle state (`Serving`, `Draining`, or `Stopped`).
    #[must_use]
    pub fn lifecycle_state(&self) -> RuntimeLifecycleState {
        self.shutdown.state(self.host_gate.is_stop_requested())
    }

    /// Returns the number of currently active in-flight host registrations.
    #[must_use]
    pub fn active_registrations(&self) -> usize {
        self.host_gate.active_registrations()
    }

    /// Returns a non-secret snapshot of host pool occupancies, peak watermarks, and
    /// rejection counters (`Contracts/0/runtime-budgets.md`, `07-validation.md` §性能预算).
    pub fn resource_watermarks(&self) -> Result<HostResourceWatermarks, NexusError> {
        let slots_active = self
            .slots
            .read()
            .map_err(|_| NexusError::Unavailable)?
            .len();
        let (active_conversations, active_turns) = self.conversations.counts();
        let (active_catalog_refreshes, active_probes) = self.catalogs.host_active_counts()?;
        let catalog_cached_bytes = self.catalogs.total_cached_bytes()?;
        Ok(HostResourceWatermarks {
            slots_active,
            slots_capacity: MAX_SLOTS_PER_HOST,
            host_registrations: self.host_gate.active_registrations(),
            host_local_registrations: self.host_gate.active_local_registrations(),
            host_control_registrations: self.host_gate.active_control_linked_registrations(),
            local_write_preparations: self.write_pool.watermark(),
            local_views: self.view_pool.watermark(),
            local_attempts: self.attempt_pool.watermark(),
            subscriptions_active: self.subscriptions.active_count(),
            issued_slot_ids: self.issued_slot_ids.len(),
            active_conversations,
            active_turns,
            catalog_cached_bytes,
            active_probes,
            active_catalog_refreshes,
            projection_builds: self.projection_build_pool.watermark(),
            retired_projections: self.retired_projection_pool.watermark(),
            audit_dropped_events: self.audit_log.dropped_count(),
            audit_sink_failures: self.audit_log.sink_failure_count(),
        })
    }

    /// Installs or clears an external non-secret [`HostAuditSink`] (`05-security.md` §4).
    /// Emergency disarm events are available through [`Self::drain_host_audit_events`].
    pub fn set_host_audit_sink(
        &self,
        sink: Option<Arc<dyn HostAuditSink>>,
    ) -> Result<(), NexusError> {
        self.audit_log.set_sink(sink)
    }

    /// Configures organization policy requiring a durable [`HostAuditSink`] for external `GetKey`.
    ///
    /// When enabled without a durable sink, external `GetKey` approval and commit fail closed
    /// while local emergency revocation (`BlockAndDisarm`) remains unblocked (`05-security.md` §4).
    pub fn set_require_durable_audit_for_get_key(&self, required: bool) {
        self.audit_log.set_require_durable_for_get_key(required);
    }

    /// Drains buffered non-secret [`HostAuditEvent`] records in FIFO order.
    /// The host can use its own audit worker to archive these records.
    pub fn drain_host_audit_events(&self) -> Result<Vec<HostAuditEvent>, NexusError> {
        self.audit_log.drain()
    }

    /// <summary>按 FIFO（先入先出）向调用方缓冲追加无秘密审计事件，返回本批移走的条数。</summary>
    /// <remarks>不扩容、不清除输出中已有记录、不调用审计后端。缓冲已满时返回零，未取出的事件
    /// 继续留在环中，仍适用现有覆盖规则。归档由宿主在本次调用返回后执行。</remarks>
    pub fn drain_host_audit_events_into(
        &self,
        output: &mut Vec<HostAuditEvent>,
    ) -> Result<usize, NexusError> {
        self.audit_log.drain_into(output)
    }

    /// Begins a two-stage setting projection rebuild (`15-visibility-getkey-sharing-hotreload.md` §通知与热更新).
    ///
    /// Atomically advances `dispatch_rev`, transitions the setting to `PendingApply` (immediately
    /// blocking new dispatch on this setting while sibling settings remain live and `selection_rev`
    /// stays unchanged), and reserves one slot from the bounded 4-build pool.
    pub fn begin_setting_projection_update(
        &self,
        profile_id: &ProfileId,
        setting_id: SettingId,
    ) -> Result<SettingProjectionBuildTicket, NexusError> {
        let registration = self.host_gate.register()?;
        let profile = self.profile(profile_id)?;
        let task_seq = crate::id_gen::next_sequence(&self.next_projection_task_seq)?;
        let (expected_dispatch_rev, build_lease) = profile.begin_setting_projection_update(
            &registration,
            setting_id,
            &self.projection_build_pool,
            task_seq,
        )?;
        self.subscriptions.notify_change();
        Ok(SettingProjectionBuildTicket {
            host_run_id: self.host_run_id,
            profile_id: profile_id.clone(),
            setting_id,
            expected_dispatch_rev,
            task_seq,
            _build_lease: build_lease,
            _registration: registration,
        })
    }

    /// Publishes a lock-outside built setting projection, retiring any reader-pinned old
    /// projection into the bounded retired-projection pool (`MAX_RETIRED_PROJECTIONS = 8`, RT-04).
    ///
    /// Rejects stale/superseded tickets with [`NexusError::Conflict`] and full retired pools with
    /// [`NexusError::Busy`] without reverting to the old projection or blocking `BlockAndDisarm`.
    pub fn publish_setting_projection(
        &self,
        ticket: SettingProjectionBuildTicket,
    ) -> Result<u64, NexusError> {
        let started = std::time::Instant::now();
        if ticket.host_run_id != self.host_run_id {
            return Err(NexusError::WrongTarget);
        }
        let profile = self.profile(&ticket.profile_id)?;
        let applied_rev = profile.publish_setting_projection(
            &ticket._registration,
            ticket.setting_id,
            ticket.expected_dispatch_rev,
            ticket.task_seq,
            &self.retired_projection_pool,
        )?;
        // The build is finished, but its registration still covers notification and audit.
        drop(ticket._build_lease);
        self.subscriptions.notify_change();
        self.audit_log.record_best_effort(HostAuditEvent {
            host_run_id: self.host_run_id,
            instance_id: None,
            slot_id: None,
            actor: HostAuditActor::Local,
            action: HostAuditAction::SettingProjectionPublish,
            rev: Some(applied_rev),
            credential_rev: None,
            outcome: HostAuditOutcome::Ok,
            elapsed_us: started.elapsed().as_micros() as u64,
        });
        Ok(applied_rev)
    }

    /// Marks a setting as requiring restart (`NeedsRestart`) for non-hot-reloadable clients.
    pub fn mark_setting_projection_needs_restart(
        &self,
        profile_id: &ProfileId,
        setting_id: SettingId,
    ) -> Result<u64, NexusError> {
        let reg = self.host_gate.register()?;
        let rev = self
            .profile(profile_id)?
            .mark_setting_projection_needs_restart(&reg, setting_id)?;
        self.subscriptions.notify_change();
        Ok(rev)
    }

    /// Marks a setting's apply state as `Unknown`, blocking managed hot-dispatch until reconciled.
    pub fn mark_setting_projection_unknown(
        &self,
        profile_id: &ProfileId,
        setting_id: SettingId,
    ) -> Result<u64, NexusError> {
        let reg = self.host_gate.register()?;
        let rev = self
            .profile(profile_id)?
            .mark_setting_projection_unknown(&reg, setting_id)?;
        self.subscriptions.notify_change();
        Ok(rev)
    }

    /// Acquires a non-secret reader lease pinning the setting's current active projection (RT-04).
    pub fn acquire_setting_projection_lease(
        &self,
        profile_id: &ProfileId,
        setting_id: SettingId,
    ) -> Result<SettingProjectionLease, NexusError> {
        let _reg = self.host_gate.register()?;
        self.profile(profile_id)?
            .acquire_setting_projection_lease(setting_id)
    }

    /// Explicitly starts a new control epoch while this host runtime is `Serving` (`KF-10`).
    ///
    /// Rejects starting a new epoch while a previous control epoch is still `Serving` or
    /// `Draining`, or when the supplied monotonic clock fails initial verification.
    /// Does not modify any existing `Baseline` value, selection, or slot `rev`.
    #[cfg(feature = "control")]
    pub fn start_control(&self, config: ControlStartConfig) -> Result<ControlRuntime, NexusError> {
        self.start_control_with_identity(|_| Ok((config, ())))
            .map(|(control, ())| control)
    }

    /// <summary>在宿主预留实例与代际后，由可信适配器为该实例准备证书及传输私有状态。</summary>
    /// <remarks>回调至多执行一次。仅在成功发布后交还私有状态，宿主只保留配置中的公开材料。
    /// 回调不得发布端点，失败或展开时自动归还两项预留。并发启动返回 Busy。
    /// 监听验证通过后仍须用本次标识调用 ControlRuntime::mark_listener_ready。</remarks>
    #[cfg(feature = "control")]
    pub fn start_control_with_identity<T>(
        &self,
        prepare: impl FnOnce(ControlRuntimeId) -> Result<(ControlStartConfig, T), NexusError>,
    ) -> Result<(ControlRuntime, T), NexusError> {
        let registration = self.host_gate.register()?;
        // 此互斥量只串行化启动，不保存业务状态。回调展开后预留已自动退还，可再次启动。
        let _start = match self.control_start.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::WouldBlock) => return Err(NexusError::Busy),
            Err(TryLockError::Poisoned(error)) => error.into_inner(),
        };
        if self
            .active_control
            .lock()
            .map_err(|_| NexusError::Unavailable)?
            .as_ref()
            .is_some_and(|existing| !existing.shutdown.is_complete())
        {
            return Err(NexusError::Busy);
        }

        let instance_reservation = self
            .issued_instance_ids
            .reserve()
            .map_err(|_| NexusError::LimitExceeded)?;
        let instance_id = InstanceId::from_bytes(instance_reservation.id());
        let epoch_reservation = self
            .issued_epoch_ids
            .reserve()
            .map_err(|_| NexusError::LimitExceeded)?;
        let epoch = EpochId::from_bytes(epoch_reservation.id());

        // 签发不持有活动控制期锁或提交许可。停机能立即封闭后续发布。
        // 回调返回的身份及配置也可能在析构时重入停机，失败清理须处于同一保护范围。
        self.enter_callback_scope(|| {
            let (config, identity) = prepare(ControlRuntimeId { instance_id, epoch })?;
            let inner = ControlRuntimeInner::new(
                self.host_run_id,
                instance_id,
                epoch,
                self.host_meta.clone(),
                config,
                Arc::clone(&self.host_gate),
                Arc::clone(&self.issued_slot_ids),
                Arc::clone(&self.issued_setting_ids),
                Arc::clone(&self.slots),
                Arc::clone(&self.slot_bindings),
                Arc::clone(&self.profiles),
                Arc::clone(&self.subscriptions),
                Arc::clone(&self.audit_log),
            )?;
            let previous = {
                let mut active = self
                    .active_control
                    .lock()
                    .map_err(|_| NexusError::Unavailable)?;
                let _permit = registration.try_permit()?;
                instance_reservation.commit();
                epoch_reservation.commit();
                active.replace(Arc::clone(&inner))
            };
            drop(previous);
            Ok((ControlRuntime { inner }, identity))
        })
    }

    /// Returns the currently active control runtime handle, if any.
    #[cfg(feature = "control")]
    #[must_use]
    pub fn active_control(&self) -> Option<ControlRuntime> {
        let active = self.active_control.lock().ok()?;
        active.as_ref().map(|inner| ControlRuntime {
            inner: Arc::clone(inner),
        })
    }

    /// Gracefully stops the active control epoch without stopping the host runtime.
    ///
    /// Preserves `Baseline` values, selections, and monotonic slot `rev`, while clearing
    /// grants, external leases, pending confirmations, read approvals, and receipts.
    #[cfg(feature = "control")]
    pub fn stop_control(&self, deadline: ShutdownDeadline) -> Result<(), NexusError> {
        let existing = {
            let guard = self
                .active_control
                .lock()
                .map_err(|_| NexusError::Unavailable)?;
            guard.clone()
        };
        let Some(control) = existing else {
            return Ok(());
        };
        control.stop(deadline)?;
        let mut guard = self
            .active_control
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        if guard
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, &control))
        {
            *guard = None;
        }
        Ok(())
    }

    /// Returns a trusted local administration handle scoped to `slot_id`.
    pub fn local_admin(&self, slot_id: SlotId) -> Result<LocalSlotAdmin, NexusError> {
        let slot = self.slot(slot_id)?;
        Ok(LocalSlotAdmin {
            host_run_id: self.host_run_id,
            slot,
            host_gate: Arc::clone(&self.host_gate),
            write_pool: Arc::clone(&self.write_pool),
            view_pool: Arc::clone(&self.view_pool),
            subscriptions: Arc::clone(&self.subscriptions),
            audit_log: Arc::clone(&self.audit_log),
            #[cfg(feature = "control")]
            active_control: Arc::clone(&self.active_control),
            #[cfg(feature = "control")]
            profiles: Arc::clone(&self.profiles),
        })
    }

    /// Returns the display label of a registered profile.
    pub fn profile_label(&self, profile_id: &ProfileId) -> Result<DisplayLabel, NexusError> {
        self.profile(profile_id)?.profile_label()
    }

    /// Returns a non-secret snapshot of one setting object.
    pub fn setting_snapshot(
        &self,
        profile_id: &ProfileId,
        setting_id: SettingId,
    ) -> Result<SettingSnapshot, NexusError> {
        self.profile(profile_id)?.setting_snapshot(setting_id)
    }

    /// Lists non-secret snapshots of all settings in `profile_id`.
    pub fn list_settings(
        &self,
        profile_id: &ProfileId,
    ) -> Result<Vec<SettingSnapshot>, NexusError> {
        self.profile(profile_id)?.list_settings()
    }

    /// Returns the current non-secret selection snapshot for `profile_id`.
    pub fn selection_snapshot(
        &self,
        profile_id: &ProfileId,
    ) -> Result<SelectionSnapshot, NexusError> {
        self.profile(profile_id)?.selection_snapshot()
    }

    /// Returns the non-secret [`SourceIntentRecord`] for `profile_id` (`14-existing-app-integration.md`).
    pub fn source_intent_record(
        &self,
        profile_id: &ProfileId,
    ) -> Result<SourceIntentRecord, NexusError> {
        self.profile(profile_id)?.source_intent_record()
    }

    /// Returns the number of currently active dispatches tracked on `profile_id`.
    pub fn profile_in_flight_dispatches(
        &self,
        profile_id: &ProfileId,
    ) -> Result<usize, NexusError> {
        Ok(self.profile(profile_id)?.in_flight_dispatches())
    }

    /// Renames a local setting (`settingRev` advances; `dispatchRev` does not change).
    pub fn rename_setting(
        &self,
        profile_id: &ProfileId,
        setting_id: SettingId,
        if_setting_rev: u64,
        new_label: DisplayLabel,
    ) -> Result<u64, NexusError> {
        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;
        let rev = profile.rename_setting(&reg, setting_id, if_setting_rev, new_label)?;
        self.subscriptions.notify_change();
        Ok(rev)
    }

    /// Adds a model definition to a setting after validating against its approved binding.
    pub fn add_model(
        &self,
        profile_id: &ProfileId,
        setting_id: SettingId,
        if_setting_rev: u64,
        spec: ModelSpec,
    ) -> Result<(ModelEntryId, u64), NexusError> {
        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;
        let res = profile.add_model(&reg, setting_id, if_setting_rev, spec)?;
        self.subscriptions.notify_change();
        Ok(res)
    }

    /// Renames a model entry (`settingRev` advances; `dispatchRev` does not change).
    pub fn rename_model(
        &self,
        profile_id: &ProfileId,
        setting_id: SettingId,
        if_setting_rev: u64,
        model_entry_id: ModelEntryId,
        new_label: DisplayLabel,
    ) -> Result<u64, NexusError> {
        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;
        let rev =
            profile.rename_model(&reg, setting_id, if_setting_rev, model_entry_id, new_label)?;
        self.subscriptions.notify_change();
        Ok(rev)
    }

    /// Enables or disables a model entry (advances both `settingRev` and `dispatchRev`; preserves selection).
    pub fn set_model_enabled(
        &self,
        profile_id: &ProfileId,
        setting_id: SettingId,
        if_setting_rev: u64,
        model_entry_id: ModelEntryId,
        enabled: bool,
    ) -> Result<u64, NexusError> {
        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;
        let rev =
            profile.set_model_enabled(&reg, setting_id, if_setting_rev, model_entry_id, enabled)?;
        self.subscriptions.notify_change();
        Ok(rev)
    }

    /// Removes a model entry (advances `settingRev` and `dispatchRev`; preserves user selection intent).
    pub fn remove_model(
        &self,
        profile_id: &ProfileId,
        setting_id: SettingId,
        if_setting_rev: u64,
        model_entry_id: ModelEntryId,
    ) -> Result<u64, NexusError> {
        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;
        let rev = profile.remove_model(&reg, setting_id, if_setting_rev, model_entry_id)?;
        self.subscriptions.notify_change();
        Ok(rev)
    }

    /// Sets or clears an independent host-level dispatch block for `(bindingId, providerModelId, operation)`.
    pub fn set_host_model_block(
        &self,
        profile_id: &ProfileId,
        setting_id: SettingId,
        provider_model_id: ProviderModelId,
        operation: OperationKind,
        blocked: bool,
    ) -> Result<u64, NexusError> {
        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;
        let dispatch_rev = profile.set_host_model_block(
            &reg,
            setting_id,
            provider_model_id,
            operation,
            blocked,
        )?;
        self.subscriptions.notify_change();
        Ok(dispatch_rev)
    }

    /// Disables or re-enables a setting locally without altering user selection.
    pub fn set_setting_disabled(
        &self,
        profile_id: &ProfileId,
        setting_id: SettingId,
        disabled: bool,
    ) -> Result<u64, NexusError> {
        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;
        let dispatch_rev = profile.set_setting_disabled(&reg, setting_id, disabled)?;
        self.subscriptions.notify_change();
        Ok(dispatch_rev)
    }

    /// Updates a model entry's descriptive [`CatalogEvidence`] (never grants dispatch authority).
    pub fn set_model_catalog_evidence(
        &self,
        profile_id: &ProfileId,
        setting_id: SettingId,
        model_entry_id: ModelEntryId,
        evidence: CatalogEvidence,
    ) -> Result<(), NexusError> {
        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;
        profile.set_model_catalog_evidence(&reg, setting_id, model_entry_id, evidence)?;
        self.subscriptions.notify_change();
        Ok(())
    }

    /// Trusted host approval binding a setting (or external draft) to a canonical credential slot
    /// in the SAME profile with the SAME `bindingId`, attaching an explicit [`SettingUseAuthority`]
    /// (`15-visibility-getkey-sharing-hotreload.md` §使用权在发送时单独检查).
    ///
    /// Pass `grant_dependency = None` for independent local `use`, or
    /// `Some((control_runtime, grant_id))` to bind `use` to that exact grant on `source_slot_id`.
    /// <summary>控制器设置限原管理槽。本地改绑仍须匹配完整规范绑定。槽关闭、策略或授权失效时保留旧引用。</summary>
    pub fn approve_setting_binding_and_use(
        &self,
        profile_id: &ProfileId,
        setting_id: SettingId,
        binding: ProviderBinding,
        source_slot_id: SlotId,
        grant_dependency: Option<(ControlRuntimeId, GrantId)>,
    ) -> Result<(u64, SettingUseAuthority), NexusError> {
        binding.validate()?;
        let slot = self.slot(source_slot_id)?;
        if &slot.spec().profile_id != profile_id || slot.spec().binding_id != binding.binding_id {
            return Err(NexusError::WrongTarget);
        }
        // `16-provider-catalog.md` §认证绑定: slot reuse MUST match the slot's exact immutable
        // ProviderBinding (destination, provider, endpoint, auth_mode, allowed_operations),
        // the slot must still be open, and any dependent grant must be currently live on that slot.
        if slot.state_and_credential_rev()?.0 == SlotStateKind::Closed {
            return Err(NexusError::Closed);
        }
        {
            let bindings = self
                .slot_bindings
                .read()
                .map_err(|_| NexusError::Unavailable)?;
            if bindings.get(&source_slot_id) != Some(&binding) {
                return Err(NexusError::DestinationMismatch);
            }
        }
        let reg = self.host_gate.register()?;
        // 锁外预约控制资源。槽的开放状态与指定授权必须在配置锁内复核到引用写入为止。
        let control = self.prepare_dispatch_control(false, grant_dependency)?;
        let use_auth_id = UseAuthId::from_bytes(random_id()?);
        let profile = self.profile(profile_id)?;
        let approved = profile.approve_setting_binding_and_use(
            &reg,
            setting_id,
            binding,
            &slot,
            use_auth_id,
            control
                .as_ref()
                .map(PreparedControlAttempt::as_admission_context),
        )?;
        self.subscriptions.notify_change();
        Ok(approved)
    }

    /// Revokes a setting's runtime `use` authority without touching unrelated settings or the
    /// canonical slot (`15` §撤销与移除).
    pub fn revoke_setting_use(
        &self,
        profile_id: &ProfileId,
        setting_id: SettingId,
    ) -> Result<u64, NexusError> {
        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;
        let dispatch_rev = profile.revoke_setting_use(&reg, setting_id)?;
        self.subscriptions.notify_change();
        Ok(dispatch_rev)
    }

    /// Grants, updates, or revokes a per-grant, per-object sharing ACL (`view` / `copy`) on
    /// `setting_id` inside `control_runtime` (`15` §多 KeyScout 共享与独立编辑).
    /// <summary>授予或调整共享须有管理槽的当前有效授权。清空权限只需宿主运行，不要求控制期或时钟仍可用。</summary>
    pub fn set_setting_object_acl(
        &self,
        profile_id: &ProfileId,
        control_runtime: ControlRuntimeId,
        grant_id: GrantId,
        setting_id: SettingId,
        acl: SettingObjectAcl,
    ) -> Result<(), NexusError> {
        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;
        acl.validate()?;
        let grant = (control_runtime, grant_id);
        let control = self.prepare_dispatch_control(false, acl.can_view.then_some(grant))?;
        profile.set_setting_object_acl(
            &reg,
            grant,
            setting_id,
            acl,
            control
                .as_ref()
                .map(PreparedControlAttempt::as_admission_context),
            |scope| self.slot(scope),
        )?;
        self.subscriptions.notify_change();
        Ok(())
    }

    /// Deletes a single setting row (`17-multi-config-catalog.md` §4):
    /// blocks & removes the setting, clears its ACLs, preserves user selection intent without
    /// silently switching, and never cascades to other settings.
    /// <summary>成功时撤下本行目录与探测历史，取消未完成任务并立即归还并发名额。调用者仍须释放原票据和尝试。</summary>
    pub fn delete_setting(
        &self,
        profile_id: &ProfileId,
        setting_id: SettingId,
    ) -> Result<(), NexusError> {
        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;
        // 与刷新、探测的登记和发布采用相同锁序。移除失败时不得清退任何任务或缓存。
        let retired = {
            let mut catalogs = self
                .catalogs
                .inner
                .lock()
                .map_err(|_| NexusError::Unavailable)?;
            let mut directory = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
            let entry = directory.delete_setting(&reg, setting_id)?;
            let catalog = CatalogManager::retire_setting_locked(&mut catalogs, setting_id);
            (entry, catalog)
        };
        drop(retired);
        self.subscriptions.notify_change();
        Ok(())
    }

    /// Closes a canonical credential slot with reference protection (`17-multi-config-catalog.md` §4).
    ///
    /// Returns [`NexusError::Conflict`] when `force_revoke_dependents == false` and any setting
    /// still holds an active `use` reference to `slot_id`. When `force_revoke_dependents == true`,
    /// atomically blocks all dependent settings and closes the slot, revoking their use authorities.
    /// <summary>未确认影响时拒绝关闭仍有引用的槽。强制关闭前逐项核对版本，失败时不改变任何引用。</summary>
    pub fn close_canonical_slot(
        &self,
        profile_id: &ProfileId,
        slot_id: SlotId,
        force_revoke_dependents: bool,
    ) -> Result<usize, NexusError> {
        let started = std::time::Instant::now();
        let admin = self.local_admin(slot_id)?;
        if &admin.slot.spec().profile_id != profile_id {
            return Err(NexusError::WrongTarget);
        }
        if admin.slot.state_and_credential_rev()?.0 == SlotStateKind::Closed {
            return Err(NexusError::Closed);
        }
        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;
        let (count, revoked) =
            profile.close_canonical_slot(&reg, &admin.slot, force_revoke_dependents)?;
        admin.finish_close(started, revoked, Some(&reg));
        Ok(count)
    }

    /// Explicitly confirms the user's active setting, model, and operation selection.
    pub fn confirm_selection(
        &self,
        expected_selection_rev: u64,
        spec: SelectionSpec,
    ) -> Result<SelectionSnapshot, NexusError> {
        let profile = self.profile(&spec.profile_id)?;
        let reg = self.host_gate.register()?;
        let snap = profile.confirm_selection(&reg, expected_selection_rev, spec)?;
        self.subscriptions.notify_change();
        Ok(snap)
    }

    /// Explicitly clears the active selection for `profile_id`.
    pub fn clear_selection(
        &self,
        profile_id: &ProfileId,
        expected_selection_rev: u64,
    ) -> Result<SelectionSnapshot, NexusError> {
        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;
        let snap = profile.clear_selection(&reg, expected_selection_rev)?;
        self.subscriptions.notify_change();
        Ok(snap)
    }

    /// Returns a non-secret impact summary for one canonical slot so trusted host UIs can
    /// display exact dependent settings, active profile selection, affected route entries, and
    /// active external grant count before `BlockAndDisarm` or `close_canonical_slot`
    /// (`20-release-readiness.md` §宿主操作和影响范围, `17-multi-config-catalog.md` §4).
    pub fn slot_dependency_summary(
        &self,
        slot_id: SlotId,
    ) -> Result<SlotDependencySummary, NexusError> {
        let slot = self.slot(slot_id)?;
        let profile_id = slot.spec().profile_id.clone();
        let profile = self.profile(&profile_id)?;

        // Follow strict lock order: RouteManager -> ProfileDirectory (no slot lock held across either).
        let (referencing_settings, selected_by_profile, active_route_ids) = {
            let routes_inner = self
                .routes
                .inner
                .lock()
                .map_err(|_| NexusError::Unavailable)?;
            let profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
            let referencing: Vec<SettingId> = profile_inner
                .settings
                .values()
                .filter(|s| s.source_slot_id == Some(slot_id) && s.use_authority.is_some())
                .map(|s| s.setting_id)
                .collect();
            let selected = match &profile_inner.source_state {
                SourceIntentState::Active(SelectedSource::Nexus { setting_id, .. }) => {
                    referencing.contains(setting_id)
                }
                SourceIntentState::PendingSwitch { target, .. } => {
                    let target_hits = matches!(
                        target,
                        SelectedSource::Nexus { setting_id, .. } if referencing.contains(setting_id)
                    );
                    let previous_hits = matches!(
                        &profile_inner.previous_before_switch,
                        Some(SourceIntentState::Active(SelectedSource::Nexus { setting_id, .. }))
                            if referencing.contains(setting_id)
                    );
                    target_hits || previous_hits
                }
                _ => false,
            };
            let affected_routes: Vec<RouteId> = routes_inner
                .routes
                .values()
                .filter(|r| {
                    r.profile_id == profile_id
                        && r.state == RouteEntryState::Applied
                        && r.references_any_setting(&referencing)
                })
                .map(|r| r.route_id)
                .collect();
            (referencing, selected, affected_routes)
        };

        let active_grant_count = {
            #[cfg(feature = "control")]
            {
                let ctrl = self.active_control.lock().ok().and_then(|g| g.clone());
                match ctrl {
                    Some(ctrl) => slot
                        .active_grant_count(ctrl.control_runtime_id, &ctrl.clock_guard)
                        .or_else(|_| slot.retained_grant_count(ctrl.control_runtime_id))
                        .unwrap_or(0),
                    None => 0,
                }
            }
            #[cfg(not(feature = "control"))]
            {
                0
            }
        };

        Ok(SlotDependencySummary {
            host_run_id: self.host_run_id,
            profile_id,
            slot_id,
            referencing_settings,
            selected_by_profile,
            active_route_ids,
            active_grant_count,
        })
    }

    /// Explicitly confirms a unified [`SelectedSource`] (`Existing`, `Nexus`, or `NoAuth`)
    /// for `profile_id` when no scoped switch is active (`14-existing-app-integration.md` §2).
    pub fn confirm_source_selection(
        &self,
        profile_id: &ProfileId,
        expected_selection_rev: u64,
        source: SelectedSource,
    ) -> Result<SourceIntentRecord, NexusError> {
        let started = std::time::Instant::now();
        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;
        let record = profile.confirm_source_selection(&reg, expected_selection_rev, source)?;
        self.subscriptions.notify_change();
        self.audit_log.record_best_effort(HostAuditEvent {
            host_run_id: self.host_run_id,
            instance_id: None,
            slot_id: None,
            actor: HostAuditActor::Local,
            action: HostAuditAction::SourceSwitch,
            rev: Some(record.selection_rev),
            credential_rev: None,
            outcome: HostAuditOutcome::Ok,
            elapsed_us: started.elapsed().as_micros() as u64,
        });
        Ok(record)
    }

    /// Begins a scoped source switch on `profile_id`, immediately pausing new dispatches on
    /// THIS profile while keeping unrelated profiles open (`14-existing-app-integration.md` §4).
    ///
    /// Returns both the [`SourceSwitchHandle`] and the non-secret `PendingSwitch` [`SourceIntentRecord`]
    /// that a host may durably persist before calling [`Self::complete_source_switch`].
    pub fn begin_source_switch(
        &self,
        profile_id: &ProfileId,
        expected_selection_rev: u64,
        target: SelectedSource,
    ) -> Result<(SourceSwitchHandle, SourceIntentRecord), NexusError> {
        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;
        let switch_id = SwitchId::from_bytes(random_id()?);
        let record =
            profile.begin_source_switch(&reg, expected_selection_rev, switch_id, target)?;
        self.subscriptions.notify_change();
        Ok((
            SourceSwitchHandle {
                host_run_id: self.host_run_id,
                profile_id: profile_id.clone(),
                switch_id,
            },
            record,
        ))
    }

    /// Waits up to `drain_deadline` for all in-flight dispatches on the switched profile to
    /// finish, then atomically commits the target source and opens new dispatches.
    ///
    /// Returns [`NexusError::ShutdownTimeout`] while keeping the profile in `PendingSwitch`
    /// if old legacy or managed dispatches have not drained yet.
    pub fn complete_source_switch(
        &self,
        handle: &SourceSwitchHandle,
        drain_deadline: ShutdownDeadline,
    ) -> Result<SourceIntentRecord, NexusError> {
        let started = std::time::Instant::now();
        if handle.host_run_id != self.host_run_id {
            return Err(NexusError::WrongTarget);
        }
        let profile = self.profile(&handle.profile_id)?;
        let reg = self.host_gate.register()?;
        let record = profile.complete_source_switch(
            &self.host_gate,
            &reg,
            handle.switch_id,
            drain_deadline,
        )?;
        self.subscriptions.notify_change();
        self.audit_log.record_best_effort(HostAuditEvent {
            host_run_id: self.host_run_id,
            instance_id: None,
            slot_id: None,
            actor: HostAuditActor::Local,
            action: HostAuditAction::SourceSwitch,
            rev: Some(record.selection_rev),
            credential_rev: None,
            outcome: HostAuditOutcome::Ok,
            elapsed_us: started.elapsed().as_micros() as u64,
        });
        Ok(record)
    }

    pub(crate) fn drain_source_switch_for_durable_commit(
        &self,
        handle: &SourceSwitchHandle,
        drain_deadline: ShutdownDeadline,
    ) -> Result<SourceIntentRecord, NexusError> {
        if handle.host_run_id != self.host_run_id {
            return Err(NexusError::WrongTarget);
        }
        let profile = self.profile(&handle.profile_id)?;
        let reg = self.host_gate.register()?;
        profile.drain_source_switch_for_durable_commit(
            &self.host_gate,
            &reg,
            handle.switch_id,
            drain_deadline,
        )
    }

    pub(crate) fn finalize_durable_source_switch(
        &self,
        handle: &SourceSwitchHandle,
        expected_next_selection_rev: u64,
    ) -> Result<SourceIntentRecord, NexusError> {
        let started = std::time::Instant::now();
        if handle.host_run_id != self.host_run_id {
            return Err(NexusError::WrongTarget);
        }
        let profile = self.profile(&handle.profile_id)?;
        let reg = self.host_gate.register()?;
        let record = profile.finalize_durable_source_switch(
            &reg,
            handle.switch_id,
            expected_next_selection_rev,
            true,
        )?;
        self.subscriptions.notify_change();
        self.audit_log.record_best_effort(HostAuditEvent {
            host_run_id: self.host_run_id,
            instance_id: None,
            slot_id: None,
            actor: HostAuditActor::Local,
            action: HostAuditAction::SourceSwitch,
            rev: Some(record.selection_rev),
            credential_rev: None,
            outcome: HostAuditOutcome::Ok,
            elapsed_us: started.elapsed().as_micros() as u64,
        });
        Ok(record)
    }

    /// Aborts an uncommitted pending source switch when the host proves original authority is intact.
    pub fn abort_source_switch_if_uncommitted(
        &self,
        handle: SourceSwitchHandle,
    ) -> Result<SourceIntentRecord, NexusError> {
        if handle.host_run_id != self.host_run_id {
            return Err(NexusError::WrongTarget);
        }
        let profile = self.profile(&handle.profile_id)?;
        let record = profile.abort_source_switch_if_uncommitted(handle.switch_id)?;
        self.subscriptions.notify_change();
        Ok(record)
    }

    /// Marks an interrupted or unknown switch outcome as `BlockedPendingConfirmation` so the
    /// profile never silently falls back to `Existing` (`14-existing-app-integration.md` §4).
    pub fn mark_source_switch_unknown(
        &self,
        handle: SourceSwitchHandle,
    ) -> Result<SourceIntentRecord, NexusError> {
        self.hold_interrupted_switch(handle, None, false)
    }

    /// <summary>中断时只阻断原配置的同一次切换，保留终态写入可能已占用的版本。</summary>
    pub(crate) fn hold_interrupted_switch(
        &self,
        handle: SourceSwitchHandle,
        reserved_rev: Option<u64>,
        durable: bool,
    ) -> Result<SourceIntentRecord, NexusError> {
        if handle.host_run_id != self.host_run_id {
            return Err(NexusError::WrongTarget);
        }
        let profile = self.profile(&handle.profile_id)?;
        let record = profile.mark_source_switch_unknown(handle.switch_id, reserved_rev, durable)?;
        self.subscriptions.notify_change();
        Ok(record)
    }

    /// <summary>按配置与切换互斥，先预约再读写来源。其他配置、目标停用和撤权无需等待该预留。</summary>
    pub(crate) fn reserve_source_snapshot(
        &self,
        profile_id: &ProfileId,
    ) -> Result<SourceSnapshotGuard<'_>, NexusError> {
        let profile = self.profile(profile_id)?;
        {
            let mut inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
            inner.ensure_source_idle()?;
            inner.source_snapshot_busy = true;
        }
        Ok(SourceSnapshotGuard {
            runtime: self,
            profile,
        })
    }

    /// Transitions `profile_id` into `BlockedPendingConfirmation` with `reason` without ever
    /// silently falling back to `Existing` (`14-existing-app-integration.md` §4).
    pub fn block_profile_pending_confirmation(
        &self,
        profile_id: &ProfileId,
        reason: BlockedConfirmationReason,
    ) -> Result<SourceIntentRecord, NexusError> {
        self.reserve_source_snapshot(profile_id)?.block(reason)
    }

    /// Applies a startup-restored [`SourceIntentState`] onto an idle profile (`18` §持久化与恢复 #4).
    /// <remarks>受管来源和未决切换须重新确认。当前选择已改变时拒绝用旧记录开放派发。</remarks>
    pub fn apply_restored_source_intent(
        &self,
        profile_id: &ProfileId,
        state: SourceIntentState,
        selection_rev: u64,
    ) -> Result<SourceIntentRecord, NexusError> {
        self.reserve_source_snapshot(profile_id)?
            .apply(state, selection_rev)
    }

    /// Optional explicit adoption of a legacy `Existing` entry into a new KeyNexus local slot
    /// (`14-existing-app-integration.md` §2).
    ///
    /// Drains all in-flight dispatches on `profile_id` first; prepares the new slot with
    /// `local_secret` before publishing; atomically publishes the new setting, slot, and active
    /// `Nexus` selection. If any step fails before publication, the original `Existing` path
    /// stays untouched.
    #[allow(clippy::too_many_arguments)]
    pub fn adopt_existing_entry(
        &self,
        profile_id: &ProfileId,
        expected_selection_rev: u64,
        drain_deadline: ShutdownDeadline,
        spec: LocalSettingSpec,
        local_secret: SecretInput<'_>,
        selected_model_index: usize,
        operation: OperationKind,
    ) -> Result<(RegisteredLocalSetting, SourceIntentRecord), NexusError> {
        spec.binding.validate()?;
        spec.access_policy.validate()?;
        for model in &spec.initial_models {
            model.validate_against(&spec.binding)?;
        }
        let selected_model = spec
            .initial_models
            .get(selected_model_index)
            .ok_or(NexusError::NoModelSelected)?;
        if !spec.binding.allowed_operations.contains(operation)
            || !selected_model.operations.contains(operation)
        {
            return Err(NexusError::OperationNotAllowed);
        }

        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;

        // Prepare new slot and setting completely outside profile/slots locks.
        {
            let slots_guard = self.slots.read().map_err(|_| NexusError::Unavailable)?;
            if slots_guard.len() >= MAX_SLOTS_PER_HOST {
                return Err(NexusError::LimitExceeded);
            }
        }
        let slot_reservation = self
            .issued_slot_ids
            .reserve()
            .map_err(|_| NexusError::LimitExceeded)?;
        let slot_id = SlotId::from_bytes(slot_reservation.id());
        let setting_reservation = self
            .issued_setting_ids
            .reserve()
            .map_err(|_| NexusError::LimitExceeded)?;
        let setting_id = SettingId::from_bytes(setting_reservation.id());
        let slot_spec = SlotSpec {
            profile_id: profile_id.clone(),
            binding_id: spec.binding.binding_id,
            provider_id: spec.binding.provider_id.clone(),
            endpoint_id: spec.binding.endpoint_id.clone(),
            slot_label: spec.slot_label,
            auth_mode: spec.binding.auth_mode,
            access_policy: spec.access_policy,
        };
        let slot = Arc::new(SlotCore::new(
            self.host_run_id,
            slot_id,
            slot_spec,
            Arc::clone(&self.host_gate),
        )?);
        let prepared_set = slot.prepare_local_set(0, local_secret, &self.write_pool)?;
        let _ = slot.set_local(&reg, prepared_set)?;

        let issued_models = IssuedIdRegistry::new(MAX_ISSUED_SLOT_IDS_PER_HOST);
        let mut model_map = BTreeMap::new();
        let mut model_entry_ids = Vec::with_capacity(spec.initial_models.len());
        for model_spec in spec.initial_models {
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
        let selected_model_id = model_entry_ids[selected_model_index];

        // Prepare `SettingEntry` completely outside locks & CommitPermit (`27` §1).
        let canonical_binding = spec.binding.clone();
        let setting_entry = SettingEntry::new_bound(
            setting_id,
            slot_id,
            spec.binding,
            SettingOwner::LocalHost,
            spec.label,
            model_map,
            issued_models,
        )?;

        // Gate and drain existing dispatches on this profile before publishing!
        let switch_id = SwitchId::from_bytes(random_id()?);
        {
            let mut inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
            let _permit = reg.try_permit()?;
            inner.ensure_source_idle()?;
            if inner.selection_rev != expected_selection_rev {
                return Err(NexusError::Conflict);
            }
            // PendingSwitch is observable during drain: its IDs must not be reused,
            // even if the switch later times out and restores the old selection.
            slot_reservation.commit();
            setting_reservation.commit();
            let pending = keynexus_types::SourceIntentState::PendingSwitch {
                switch_id,
                target: SelectedSource::Nexus {
                    setting_id,
                    model_entry_id: selected_model_id,
                    operation,
                },
            };
            inner.previous_before_switch =
                Some(std::mem::replace(&mut inner.source_state, pending));
        }

        // Wait for in-flight legacy dispatches on this profile to drain.
        let until = std::time::Instant::now().checked_add(drain_deadline.as_duration());
        let mut profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
        while profile_inner.in_flight_dispatches > 0 {
            if self.host_gate.is_stop_requested() {
                if let Some(prev) = profile_inner.previous_before_switch.take() {
                    profile_inner.source_state = prev;
                }
                return Err(NexusError::RuntimeStopping);
            }
            let remaining = match until {
                Some(end) => end.saturating_duration_since(std::time::Instant::now()),
                None => drain_deadline.as_duration(),
            };
            if remaining.is_zero() {
                // Uncommitted drain timeout: restore previous Existing state cleanly!
                if let Some(prev) = profile_inner.previous_before_switch.take() {
                    profile_inner.source_state = prev;
                }
                return Err(NexusError::ShutdownTimeout);
            }
            let (next_guard, timeout) = profile
                .dispatch_drained
                .wait_timeout(profile_inner, remaining)
                .map_err(|_| NexusError::Unavailable)?;
            profile_inner = next_guard;
            if self.host_gate.is_stop_requested() {
                if let Some(prev) = profile_inner.previous_before_switch.take() {
                    profile_inner.source_state = prev;
                }
                return Err(NexusError::RuntimeStopping);
            }
            if timeout.timed_out() && profile_inner.in_flight_dispatches > 0 {
                if let Some(prev) = profile_inner.previous_before_switch.take() {
                    profile_inner.source_state = prev;
                }
                return Err(NexusError::ShutdownTimeout);
            }
        }

        // Publish setting, slot, and Active(Nexus) selection atomically; restore previous
        // source_state on EVERY post-drain failure so the profile never wedges in PendingSwitch.
        let restore_prev = |pi: &mut crate::directory::ProfileInner| {
            if let Some(prev) = pi.previous_before_switch.take() {
                pi.source_state = prev;
            }
        };
        let mut slots_guard = match self.slots.write() {
            Ok(g) => g,
            Err(_) => {
                restore_prev(&mut profile_inner);
                return Err(NexusError::Unavailable);
            }
        };
        let mut bindings_guard = match self.slot_bindings.write() {
            Ok(g) => g,
            Err(_) => {
                restore_prev(&mut profile_inner);
                return Err(NexusError::Unavailable);
            }
        };
        if slots_guard.len() >= MAX_SLOTS_PER_HOST {
            restore_prev(&mut profile_inner);
            return Err(NexusError::LimitExceeded);
        }
        if profile_inner.settings.contains_key(&setting_id) {
            restore_prev(&mut profile_inner);
            return Err(NexusError::AlreadyExists);
        }
        let _permit = match reg.try_permit() {
            Ok(p) => p,
            Err(err) => {
                restore_prev(&mut profile_inner);
                return Err(err);
            }
        };
        let next_selection_rev = match profile_inner
            .selection_rev
            .checked_add(1)
            .filter(|&r| r < u64::MAX)
        {
            Some(r) => r,
            None => {
                restore_prev(&mut profile_inner);
                return Err(NexusError::Unavailable);
            }
        };
        profile_inner.settings.insert(setting_id, setting_entry);
        slots_guard.insert(slot_id, slot);
        bindings_guard.insert(slot_id, canonical_binding);
        profile_inner.selection_rev = next_selection_rev;
        let previous_source = profile_inner.previous_before_switch.take();
        let source_state = keynexus_types::SourceIntentState::Active(SelectedSource::Nexus {
            setting_id,
            model_entry_id: selected_model_id,
            operation,
        });
        profile_inner.source_state = source_state.clone();
        // 严格按 LIFO 释放短许可与写锁，再执行非秘密克隆与订阅通知。
        drop(_permit);
        drop(bindings_guard);
        drop(slots_guard);
        drop(profile_inner);
        drop(previous_source);

        let record = SourceIntentRecord {
            profile_id: profile_id.clone(),
            selection_rev: next_selection_rev,
            state: source_state,
        };
        self.subscriptions.notify_change();
        Ok((
            RegisteredLocalSetting {
                profile_id: profile_id.clone(),
                setting_id,
                slot_id,
                model_entry_ids,
            },
            record,
        ))
    }

    /// Unified host dispatch entry (`14-existing-app-integration.md` §3).
    ///
    /// Routes strictly to the single active source (`Existing`, `Nexus`, or `NoAuth`) without
    /// ever silently falling back across sources. Rejects when the profile is in `PendingSwitch`
    /// (`Busy`) or `BlockedPendingConfirmation` (`Forbidden`).
    pub fn begin_dispatch(&self, profile_id: &ProfileId) -> Result<DispatchedRoute, NexusError> {
        let profile = self.profile(profile_id)?;
        let registration = self.host_gate.register()?;
        let (selection_rev, source, resolved, profile_dispatch) =
            profile.acquire_dispatch_source()?;
        match source {
            SelectedSource::Existing(target) => {
                Ok(DispatchedRoute::Existing(ExistingDispatchHandle {
                    host_run_id: self.host_run_id,
                    profile_id: profile_id.clone(),
                    selection_rev,
                    target,
                    _registration: registration,
                    _profile_dispatch: profile_dispatch,
                }))
            }
            SelectedSource::NoAuth(target) => Ok(DispatchedRoute::NoAuth(NoAuthDispatchHandle {
                host_run_id: self.host_run_id,
                profile_id: profile_id.clone(),
                selection_rev,
                target,
                _registration: registration,
                _profile_dispatch: profile_dispatch,
            })),
            SelectedSource::Nexus { .. } => {
                let resolved = resolved.ok_or(NexusError::NoModelSelected)?;
                let attempt = self.build_prepared_attempt(
                    profile_id,
                    registration,
                    profile_dispatch,
                    resolved,
                    None,
                    None,
                )?;
                Ok(DispatchedRoute::Nexus(attempt))
            }
        }
    }

    /// Registers a host-approved route group on `profile_id` for explicit `FollowRouteGroup`
    /// conversations (`21-conversation-continuity.md` §3.2).
    pub fn register_route_group(
        &self,
        profile_id: &ProfileId,
        leaves: Vec<ConversationLeaf>,
    ) -> Result<RouteGroupSnapshot, NexusError> {
        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;
        let snap = profile.register_route_group(&reg, leaves)?;
        self.subscriptions.notify_change();
        Ok(snap)
    }

    /// Publishes a pure preference/order update on a route group: advances `route_rev` while
    /// preserving every existing `RouteMemberUseId` so active turns finish on their pinned leaf
    /// while new user turns pick the new top preference (`21` §3.2, §3.4).
    pub fn reorder_route_group_preferences(
        &self,
        profile_id: &ProfileId,
        group_id: RouteGroupId,
        ordered_member_use_ids: &[RouteMemberUseId],
    ) -> Result<RouteGroupSnapshot, NexusError> {
        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;
        let snap =
            profile.reorder_route_group_preferences(&reg, group_id, ordered_member_use_ids)?;
        self.subscriptions.notify_change();
        Ok(snap)
    }

    /// Removes a member from a route group, permanently invalidating its `RouteMemberUseId`
    /// so active turns bound to that member are immediately blocked (`21` §3.2).
    pub fn remove_route_group_member(
        &self,
        profile_id: &ProfileId,
        group_id: RouteGroupId,
        member_use_id: RouteMemberUseId,
    ) -> Result<RouteGroupSnapshot, NexusError> {
        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;
        let snap = profile.remove_route_group_member(&reg, group_id, member_use_id)?;
        self.subscriptions.notify_change();
        Ok(snap)
    }

    /// Adds a member leaf to a route group with a brand-new `RouteMemberUseId` (never revives
    /// previously removed member IDs).
    pub fn add_route_group_member(
        &self,
        profile_id: &ProfileId,
        group_id: RouteGroupId,
        leaf: ConversationLeaf,
        priority: u32,
    ) -> Result<(RouteMemberUseId, RouteGroupSnapshot), NexusError> {
        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;
        let res = profile.add_route_group_member(&reg, group_id, leaf, priority)?;
        self.subscriptions.notify_change();
        Ok(res)
    }

    /// Returns a non-secret snapshot of a route group.
    pub fn route_group_snapshot(
        &self,
        profile_id: &ProfileId,
        group_id: RouteGroupId,
    ) -> Result<RouteGroupSnapshot, NexusError> {
        self.profile(profile_id)?.route_group_snapshot(group_id)
    }

    /// Creates a new conversation with its own independent selection scope (`FixedLeaf` or
    /// `FollowRouteGroup`), decoupled from the shared workspace default (`21` §3.1).
    pub fn create_conversation(
        &self,
        profile_id: &ProfileId,
        target_mode: ConversationTargetMode,
    ) -> Result<ConversationId, NexusError> {
        self.create_conversation_inner(profile_id, ConversationSource::Explicit(target_mode))
    }

    /// <summary>按当前工作区的受管选择创建固定对话。借用本运行期的选择快照，
    /// 成功后对话独立持有目标，调用方在结清后调用 [`Self::close_conversation`] 释放名额。</summary>
    /// <remarks>运行期不符返回 WrongTarget，来源切换中返回 Busy，选择版本或目标不符返回 Conflict。
    /// 没有受管选择时返回 NoModelSelected。目标不可用时返回当前核验错误，失败不登记对话。
    /// 快照不授权发送，开轮与每次准入仍需复核。</remarks>
    pub fn create_conversation_from_selection(
        &self,
        selection: &SelectionSnapshot,
    ) -> Result<ConversationId, NexusError> {
        if selection.host_run_id != self.host_run_id {
            return Err(NexusError::WrongTarget);
        }
        self.create_conversation_inner(
            &selection.profile_id,
            ConversationSource::Workspace(selection),
        )
    }

    /// <summary>按对话、配置、宿主短许可的顺序，在目标核验和登记之间保持配置锁。</summary>
    fn create_conversation_inner(
        &self,
        profile_id: &ProfileId,
        source: ConversationSource<'_>,
    ) -> Result<ConversationId, NexusError> {
        let profile = self.profile(profile_id)?;
        let reg = self.host_gate.register()?;
        let id = ConversationId::from_bytes(next_attempt_bytes(self.host_run_id)?);
        let mut conversations = self
            .conversations
            .inner
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        let current = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let mode = match source {
            ConversationSource::Explicit(mode) => mode,
            ConversationSource::Workspace(expected) => {
                current.ensure_source_idle()?;
                // 即使默认目标从 A 改成 B 又改回 A，也不能用第一次的快照创建对话。
                let selected = current.selected_nexus_target();
                if current.selection_rev != expected.selection_rev || selected != expected.selected
                {
                    return Err(NexusError::Conflict);
                }
                let selected = selected.ok_or(NexusError::NoModelSelected)?;
                ConversationTargetMode::FixedLeaf(ConversationLeaf {
                    setting_id: selected.setting_id,
                    model_entry_id: selected.model_entry_id,
                    operation: selected.operation,
                })
            }
        };
        TurnCandidate::resolve(&current, mode)?;
        ConversationManager::insert_conversation(
            &mut conversations,
            &reg,
            id,
            profile_id.clone(),
            mode,
        )
    }

    /// Closes a settled conversation and frees its bounded table entry.
    /// <summary>仅可关闭空闲或已阻断的对话。活动或排空中的回合返回 [`NexusError::Busy`]，保留对话及其票据。</summary>
    /// <remarks>请先完成回合，或取消回合并结清所有步骤和工具。对话不存在时返回 [`NexusError::NotFound`]。</remarks>
    pub fn close_conversation(&self, conversation_id: ConversationId) -> Result<(), NexusError> {
        self.conversations.close_conversation(conversation_id)
    }

    /// Returns the non-secret UI/observability state for `conversation_id`.
    pub fn conversation_state(
        &self,
        conversation_id: ConversationId,
    ) -> Result<ConversationUiState, NexusError> {
        self.conversations.conversation_state(conversation_id)
    }

    /// Opens a new user turn on an idle conversation, binding the exact target leaf, `dispatchRev`,
    /// `useAuthId`, live `credentialRev`, and (when following a group) `routeRev` + `routeMemberUseId`
    /// under strict `ConversationManager -> ProfileDirectory -> single SlotCore -> CommitPermit(s)`
    /// ordering without copying secret bytes (`21-conversation-continuity.md` §3.3).
    /// <summary>无可提交的下一历史版本时返回 [`NexusError::Unavailable`]，不启动新轮或消费同意。</summary>
    pub fn open_conversation_turn(
        &self,
        conversation_id: ConversationId,
    ) -> Result<TurnBindingSnapshot, NexusError> {
        let host_reg = self.host_gate.register()?;
        let turn_id = TurnId::from_bytes(next_attempt_bytes(self.host_run_id)?);
        let mut tools = Vec::new();
        tools
            .try_reserve_exact(MAX_TOOL_ACTIONS_PER_TURN)
            .map_err(|_| NexusError::CapacityExhausted)?;

        // 开轮时预留独立信号，避免在准入或封闭路径分配。新轮不复用旧信号。
        let sealed = Arc::new(AtomicBool::new(false));

        // Step 1: Peek profile & target under ConversationManager lock. Keep it through publication.
        let mut conv_inner = self
            .conversations
            .inner
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        let conv = ConversationManager::check_can_open_turn(&conv_inner, conversation_id)?;
        let profile = self.profile(&conv.profile_id)?;

        // Step 2 & 3 in ONE continuous `profile.inner` critical section (zero unlock/relock TOCTOU!)
        // maintaining strict `ConversationManager -> ProfileDirectory -> active_control / single SlotCore`
        // lock order (`21-conversation-continuity.md` §3.3).
        let profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let candidate = TurnCandidate::resolve(&profile_inner, conv.target_mode)?;
        let resolved = &candidate.target;
        let slot = self.prepare_turn_slot(resolved)?;
        // 在短许可前准备返回值与内部快照。占位版本不对外可见，只在槽内填写真实版本。
        let mut binding = TurnBindingSnapshot {
            host_run_id: self.host_run_id,
            conversation_id,
            turn_id,
            profile_id: conv.profile_id.clone(),
            conversation_selection_rev: conv.selection_rev,
            setting_id: resolved.setting_id,
            model_entry_id: resolved.model_entry_id,
            provider_model_id: resolved.provider_model_id.clone(),
            slot_id: resolved.slot_id,
            binding_id: resolved.binding_id,
            destination: resolved.destination.clone(),
            operation: resolved.operation,
            dispatch_rev: resolved.dispatch_rev,
            use_auth_id: resolved.use_authority.use_auth_id(),
            credential_rev: 0,
            route_group_id: candidate.group_id,
            route_rev: candidate.route_rev,
            route_member_use_id: candidate.member_use_id,
        };
        let mut stored = binding.clone();
        let conv = conv_inner
            .conversations
            .get_mut(&conversation_id)
            .ok_or(NexusError::NotFound)?;
        let guard = slot.lock(&host_reg)?;
        let recipient = candidate.recipient(guard.credential_rev());

        // Step 4: Enforce key-rotation & cross-recipient migration boundaries (`21` §3.5, §4).
        let approved = conv.approved_next_recipient.take();
        let previous = conv.last_committed_target;
        // Same setting/model/binding/slot, but credential rotated! 同一目标换钥必须先确认新上下文；
        // 若已对当前精确凭证版本明确批准迁移或下一轮同意，则消费该批准并放行。
        if previous.is_some_and(|prev| {
            prev.same_recipient(&recipient.identity)
                && prev.credential_rev != recipient.identity.credential_rev
        }) && approved != Some(recipient)
        {
            conv.turn_state = TurnState::Blocked {
                reason: TurnBlockedReason::KeyRotated,
            };
            return Err(NexusError::Conflict);
        }
        // Different target/recipient with prior settled history: requires explicit data consent!
        // 即使上次恢复选择了新上下文，随后明确批准的本地摘要也只能交给批准的目标。
        let needs_consent = conv.settled_history_rev > 0
            && previous.is_some_and(|prev| !prev.same_recipient(&recipient.identity));
        if (needs_consent || approved.is_some()) && approved != Some(recipient) {
            conv.turn_state = TurnState::Blocked {
                reason: TurnBlockedReason::MigrationPendingConfirmation,
            };
            return Err(NexusError::Forbidden);
        }

        // Step 5: Commit turn binding under short host CommitPermit so `stop()` seals cleanly.
        binding.credential_rev = guard.credential_rev();
        stored.credential_rev = binding.credential_rev;
        conv.turn_state = TurnState::Active { turn_id };
        conv.active_turn = Some(ActiveTurnState {
            binding: stored,
            in_flight_steps: 0,
            tool_actions: tools,
            sealed_reason: None,
            sealed,
        });
        Ok(binding)
    }

    /// Prepares one verified model dispatch step inside an active conversation turn (`21` §3.3-3.5).
    ///
    /// Keeps the turn pinned to its exact opened leaf, `dispatchRev`, `useAuthId`, `routeMemberUseId`,
    /// and `credentialRev`. Pure preference reorders on the route group do NOT block follow-up steps
    /// on the pinned leaf; key rotation, revocation, model disable, or member removal IMMEDIATELY
    /// seals the turn and refuses the step.
    pub fn prepare_turn_step(
        &self,
        conversation_id: ConversationId,
        turn_id: TurnId,
    ) -> Result<PreparedAttempt, NexusError> {
        let registration = self.host_gate.register()?;
        let mut conv_inner = self
            .conversations
            .inner
            .lock()
            .map_err(|_| NexusError::Unavailable)?;

        let conv = conv_inner
            .conversations
            .get_mut(&conversation_id)
            .ok_or(NexusError::NotFound)?;
        if conv.turn_state != (TurnState::Active { turn_id }) {
            return Err(NexusError::Forbidden);
        }
        let active = conv.active_turn.as_mut().ok_or(NexusError::Forbidden)?;
        let binding = &active.binding;
        if binding.turn_id != turn_id || active.sealed_reason.is_some() {
            return Err(NexusError::Forbidden);
        }
        let profile_id = binding.profile_id.clone();
        let profile = self.profile(&profile_id)?;
        let mut profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let next_dispatches = profile_inner
            .in_flight_dispatches
            .checked_add(1)
            .ok_or(NexusError::CapacityExhausted)?;
        let next_steps = active
            .in_flight_steps
            .checked_add(1)
            .ok_or(NexusError::CapacityExhausted)?;
        let mut reason = TurnBlockedReason::AuthorityRevoked;
        let prepared = (|| {
            // Re-verify pinned leaf + route member ID and capture live `prepared_route_rev` under profile lock.
            let candidate = TurnCandidate::pinned(&profile_inner, binding)?;
            let slot = self.slot(candidate.target.slot_id)?;
            let (slot_state, _) = slot.state_and_credential_rev()?;
            let required_use_grant = required_use_grant_of(candidate.target.use_authority);
            let control = if slot_state == SlotStateKind::Leased || required_use_grant.is_some() {
                let (control_runtime, control_registration, control_attempt_lease, clock_guard) =
                    self.reserve_control_for_grant(required_use_grant)?;
                Some(PreparedControlAttempt {
                    control_runtime,
                    control_registration,
                    _control_attempt_lease: control_attempt_lease,
                    clock_guard,
                    required_use_grant: required_use_grant.map(|(_, gid)| gid),
                })
            } else {
                None
            };
            let attempt_lease = self.attempt_pool.try_reserve()?;
            let attempt_id = AttemptId::from_bytes(next_attempt_bytes(self.host_run_id)?);
            // 活动或排空回合禁止改选，旧回合尝试会先被回合身份检查拦截。
            // 叶子解析默认带出工作区版本，回合步骤和同轮续试必须沿用开轮时的对话版本。
            // 对话选择版本比对提供额外防线，避免工作区选择变更改写已开轮的绑定。
            let mut resolved = candidate.target.to_owned();
            resolved.selection_rev = binding.conversation_selection_rev;
            let route_rev = candidate.route_rev;
            let verified = VerifiedDestinationRef {
                host_run_id: self.host_run_id,
                slot_id: resolved.slot_id,
                binding_id: resolved.binding_id,
            };
            let ctx = control.as_ref().map(|c| ControlAdmissionContext {
                control_registration: &c.control_registration,
                control_runtime: c.control_runtime,
                clock: &c.clock_guard,
                required_use_grant: c.required_use_grant,
            });
            // Verify slot credential has NOT rotated or been revoked before handing out PreparedAttempt.
            let guard = slot.lock_for_turn_commit(&registration, ctx, verified)?;
            if guard.credential_rev() != binding.credential_rev {
                reason = TurnBlockedReason::KeyRotated;
                return Err(NexusError::Conflict);
            }
            // 两项计数在同一个短许可内完成，随后由各自的令牌负责归还；此后构造 PreparedAttempt 不再失败。
            profile_inner.in_flight_dispatches = next_dispatches;
            active.in_flight_steps = next_steps;
            drop(guard);
            Ok((resolved, route_rev, control, attempt_lease, attempt_id))
        })();
        drop(profile_inner);
        let (resolved, prepared_route_rev, control, attempt_lease, attempt_id) = match prepared {
            Ok(prepared) => prepared,
            Err(err) => {
                self.seal_turn_after_recheck_error(
                    &mut conv_inner,
                    conversation_id,
                    turn_id,
                    err,
                    reason,
                );
                return Err(err);
            }
        };
        // Incremented active_turn.in_flight_steps above. Construct RAII TurnStepPin outside the slot lock.
        let profile_dispatch = crate::directory::ProfileDispatchToken::new(Arc::clone(profile));
        let credential_rev = binding.credential_rev;
        let pin = TurnStepPin {
            conversation_id,
            turn_id,
            pinned_credential_rev: binding.credential_rev,
            route_group_id: binding.route_group_id,
            prepared_route_rev,
            route_member_use_id: binding.route_member_use_id,
            sealed: Arc::clone(&active.sealed),
            _step_token: TurnStepToken::new(
                Arc::clone(&self.conversations),
                conversation_id,
                turn_id,
            ),
        };
        drop(conv_inner);

        Ok(PreparedAttempt {
            host_run_id: self.host_run_id,
            attempt_id,
            profile_id,
            setting_id: resolved.setting_id,
            model_entry_id: resolved.model_entry_id,
            provider_model_id: resolved.provider_model_id,
            slot_id: resolved.slot_id,
            binding_id: resolved.binding_id,
            destination: resolved.destination,
            operation: resolved.operation,
            selection_rev: resolved.selection_rev,
            dispatch_rev: resolved.dispatch_rev,
            use_auth_id: resolved.use_authority.use_auth_id(),
            credential_rev: Some(credential_rev),
            registration,
            _attempt_lease: attempt_lease,
            _profile_dispatch: profile_dispatch,
            control,
            turn_pin: Some(pin),
            admission: keynexus_core::AttemptAdmission::default(),
        })
    }

    /// Registers a tool call action inside an active turn after re-verifying the turn's pinned
    /// credential and authority (`21` §3.3, §3.5).
    ///
    /// Refuses to start new tool actions if the turn is cancelled, draining, blocked, or if the
    /// slot key rotated or lost authority since turn open!
    /// <summary>成功登记后必须回报终态，关停会等待尚未结算的工具。每轮最多登记 32 个动作。</summary>
    pub fn register_turn_tool_action(
        &self,
        conversation_id: ConversationId,
        turn_id: TurnId,
    ) -> Result<ToolActionId, NexusError> {
        let host_reg = self.host_gate.register()?;
        let mut inner = self
            .conversations
            .inner
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        let conv = inner
            .conversations
            .get_mut(&conversation_id)
            .ok_or(NexusError::NotFound)?;
        if conv.turn_state != (TurnState::Active { turn_id }) {
            return Err(NexusError::Forbidden);
        }
        let active = conv.active_turn.as_mut().ok_or(NexusError::Forbidden)?;
        let binding = &active.binding;
        if binding.turn_id != turn_id || active.sealed_reason.is_some() {
            return Err(NexusError::Forbidden);
        }
        let action_id = ToolActionId::from_bytes(next_attempt_bytes(self.host_run_id)?);
        let profile = self.profile(&binding.profile_id)?;
        let profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let mut reason = TurnBlockedReason::AuthorityRevoked;
        let registered = (|| {
            let candidate = TurnCandidate::pinned(&profile_inner, binding)?;
            let slot = self.prepare_turn_slot(&candidate.target)?;
            let guard = slot.lock(&host_reg)?;
            if guard.credential_rev() != binding.credential_rev {
                reason = TurnBlockedReason::KeyRotated;
                return Err(NexusError::Conflict);
            }
            // <summary>先核验原轮，再拒绝超额动作。单纯满额不封闭回合，也不占用登记。</summary>
            if active.tool_actions.len() >= MAX_TOOL_ACTIONS_PER_TURN {
                return Ok(None);
            }
            // 开轮已为所有工具预留空间。先在槽锁内提交，再把许可借用的登记移入原位置。
            let index = active.tool_actions.len();
            active.tool_actions.push(TurnTool {
                id: action_id,
                outcome: ToolActionOutcome::InFlight,
                registration: None,
            });
            Ok(Some(index))
        })();
        drop(profile_inner);
        match registered {
            Ok(None) => Err(NexusError::LimitExceeded),
            Ok(Some(index)) => {
                active.tool_actions[index].registration = Some(host_reg);
                Ok(action_id)
            }
            Err(err) => {
                self.seal_turn_after_recheck_error(
                    &mut inner,
                    conversation_id,
                    turn_id,
                    err,
                    reason,
                );
                Err(err)
            }
        }
    }

    /// Settles a registered tool action inside its exact original turn (allowed in `Active` or
    /// `Draining`; rejects duplicate settlement or cross-turn callbacks).
    pub fn settle_turn_tool_action(
        &self,
        conversation_id: ConversationId,
        turn_id: TurnId,
        action_id: ToolActionId,
        outcome: ToolActionOutcome,
    ) -> Result<TurnState, NexusError> {
        self.conversations
            .settle_tool_action(conversation_id, turn_id, action_id, outcome)
    }

    /// Cancels an active turn: immediately seals entry and transitions to `Draining` (or directly
    /// to `Blocked(Cancelled)` once all steps and tools settle). Never marks the turn complete.
    /// <summary>封闭原轮并通知该轮已准备或已准入的尝试。调用方仍需清理并结算已交接的工作。</summary>
    pub fn cancel_conversation_turn(
        &self,
        conversation_id: ConversationId,
        turn_id: TurnId,
    ) -> Result<TurnState, NexusError> {
        self.conversations.cancel_turn(conversation_id, turn_id)
    }

    /// Marks an active turn's downstream delivery as unknown, blocking auto-replay and unsafe migration.
    pub fn mark_turn_delivery_unknown(
        &self,
        conversation_id: ConversationId,
        turn_id: TurnId,
    ) -> Result<TurnState, NexusError> {
        self.conversations
            .mark_delivery_unknown(conversation_id, turn_id)
    }

    /// Completes an active turn once all steps and tool actions have settled without unknown outcomes.
    /// <summary>成功完成须取得宿主提交许可。停止先关闭许可时返回 `RuntimeStopping`，不提交历史。</summary>
    /// <remarks>登记满额时返回 `CapacityExhausted`，回合不变。已登记的工具仍可通过原入口结算。</remarks>
    pub fn complete_conversation_turn(
        &self,
        conversation_id: ConversationId,
        turn_id: TurnId,
    ) -> Result<u64, NexusError> {
        let registration = self.host_gate.register()?;
        self.conversations
            .complete_turn(&registration, conversation_id, turn_id)
    }

    /// Explicitly confirms a blocked conversation checkpoint (e.g. after key rotation, cancel,
    /// revocation, or unknown delivery) to return the conversation to `Idle`.
    /// <summary>改选版本耗尽时返回 [`NexusError::Unavailable`]，保留原目标、阻断与提议；不改选的确认不消耗版本。</summary>
    pub fn acknowledge_blocked_turn_checkpoint(
        &self,
        conversation_id: ConversationId,
        target_mode_override: Option<ConversationTargetMode>,
        start_fresh_upstream_context: bool,
    ) -> Result<u64, NexusError> {
        let reg = self.host_gate.register()?;
        let mut inner = self
            .conversations
            .inner
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        // <summary>改选与创建对话采用相同锁序。保持配置锁直到原阻断与新选择一起提交。</summary>
        let profile;
        let profile_inner;
        if let Some(mode) = target_mode_override {
            let conv = inner
                .conversations
                .get(&conversation_id)
                .ok_or(NexusError::NotFound)?;
            profile = self.profile(&conv.profile_id)?;
            profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
            TurnCandidate::resolve(&profile_inner, mode)?;
        }
        ConversationManager::acknowledge_blocked_checkpoint(
            &mut inner,
            &reg,
            conversation_id,
            target_mode_override,
            start_fresh_upstream_context,
        )
    }

    /// Explicitly grants one-turn data-migration consent for sending prior conversation history
    /// to a new recipient (such as a newly top-ranked `FollowRouteGroup` member).
    /// <summary>仅在空闲或等待迁移确认时批准当前候选。开轮复核版本后消费本次同意。</summary>
    pub fn approve_next_turn_recipient_consent(
        &self,
        conversation_id: ConversationId,
        setting_id: SettingId,
        model_entry_id: ModelEntryId,
        binding_id: keynexus_types::BindingId,
        operation: OperationKind,
    ) -> Result<(), NexusError> {
        let reg = self.host_gate.register()?;
        let mut inner = self
            .conversations
            .inner
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        let conv = inner
            .conversations
            .get_mut(&conversation_id)
            .ok_or(NexusError::NotFound)?;
        if conv.active_turn.is_some() || conv.pending_proposal.is_some() {
            return Err(NexusError::Busy);
        }
        if !matches!(
            conv.turn_state,
            TurnState::Idle
                | TurnState::Blocked {
                    reason: TurnBlockedReason::MigrationPendingConfirmation
                }
        ) {
            return Err(NexusError::Forbidden);
        }
        let profile = self.profile(&conv.profile_id)?;
        let profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let candidate = TurnCandidate::resolve(&profile_inner, conv.target_mode)?;
        if candidate.target.binding_id != binding_id {
            return Err(NexusError::DestinationMismatch);
        }
        if candidate.target.setting_id != setting_id
            || candidate.target.model_entry_id != model_entry_id
            || candidate.target.operation != operation
        {
            return Err(NexusError::Conflict);
        }
        let slot = self.prepare_turn_slot(&candidate.target)?;
        let guard = slot.lock(&reg)?;
        ConversationManager::approve_next_turn_recipient_consent(
            conv,
            candidate.recipient(guard.credential_rev()),
        );
        Ok(())
    }

    /// Creates a pending switch/migration proposal for `conversation_id` (replaces any earlier
    /// unapplied proposal on this conversation).
    /// <summary>目标必须可用且具有可核验的凭证。空上下文免除历史同意，仍需核验目标。</summary>
    pub fn propose_conversation_switch(
        &self,
        conversation_id: ConversationId,
        target_mode: ConversationTargetMode,
        context_policy: MigrationContextPolicy,
        explicit_data_consent: bool,
    ) -> Result<MigrationProposal, NexusError> {
        self.propose_conversation_switch_with_deadline(
            conversation_id,
            target_mode,
            context_policy,
            explicit_data_consent,
            None,
        )
    }

    /// Creates a pending switch/migration proposal with an optional monotonic expiry `deadline_ms`
    /// (`21-conversation-continuity.md` §4, `07-validation.md` G19).
    pub fn propose_conversation_switch_with_deadline(
        &self,
        conversation_id: ConversationId,
        target_mode: ConversationTargetMode,
        context_policy: MigrationContextPolicy,
        explicit_data_consent: bool,
        deadline_ms: Option<u64>,
    ) -> Result<MigrationProposal, NexusError> {
        context_policy.validate()?;
        let reg = self.host_gate.register()?;
        let proposal_id = MigrationProposalId::from_bytes(next_attempt_bytes(self.host_run_id)?);
        let mut inner = self
            .conversations
            .inner
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        let conv = inner
            .conversations
            .get_mut(&conversation_id)
            .ok_or(NexusError::NotFound)?;
        let profile = self.profile(&conv.profile_id)?;
        let profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let candidate = TurnCandidate::resolve(&profile_inner, target_mode)?;
        let slot = self.prepare_turn_slot(&candidate.target)?;
        let proposal = MigrationProposal {
            proposal_id,
            conversation_id,
            expected_selection_rev: conv.selection_rev,
            settled_history_rev: conv.settled_history_rev,
            target_mode,
            target_route_rev: candidate.route_rev,
            context_policy,
            explicit_data_consent,
            deadline_ms,
        };
        let stored = proposal.clone();
        let retired = {
            let guard = slot.lock(&reg)?;
            ConversationManager::propose_switch(
                conv,
                stored,
                candidate.recipient(guard.credential_rev()),
            )
        };
        drop(profile_inner);
        drop(inner);
        drop(retired);
        Ok(proposal)
    }

    /// Cancels a pending conversation switch proposal without disturbing the active target.
    pub fn cancel_conversation_switch(
        &self,
        conversation_id: ConversationId,
        proposal_id: MigrationProposalId,
    ) -> Result<bool, NexusError> {
        self.conversations
            .cancel_switch(conversation_id, proposal_id)
    }

    /// Applies a pending conversation switch proposal only at a safe settled boundary
    /// (`TurnState::Idle`, zero in-flight steps/tools, matching `selection_rev` and
    /// `settled_history_rev`, verified target, and explicit data consent when transferring history).
    /// <summary>回合忙时保留提议。进入空闲边界后只核验一次，目标失效或缺少同意须重新提议。</summary>
    pub fn apply_conversation_switch(
        &self,
        conversation_id: ConversationId,
        proposal_id: MigrationProposalId,
    ) -> Result<u64, NexusError> {
        self.apply_conversation_switch_inner(conversation_id, proposal_id, None)
    }

    /// Applies a pending conversation switch proposal at monotonic timestamp `now_ms`, rejecting
    /// and clearing expired proposals (`now_ms >= deadline_ms`) with [`NexusError::Forbidden`].
    pub fn apply_conversation_switch_at(
        &self,
        conversation_id: ConversationId,
        proposal_id: MigrationProposalId,
        now_ms: u64,
    ) -> Result<u64, NexusError> {
        self.apply_conversation_switch_inner(conversation_id, proposal_id, Some(now_ms))
    }

    fn apply_conversation_switch_inner(
        &self,
        conversation_id: ConversationId,
        proposal_id: MigrationProposalId,
        now_ms: Option<u64>,
    ) -> Result<u64, NexusError> {
        let reg = self.host_gate.register()?;
        let mut conv_inner = self
            .conversations
            .inner
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        let conv = conv_inner
            .conversations
            .get_mut(&conversation_id)
            .ok_or(NexusError::NotFound)?;
        let pending = conv
            .pending_proposal
            .as_ref()
            .filter(|p| p.proposal.proposal_id == proposal_id)
            .ok_or(NexusError::Forbidden)?;
        let proposal = &pending.proposal;

        // Fail closed if a proposal carries a deadline and the caller omitted `now_ms`,
        // or if `now_ms >= deadline_ms` (`21-conversation-continuity.md` §4, G19).
        if let Some(deadline) = proposal.deadline_ms {
            match now_ms {
                Some(now) if now < deadline => {}
                _ => {
                    conv.pending_proposal = None;
                    return Err(NexusError::Forbidden);
                }
            }
        }

        // Must be at a safe settled boundary: no active or draining turn, no unsettled tools!
        if conv.active_turn.is_some()
            || matches!(
                conv.turn_state,
                TurnState::Active { .. } | TurnState::Draining { .. }
            )
        {
            return Err(NexusError::Busy);
        }
        if matches!(conv.turn_state, TurnState::Blocked { .. }) {
            return Err(NexusError::Forbidden);
        }
        // 仅消费已匹配且到达安全边界的提议。目标被禁用或撤权时也不能留下可重试的批准。
        let pending = conv.pending_proposal.take().ok_or(NexusError::Forbidden)?;
        let proposal = &pending.proposal;
        if conv.selection_rev != proposal.expected_selection_rev
            || conv.settled_history_rev != proposal.settled_history_rev
        {
            return Err(NexusError::Conflict);
        }

        // Verify target leaf/group is still valid under profile lock.
        let profile = self.profile(&conv.profile_id)?;
        let profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let candidate = TurnCandidate::resolve(&profile_inner, proposal.target_mode)?;
        let slot = self.prepare_turn_slot(&candidate.target)?;

        // Explicit data consent required when transferring prior history to a different target!
        let transferring_history = matches!(
            proposal.context_policy,
            MigrationContextPolicy::ApprovedLocalSummary { .. }
        ) && conv.settled_history_rev > 0;
        if transferring_history && !proposal.explicit_data_consent {
            return Err(NexusError::Forbidden);
        }

        let next_sel_rev = next_conversation_rev(conv.selection_rev)?;
        let guard = slot.lock(&reg)?;
        let current = candidate.recipient(guard.credential_rev());
        if current != pending.recipient {
            // 已确认的版本不会复活。清除旧提议，保留原对话选择和已结算历史。
            return Err(NexusError::Conflict);
        }
        conv.target_mode = proposal.target_mode;
        conv.selection_rev = next_sel_rev;
        if matches!(
            proposal.context_policy,
            MigrationContextPolicy::EmptyContext
        ) {
            conv.last_committed_target = None;
        }
        conv.approved_next_recipient = transferring_history.then_some(current);
        drop(guard);
        drop(profile_inner);
        drop(conv_inner);
        drop(pending);
        Ok(next_sel_rev)
    }

    /// <summary>签发前复核回合固定目标、当前权限和槽内凭证版本，核验通过后才占用有界票据容量。</summary>
    /// <remarks>签发和消费须使用同一单调时钟。早于签发或已到截止的消费均拒绝并清退该票据。</remarks>
    /// <remarks>失权或换钥会封闭回合并清除该轮票据。容量耗尽只拒绝新票据，并保留仍有效的活动回合。</remarks>
    pub fn issue_conditional_turn_ticket(
        &self,
        conversation_id: ConversationId,
        turn_id: TurnId,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<ConditionalTurnTicket, NexusError> {
        if ttl_ms == 0 {
            return Err(NexusError::InvalidArgument);
        }
        let deadline_ms = now_ms
            .checked_add(ttl_ms)
            .ok_or(NexusError::InvalidArgument)?;
        let reg = self.host_gate.register()?;
        let ticket_id = ConditionalTurnTicketId::from_bytes(random_id()?);
        let mut conv_inner = self
            .conversations
            .inner
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        let (profile_id, binding) = {
            let conv = conv_inner
                .conversations
                .get(&conversation_id)
                .ok_or(NexusError::NotFound)?;
            if conv.turn_state != (TurnState::Active { turn_id }) {
                return Err(NexusError::Forbidden);
            }
            let active = conv.active_turn.as_ref().ok_or(NexusError::Forbidden)?;
            if active.binding.turn_id != turn_id || active.sealed_reason.is_some() {
                return Err(NexusError::Forbidden);
            }
            (conv.profile_id.clone(), active.binding.clone())
        };
        let profile = self.profile(&profile_id)?;
        let profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let candidate = match TurnCandidate::pinned(&profile_inner, &binding) {
            Ok(candidate) => candidate,
            Err(err) => {
                self.seal_turn_after_recheck_error(
                    &mut conv_inner,
                    conversation_id,
                    turn_id,
                    err,
                    TurnBlockedReason::AuthorityRevoked,
                );
                return Err(err);
            }
        };
        let slot = match self.prepare_turn_slot(&candidate.target) {
            Ok(slot) => slot,
            Err(err) => {
                self.seal_turn_after_recheck_error(
                    &mut conv_inner,
                    conversation_id,
                    turn_id,
                    err,
                    TurnBlockedReason::AuthorityRevoked,
                );
                return Err(err);
            }
        };
        if self.host_gate.is_stop_requested() {
            return Err(NexusError::RuntimeStopping);
        }
        // 在核验回合与槽位有效且宿主未停机后，再在槽内短许可之前清理过期票据，
        // 避免无效请求或关停路径误改共享票据表，也不在短许可内释放字符串。
        conv_inner
            .conditional_tickets
            .retain(|item| now_ms < item.ticket.deadline_ms);
        // 在槽内短许可前完成票据正文和存储副本，避免短许可内复制字符串或分配容器。
        let returned_ticket = ConditionalTurnTicket {
            ticket_id,
            host_run_id: self.host_run_id,
            conversation_id,
            turn_id,
            profile_id: profile_id.clone(),
            setting_id: binding.setting_id,
            model_entry_id: binding.model_entry_id,
            provider_model_id: binding.provider_model_id.clone(),
            slot_id: binding.slot_id,
            binding_id: binding.binding_id,
            destination: binding.destination.clone(),
            operation: binding.operation,
            expected_dispatch_rev: binding.dispatch_rev,
            expected_credential_rev: binding.credential_rev,
            route_group_id: binding.route_group_id,
            expected_route_rev: candidate.route_rev.or(binding.route_rev),
            route_member_use_id: binding.route_member_use_id,
            deadline_ms,
        };
        let stored_ticket = returned_ticket.clone();
        let guard = match slot.lock(&reg) {
            Ok(guard) => guard,
            Err(err) => {
                self.seal_turn_after_recheck_error(
                    &mut conv_inner,
                    conversation_id,
                    turn_id,
                    err,
                    TurnBlockedReason::AuthorityRevoked,
                );
                return Err(err);
            }
        };
        if guard.credential_rev() != binding.credential_rev {
            // 對話鎖仍封住本輪狀態，先釋放槽許可，再清理可能持有字串的舊票據。
            drop(guard);
            self.seal_turn_after_recheck_error(
                &mut conv_inner,
                conversation_id,
                turn_id,
                NexusError::Conflict,
                TurnBlockedReason::KeyRotated,
            );
            return Err(NexusError::Conflict);
        }
        let result = ConversationManager::issue_conditional_ticket_locked(
            &mut conv_inner,
            stored_ticket,
            now_ms,
        );
        drop(guard);
        result.map(|()| returned_ticket)
    }

    /// <summary>回合核验发现换钥或失权时封闭原轮和票据。宿主正在停止则由关停路径统一封闭。</summary>
    /// <remarks>容量耗尽不表示失权；仅控制代际停止而宿主仍在运行时，不得把控制失权当成宿主停止。</remarks>
    fn seal_turn_after_recheck_error(
        &self,
        inner: &mut ConversationManagerInner,
        conversation_id: ConversationId,
        turn_id: TurnId,
        error: NexusError,
        reason: TurnBlockedReason,
    ) {
        if error == NexusError::CapacityExhausted
            || (error == NexusError::RuntimeStopping && self.host_gate.is_stop_requested())
        {
            return;
        }
        if let Some(conv) = inner.conversations.get_mut(&conversation_id) {
            if conv.turn_state == (TurnState::Active { turn_id }) {
                conv.seal_active_turn(reason);
                inner.retire_turn_tickets(turn_id);
            }
        }
    }

    /// Atomically consumes a single-use [`ConditionalTurnTicket`] at the real egress boundary,
    /// verifies turn liveness, deadline, destination/TLS proof, current `dispatch_rev`,
    /// `credential_rev`, `expected_route_rev`, `route_member_use_id`, and `use` authority,
    /// and admits the credential into `out` (`21-conversation-continuity.md` §2).
    ///
    /// Prefer [`Self::admit_conditional_turn_ticket_with_egress_guarded_into`] for production senders so
    /// the returned [`PreparedAttempt`] holds host/turn/control registrations until TLS handoff
    /// and buffer cleanup complete (`rust-sdk.md` #5–#6).
    pub fn admit_conditional_turn_ticket_into<const N: usize>(
        &self,
        ticket: &ConditionalTurnTicket,
        dialed_destination: CanonicalDestination,
        verified_tls_server_name: &str,
        tls_chain_verified: bool,
        now_ms: u64,
        out: &mut AuthBuffer<N>,
    ) -> Result<AdmittedDispatch, NexusError> {
        self.admit_legacy_turn_ticket(
            ticket,
            dialed_destination,
            verified_tls_server_name,
            tls_chain_verified,
            now_ms,
            out,
        )
        .map(|(_attempt, admitted)| admitted)
    }

    /// Same as [`Self::admit_conditional_turn_ticket_into`], returning the live [`PreparedAttempt`]
    /// guard alongside [`AdmittedDispatch`] so turn in-flight step accounting, scoped drain,
    /// and host/control registrations remain active until the caller completes outbound handoff
    /// and clears `out` (`rust-sdk.md` #5–#6, `07-validation.md` G16 & G19).
    /// 受管发送使用 [`Self::admit_conditional_turn_ticket_with_egress_guarded_into`] 复核实际出网证据。
    pub fn admit_conditional_turn_ticket_guarded_into<const N: usize>(
        &self,
        ticket: &ConditionalTurnTicket,
        dialed_destination: CanonicalDestination,
        verified_tls_server_name: &str,
        tls_chain_verified: bool,
        now_ms: u64,
        out: &mut AuthBuffer<N>,
    ) -> Result<(PreparedAttempt, AdmittedDispatch), NexusError> {
        self.admit_legacy_turn_ticket(
            ticket,
            dialed_destination,
            verified_tls_server_name,
            tls_chain_verified,
            now_ms,
            out,
        )
    }

    /// <summary>两个兼容入口仍先消费票据、复核版本，再核验原有目的地和 TLS 字段。仅外层决定是否交回登记。</summary>
    fn admit_legacy_turn_ticket<const N: usize>(
        &self,
        ticket: &ConditionalTurnTicket,
        dialed_destination: CanonicalDestination,
        verified_tls_server_name: &str,
        tls_chain_verified: bool,
        now_ms: u64,
        out: &mut AuthBuffer<N>,
    ) -> Result<(PreparedAttempt, AdmittedDispatch), NexusError> {
        self.admit_conditional_turn_ticket_inner(ticket, now_ms, out, |attempt| {
            VerifiedConnection::verify_legacy_attempt(
                attempt,
                dialed_destination,
                verified_tls_server_name,
                tls_chain_verified,
            )
        })
    }

    /// Consumes a single-use [`ConditionalTurnTicket`] while ALSO validating full egress IP
    /// class (including IPv4-mapped IPv6), proxy/TLS boundary, redirect prohibition, and
    /// connection-pool policy epoch (`16-provider-catalog.md` §认证绑定, `21` §2).
    pub fn admit_conditional_turn_ticket_with_egress_into<const N: usize>(
        &self,
        ticket: &ConditionalTurnTicket,
        evidence: &DialedConnectionEvidence,
        policy: &EgressNetworkPolicy,
        now_ms: u64,
        out: &mut AuthBuffer<N>,
    ) -> Result<AdmittedDispatch, NexusError> {
        self.admit_conditional_turn_ticket_with_egress_guarded_into(
            ticket, evidence, policy, now_ms, out,
        )
        .map(|(_attempt, admitted)| admitted)
    }

    /// Same as [`Self::admit_conditional_turn_ticket_with_egress_into`], returning the live
    /// [`PreparedAttempt`] registration guard alongside [`AdmittedDispatch`].
    pub fn admit_conditional_turn_ticket_with_egress_guarded_into<const N: usize>(
        &self,
        ticket: &ConditionalTurnTicket,
        evidence: &DialedConnectionEvidence,
        policy: &EgressNetworkPolicy,
        now_ms: u64,
        out: &mut AuthBuffer<N>,
    ) -> Result<(PreparedAttempt, AdmittedDispatch), NexusError> {
        self.admit_conditional_turn_ticket_inner(ticket, now_ms, out, |attempt| {
            VerifiedConnection::verify_with_egress_policy(attempt, evidence, policy)
        })
    }

    fn admit_conditional_turn_ticket_inner<const N: usize>(
        &self,
        ticket: &ConditionalTurnTicket,
        now_ms: u64,
        out: &mut AuthBuffer<N>,
        verify_conn: impl FnOnce(&PreparedAttempt) -> Result<VerifiedConnection, NexusError>,
    ) -> Result<(PreparedAttempt, AdmittedDispatch), NexusError> {
        let started = std::time::Instant::now();
        out.clear();
        if ticket.host_run_id != self.host_run_id {
            return Err(NexusError::WrongTarget);
        }
        let consumed = self
            .conversations
            .consume_conditional_ticket(ticket, now_ms)?;
        let attempt = self.prepare_turn_step(consumed.conversation_id, consumed.turn_id)?;
        let attempt_route_rev = attempt
            .turn_pin
            .as_ref()
            .and_then(|pin| pin.prepared_route_rev);
        if attempt.profile_id != consumed.profile_id
            || attempt.setting_id != consumed.setting_id
            || attempt.model_entry_id != consumed.model_entry_id
            || attempt.slot_id != consumed.slot_id
            || attempt.binding_id != consumed.binding_id
            || attempt.operation != consumed.operation
            || attempt.destination != consumed.destination
            || attempt.dispatch_rev != consumed.expected_dispatch_rev
            || attempt.credential_rev != Some(consumed.expected_credential_rev)
            || attempt_route_rev != consumed.expected_route_rev
        {
            return Err(NexusError::Conflict);
        }
        let verified_conn = verify_conn(&attempt)?;
        let admitted = self.admit_prepared_auth_with_rev_into(
            &attempt,
            &verified_conn,
            Some(consumed.expected_credential_rev),
            out,
        )?;
        self.audit_log.record_best_effort(HostAuditEvent {
            host_run_id: self.host_run_id,
            instance_id: None,
            slot_id: Some(admitted.admission.slot_id),
            actor: HostAuditActor::Local,
            action: HostAuditAction::ConditionalTurnAdmit,
            rev: None,
            credential_rev: Some(admitted.admission.credential_rev),
            outcome: HostAuditOutcome::Ok,
            elapsed_us: started.elapsed().as_micros() as u64,
        });
        Ok((attempt, admitted))
    }

    /// <summary>从配置锁内的目标取得原槽和必要的控制登记，短许可内不再查表或等待资源。</summary>
    fn prepare_turn_slot(&self, target: &ResolvedDispatchRef<'_>) -> Result<TurnSlot, NexusError> {
        let slot = self.slot(target.slot_id)?;
        let control = self.prepare_turn_slot_control_op(&slot, target.use_authority)?;
        Ok(TurnSlot {
            slot,
            control,
            verified: VerifiedDestinationRef {
                host_run_id: self.host_run_id,
                slot_id: target.slot_id,
                binding_id: target.binding_id,
            },
        })
    }

    /// <summary>为依赖控制期的回合核验取得登记，区分宿主停止与控制失权。</summary>
    #[cfg(feature = "control")]
    fn prepare_turn_slot_control_op(
        &self,
        slot: &Arc<SlotCore>,
        use_authority: SettingUseAuthority,
    ) -> Result<Option<TurnControl>, NexusError> {
        let (slot_state, _) = slot.state_and_credential_rev()?;
        let required_use_grant = required_use_grant_of(use_authority);
        if slot_state == SlotStateKind::Leased || required_use_grant.is_some() {
            let ctrl = self
                .active_control()
                .ok_or(if required_use_grant.is_some() {
                    NexusError::Forbidden
                } else {
                    NexusError::Unavailable
                })?;
            if let Some((expected_runtime, _)) = required_use_grant {
                if ctrl.control_runtime_id() != expected_runtime {
                    return Err(NexusError::Forbidden);
                }
            }
            let (rt, reg, cg) = ctrl.register_control_op().map_err(|error| match error {
                // 控制就绪检查也会因宿主门控关闭返回 Unavailable。此时由宿主负责封闭回合。
                NexusError::Unavailable if self.host_gate.is_stop_requested() => {
                    NexusError::RuntimeStopping
                }
                NexusError::Unavailable if required_use_grant.is_some() => NexusError::Forbidden,
                other => other,
            })?;
            Ok(Some((rt, reg, cg, required_use_grant.map(|(_, g)| g))))
        } else {
            Ok(None)
        }
    }

    #[cfg(not(feature = "control"))]
    fn prepare_turn_slot_control_op(
        &self,
        slot: &Arc<SlotCore>,
        use_authority: SettingUseAuthority,
    ) -> Result<Option<TurnControl>, NexusError> {
        let (slot_state, _) = slot.state_and_credential_rev()?;
        let required_use_grant = required_use_grant_of(use_authority);
        if required_use_grant.is_some() {
            Err(NexusError::Forbidden)
        } else if slot_state == SlotStateKind::Leased {
            Err(NexusError::Unavailable)
        } else {
            Ok(None)
        }
    }

    /// Prepares a single dispatch attempt for the current selection in `profile_id`.
    ///
    /// Registers the attempt on the host gate and reserves a bounded attempt slot BEFORE any
    /// transport dial occurs. If the selected slot currently holds a `Leased` credential, also
    /// registers the attempt on the active control epoch so admission can acquire `Host -> Control`
    /// dual permits without blocking local `Baseline` paths (`27-runtime-lifecycle-contract.md`).
    pub fn prepare_selected_dispatch(
        &self,
        profile_id: &ProfileId,
    ) -> Result<PreparedAttempt, NexusError> {
        let profile = self.profile(profile_id)?;
        let registration = self.host_gate.register()?;
        let (resolved, profile_dispatch) = profile.acquire_nexus_dispatch_for_prepare()?;
        self.build_prepared_attempt(
            profile_id,
            registration,
            profile_dispatch,
            resolved,
            None,
            None,
        )
    }

    /// Prepares a fresh retry or stream-reconnect attempt for the same logical request
    /// (`14-existing-app-integration.md` §3).
    ///
    /// Re-verifies exact original `selection_rev`, `dispatch_rev`, `setting_id`, `model_entry_id`,
    /// `slot_id`, `binding_id`, `destination`, `operation`, and `expected_credential_rev`.
    /// Refuses with [`NexusError::Conflict`] / [`NexusError::Forbidden`] if ANY changed so retries
    /// never silently replay under a rotated key, switched source, or changed binding.
    pub fn reprepare_retry(
        &self,
        prior: &PreparedAttempt,
        expected_credential_rev: u64,
    ) -> Result<PreparedAttempt, NexusError> {
        if prior.is_cancelled() {
            return Err(NexusError::Forbidden);
        }
        if prior.host_run_id != self.host_run_id {
            return Err(NexusError::WrongTarget);
        }
        if prior.credential_rev != Some(expected_credential_rev) {
            return Err(NexusError::Conflict);
        }
        if let Some(pin) = &prior.turn_pin {
            let next = self.prepare_turn_step(pin.conversation_id, pin.turn_id)?;
            let next_route_rev = next.turn_pin.as_ref().and_then(|p| p.prepared_route_rev);
            if next_route_rev != pin.prepared_route_rev {
                return Err(NexusError::Conflict);
            }
            return Ok(next);
        }
        let profile = self.profile(&prior.profile_id)?;
        let registration = self.host_gate.register()?;
        let (resolved, profile_dispatch) = profile.acquire_nexus_dispatch_for_prepare()?;
        if resolved.selection_rev != prior.selection_rev
            || resolved.dispatch_rev != prior.dispatch_rev
            || resolved.setting_id != prior.setting_id
            || resolved.model_entry_id != prior.model_entry_id
            || resolved.slot_id != prior.slot_id
            || resolved.binding_id != prior.binding_id
            || resolved.destination != prior.destination
            || resolved.operation != prior.operation
            || resolved.use_authority.use_auth_id() != prior.use_auth_id
        {
            return Err(NexusError::Conflict);
        }
        self.build_prepared_attempt(
            &prior.profile_id,
            registration,
            profile_dispatch,
            resolved,
            None,
            Some(expected_credential_rev),
        )
    }

    fn build_prepared_attempt(
        &self,
        profile_id: &ProfileId,
        registration: keynexus_core::Registration,
        profile_dispatch: crate::directory::ProfileDispatchToken,
        resolved: crate::directory::ResolvedDispatch,
        turn_pin: Option<TurnStepPin>,
        expected_credential_rev: Option<u64>,
    ) -> Result<PreparedAttempt, NexusError> {
        let attempt_lease = self.attempt_pool.try_reserve()?;
        let slot = self.slot(resolved.slot_id)?;
        let (slot_state, credential_rev) = slot.state_and_credential_rev()?;
        if expected_credential_rev.is_some_and(|expected| credential_rev != Some(expected)) {
            return Err(NexusError::Conflict);
        }

        let required_use_grant = required_use_grant_of(resolved.use_authority);

        let control = if slot_state == SlotStateKind::Leased || required_use_grant.is_some() {
            let (control_runtime, control_registration, control_attempt_lease, clock_guard) =
                self.reserve_control_for_grant(required_use_grant)?;
            Some(PreparedControlAttempt {
                control_runtime,
                control_registration,
                _control_attempt_lease: control_attempt_lease,
                clock_guard,
                required_use_grant: required_use_grant.map(|(_, gid)| gid),
            })
        } else {
            None
        };

        let attempt_id = AttemptId::from_bytes(next_attempt_bytes(self.host_run_id)?);
        Ok(PreparedAttempt {
            host_run_id: self.host_run_id,
            attempt_id,
            profile_id: profile_id.clone(),
            setting_id: resolved.setting_id,
            model_entry_id: resolved.model_entry_id,
            provider_model_id: resolved.provider_model_id,
            slot_id: resolved.slot_id,
            binding_id: resolved.binding_id,
            destination: resolved.destination,
            operation: resolved.operation,
            selection_rev: resolved.selection_rev,
            dispatch_rev: resolved.dispatch_rev,
            use_auth_id: resolved.use_authority.use_auth_id(),
            credential_rev,
            registration,
            _attempt_lease: attempt_lease,
            _profile_dispatch: profile_dispatch,
            control,
            turn_pin,
            admission: keynexus_core::AttemptAdmission::default(),
        })
    }

    /// Authoritative admission point for a prepared dispatch attempt bound to a
    /// [`VerifiedConnection`].
    ///
    /// Acquires locks in strict `profile lock -> single slot lock -> short CommitPermit(s)`
    /// order (`Host` alone for `Baseline`, `Host -> Control` for `Leased`).
    pub fn admit_prepared_auth_into<const N: usize>(
        &self,
        attempt: &PreparedAttempt,
        verified_conn: &VerifiedConnection,
        out: &mut AuthBuffer<N>,
    ) -> Result<AdmittedDispatch, NexusError> {
        self.admit_prepared_auth_with_rev_into(attempt, verified_conn, None, out)
    }

    /// Zero-allocation authoritative admission returning only the `Copy` [`AdmissionRecord`].
    ///
    /// Both success and failure paths perform zero heap allocations in initialized builds.
    pub fn admit_prepared_auth_record_into<const N: usize>(
        &self,
        attempt: &PreparedAttempt,
        verified_conn: &VerifiedConnection,
        out: &mut AuthBuffer<N>,
    ) -> Result<AdmissionRecord, NexusError> {
        self.admit_prepared_auth_record_with_rev_into(attempt, verified_conn, None, out)
    }

    /// Zero-allocation authoritative admission with an optional `expected_credential_rev` fence.
    pub fn admit_prepared_auth_record_with_rev_into<const N: usize>(
        &self,
        attempt: &PreparedAttempt,
        verified_conn: &VerifiedConnection,
        expected_credential_rev: Option<u64>,
        out: &mut AuthBuffer<N>,
    ) -> Result<AdmissionRecord, NexusError> {
        out.clear();
        // 保持单次取消的拒绝顺序。回合状态由下方对话锁核验，已准入尝试重放仍返回已存在。
        if attempt.admission.is_cancelled() {
            return Err(NexusError::Forbidden);
        }
        if attempt.host_run_id != self.host_run_id
            || verified_conn.host_run_id != self.host_run_id
            || verified_conn.attempt_id != attempt.attempt_id
        {
            return Err(NexusError::WrongTarget);
        }
        if verified_conn.destination != attempt.destination {
            return Err(NexusError::DestinationMismatch);
        }
        if !attempt.registration.belongs_to(&self.host_gate) {
            return Err(NexusError::WrongTarget);
        }
        if expected_credential_rev
            .is_some_and(|caller_rev| attempt.credential_rev != Some(caller_rev))
        {
            return Err(NexusError::Conflict);
        }
        if attempt.admission.admitted_rev().is_some() {
            return Err(NexusError::AlreadyExists);
        }

        let profile = self.profile(&attempt.profile_id)?;
        let slot = self.slot(attempt.slot_id)?;

        if let Some(pin) = &attempt.turn_pin {
            // Strict lock order (`21` §3.3): ConversationManager -> ProfileDirectory -> single SlotCore -> CommitPermit(s).
            let mut conv_inner = self
                .conversations
                .inner
                .lock()
                .map_err(|_| NexusError::Unavailable)?;
            {
                let conv = conv_inner
                    .conversations
                    .get(&pin.conversation_id)
                    .ok_or(NexusError::Forbidden)?;
                if conv.turn_state
                    != (TurnState::Active {
                        turn_id: pin.turn_id,
                    })
                {
                    return Err(NexusError::Forbidden);
                }
                let active = conv.active_turn.as_ref().ok_or(NexusError::Forbidden)?;
                if active.binding.turn_id != pin.turn_id || active.sealed_reason.is_some() {
                    return Err(NexusError::Forbidden);
                }
                // 活动或排空回合内禁止改选，且前面已核对 turn_id，正常状态下版本应保持一致。
                // 保留比较作为防御检查，在状态不变量失配时拒绝准入。
                // 只比较所属对话及原轮的选择，工作区改选不影响已固定的回合。
                if conv.selection_rev != attempt.selection_rev
                    || active.binding.conversation_selection_rev != attempt.selection_rev
                {
                    return Err(NexusError::Conflict);
                }
            }

            let profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
            let leaf = ConversationLeaf {
                setting_id: attempt.setting_id,
                model_entry_id: attempt.model_entry_id,
                operation: attempt.operation,
            };
            // `21-conversation-continuity.md` §3.4 & G19:
            // Pure preference reorder keeps the pinned member A valid in the turn, but an
            // already-prepared attempt captured before the reorder (`prepared_route_rev != group.route_rev`)
            // MUST NOT be admitted; return `Conflict` WITHOUT sealing the turn so the caller can
            // safely re-prepare a fresh step for the same member A under the new `route_rev`.
            let verified_ref = VerifiedDestinationRef {
                host_run_id: self.host_run_id,
                slot_id: attempt.slot_id,
                binding_id: attempt.binding_id,
            };
            let mut reason = TurnBlockedReason::AuthorityRevoked;
            let recheck = (|| {
                let mut stale_route_prep = false;
                if let (Some(gid), Some(mid)) = (pin.route_group_id, pin.route_member_use_id) {
                    let group = profile_inner
                        .route_groups
                        .get(&gid)
                        .ok_or(NexusError::Forbidden)?;
                    let member = group.find_member(mid).ok_or(NexusError::Forbidden)?;
                    if member.leaf != leaf {
                        return Err(NexusError::Forbidden);
                    }
                    stale_route_prep = pin
                        .prepared_route_rev
                        .is_some_and(|prep_rev| group.route_rev != prep_rev);
                }
                let current = resolve_leaf_ref_in_profile(&profile_inner, leaf)?;
                if current.dispatch_rev != attempt.dispatch_rev
                    || current.slot_id != attempt.slot_id
                    || current.binding_id != attempt.binding_id
                    || current.destination != &attempt.destination
                    || current.use_authority.use_auth_id() != attempt.use_auth_id
                {
                    return Err(NexusError::Conflict);
                }
                // <summary>旧准备永不准入。只核验当前槽与原登记，不复制凭证或推进发送观测。</summary>
                if stale_route_prep {
                    let current_rev = slot.verify_turn_credential_state(
                        &attempt.registration,
                        attempt.control_admission_context(),
                        verified_ref,
                    )?;
                    if current_rev != pin.pinned_credential_rev {
                        reason = TurnBlockedReason::KeyRotated;
                        return Err(NexusError::Conflict);
                    }
                }
                Ok(stale_route_prep)
            })();
            match recheck {
                Ok(false) => {}
                Ok(true) => return Err(NexusError::Conflict),
                Err(err) => {
                    drop(profile_inner);
                    self.seal_turn_after_recheck_error(
                        &mut conv_inner,
                        pin.conversation_id,
                        pin.turn_id,
                        err,
                        reason,
                    );
                    return Err(err);
                }
            }

            let admission_res = slot.admit_attempt_auth_with_observation_into(
                &attempt.registration,
                attempt.control_admission_context(),
                verified_ref,
                Some(pin.pinned_credential_rev),
                &attempt.admission,
                out,
            );
            drop(profile_inner);
            match admission_res {
                Ok((admission, observation_changed)) => {
                    drop(conv_inner);
                    if observation_changed {
                        self.subscriptions.notify_change();
                    }
                    return Ok(admission);
                }
                Err(err) => {
                    if attempt.is_cancelled()
                        || matches!(err, NexusError::AlreadyExists | NexusError::BufferTooSmall)
                    {
                        return Err(err);
                    }
                    let reason = match err {
                        NexusError::Conflict => TurnBlockedReason::KeyRotated,
                        _ => TurnBlockedReason::AuthorityRevoked,
                    };
                    self.seal_turn_after_recheck_error(
                        &mut conv_inner,
                        pin.conversation_id,
                        pin.turn_id,
                        err,
                        reason,
                    );
                    return Err(err);
                }
            }
        }

        // Strict lock order (`12-rust-sdk.md` §6): profile lock -> single slot lock -> short permit(s).
        let profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let current = resolve_current_selection_ref(&profile_inner)?;
        if current.selection_rev != attempt.selection_rev
            || current.setting_id != attempt.setting_id
            || current.model_entry_id != attempt.model_entry_id
            || current.operation != attempt.operation
            || current.dispatch_rev != attempt.dispatch_rev
            || current.slot_id != attempt.slot_id
            || current.binding_id != attempt.binding_id
            || current.destination != &attempt.destination
            || current.use_authority.use_auth_id() != attempt.use_auth_id
        {
            return Err(NexusError::Conflict);
        }

        let verified_ref = VerifiedDestinationRef {
            host_run_id: self.host_run_id,
            slot_id: attempt.slot_id,
            binding_id: attempt.binding_id,
        };
        let (admission, observation_changed) = slot.admit_attempt_auth_with_observation_into(
            &attempt.registration,
            attempt.control_admission_context(),
            verified_ref,
            attempt.credential_rev,
            &attempt.admission,
            out,
        )?;
        drop(profile_inner);
        if observation_changed {
            self.subscriptions.notify_change();
        }

        Ok(admission)
    }

    /// Authoritative admission point with an optional `expected_credential_rev` fence for
    /// same-key retries and stream reconnects (`14-existing-app-integration.md` §3).
    pub fn admit_prepared_auth_with_rev_into<const N: usize>(
        &self,
        attempt: &PreparedAttempt,
        verified_conn: &VerifiedConnection,
        expected_credential_rev: Option<u64>,
        out: &mut AuthBuffer<N>,
    ) -> Result<AdmittedDispatch, NexusError> {
        let admission = self.admit_prepared_auth_record_with_rev_into(
            attempt,
            verified_conn,
            expected_credential_rev,
            out,
        )?;
        Ok(AdmittedDispatch {
            admission,
            setting_id: attempt.setting_id,
            model_entry_id: attempt.model_entry_id,
            provider_model_id: attempt.provider_model_id.clone(),
            operation: attempt.operation,
            destination: attempt.destination.clone(),
        })
    }

    /// Subscribes to bounded non-secret `change_seq` watermarks for this runtime.
    pub fn subscribe(&self) -> Result<Subscription, NexusError> {
        if self.host_gate.is_stop_requested() {
            return Err(NexusError::RuntimeStopping);
        }
        self.subscriptions.subscribe()
    }

    /// Executes `f` inside a callback scope for this runtime so re-entrant calls
    /// to [`Self::stop`] fail immediately with [`NexusError::CallbackReentrancy`].
    pub fn enter_callback_scope<F, R>(&self, f: F) -> R
    where
        F: FnOnce() -> R,
    {
        self.host_gate.enter_callback_scope(f)
    }

    /// Requests graceful stop without waiting (transitions immediately to `Draining`).
    pub fn request_stop(&self) {
        self.host_gate.request_stop();
        // 先封闭回合入口。已登记的工具可在排空期间结算，最后一个登记归还前不能停止。
        self.conversations.seal_all_for_shutdown();
        #[cfg(feature = "control")]
        if let Some(ctrl) = self.active_control() {
            ctrl.request_stop();
        }
        // Wake any profile source-switch drain waiters immediately so they observe `RuntimeStopping`.
        for profile in self.profiles.values() {
            if let Ok(_guard) = profile.inner.lock() {
                profile.dispatch_drained.notify_all();
            }
        }
        self.subscriptions.close_all();
    }

    /// Requests graceful stop, stops any active control epoch, seals the commit fence, and waits
    /// up to `deadline` for every in-flight attempt and registration to complete cleanup (`Stopped`).
    pub fn stop(&self, deadline: ShutdownDeadline) -> Result<(), NexusError> {
        if self.host_gate.is_in_callback_scope() {
            return Err(NexusError::CallbackReentrancy);
        }
        if self.shutdown.is_complete() {
            return Ok(());
        }
        let start = std::time::Instant::now();
        self.request_stop();
        #[cfg(feature = "control")]
        {
            let remaining_for_ctrl = deadline.as_duration().saturating_sub(start.elapsed());
            self.stop_control(ShutdownDeadline::from_duration(remaining_for_ctrl))?;
        }

        let remaining = deadline.as_duration().saturating_sub(start.elapsed());
        self.host_gate
            .wait_drained(ShutdownDeadline::from_duration(remaining))?;

        self.shutdown.finish(
            ShutdownDeadline::from_duration(deadline.as_duration().saturating_sub(start.elapsed())),
            || {
                // After final seal & drain, zeroize all slot secrets and grants in memory.
                for_each_shutdown_slot(&self.slots, |slot| {
                    match slot.clear_for_host_shutdown() {
                        Ok(_) | Err(NexusError::Closed) => {}
                        Err(err) => {
                            if slot.state_and_credential_rev()?.0 != SlotStateKind::Closed {
                                return Err(err);
                            }
                        }
                    }
                    Ok(())
                })
            },
        )
    }

    fn profile(&self, profile_id: &ProfileId) -> Result<&Arc<ProfileDirectory>, NexusError> {
        self.profiles.get(profile_id).ok_or(NexusError::NotFound)
    }

    pub(crate) fn slot(&self, slot_id: SlotId) -> Result<Arc<SlotCore>, NexusError> {
        let guard = self.slots.read().map_err(|_| NexusError::Unavailable)?;
        guard.get(&slot_id).cloned().ok_or(NexusError::NotFound)
    }

    pub(crate) fn register_storage_task(&self) -> Result<Registration, NexusError> {
        self.host_gate.register()
    }

    pub(crate) fn block_saved_setting(
        &self,
        registration: &Registration,
        record: &keynexus_types::PersistedMetadataRecord,
        confirm_shared_destroy: Option<bool>,
        expected_dispatch_rev: Option<u64>,
    ) -> Result<u64, NexusError> {
        let slot_id = record.slot_id;
        let profile = self.profile(&record.profile_id)?;
        let mut inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
        if confirm_shared_destroy == Some(false)
            && has_other_slot_users(inner.settings.values(), record.setting_id, slot_id)
        {
            return Err(NexusError::Conflict);
        }
        let setting = inner
            .settings
            .get_mut(&record.setting_id)
            .ok_or(NexusError::NotFound)?;
        verify_saved_binding(setting, record)?;
        if setting.storage_blocked {
            return Ok(setting.dispatch_rev);
        }
        if expected_dispatch_rev.is_some_and(|rev| setting.dispatch_rev != rev) {
            return Err(NexusError::Conflict);
        }
        let next_rev = setting
            .dispatch_rev
            .checked_add(1)
            .filter(|&rev| rev != u64::MAX)
            .ok_or(NexusError::Unavailable)?;
        {
            let _permit = registration.try_permit()?;
            setting.local_disabled = true;
            setting.storage_blocked = true;
            setting.dispatch_rev = next_rev;
        }
        drop(inner);
        self.subscriptions.notify_change();
        Ok(next_rev)
    }

    pub(crate) fn validate_saved_block(
        &self,
        record: &keynexus_types::PersistedMetadataRecord,
        snapshot: &SettingSnapshot,
        confirm_shared_destroy: Option<bool>,
    ) -> Result<(), NexusError> {
        let profile = self.profile(&record.profile_id)?;
        let inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let setting = inner
            .settings
            .get(&record.setting_id)
            .ok_or(NexusError::NotFound)?;
        verify_saved_binding(setting, record)?;
        if confirm_shared_destroy == Some(false)
            && has_other_slot_users(inner.settings.values(), record.setting_id, record.slot_id)
        {
            return Err(NexusError::Conflict);
        }
        if !setting.storage_blocked && setting.dispatch_rev != snapshot.dispatch_rev {
            return Err(NexusError::Conflict);
        }
        Ok(())
    }

    pub(crate) fn block_saved_setting_snapshot(
        &self,
        registration: &Registration,
        snapshot: &SettingSnapshot,
        confirm_shared_destroy: Option<bool>,
    ) -> Result<u64, NexusError> {
        let slot_id = snapshot.slot_id.ok_or(NexusError::Forbidden)?;
        let profile = self.profile(&snapshot.profile_id)?;
        let mut inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
        if confirm_shared_destroy == Some(false)
            && has_other_slot_users(inner.settings.values(), snapshot.setting_id, slot_id)
        {
            return Err(NexusError::Conflict);
        }
        let setting = inner
            .settings
            .get_mut(&snapshot.setting_id)
            .ok_or(NexusError::NotFound)?;
        if setting.storage_blocked {
            return Ok(setting.dispatch_rev);
        }
        if setting.dispatch_rev != snapshot.dispatch_rev {
            return Err(NexusError::Conflict);
        }
        let next_rev = setting
            .dispatch_rev
            .checked_add(1)
            .filter(|&rev| rev != u64::MAX)
            .ok_or(NexusError::Unavailable)?;
        {
            let _permit = registration.try_permit()?;
            setting.local_disabled = true;
            setting.storage_blocked = true;
            setting.dispatch_rev = next_rev;
        }
        drop(inner);
        self.subscriptions.notify_change();
        Ok(next_rev)
    }

    pub(crate) fn retire_saved_value(
        &self,
        registration: &Registration,
        record: &keynexus_types::PersistedMetadataRecord,
        dispatch_rev: u64,
        confirm_shared_destroy: Option<bool>,
    ) -> Result<(), NexusError> {
        let slot = self.slot(record.slot_id)?;
        let profile = self.profile(&record.profile_id)?;
        let inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let setting = inner
            .settings
            .get(&record.setting_id)
            .ok_or(NexusError::NotFound)?;
        verify_saved_binding(setting, record)?;
        if !setting.storage_blocked || setting.dispatch_rev != dispatch_rev {
            return Err(NexusError::Conflict);
        }
        let shared =
            has_other_slot_users(inner.settings.values(), record.setting_id, record.slot_id);
        if shared && confirm_shared_destroy == Some(false) {
            return Err(NexusError::Conflict);
        }
        if !shared {
            slot.clear_local_for_storage(registration, None)?;
            drop(inner);
            self.subscriptions.notify_change();
        } else if let (Some(true), Some(saved_ref)) =
            (confirm_shared_destroy, record.active_secret_ref)
        {
            slot.clear_local_for_storage(registration, Some(saved_ref))?;
            drop(inner);
            self.subscriptions.notify_change();
        }
        Ok(())
    }

    pub(crate) fn set_saved_runtime_block(
        &self,
        registration: &Registration,
        record: &keynexus_types::PersistedMetadataRecord,
        blocked: bool,
        expected_dispatch_rev: Option<u64>,
    ) -> Result<u64, NexusError> {
        let profile = self.profile(&record.profile_id)?;
        let mut inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let setting = inner
            .settings
            .get_mut(&record.setting_id)
            .ok_or(NexusError::NotFound)?;
        verify_saved_binding(setting, record)?;
        if expected_dispatch_rev.is_some_and(|rev| setting.dispatch_rev != rev) {
            return Err(NexusError::Conflict);
        }
        if !blocked && setting.use_authority.is_none() {
            return Err(NexusError::Forbidden);
        }
        let next_rev = setting
            .dispatch_rev
            .checked_add(1)
            .filter(|&rev| rev != u64::MAX)
            .ok_or(NexusError::Unavailable)?;
        let _permit = registration.try_permit()?;
        setting.local_disabled = blocked;
        setting.storage_blocked = blocked;
        setting.dispatch_rev = next_rev;
        drop(_permit);
        drop(inner);
        self.subscriptions.notify_change();
        Ok(next_rev)
    }

    pub(crate) fn saved_setting_state(
        &self,
        record: &keynexus_types::PersistedMetadataRecord,
    ) -> Result<(u64, bool), NexusError> {
        let profile = self.profile(&record.profile_id)?;
        let inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let setting = inner
            .settings
            .get(&record.setting_id)
            .ok_or(NexusError::NotFound)?;
        verify_saved_binding(setting, record)?;
        Ok((setting.dispatch_rev, setting.storage_blocked))
    }

    pub(crate) fn with_saved_setting<T>(
        &self,
        record: &keynexus_types::PersistedMetadataRecord,
        expected_dispatch_rev: Option<u64>,
        commit: impl FnOnce(u64) -> Result<T, NexusError>,
    ) -> Result<T, NexusError> {
        let profile = self.profile(&record.profile_id)?;
        let inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let setting = inner
            .settings
            .get(&record.setting_id)
            .ok_or(NexusError::NotFound)?;
        if setting.local_disabled || setting.use_authority.is_none() {
            return Err(NexusError::Forbidden);
        }
        verify_saved_binding(setting, record)?;
        if expected_dispatch_rev.is_some_and(|rev| rev != setting.dispatch_rev) {
            return Err(NexusError::Conflict);
        }
        commit(setting.dispatch_rev)
    }

    pub(crate) fn apply_local_saved(
        &self,
        record: &keynexus_types::PersistedMetadataRecord,
        expected_dispatch_rev: Option<u64>,
        if_rev: u64,
        secret: SecretInput<'_>,
        recovered_approval: Option<keynexus_types::AutoRecoveryApprovalId>,
        registration: &Registration,
    ) -> Result<u64, NexusError> {
        let saved_ref = record.active_secret_ref.ok_or(NexusError::NotFound)?;
        let slot = self.slot(record.slot_id)?;
        let prepared = slot.prepare_local_set(if_rev, secret, &self.write_pool)?;
        let rev = self.with_saved_setting(record, expected_dispatch_rev, |_| {
            slot.set_local_saved(registration, prepared, saved_ref, recovered_approval)
        })?;
        self.subscriptions.notify_change();
        Ok(rev)
    }

    // -------------------------------------------------------------------------
    // KF-14: Authoritative host catalog commit, pagination generation, and probes
    // -------------------------------------------------------------------------

    /// Starts a bounded provider model catalog refresh round for `setting_id`
    /// (`16-provider-catalog.md`, KF-14).
    ///
    /// Enforces host (4), per-profile (2), and per-setting (1) concurrency budgets and
    /// captures the complete isolation key `(hostRunId, profileId, settingId, sourceId,
    /// bindingId, dispatchRev, authGeneration, refreshGeneration, queryScope)`.
    /// 每页 5 秒，整轮 30 秒。超时后需开启新一轮，原票据须由调用者释放。
    /// 已发布的前缀在取消或发现超时时标为部分结果。
    pub fn begin_catalog_refresh(
        &self,
        profile_id: &ProfileId,
        setting_id: SettingId,
        query_scope: CatalogQueryScope,
    ) -> Result<CatalogRefreshTicket, NexusError> {
        let profile = self.profile(profile_id)?;
        let registration = self.host_gate.register()?;

        let (
            slot_id,
            binding_id,
            destination,
            dispatch_rev,
            use_authority,
            auth_generation,
            source_kind,
            required_use_grant,
        ) = {
            let profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
            let entry = profile_inner
                .settings
                .get(&setting_id)
                .ok_or(NexusError::NotFound)?;
            ensure_setting_dispatchable(entry)?;
            let binding = entry.binding.as_ref().ok_or(NexusError::Forbidden)?;
            let slot_id = entry.source_slot_id.ok_or(NexusError::Forbidden)?;
            let use_authority = entry.use_authority.ok_or(NexusError::Forbidden)?;
            if let Some(op) = query_scope.operation {
                if !binding.allowed_operations.contains(op) {
                    return Err(NexusError::OperationNotAllowed);
                }
            }

            let slot = self.slot(slot_id)?;
            let required_use_grant = required_use_grant_of(use_authority);

            let (auth_generation, source_kind) = if query_scope.public_reference_only {
                self.verify_keyless_source(
                    &slot,
                    &registration,
                    binding.binding_id,
                    required_use_grant,
                )?;
                (
                    AuthGeneration::Unauthenticated,
                    CatalogSourceKind::PublicReference,
                )
            } else {
                let cred_rev = self.verify_setting_credential_live(
                    &slot,
                    &registration,
                    binding.binding_id,
                    required_use_grant,
                )?;
                (
                    AuthGeneration::NexusCredentialRev(cred_rev),
                    CatalogSourceKind::AuthenticatedList,
                )
            };

            (
                slot_id,
                binding.binding_id,
                binding.destination.clone(),
                entry.dispatch_rev,
                use_authority,
                auth_generation,
                source_kind,
                required_use_grant,
            )
        };

        // 任务标识在同一运行期内不复用，迟到的析构不能清退后续同设置任务。
        let task_id = CatalogTaskId::from_bytes(next_attempt_bytes(self.host_run_id)?);
        let base_key = CatalogIsolationKey {
            host_run_id: self.host_run_id,
            profile_id: profile_id.clone(),
            setting_id,
            source_id: CatalogSourceRef::NexusSlot(slot_id),
            binding_id,
            dispatch_rev,
            auth_generation,
            refresh_generation: 0,
            query_scope,
            use_auth_id: Some(use_authority.use_auth_id()),
        };

        let isolation_key = self.catalogs.reserve_refresh_slot(
            profile,
            task_id,
            base_key,
            source_kind,
            required_use_grant,
        )?;

        Ok(CatalogRefreshTicket {
            task_id,
            isolation_key,
            source_kind,
            destination,
            slot_id: Some(slot_id),
            manager: Arc::clone(&self.catalogs),
            registration: Some(registration),
            released: false,
        })
    }

    /// Prepares a single page fetch attempt for an active [`CatalogRefreshTicket`].
    ///
    /// Rejects duplicate/cyclic upstream pagination tokens and enforces the per-round page
    /// limit (`MAX_CATALOG_PAGES_PER_ROUND = 8`). Authenticated rounds require per-page
    /// re-admission against a [`VerifiedConnection`]; public reference rounds never read a key.
    /// 首页传入空令牌，后续传入上一页返回的令牌。重复准备、错用令牌或轮次
    /// 已失效返回 [`NexusError::Conflict`]，资源预约失败可在原期限内重试。
    pub fn prepare_catalog_page_attempt(
        &self,
        ticket: &CatalogRefreshTicket,
        next_page_token: Option<&UpstreamPageToken>,
    ) -> Result<CatalogPageAttempt, NexusError> {
        if ticket.released {
            return Err(NexusError::Conflict);
        }
        if ticket.isolation_key.host_run_id != self.host_run_id {
            return Err(NexusError::WrongTarget);
        }
        let registration = self.host_gate.register()?;
        let page_index = self
            .catalogs
            .inspect_refresh_for_page(ticket.task_id, next_page_token)?;
        let isolation_key = &ticket.isolation_key;
        let requires_auth = matches!(ticket.source_kind, CatalogSourceKind::AuthenticatedList);

        let profile = self.profile(&isolation_key.profile_id)?;
        let slot_id = ticket.slot_id.ok_or(NexusError::Forbidden)?;
        let slot = self.slot(slot_id)?;

        let (expected_credential_rev, required_use_grant, profile_dispatch) = {
            let mut profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
            let entry = profile_inner
                .settings
                .get(&isolation_key.setting_id)
                .ok_or(NexusError::NotFound)?;
            ensure_setting_dispatchable(entry)?;
            let binding = entry.binding.as_ref().ok_or(NexusError::Forbidden)?;
            let use_authority = entry.use_authority.ok_or(NexusError::Forbidden)?;
            if entry.source_slot_id != Some(slot_id)
                || binding.binding_id != isolation_key.binding_id
                || entry.dispatch_rev != isolation_key.dispatch_rev
                || Some(use_authority.use_auth_id()) != isolation_key.use_auth_id
            {
                return Err(NexusError::Conflict);
            }
            let required_use_grant = required_use_grant_of(use_authority);

            let expected_rev = if requires_auth {
                let expected = match isolation_key.auth_generation {
                    AuthGeneration::NexusCredentialRev(r) => r,
                    _ => return Err(NexusError::Conflict),
                };
                let live_rev = self.verify_setting_credential_live(
                    &slot,
                    &registration,
                    binding.binding_id,
                    required_use_grant,
                )?;
                if live_rev != expected {
                    return Err(NexusError::Conflict);
                }
                profile_inner.in_flight_dispatches = profile_inner
                    .in_flight_dispatches
                    .checked_add(1)
                    .ok_or(NexusError::CapacityExhausted)?;
                Some(expected)
            } else {
                self.verify_keyless_source(
                    &slot,
                    &registration,
                    binding.binding_id,
                    required_use_grant,
                )?;
                None
            };
            let profile_dispatch = if requires_auth {
                Some(crate::directory::ProfileDispatchToken::new(Arc::clone(
                    profile,
                )))
            } else {
                None
            };
            (expected_rev, required_use_grant, profile_dispatch)
        };

        let (attempt_lease, control) = if requires_auth {
            let lease = self.attempt_pool.try_reserve()?;
            let ctrl = self.prepare_optional_control_for_slot(&slot, required_use_grant)?;
            (Some(lease), ctrl)
        } else {
            (None, None)
        };

        let attempt_id = AttemptId::from_bytes(next_attempt_bytes(self.host_run_id)?);
        // Commit the page reservation only after all fallible reservations succeed so transient
        // failures (such as a busy attempt/control pool) never consume the continuation.
        let admission =
            self.catalogs
                .claim_page_attempt(ticket.task_id, page_index, next_page_token)?;
        Ok(CatalogPageAttempt {
            host_run_id: self.host_run_id,
            attempt_id,
            task_id: ticket.task_id,
            profile_id: isolation_key.profile_id.clone(),
            setting_id: isolation_key.setting_id,
            slot_id: Some(slot_id),
            binding_id: isolation_key.binding_id,
            destination: ticket.destination.clone(),
            dispatch_rev: isolation_key.dispatch_rev,
            use_auth_id: isolation_key.use_auth_id,
            expected_credential_rev,
            page_index,
            requires_auth,
            _attempt_lease: attempt_lease,
            _profile_dispatch: profile_dispatch,
            control,
            admission,
            registration,
        })
    }

    /// Admits the bound credential for one authenticated [`CatalogPageAttempt`] after TLS
    /// destination verification. Public reference attempts are always rejected with
    /// [`NexusError::Forbidden`].
    /// 先取消或已经翻页返回 [`NexusError::Forbidden`]，在槽内发现处理期限已过返回
    /// [`NexusError::Busy`]。两种情况都会清空输出，调用方需结束尝试并释放票据。
    pub fn admit_catalog_page_auth_into<const N: usize>(
        &self,
        attempt: &CatalogPageAttempt,
        verified_conn: &VerifiedConnection,
        out: &mut AuthBuffer<N>,
    ) -> Result<AdmissionRecord, NexusError> {
        out.clear();
        if !attempt.requires_auth {
            return Err(NexusError::Forbidden);
        }
        if attempt.is_cancelled() {
            return Err(NexusError::Forbidden);
        }
        if attempt.host_run_id != self.host_run_id
            || verified_conn.host_run_id != self.host_run_id
            || verified_conn.attempt_id != attempt.attempt_id
            || !attempt.registration.belongs_to(&self.host_gate)
        {
            return Err(NexusError::WrongTarget);
        }
        if verified_conn.destination != attempt.destination {
            return Err(NexusError::DestinationMismatch);
        }
        if attempt.admission.admitted_rev().is_some() {
            return Err(NexusError::AlreadyExists);
        }

        let profile = self.profile(&attempt.profile_id)?;
        let slot_id = attempt.slot_id.ok_or(NexusError::Forbidden)?;
        let slot = self.slot(slot_id)?;

        // Strict lock order: ProfileDirectory -> single SlotCore -> CommitPermit(s).
        let profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let entry = profile_inner
            .settings
            .get(&attempt.setting_id)
            .ok_or(NexusError::NotFound)?;
        ensure_setting_dispatchable(entry)?;
        let binding = entry.binding.as_ref().ok_or(NexusError::Forbidden)?;
        let use_authority = entry.use_authority.ok_or(NexusError::Forbidden)?;
        if entry.source_slot_id != Some(slot_id)
            || binding.binding_id != attempt.binding_id
            || entry.dispatch_rev != attempt.dispatch_rev
            || Some(use_authority.use_auth_id()) != attempt.use_auth_id
        {
            return Err(NexusError::Conflict);
        }

        let verified_ref = VerifiedDestinationRef {
            host_run_id: self.host_run_id,
            slot_id,
            binding_id: attempt.binding_id,
        };
        let (record, observation_changed) = slot.admit_attempt_auth_with_observation_into(
            &attempt.registration,
            attempt.control_admission_context(),
            verified_ref,
            attempt.expected_credential_rev,
            &attempt.admission,
            out,
        )?;
        drop(profile_inner);
        if observation_changed {
            self.subscriptions.notify_change();
        }
        Ok(record)
    }

    /// Two-phase host commit for one fetched catalog page (`16-provider-catalog.md`).
    ///
    /// Re-verifies exact `(hostRunId, settingId, bindingId, dispatchRev, authGeneration,
    /// useAuthId, dependent grant)` and active task identity under `ProfileDirectory ->
    /// single SlotCore -> CommitPermit(s)` before publishing into the bounded reference cache.
    /// 接受可信适配器直接提供的类型化页，仍复核期限、页码和重复令牌。
    /// 仍需续页时必须附后继令牌，否则返回 [`NexusError::InvalidArgument`]，可在原期限内更正同一页。
    /// 已达页数或缓存上限时可直接封存部分结果。正好填满缓存的末页若无截断或后继令牌，仍判为完整。
    /// 超时或取消后返回 [`NexusError::Conflict`]，调用方负责释放旧票据和尝试。
    pub fn commit_catalog_refresh_page(
        &self,
        ticket: &mut CatalogRefreshTicket,
        page_draft: CatalogPageDraft,
        is_final: bool,
    ) -> Result<CatalogSnapshot, NexusError> {
        page_draft.validate()?;
        if ticket.released {
            return Err(NexusError::Conflict);
        }
        let ticket_registration = ticket.registration.as_ref().ok_or(NexusError::Conflict)?;
        if ticket.isolation_key.host_run_id != self.host_run_id
            || !ticket_registration.belongs_to(&self.host_gate)
        {
            return Err(NexusError::WrongTarget);
        }

        let profile = self.profile(&ticket.isolation_key.profile_id)?;
        let slot_id = ticket.slot_id.ok_or(NexusError::Forbidden)?;
        let slot = self.slot(slot_id)?;

        // Phase 2 authoritative verification and publication in a single lock window:
        // CatalogManager -> ProfileDirectory -> single SlotCore -> CommitPermit(s).
        let (snapshot, retired) = {
            let mut catalogs_inner = self.catalogs.lock_current()?;
            let mut page = CatalogManager::prepare_page_locked(
                &mut catalogs_inner,
                ticket.task_id,
                page_draft,
                is_final,
            )?;
            // 先按任务捕获的依赖预约资源，拿到配置锁后再比较当前使用权。
            let required_use_grant = catalogs_inner
                .active_refreshes
                .get(&ticket.task_id)
                .ok_or(NexusError::Conflict)?
                .required_use_grant;
            let control = self.prepare_catalog_control(
                &slot,
                ticket.isolation_key.auth_generation,
                required_use_grant,
            )?;

            let profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
            let entry = profile_inner
                .settings
                .get(&ticket.isolation_key.setting_id)
                .ok_or(NexusError::NotFound)?;
            ensure_setting_dispatchable(entry)?;
            let binding = entry.binding.as_ref().ok_or(NexusError::Forbidden)?;
            let use_authority = entry.use_authority.ok_or(NexusError::Forbidden)?;
            if entry.source_slot_id != Some(slot_id)
                || binding.binding_id != ticket.isolation_key.binding_id
                || entry.dispatch_rev != ticket.isolation_key.dispatch_rev
                || Some(use_authority.use_auth_id()) != ticket.isolation_key.use_auth_id
                || required_use_grant_of(use_authority) != required_use_grant
            {
                return Err(NexusError::Conflict);
            }
            let retired = {
                // 直到快照引用替换完成才归还短许可，换钥、撤权和急停都与发布在同一槽锁下排序。
                let _guard = slot.lock_for_catalog_commit(
                    ticket_registration,
                    control
                        .as_ref()
                        .map(PreparedControlAttempt::as_admission_context),
                    VerifiedDestinationRef {
                        host_run_id: self.host_run_id,
                        slot_id,
                        binding_id: binding.binding_id,
                    },
                    ticket.isolation_key.auth_generation,
                )?;
                CatalogManager::publish_page_locked(&mut catalogs_inner, &mut page)?
            };
            drop(profile_inner);
            (
                CatalogManager::finish_page_locked(&mut catalogs_inner, page),
                retired,
            )
        };
        // 大目录析构、通知与交给调用者的副本均在业务锁外完成，并由票据登记覆盖。
        drop(retired);
        self.subscriptions.notify_change();
        let snapshot = (*snapshot).clone();
        if snapshot.completeness != CatalogCompleteness::Loading {
            ticket.released = true;
            ticket.registration = None;
        }
        Ok(snapshot)
    }

    /// Cancels an active catalog refresh round and invalidates its task ID.
    pub fn cancel_catalog_refresh(&self, ticket: CatalogRefreshTicket) {
        ticket.cancel();
    }

    /// Returns the published reference catalog snapshot for `setting_id`, marking it `Stale`
    /// if the setting's binding, `dispatchRev`, `credentialRev`, or `use`/grant authority has
    /// changed since publication (`16-provider-catalog.md`).
    pub fn catalog_snapshot(
        &self,
        profile_id: &ProfileId,
        setting_id: SettingId,
    ) -> Result<Option<CatalogSnapshot>, NexusError> {
        let profile = self.profile(profile_id)?;
        let entry_opt = {
            let mut inner = self.catalogs.lock_current()?;
            let matches_profile = inner
                .published_catalogs
                .get(&setting_id)
                .is_some_and(|e| e.snapshot.isolation_key.profile_id == *profile_id);
            if !matches_profile {
                None
            } else {
                inner.lru_clock = inner.lru_clock.saturating_add(1);
                let tick = inner.lru_clock;
                inner.published_catalogs.get_mut(&setting_id).map(|e| {
                    e.lru_tick = tick;
                    (e.snapshot.clone(), e.required_use_grant)
                })
            }
        };
        let Some((cached, required_use_grant)) = entry_opt else {
            return Ok(None);
        };
        let mut snapshot = (*cached).clone();
        let is_current = self.check_isolation_current(
            profile,
            setting_id,
            &snapshot.isolation_key.source_id,
            snapshot.isolation_key.binding_id,
            snapshot.isolation_key.dispatch_rev,
            snapshot.isolation_key.use_auth_id,
            snapshot.isolation_key.auth_generation,
            required_use_grant,
        );
        if !is_current {
            snapshot.is_stale = true;
            snapshot.completeness = CatalogCompleteness::Stale;
        }
        Ok(Some(snapshot))
    }

    /// Starts a host-initiated provider/protocol/inference probe (`16-provider-catalog.md`).
    ///
    /// - `TestBaseUrl` is strictly credential-free and works even on `Blocked`/empty slots.
    /// - `TestInference` requires `user_confirmed_billable == true` and an enabled, unblocked model.
    /// - Enforces host (4) and per-profile (2) probe/refresh concurrency budgets.
    pub fn begin_probe(
        &self,
        profile_id: &ProfileId,
        setting_id: SettingId,
        probe_kind: ProbeKind,
        operation: Option<OperationKind>,
        model_entry_id: Option<ModelEntryId>,
        user_confirmed_billable: bool,
    ) -> Result<ProbeTicket, NexusError> {
        if probe_kind.requires_billable_confirmation() {
            if !user_confirmed_billable {
                return Err(NexusError::Forbidden);
            }
            if model_entry_id.is_none() {
                return Err(NexusError::NoModelSelected);
            }
            if operation.is_none() {
                return Err(NexusError::InvalidArgument);
            }
        }

        let profile = self.profile(profile_id)?;
        let registration = self.host_gate.register()?;

        let (
            slot_id,
            binding_id,
            destination,
            dispatch_rev,
            use_authority,
            required_use_grant,
            auth_generation,
            provider_model_id,
        ) = {
            let profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
            let entry = profile_inner
                .settings
                .get(&setting_id)
                .ok_or(NexusError::NotFound)?;
            ensure_setting_dispatchable(entry)?;
            let binding = entry.binding.as_ref().ok_or(NexusError::Forbidden)?;
            let slot_id = entry.source_slot_id.ok_or(NexusError::Forbidden)?;
            let use_authority = entry.use_authority.ok_or(NexusError::Forbidden)?;
            if let Some(op) = operation {
                if !binding.allowed_operations.contains(op) {
                    return Err(NexusError::OperationNotAllowed);
                }
            }

            let provider_model_id = if let Some(mid) = model_entry_id {
                let model = entry.models.get(&mid).ok_or(NexusError::NoModelSelected)?;
                if !model.enabled {
                    return Err(NexusError::ModelDisabled);
                }
                if let Some(op) = operation {
                    if !model.operations.contains(op) {
                        return Err(NexusError::OperationNotAllowed);
                    }
                    if profile_inner.is_model_host_blocked(
                        binding.binding_id,
                        &model.provider_model_id,
                        op,
                    ) {
                        return Err(NexusError::ModelDisabled);
                    }
                }
                Some(model.provider_model_id.clone())
            } else {
                None
            };

            let slot = self.slot(slot_id)?;
            let required_use_grant = required_use_grant_of(use_authority);

            let auth_generation = if probe_kind.is_keyless() {
                self.verify_keyless_source(
                    &slot,
                    &registration,
                    binding.binding_id,
                    required_use_grant,
                )?;
                AuthGeneration::Unauthenticated
            } else {
                let cred_rev = self.verify_setting_credential_live(
                    &slot,
                    &registration,
                    binding.binding_id,
                    required_use_grant,
                )?;
                AuthGeneration::NexusCredentialRev(cred_rev)
            };

            (
                slot_id,
                binding.binding_id,
                binding.destination.clone(),
                entry.dispatch_rev,
                use_authority,
                required_use_grant,
                auth_generation,
                provider_model_id,
            )
        };

        let probe_task_id = ProbeTaskId::from_bytes(next_attempt_bytes(self.host_run_id)?);
        let requires_auth = !probe_kind.is_keyless();
        self.catalogs.reserve_probe_slot(
            profile,
            probe_task_id,
            ActiveProbeState {
                attempt: None,
                profile_id: profile_id.clone(),
                setting_id,
                slot_id,
                binding_id,
                dispatch_rev,
                auth_generation,
                use_auth_id: Some(use_authority.use_auth_id()),
                required_use_grant,
                probe_kind,
                operation,
                model_entry_id,
                provider_model_id: provider_model_id.clone(),
            },
        )?;

        Ok(ProbeTicket {
            probe_task_id,
            host_run_id: self.host_run_id,
            profile_id: profile_id.clone(),
            setting_id,
            slot_id: Some(slot_id),
            binding_id,
            destination,
            dispatch_rev,
            auth_generation,
            use_auth_id: Some(use_authority.use_auth_id()),
            probe_kind,
            operation,
            model_entry_id,
            provider_model_id,
            requires_auth,
            manager: Arc::clone(&self.catalogs),
            registration,
            released: false,
        })
    }

    /// Prepares an authenticated [`ProbeAttempt`] for an active authenticated [`ProbeTicket`].
    ///
    /// Rejects `TestBaseUrl` with [`NexusError::Forbidden`] so keyless probes never read keys.
    /// 每份票据限一次成功准备。重复准备返回 [`NexusError::Conflict`]。
    /// 取消或完成探测会封闭尚未准入的尝试，尝试句柄仍须单独释放。
    pub fn prepare_probe_attempt(&self, ticket: &ProbeTicket) -> Result<ProbeAttempt, NexusError> {
        if !ticket.requires_auth {
            return Err(NexusError::Forbidden);
        }
        if ticket.released || ticket.host_run_id != self.host_run_id {
            return Err(NexusError::WrongTarget);
        }
        let expected_credential_rev = match ticket.auth_generation {
            AuthGeneration::NexusCredentialRev(r) => r,
            _ => return Err(NexusError::Forbidden),
        };
        let profile = self.profile(&ticket.profile_id)?;
        let slot_id = ticket.slot_id.ok_or(NexusError::Forbidden)?;
        let slot = self.slot(slot_id)?;
        let registration = self.host_gate.register()?;

        let (use_auth_id, required_use_grant, profile_dispatch) = {
            let mut profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
            let entry = profile_inner
                .settings
                .get(&ticket.setting_id)
                .ok_or(NexusError::NotFound)?;
            ensure_setting_dispatchable(entry)?;
            let binding = entry.binding.as_ref().ok_or(NexusError::Forbidden)?;
            let use_authority = entry.use_authority.ok_or(NexusError::Forbidden)?;
            if entry.source_slot_id != Some(slot_id)
                || binding.binding_id != ticket.binding_id
                || entry.dispatch_rev != ticket.dispatch_rev
                || Some(use_authority.use_auth_id()) != ticket.use_auth_id
            {
                return Err(NexusError::Conflict);
            }
            if let Some(mid) = ticket.model_entry_id {
                let model = entry.models.get(&mid).ok_or(NexusError::NoModelSelected)?;
                if !model.enabled {
                    return Err(NexusError::ModelDisabled);
                }
                if let Some(op) = ticket.operation {
                    if profile_inner.is_model_host_blocked(
                        binding.binding_id,
                        &model.provider_model_id,
                        op,
                    ) {
                        return Err(NexusError::ModelDisabled);
                    }
                }
            }
            let required_use_grant = required_use_grant_of(use_authority);
            let live_rev = self.verify_setting_credential_live(
                &slot,
                &registration,
                binding.binding_id,
                required_use_grant,
            )?;
            if live_rev != expected_credential_rev {
                return Err(NexusError::Conflict);
            }
            profile_inner.in_flight_dispatches = profile_inner
                .in_flight_dispatches
                .checked_add(1)
                .ok_or(NexusError::CapacityExhausted)?;
            (
                use_authority.use_auth_id(),
                required_use_grant,
                crate::directory::ProfileDispatchToken::new(Arc::clone(profile)),
            )
        };

        let attempt_lease = self.attempt_pool.try_reserve()?;
        let control = self.prepare_optional_control_for_slot(&slot, required_use_grant)?;
        let attempt_id = AttemptId::from_bytes(next_attempt_bytes(self.host_run_id)?);

        Ok(ProbeAttempt {
            host_run_id: self.host_run_id,
            attempt_id,
            probe_task_id: ticket.probe_task_id,
            profile_id: ticket.profile_id.clone(),
            setting_id: ticket.setting_id,
            slot_id,
            binding_id: ticket.binding_id,
            destination: ticket.destination.clone(),
            dispatch_rev: ticket.dispatch_rev,
            use_auth_id,
            expected_credential_rev,
            model_entry_id: ticket.model_entry_id,
            provider_model_id: ticket.provider_model_id.clone(),
            operation: ticket.operation,
            _attempt_lease: attempt_lease,
            _profile_dispatch: profile_dispatch,
            control,
            admission: self.catalogs.claim_probe_attempt(ticket.probe_task_id)?,
            registration,
        })
    }

    /// Admits the bound credential for one authenticated [`ProbeAttempt`] after TLS verification.
    pub fn admit_probe_auth_into<const N: usize>(
        &self,
        attempt: &ProbeAttempt,
        verified_conn: &VerifiedConnection,
        out: &mut AuthBuffer<N>,
    ) -> Result<AdmissionRecord, NexusError> {
        out.clear();
        if attempt.is_cancelled() {
            return Err(NexusError::Forbidden);
        }
        if attempt.host_run_id != self.host_run_id
            || verified_conn.host_run_id != self.host_run_id
            || verified_conn.attempt_id != attempt.attempt_id
            || !attempt.registration.belongs_to(&self.host_gate)
        {
            return Err(NexusError::WrongTarget);
        }
        if verified_conn.destination != attempt.destination {
            return Err(NexusError::DestinationMismatch);
        }
        if attempt.admission.admitted_rev().is_some() {
            return Err(NexusError::AlreadyExists);
        }

        let profile = self.profile(&attempt.profile_id)?;
        let slot = self.slot(attempt.slot_id)?;
        let profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let entry = profile_inner
            .settings
            .get(&attempt.setting_id)
            .ok_or(NexusError::NotFound)?;
        ensure_setting_dispatchable(entry)?;
        let binding = entry.binding.as_ref().ok_or(NexusError::Forbidden)?;
        let use_authority = entry.use_authority.ok_or(NexusError::Forbidden)?;
        if entry.source_slot_id != Some(attempt.slot_id)
            || binding.binding_id != attempt.binding_id
            || entry.dispatch_rev != attempt.dispatch_rev
            || use_authority.use_auth_id() != attempt.use_auth_id
        {
            return Err(NexusError::Conflict);
        }
        // Re-verify model enabled & host model block on billable/model-targeted probes
        // (`15-visibility-getkey-sharing-hotreload.md` §通知与热更新).
        if let Some(mid) = attempt.model_entry_id {
            let model = entry.models.get(&mid).ok_or(NexusError::NoModelSelected)?;
            if !model.enabled {
                return Err(NexusError::ModelDisabled);
            }
            if let Some(op) = attempt.operation {
                if !model.operations.contains(op) {
                    return Err(NexusError::OperationNotAllowed);
                }
                if profile_inner.is_model_host_blocked(
                    binding.binding_id,
                    &model.provider_model_id,
                    op,
                ) {
                    return Err(NexusError::ModelDisabled);
                }
            }
        } else if let (Some(pmid), Some(op)) = (&attempt.provider_model_id, attempt.operation) {
            if profile_inner.is_model_host_blocked(binding.binding_id, pmid, op) {
                return Err(NexusError::ModelDisabled);
            }
        }

        let verified_ref = VerifiedDestinationRef {
            host_run_id: self.host_run_id,
            slot_id: attempt.slot_id,
            binding_id: attempt.binding_id,
        };
        let (record, observation_changed) = slot.admit_attempt_auth_with_observation_into(
            &attempt.registration,
            attempt.control_admission_context(),
            verified_ref,
            Some(attempt.expected_credential_rev),
            &attempt.admission,
            out,
        )?;
        drop(profile_inner);
        if observation_changed {
            self.subscriptions.notify_change();
        }
        Ok(record)
    }

    /// Commits non-secret [`ProbeEvidence`] after re-verifying the setting's exact isolation
    /// key and `use`/grant authority (`16-provider-catalog.md`).
    ///
    /// An `AuthRejected401` or `AuthRejected403` result never revokes the slot's active key
    /// or changes the user's selected source.
    /// 尝试取消后只接受 [`ProbeResultCode::Cancelled`]，其他迟到结果返回
    /// [`NexusError::Conflict`]。无论成功或失败都会消耗票据。
    pub fn commit_probe_evidence(
        &self,
        mut ticket: ProbeTicket,
        result_code: ProbeResultCode,
        duration_ms: u64,
    ) -> Result<ProbeEvidence, NexusError> {
        if ticket.released {
            return Err(NexusError::Conflict);
        }
        if ticket.host_run_id != self.host_run_id
            || !ticket.registration.belongs_to(&self.host_gate)
        {
            return Err(NexusError::WrongTarget);
        }

        let profile = self.profile(&ticket.profile_id)?;
        let slot_id = ticket.slot_id.ok_or(NexusError::Forbidden)?;
        let slot = self.slot(slot_id)?;

        // Single lock window: CatalogManager -> ProfileDirectory -> single SlotCore -> CommitPermit(s).
        let (evidence, retired) = {
            let mut catalogs_inner = self
                .catalogs
                .inner
                .lock()
                .map_err(|_| NexusError::Unavailable)?;
            let required_use_grant = catalogs_inner
                .active_probes
                .get(&ticket.probe_task_id)
                .ok_or(NexusError::Conflict)?
                .required_use_grant;
            let control =
                self.prepare_catalog_control(&slot, ticket.auth_generation, required_use_grant)?;

            let profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
            let entry = profile_inner
                .settings
                .get(&ticket.setting_id)
                .ok_or(NexusError::NotFound)?;
            ensure_setting_dispatchable(entry)?;
            let binding = entry.binding.as_ref().ok_or(NexusError::Forbidden)?;
            let use_authority = entry.use_authority.ok_or(NexusError::Forbidden)?;
            if entry.source_slot_id != Some(slot_id)
                || binding.binding_id != ticket.binding_id
                || entry.dispatch_rev != ticket.dispatch_rev
                || Some(use_authority.use_auth_id()) != ticket.use_auth_id
                || required_use_grant_of(use_authority) != required_use_grant
            {
                return Err(NexusError::Conflict);
            }
            if let Some(mid) = ticket.model_entry_id {
                let model = entry.models.get(&mid).ok_or(NexusError::NoModelSelected)?;
                if !model.enabled {
                    return Err(NexusError::ModelDisabled);
                }
                if let Some(op) = ticket.operation {
                    if profile_inner.is_model_host_blocked(
                        binding.binding_id,
                        &model.provider_model_id,
                        op,
                    ) {
                        return Err(NexusError::ModelDisabled);
                    }
                }
            }
            let result = {
                let _guard = slot.lock_for_catalog_commit(
                    &ticket.registration,
                    control
                        .as_ref()
                        .map(PreparedControlAttempt::as_admission_context),
                    VerifiedDestinationRef {
                        host_run_id: self.host_run_id,
                        slot_id,
                        binding_id: binding.binding_id,
                    },
                    ticket.auth_generation,
                )?;
                CatalogManager::commit_probe_evidence_locked(
                    &mut catalogs_inner,
                    ticket.probe_task_id,
                    self.host_run_id,
                    result_code,
                    duration_ms,
                    &mut ticket.provider_model_id,
                )?
            };
            drop(profile_inner);
            CatalogManager::finish_probe_locked(&mut catalogs_inner, ticket.probe_task_id);
            result
        };
        drop(retired);
        ticket.released = true;
        self.subscriptions.notify_change();
        Ok(evidence)
    }

    /// Lists recorded probe evidences for `setting_id`, flagging any evidence whose binding,
    /// `dispatchRev`, `credentialRev`, or `use`/grant authority has moved as `is_stale = true`.
    pub fn probe_evidences(
        &self,
        profile_id: &ProfileId,
        setting_id: SettingId,
    ) -> Result<Vec<ProbeEvidence>, NexusError> {
        let profile = self.profile(profile_id)?;
        let stored = {
            let inner = self
                .catalogs
                .inner
                .lock()
                .map_err(|_| NexusError::Unavailable)?;
            inner
                .probe_evidences
                .get(&setting_id)
                .map(|list| {
                    list.iter()
                        .filter(|e| e.evidence.profile_id == *profile_id)
                        .map(|e| (e.evidence.clone(), e.required_use_grant))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        };

        let mut out = Vec::with_capacity(stored.len());
        for (mut ev, req_grant) in stored {
            if !self.check_isolation_current(
                profile,
                setting_id,
                &ev.source_id,
                ev.binding_id,
                ev.dispatch_rev,
                ev.use_auth_id,
                ev.auth_generation,
                req_grant,
            ) {
                ev.is_stale = true;
            }
            out.push(ev);
        }
        Ok(out)
    }

    /// Returns `(host_active_ops, profile_active_ops)` for active catalog refreshes and probes.
    pub fn catalog_active_operation_counts(
        &self,
        profile_id: &ProfileId,
    ) -> Result<(usize, usize), NexusError> {
        self.catalogs.active_operation_counts(profile_id)
    }

    /// Returns current total bytes stored in the host's non-authoritative reference catalog cache.
    pub fn catalog_cached_bytes(&self) -> Result<usize, NexusError> {
        self.catalogs.total_cached_bytes()
    }

    /// Configures a smaller reference catalog cache cap for deterministic eviction tests.
    /// 超过宿主上限时返回 [`NexusError::LimitExceeded`]，不改变当前缓存。
    pub fn set_catalog_cache_limit_for_test(&self, max_bytes: usize) -> Result<(), NexusError> {
        self.catalogs.set_max_cache_bytes(max_bytes)
    }

    /// <summary>设置和路由核对仅依赖授权的使用权，允许源槽暂时没有活动值。</summary>
    fn verify_dependent_grant_live(
        &self,
        slot: &SlotCore,
        registration: &Registration,
        expected_runtime: ControlRuntimeId,
        grant_id: GrantId,
    ) -> Result<(), NexusError> {
        self.verify_keyless_source(
            slot,
            registration,
            slot.spec().binding_id,
            Some((expected_runtime, grant_id)),
        )
    }

    /// <summary>公开查询不依赖槽内的值或租约，但仍受组织策略及共享授权约束。</summary>
    fn verify_keyless_source(
        &self,
        slot: &SlotCore,
        registration: &Registration,
        binding_id: keynexus_types::BindingId,
        required_use_grant: Option<(ControlRuntimeId, GrantId)>,
    ) -> Result<(), NexusError> {
        let control = self.prepare_catalog_control(
            slot,
            AuthGeneration::Unauthenticated,
            required_use_grant,
        )?;
        let _guard = slot.lock_for_catalog_commit(
            registration,
            control
                .as_ref()
                .map(PreparedControlAttempt::as_admission_context),
            VerifiedDestinationRef {
                host_run_id: self.host_run_id,
                slot_id: slot.slot_id(),
                binding_id,
            },
            AuthGeneration::Unauthenticated,
        )?;
        Ok(())
    }

    /// <summary>只为认证租约或共享授权预约控制资源。最终决定仍由槽锁内的实时状态作出。</summary>
    fn prepare_catalog_control(
        &self,
        slot: &SlotCore,
        generation: AuthGeneration,
        required_use_grant: Option<(ControlRuntimeId, GrantId)>,
    ) -> Result<Option<PreparedControlAttempt>, NexusError> {
        match generation {
            AuthGeneration::NexusCredentialRev(_) => {
                self.prepare_optional_control_for_slot(slot, required_use_grant)
            }
            AuthGeneration::Unauthenticated => {
                self.prepare_dispatch_control(false, required_use_grant)
            }
            _ => Err(NexusError::WrongTarget),
        }
    }

    #[cfg(feature = "control")]
    fn reserve_control_for_grant(
        &self,
        required_use_grant: Option<(ControlRuntimeId, GrantId)>,
    ) -> Result<
        (
            ControlRuntimeId,
            Registration,
            keynexus_core::PoolLease,
            Arc<keynexus_core::ControlClockGuard>,
        ),
        NexusError,
    > {
        let ctrl = self
            .active_control()
            .ok_or(if required_use_grant.is_some() {
                NexusError::Forbidden
            } else {
                NexusError::Unavailable
            })?;
        if let Some((expected_runtime, _)) = required_use_grant {
            if ctrl.control_runtime_id() != expected_runtime {
                return Err(NexusError::Forbidden);
            }
        }
        ctrl.reserve_dispatch_control().map_err(|err| match err {
            NexusError::Unavailable if self.host_gate.is_stop_requested() => {
                NexusError::RuntimeStopping
            }
            NexusError::Unavailable if required_use_grant.is_some() => NexusError::Forbidden,
            other => other,
        })
    }

    #[cfg(not(feature = "control"))]
    fn reserve_control_for_grant(
        &self,
        required_use_grant: Option<(ControlRuntimeId, GrantId)>,
    ) -> Result<
        (
            ControlRuntimeId,
            Registration,
            keynexus_core::PoolLease,
            Arc<keynexus_core::ControlClockGuard>,
        ),
        NexusError,
    > {
        Err(if required_use_grant.is_some() {
            NexusError::Forbidden
        } else {
            NexusError::Unavailable
        })
    }

    fn verify_setting_credential_live(
        &self,
        slot: &SlotCore,
        registration: &Registration,
        binding_id: keynexus_types::BindingId,
        required_use_grant: Option<(ControlRuntimeId, GrantId)>,
    ) -> Result<u64, NexusError> {
        let (slot_state, _) = slot.state_and_credential_rev()?;
        let verified_ref = VerifiedDestinationRef {
            host_run_id: self.host_run_id,
            slot_id: slot.slot_id(),
            binding_id,
        };
        if slot_state == SlotStateKind::Leased || required_use_grant.is_some() {
            #[cfg(feature = "control")]
            {
                let (control_runtime, control_reg, _lease, clock_guard) =
                    self.reserve_control_for_grant(required_use_grant)?;
                let ctrl_ctx = ControlAdmissionContext {
                    control_runtime,
                    control_registration: &control_reg,
                    clock: &clock_guard,
                    required_use_grant: required_use_grant.map(|(_, gid)| gid),
                };
                slot.verify_turn_credential_state(registration, Some(ctrl_ctx), verified_ref)
            }
            #[cfg(not(feature = "control"))]
            {
                let _ = self.reserve_control_for_grant(required_use_grant)?;
                unreachable!("reserve_control_for_grant always returns Err without control feature")
            }
        } else {
            slot.verify_turn_credential_state(registration, None, verified_ref)
        }
    }

    fn prepare_optional_control_for_slot(
        &self,
        slot: &SlotCore,
        required_use_grant: Option<(ControlRuntimeId, GrantId)>,
    ) -> Result<Option<PreparedControlAttempt>, NexusError> {
        let (slot_state, _) = slot.state_and_credential_rev()?;
        self.prepare_optional_control_for_state(slot_state, required_use_grant)
    }

    fn prepare_optional_control_for_state(
        &self,
        slot_state: SlotStateKind,
        required_use_grant: Option<(ControlRuntimeId, GrantId)>,
    ) -> Result<Option<PreparedControlAttempt>, NexusError> {
        self.prepare_dispatch_control(slot_state == SlotStateKind::Leased, required_use_grant)
    }

    /// <summary>调用方根据操作是否使用租约指定依赖，显式授权始终独立复核。</summary>
    fn prepare_dispatch_control(
        &self,
        uses_lease: bool,
        required_use_grant: Option<(ControlRuntimeId, GrantId)>,
    ) -> Result<Option<PreparedControlAttempt>, NexusError> {
        if uses_lease || required_use_grant.is_some() {
            let (control_runtime, control_registration, control_attempt_lease, clock_guard) =
                self.reserve_control_for_grant(required_use_grant)?;
            Ok(Some(PreparedControlAttempt {
                control_runtime,
                control_registration,
                _control_attempt_lease: control_attempt_lease,
                clock_guard,
                required_use_grant: required_use_grant.map(|(_, gid)| gid),
            }))
        } else {
            Ok(None)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn check_isolation_current(
        &self,
        profile: &ProfileDirectory,
        setting_id: SettingId,
        source_id: &CatalogSourceRef,
        binding_id: keynexus_types::BindingId,
        dispatch_rev: u64,
        use_auth_id: Option<UseAuthId>,
        auth_generation: AuthGeneration,
        required_use_grant: Option<(ControlRuntimeId, GrantId)>,
    ) -> bool {
        let Ok(registration) = self.host_gate.register() else {
            return false;
        };
        let Ok(profile_inner) = profile.inner.lock() else {
            return false;
        };
        let Some(entry) = profile_inner.settings.get(&setting_id) else {
            return false;
        };
        if ensure_setting_dispatchable(entry).is_err() {
            return false;
        }
        let Some(binding) = entry.binding.as_ref() else {
            return false;
        };
        let Some(slot_id) = entry.source_slot_id else {
            return false;
        };
        if *source_id != CatalogSourceRef::NexusSlot(slot_id) {
            return false;
        }
        let Some(use_authority) = entry.use_authority else {
            return false;
        };
        if binding.binding_id != binding_id
            || entry.dispatch_rev != dispatch_rev
            || Some(use_authority.use_auth_id()) != use_auth_id
            || required_use_grant_of(use_authority) != required_use_grant
        {
            return false;
        }
        let Ok(slot) = self.slot(slot_id) else {
            return false;
        };
        match auth_generation {
            AuthGeneration::NexusCredentialRev(expected_rev) => {
                self.verify_setting_credential_live(
                    &slot,
                    &registration,
                    binding_id,
                    required_use_grant,
                ) == Ok(expected_rev)
            }
            AuthGeneration::Unauthenticated => self
                .verify_keyless_source(&slot, &registration, binding_id, required_use_grant)
                .is_ok(),
            _ => false,
        }
    }

    // -------------------------------------------------------------------------
    // KF-17: Authoritative route projection approval, installation & admission
    // -------------------------------------------------------------------------

    /// Trusted host approval of a non-secret [`RouteDraft`] (`rust-sdk.md`, `11-routing.md` §3, KF-17).
    ///
    /// Validates graph limits (cycles, depth <= 8, direct members <= 64, expanded leaves <= 256,
    /// total edges <= 1024, groups <= 128, bytes <= 256 KiB), rejects uninterpreted semantics and
    /// unaccepted opaque gateways, verifies all reachable leaves in `draft.profile_id`, advances
    /// `routeIntentGen`, and issues a single-use time-bounded [`RouteProjectionTicket`].
    ///
    /// Structural updates (`pure_preference_only == false`) immediately close the active projection
    /// before returning the ticket; pure preference updates keep the active projection serving
    /// until authoritative sender installation via [`Self::publish_route_projection`].
    /// <summary>同配置的其他过期意图只在新审批成功时回收。调用方须提供同一单调时基的毫秒数。</summary>
    pub fn approve_route_draft(
        &self,
        draft: RouteDraft,
        expected_route_rev: u64,
        expected_intent_gen: u64,
        now_ms: u64,
        ticket_ttl_ms: u64,
    ) -> Result<RouteProjectionTicket, NexusError> {
        if ticket_ttl_ms == 0 {
            return Err(NexusError::InvalidArgument);
        }
        let deadline_ms = now_ms
            .checked_add(ticket_ttl_ms)
            .ok_or(NexusError::InvalidArgument)?;

        let registration = self.host_gate.register()?;
        let profile = self.profile(&draft.profile_id)?;
        let validated = validate_and_compile_draft(&draft)?;
        let ticket_id = RouteTicketId::from_bytes(random_id()?);
        let mut deps =
            Vec::with_capacity(validated.projection.structural_scope.active_leaves.len());

        // Strict lock order: RouteManager -> ProfileDirectory -> single SlotCore (per leaf) -> CommitPermit(s).
        let mut routes_inner = self
            .routes
            .inner
            .lock()
            .map_err(|_| NexusError::Unavailable)?;

        if let Some(existing) = routes_inner.routes.get(&draft.route_id) {
            if existing.profile_id != draft.profile_id {
                return Err(NexusError::WrongTarget);
            }
            if existing.active_route_rev != expected_route_rev
                || existing.route_intent_gen != expected_intent_gen
            {
                return Err(NexusError::Conflict);
            }
            if draft.pure_preference_only {
                let active = existing
                    .active_projection
                    .as_ref()
                    .filter(|_| existing.state == RouteEntryState::Applied)
                    .ok_or(NexusError::Conflict)?;
                if active.structural_scope != validated.projection.structural_scope {
                    return Err(NexusError::Conflict);
                }
            }
        } else if expected_route_rev != 0 || expected_intent_gen != 0 || draft.pure_preference_only
        {
            return Err(NexusError::Conflict);
        }

        let expired = routes_inner.check_route_capacity(&draft, now_ms)?;

        // Verify all reachable leaves exist in the same profile, are enabled/unblocked, match
        // binding & operation, and capture their exact dependency snapshot.
        let leaf_dependencies = {
            let profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
            for &leaf in &validated.projection.structural_scope.active_leaves {
                let entry = profile_inner
                    .settings
                    .get(&leaf.setting_id)
                    .ok_or(NexusError::NotFound)?;
                ensure_setting_dispatchable(entry)?;
                let binding = entry.binding.as_ref().ok_or(NexusError::Forbidden)?;
                let slot_id = entry.source_slot_id.ok_or(NexusError::Forbidden)?;
                let use_authority = entry.use_authority.ok_or(NexusError::Forbidden)?;
                if binding.binding_id != leaf.binding_id {
                    return Err(NexusError::DestinationMismatch);
                }
                if !binding.allowed_operations.contains(leaf.operation) {
                    return Err(NexusError::OperationNotAllowed);
                }
                let model = entry
                    .models
                    .get(&leaf.model_entry_id)
                    .ok_or(NexusError::NoModelSelected)?;
                if !model.enabled
                    || profile_inner.is_model_host_blocked(
                        binding.binding_id,
                        &model.provider_model_id,
                        leaf.operation,
                    )
                {
                    return Err(NexusError::ModelDisabled);
                }
                if !model.operations.contains(leaf.operation) {
                    return Err(NexusError::OperationNotAllowed);
                }
                let required_use_grant = match use_authority {
                    SettingUseAuthority::IndependentLocal { .. } => None,
                    SettingUseAuthority::GrantDependent {
                        control_runtime,
                        grant_id,
                        ..
                    } => {
                        let slot = self.slot(slot_id)?;
                        self.verify_dependent_grant_live(
                            &slot,
                            &registration,
                            control_runtime,
                            grant_id,
                        )?;
                        Some((control_runtime, grant_id))
                    }
                };
                deps.push(ApprovedLeafDependency {
                    leaf,
                    slot_id,
                    dispatch_rev: entry.dispatch_rev,
                    use_auth_id: use_authority.use_auth_id(),
                    required_use_grant,
                });
            }
            deps
        };

        let (is_new, base_rev, next_intent_gen, next_target_rev) =
            if let Some(existing) = routes_inner.routes.get(&draft.route_id) {
                let next_intent = existing
                    .route_intent_gen
                    .checked_add(1)
                    .ok_or(NexusError::Unavailable)?;
                let next_target = existing
                    .active_route_rev
                    .max(existing.last_issued_target_rev)
                    .checked_add(1)
                    .ok_or(NexusError::Unavailable)?;
                (false, existing.active_route_rev, next_intent, next_target)
            } else {
                (true, 0, 1, 1)
            };

        // 插入和预留回执的分配在提交许可前完成。路由锁隔离暂存记录，停机时原样撤回。
        let mut retired = Vec::with_capacity(expired.len());
        let record = routes_inner
            .routes
            .entry(draft.route_id)
            .or_insert_with(|| RouteRecord {
                profile_id: draft.profile_id.clone(),
                route_id: draft.route_id,
                adapter_id: draft.adapter_id,
                source_version: draft.source_version.clone(),
                mode: draft.mode,
                verification_level: draft.verification_level,
                state: RouteEntryState::Draft,
                active_route_rev: 0,
                last_issued_target_rev: 0,
                route_intent_gen: 0,
                active_projection: None,
                pending_intent: None,
                install_receipts: VecDeque::with_capacity(
                    keynexus_types::limits::MAX_ROUTE_RECEIPTS_PER_ROUTE,
                ),
            });

        let ticket = RouteProjectionTicket {
            ticket_id,
            host_run_id: self.host_run_id,
            route_id: draft.route_id,
            profile_id: draft.profile_id,
            adapter_id: draft.adapter_id,
            source_version: draft.source_version,
            base_route_rev: base_rev,
            route_intent_gen: next_intent_gen,
            target_route_rev: next_target_rev,
            approved_projection_digest: validated.projection.digest,
            pure_preference_only: draft.pure_preference_only,
            deadline_ms,
        };

        let pending = PendingRouteIntent {
            ticket: ticket.clone(),
            issued_at_ms: now_ms,
            estimated_bytes: validated.estimated_bytes,
            candidate_projection: validated.projection,
            leaf_dependencies,
        };
        let permit = match registration.try_permit() {
            Ok(permit) => permit,
            Err(err) => {
                if is_new {
                    routes_inner.routes.remove(&draft.route_id);
                }
                drop(routes_inner);
                return Err(err);
            }
        };
        record.route_intent_gen = next_intent_gen;
        record.last_issued_target_rev = next_target_rev;

        // Non-preference structural updates immediately close the active projection so stale
        // paths cannot admit new requests while the new projection is being compiled/installed.
        // Active metadata (adapter_id / source_version / mode / verification_level) is only
        // updated once publish_route_projection commits so cancelled or expired intents never
        // corrupt the currently serving route snapshot.
        let old_projection = if draft.pure_preference_only {
            None
        } else {
            record.state = RouteEntryState::PendingApply;
            record.active_projection.take()
        };
        let old_pending = record.pending_intent.replace(pending);
        // 同步撤销已释放名额的旧票据，即使回传更早的时间也无法再次安装。
        for &(id, next_gen) in &expired {
            if let Some(other) = routes_inner.routes.get_mut(&id) {
                retired.push(other.retire_intent(next_gen));
            }
        }
        drop(permit);
        drop(routes_inner);
        drop(old_projection);
        drop(old_pending);
        drop(retired);
        self.subscriptions.notify_change();
        Ok(ticket)
    }

    /// Cancels a pending route intent by advancing `routeIntentGen` (`11-routing.md` §3).
    ///
    /// Cancelling a newer intent (e.g. C) NEVER resurrects an older superseded intent (e.g. B)
    /// or re-opens a closed projection; rollback always requires a fresh approval.
    /// <summary>没有待安装的意图或代际过时时返回冲突，不推进代际。</summary>
    pub fn cancel_route_intent(
        &self,
        profile_id: &ProfileId,
        route_id: RouteId,
        expected_intent_gen: u64,
    ) -> Result<u64, NexusError> {
        let registration = self.host_gate.register()?;
        let mut routes_inner = self
            .routes
            .inner
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        let record = routes_inner
            .routes
            .get_mut(&route_id)
            .ok_or(NexusError::NotFound)?;
        if &record.profile_id != profile_id {
            return Err(NexusError::WrongTarget);
        }
        if record.route_intent_gen != expected_intent_gen || record.pending_intent.is_none() {
            return Err(NexusError::Conflict);
        }
        let new_gen = record
            .route_intent_gen
            .checked_add(1)
            .ok_or(NexusError::Unavailable)?;
        let permit = registration.try_permit()?;
        let retired = record.retire_intent(new_gen);
        drop(permit);
        drop(routes_inner);
        drop(retired);
        self.subscriptions.notify_change();
        Ok(new_gen)
    }

    /// Immediately disables a route entry, closing its active projection and invalidating
    /// any pending installation tickets (`11-routing.md` §3).
    pub fn disable_route_entry(
        &self,
        profile_id: &ProfileId,
        route_id: RouteId,
    ) -> Result<u64, NexusError> {
        self.transition_route_blocked_state(profile_id, route_id, RouteEntryState::Disabled)
    }

    /// Marks a route entry as `RestartRequired` (for non-hot-reloadable adapters), immediately
    /// closing active managed dispatch and fencing stale tickets until a fresh projection is
    /// installed (`11-routing.md` §4).
    pub fn mark_route_restart_required(
        &self,
        profile_id: &ProfileId,
        route_id: RouteId,
    ) -> Result<u64, NexusError> {
        self.transition_route_blocked_state(profile_id, route_id, RouteEntryState::RestartRequired)
    }

    /// Marks a route entry's installation state as `Unknown` (e.g. lost reply before sender-domain
    /// receipt reconciliation), immediately blocking managed route dispatch (`11-routing.md` §3-4).
    pub fn mark_route_unknown(
        &self,
        profile_id: &ProfileId,
        route_id: RouteId,
    ) -> Result<u64, NexusError> {
        self.transition_route_blocked_state(profile_id, route_id, RouteEntryState::Unknown)
    }

    /// Marks a route entry's installation state as `Failed` (e.g. adapter compilation/install
    /// failure), immediately closing active projection and invalidating pending tickets (`11-routing.md` §4).
    pub fn mark_route_failed(
        &self,
        profile_id: &ProfileId,
        route_id: RouteId,
    ) -> Result<u64, NexusError> {
        self.transition_route_blocked_state(profile_id, route_id, RouteEntryState::Failed)
    }

    fn transition_route_blocked_state(
        &self,
        profile_id: &ProfileId,
        route_id: RouteId,
        target_state: RouteEntryState,
    ) -> Result<u64, NexusError> {
        let registration = self.host_gate.register()?;
        let mut routes_inner = self
            .routes
            .inner
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        let record = routes_inner
            .routes
            .get_mut(&route_id)
            .ok_or(NexusError::NotFound)?;
        if &record.profile_id != profile_id {
            return Err(NexusError::WrongTarget);
        }
        let permit = registration.try_permit()?;
        let next_intent_gen = record
            .route_intent_gen
            .checked_add(1)
            .ok_or(NexusError::Unavailable)?;
        let next_route_rev = record
            .active_route_rev
            .max(record.last_issued_target_rev)
            .checked_add(1)
            .ok_or(NexusError::Unavailable)?;
        record.route_intent_gen = next_intent_gen;
        record.active_route_rev = next_route_rev;
        record.last_issued_target_rev = next_route_rev;
        let old_proj = record.active_projection.take();
        let old_pending = record.pending_intent.take();
        record.state = target_state;
        drop(permit);
        drop(routes_inner);
        drop(old_proj);
        drop(old_pending);
        self.subscriptions.notify_change();
        Ok(next_route_rev)
    }

    /// Queries the authoritative sender domain for the retained [`RouteInstallReceipt`] of a
    /// specific `(route_id, route_intent_gen)` when an earlier publish reply was lost
    /// (`11-routing.md` §3: "结果不明确时按同一意图查询权威发送端").
    pub fn route_install_receipt(
        &self,
        profile_id: &ProfileId,
        route_id: RouteId,
        route_intent_gen: u64,
    ) -> Result<Option<RouteInstallReceipt>, NexusError> {
        let routes_inner = self
            .routes
            .inner
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        let record = routes_inner
            .routes
            .get(&route_id)
            .ok_or(NexusError::NotFound)?;
        if &record.profile_id != profile_id {
            return Err(NexusError::WrongTarget);
        }
        Ok(record.receipt_for_intent(route_intent_gen))
    }

    /// Authoritative sender-domain commit installing an approved [`PreparedRouteProjection`]
    /// and consuming its single-use [`RouteProjectionTicket`] (`rust-sdk.md`, `11-routing.md` §3).
    ///
    /// Rejects expired, replayed, superseded (out-of-order B after C), cancelled, mismatched-digest,
    /// shutdown-raced, or dependency-revoked tickets without mutating the active projection.
    /// <summary>须传回完整原票据和同一草稿的编译结果，时间应在签发时刻至截止时刻之前。</summary>
    pub fn publish_route_projection(
        &self,
        ticket: RouteProjectionTicket,
        prepared: PreparedRouteProjection,
        now_ms: u64,
    ) -> Result<RouteInstallReceipt, NexusError> {
        let started = std::time::Instant::now();
        if ticket.host_run_id != self.host_run_id {
            return Err(NexusError::WrongTarget);
        }
        if now_ms >= ticket.deadline_ms {
            return Err(NexusError::Forbidden);
        }
        if prepared.route_id != ticket.route_id
            || prepared.adapter_id != ticket.adapter_id
            || prepared.source_version != ticket.source_version
            || prepared.digest != ticket.approved_projection_digest
        {
            return Err(NexusError::Conflict);
        }

        let registration = self.host_gate.register()?;
        let profile = self.profile(&ticket.profile_id)?;

        // Serialized sender commit domain: RouteManager -> ProfileDirectory -> single SlotCore -> CommitPermit(s).
        let mut routes_inner = self
            .routes
            .inner
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        let record = routes_inner
            .routes
            .get_mut(&ticket.route_id)
            .ok_or(NexusError::NotFound)?;
        if record.profile_id != ticket.profile_id {
            return Err(NexusError::WrongTarget);
        }
        if record.route_intent_gen != ticket.route_intent_gen
            || record.active_route_rev != ticket.base_route_rev
        {
            return Err(NexusError::Conflict);
        }
        // 票据字段对调用方公开。核对完整原件，防止外部改写截止时间、偏好标志等字段。
        let pending = record.pending_intent.as_ref().ok_or(NexusError::Conflict)?;
        if pending.ticket != ticket {
            return Err(NexusError::Conflict);
        }
        if now_ms < pending.issued_at_ms {
            return Err(NexusError::Forbidden);
        }
        if prepared.estimated_bytes > keynexus_types::limits::MAX_ROUTE_PROJECTION_BYTES {
            return Err(NexusError::LimitExceeded);
        }
        if prepared.estimated_bytes != pending.estimated_bytes {
            return Err(NexusError::Conflict);
        }

        // Re-verify all approved leaf dependencies and atomically swap while holding
        // RouteManager -> ProfileDirectory -> (single SlotCore) -> CommitPermit.
        let (receipt, old_proj, old_source_version, old_deps) = {
            let profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
            {
                for dep in &pending.leaf_dependencies {
                    let entry = profile_inner
                        .settings
                        .get(&dep.leaf.setting_id)
                        .ok_or(NexusError::NotFound)?;
                    ensure_setting_dispatchable(entry)?;
                    let binding = entry.binding.as_ref().ok_or(NexusError::Forbidden)?;
                    let use_authority = entry.use_authority.ok_or(NexusError::Forbidden)?;
                    if entry.source_slot_id != Some(dep.slot_id)
                        || binding.binding_id != dep.leaf.binding_id
                        || entry.dispatch_rev != dep.dispatch_rev
                        || use_authority.use_auth_id() != dep.use_auth_id
                    {
                        return Err(NexusError::Conflict);
                    }
                    let model = entry
                        .models
                        .get(&dep.leaf.model_entry_id)
                        .ok_or(NexusError::NoModelSelected)?;
                    if !model.enabled
                        || profile_inner.is_model_host_blocked(
                            binding.binding_id,
                            &model.provider_model_id,
                            dep.leaf.operation,
                        )
                    {
                        return Err(NexusError::ModelDisabled);
                    }
                    if !model.operations.contains(dep.leaf.operation) {
                        return Err(NexusError::OperationNotAllowed);
                    }
                    if let Some((expected_runtime, grant_id)) = dep.required_use_grant {
                        let slot = self.slot(dep.slot_id)?;
                        self.verify_dependent_grant_live(
                            &slot,
                            &registration,
                            expected_runtime,
                            grant_id,
                        )?;
                    }
                }
            }

            let permit = registration.try_permit()?;
            let pending = record.pending_intent.take().ok_or(NexusError::Conflict)?;
            let installed_rev = pending.ticket.target_route_rev;
            let digest = pending.candidate_projection.digest;
            // 直接使用已核准的票据和投影，避免维护第二份来源版本和模式。
            record.adapter_id = pending.ticket.adapter_id;
            let old_source_version =
                core::mem::replace(&mut record.source_version, pending.ticket.source_version);
            record.mode = pending.candidate_projection.structural_scope.mode;
            record.verification_level = pending
                .candidate_projection
                .structural_scope
                .verification_level;
            let old_proj = record
                .active_projection
                .replace(pending.candidate_projection);
            record.active_route_rev = installed_rev;
            record.state = RouteEntryState::Applied;
            let receipt = RouteInstallReceipt {
                ticket_id: ticket.ticket_id,
                host_run_id: self.host_run_id,
                route_id: ticket.route_id,
                installed_route_rev: installed_rev,
                route_intent_gen: ticket.route_intent_gen,
                projection_digest: digest,
                installed_at_ms: now_ms,
            };
            record.record_install_receipt(receipt.clone());
            drop(permit);
            drop(profile_inner);
            (
                receipt,
                old_proj,
                old_source_version,
                pending.leaf_dependencies,
            )
        };
        drop(routes_inner);
        drop(old_proj);
        drop(old_source_version);
        drop(old_deps);
        self.subscriptions.notify_change();
        self.audit_log.record_best_effort(HostAuditEvent {
            host_run_id: self.host_run_id,
            instance_id: None,
            slot_id: None,
            actor: HostAuditActor::Local,
            action: HostAuditAction::RouteProjectionPublish,
            rev: Some(receipt.installed_route_rev),
            credential_rev: None,
            outcome: HostAuditOutcome::Ok,
            elapsed_us: started.elapsed().as_micros() as u64,
        });
        Ok(receipt)
    }

    /// Returns a non-secret [`RouteProjectionSnapshot`] for `route_id`.
    pub fn route_projection_snapshot(
        &self,
        profile_id: &ProfileId,
        route_id: RouteId,
    ) -> Result<RouteProjectionSnapshot, NexusError> {
        let inner = self
            .routes
            .inner
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        let record = inner.routes.get(&route_id).ok_or(NexusError::NotFound)?;
        if &record.profile_id != profile_id {
            return Err(NexusError::WrongTarget);
        }
        Ok(record.snapshot(self.host_run_id))
    }

    /// Prepares a single route dispatch attempt for a concrete `chosen_leaf` selected by a
    /// trusted sender/data plane under the currently applied projection of `route_id`
    /// (`11-routing.md` §3, `rust-sdk.md`).
    ///
    /// When `wire_model_id` is supplied, matches it strictly and case-sensitively:
    /// - A disabled concrete alias returns [`NexusError::ModelDisabled`] and NEVER falls back
    ///   to an explicit default rule.
    /// - An unknown alias falls back ONLY to an enabled explicit default rule when present.
    pub fn prepare_route_attempt(
        &self,
        profile_id: &ProfileId,
        route_id: RouteId,
        wire_model_id: Option<&ProviderModelId>,
        chosen_leaf: RouteLeafTarget,
    ) -> Result<PreparedRouteAttempt, NexusError> {
        let profile = self.profile(profile_id)?;
        let registration = self.host_gate.register()?;

        // Strict lock order: RouteManager -> ProfileDirectory -> single SlotCore.
        let (
            route_rev,
            selection_rev,
            provider_model_id,
            slot_id,
            destination,
            dispatch_rev,
            use_auth_id,
            required_use_grant,
            profile_dispatch,
        ) = {
            let routes_inner = self
                .routes
                .inner
                .lock()
                .map_err(|_| NexusError::Unavailable)?;
            let record = routes_inner
                .routes
                .get(&route_id)
                .ok_or(NexusError::NotFound)?;
            if &record.profile_id != profile_id {
                return Err(NexusError::WrongTarget);
            }
            if record.state != RouteEntryState::Applied {
                return Err(NexusError::Forbidden);
            }
            let proj = record
                .active_projection
                .as_ref()
                .ok_or(NexusError::Forbidden)?;

            proj.verify_target(wire_model_id, &chosen_leaf)?;
            let route_rev = record.active_route_rev;

            let mut profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
            ensure_route_source_state_allows_managed(&profile_inner)?;
            let resolved = resolve_leaf_in_profile(
                &profile_inner,
                ConversationLeaf {
                    setting_id: chosen_leaf.setting_id,
                    model_entry_id: chosen_leaf.model_entry_id,
                    operation: chosen_leaf.operation,
                },
            )?;
            if resolved.binding_id != chosen_leaf.binding_id {
                return Err(NexusError::DestinationMismatch);
            }
            let required_use_grant = required_use_grant_of(resolved.use_authority);
            profile_inner.in_flight_dispatches = profile_inner
                .in_flight_dispatches
                .checked_add(1)
                .ok_or(NexusError::CapacityExhausted)?;
            (
                route_rev,
                resolved.selection_rev,
                resolved.provider_model_id,
                resolved.slot_id,
                resolved.destination,
                resolved.dispatch_rev,
                resolved.use_authority.use_auth_id(),
                required_use_grant,
                crate::directory::ProfileDispatchToken::new(Arc::clone(profile)),
            )
        };

        let attempt_lease = self.attempt_pool.try_reserve()?;
        let slot = self.slot(slot_id)?;
        let (slot_state, credential_rev) = slot.state_and_credential_rev()?;
        let control = self.prepare_optional_control_for_state(slot_state, required_use_grant)?;
        let attempt_id = AttemptId::from_bytes(next_attempt_bytes(self.host_run_id)?);

        Ok(PreparedRouteAttempt {
            host_run_id: self.host_run_id,
            attempt_id,
            profile_id: profile_id.clone(),
            route_id,
            route_rev,
            selection_rev,
            leaf: chosen_leaf,
            provider_model_id,
            slot_id,
            destination,
            dispatch_rev,
            use_auth_id,
            credential_rev,
            _attempt_lease: attempt_lease,
            _profile_dispatch: profile_dispatch,
            control,
            admission: keynexus_core::AttemptAdmission::default(),
            registration,
        })
    }

    /// Authoritative zero-allocation hot-path admission for a [`PreparedRouteAttempt`] bound
    /// to a [`VerifiedConnection`] (`11-routing.md` §3.4, `07-validation.md` §性能预算).
    ///
    /// Executes in a single logical view (`RouteManager -> ProfileDirectory -> single SlotCore ->
    /// CommitPermit(s)`) with `O(log N)` pre-indexed leaf verification, zero group scanning, and
    /// zero heap allocations on both success and failure.
    pub fn admit_route_attempt_record_into<const N: usize>(
        &self,
        attempt: &PreparedRouteAttempt,
        verified_conn: &VerifiedConnection,
        out: &mut AuthBuffer<N>,
    ) -> Result<AdmissionRecord, NexusError> {
        out.clear();
        if attempt.is_cancelled() {
            return Err(NexusError::Forbidden);
        }
        if attempt.host_run_id != self.host_run_id
            || verified_conn.host_run_id != self.host_run_id
            || verified_conn.attempt_id != attempt.attempt_id
            || !attempt.registration.belongs_to(&self.host_gate)
        {
            return Err(NexusError::WrongTarget);
        }
        if verified_conn.destination != attempt.destination {
            return Err(NexusError::DestinationMismatch);
        }
        if attempt.admission.admitted_rev().is_some() {
            return Err(NexusError::AlreadyExists);
        }

        let profile = self.profile(&attempt.profile_id)?;
        let slot = self.slot(attempt.slot_id)?;

        // Single logical view (`11-routing.md` §3.4):
        // RouteManager -> ProfileDirectory -> single SlotCore -> CommitPermit(s).
        let routes_inner = self
            .routes
            .inner
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        let record = routes_inner
            .routes
            .get(&attempt.route_id)
            .ok_or(NexusError::NotFound)?;
        if record.profile_id != attempt.profile_id {
            return Err(NexusError::WrongTarget);
        }
        if record.state != RouteEntryState::Applied || record.active_route_rev != attempt.route_rev
        {
            return Err(NexusError::Conflict);
        }
        let proj = record
            .active_projection
            .as_ref()
            .ok_or(NexusError::Forbidden)?;
        proj.verify_target(None, &attempt.leaf)?;

        let profile_inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
        ensure_route_source_state_allows_managed(&profile_inner)?;
        if profile_inner.selection_rev != attempt.selection_rev {
            return Err(NexusError::Conflict);
        }
        let entry = profile_inner
            .settings
            .get(&attempt.leaf.setting_id)
            .ok_or(NexusError::NotFound)?;
        ensure_setting_dispatchable(entry)?;
        let binding = entry.binding.as_ref().ok_or(NexusError::Forbidden)?;
        let use_authority = entry.use_authority.ok_or(NexusError::Forbidden)?;
        if entry.source_slot_id != Some(attempt.slot_id)
            || binding.binding_id != attempt.leaf.binding_id
            || binding.destination != attempt.destination
            || entry.dispatch_rev != attempt.dispatch_rev
            || use_authority.use_auth_id() != attempt.use_auth_id
        {
            return Err(NexusError::Conflict);
        }
        if !binding.allowed_operations.contains(attempt.leaf.operation) {
            return Err(NexusError::OperationNotAllowed);
        }
        let model = entry
            .models
            .get(&attempt.leaf.model_entry_id)
            .ok_or(NexusError::NoModelSelected)?;
        if !model.enabled
            || profile_inner.is_model_host_blocked(
                binding.binding_id,
                &model.provider_model_id,
                attempt.leaf.operation,
            )
        {
            return Err(NexusError::ModelDisabled);
        }
        if !model.operations.contains(attempt.leaf.operation) {
            return Err(NexusError::OperationNotAllowed);
        }

        let verified_ref = VerifiedDestinationRef {
            host_run_id: self.host_run_id,
            slot_id: attempt.slot_id,
            binding_id: attempt.leaf.binding_id,
        };
        let (admission, observation_changed) = slot.admit_attempt_auth_with_observation_into(
            &attempt.registration,
            attempt.control_admission_context(),
            verified_ref,
            attempt.credential_rev,
            &attempt.admission,
            out,
        )?;
        drop(profile_inner);
        drop(routes_inner);
        if observation_changed {
            self.subscriptions.notify_change();
        }
        Ok(admission)
    }

    /// Ergonomic wrapper around [`Self::admit_route_attempt_record_into`] returning full
    /// non-secret [`AdmittedDispatch`] metadata.
    pub fn admit_route_attempt_into<const N: usize>(
        &self,
        attempt: &PreparedRouteAttempt,
        verified_conn: &VerifiedConnection,
        out: &mut AuthBuffer<N>,
    ) -> Result<AdmittedDispatch, NexusError> {
        let admission = self.admit_route_attempt_record_into(attempt, verified_conn, out)?;
        Ok(AdmittedDispatch {
            admission,
            setting_id: attempt.leaf.setting_id,
            model_entry_id: attempt.leaf.model_entry_id,
            provider_model_id: attempt.provider_model_id.clone(),
            operation: attempt.leaf.operation,
            destination: attempt.destination.clone(),
        })
    }

    /// Re-prepares a same-leaf route retry pinned to the exact original `route_rev`,
    /// `selection_rev`, `dispatch_rev`, `leaf`, and `expected_credential_rev` (`11-routing.md` §3).
    ///
    /// Refuses with [`NexusError::Conflict`] / [`NexusError::Forbidden`] if route projection,
    /// profile selection, leaf dispatch version, or active credential changed.
    pub fn reprepare_route_retry(
        &self,
        prior: &PreparedRouteAttempt,
        expected_credential_rev: u64,
    ) -> Result<PreparedRouteAttempt, NexusError> {
        if prior.is_cancelled() {
            return Err(NexusError::Forbidden);
        }
        if prior.host_run_id != self.host_run_id {
            return Err(NexusError::WrongTarget);
        }
        if prior.credential_rev != Some(expected_credential_rev) {
            return Err(NexusError::Conflict);
        }
        let next =
            self.prepare_route_attempt(&prior.profile_id, prior.route_id, None, prior.leaf)?;
        if next.route_rev != prior.route_rev
            || next.selection_rev != prior.selection_rev
            || next.dispatch_rev != prior.dispatch_rev
            || next.slot_id != prior.slot_id
            || next.destination != prior.destination
            || next.use_auth_id != prior.use_auth_id
            || next.credential_rev != Some(expected_credential_rev)
        {
            return Err(NexusError::Conflict);
        }
        Ok(next)
    }

    // -------------------------------------------------------------------------
    // Host plugin boundary, RequestAdmitter, and FFI external callback handles
    // -------------------------------------------------------------------------

    /// Returns a capability-restricted [`RequestAdmitter`] scoped to `slot_id` (`rust-sdk.md`).
    ///
    /// Grants ONLY bounded credential admission (both `Baseline` and `Leased`) into caller-owned
    /// [`AuthBuffer`]s; cannot mutate slot policy, read raw keys via `GetKey`, approve grants, or
    /// change routes.
    pub fn request_admitter(&self, slot_id: SlotId) -> Result<RequestAdmitter, NexusError> {
        let _reg = self.host_gate.register()?;
        let slot = self.slot(slot_id)?;
        let spec = slot.spec();
        Ok(RequestAdmitter {
            host_run_id: self.host_run_id,
            slot: Arc::clone(&slot),
            host_gate: Arc::clone(&self.host_gate),
            subscriptions: Arc::clone(&self.subscriptions),
            #[cfg(feature = "control")]
            active_control: Arc::clone(&self.active_control),
            binding_id: spec.binding_id,
            auth_mode: spec.auth_mode,
        })
    }

    /// Registers an explicit external/FFI callback handle holding a live host registration
    /// until [`ExternalCallbackHandle::unregister`] or `Drop` (`07-validation.md` G16).
    ///
    /// Guarantees the runtime stays in `Draining` and cannot report `Stopped` or unload while
    /// any registered external callback or FFI handoff remains live.
    pub fn register_external_callback_handle(&self) -> Result<ExternalCallbackHandle, NexusError> {
        let registration = self.host_gate.register()?;
        Ok(ExternalCallbackHandle {
            host_run_id: self.host_run_id,
            host_gate: Arc::clone(&self.host_gate),
            registration: Some(registration),
        })
    }

    /// Executes a single prepared dispatch through a trusted [`HostPluginAdapter`] (`rust-sdk.md` §宿主插件).
    ///
    /// Enforces verified request-boundary eligibility, admits auth into a host-owned fixed
    /// [`AuthBuffer`], invokes the plugin inside [`Self::enter_callback_scope`] (blocking
    /// self-deadlocking `stop()`), and unconditionally clears the buffer immediately on return.
    pub fn execute_plugin_dispatch<const N: usize>(
        &self,
        plugin: &dyn HostPluginAdapter,
        attempt: &PreparedAttempt,
        verified_conn: &VerifiedConnection,
    ) -> Result<(AdmittedDispatch, PluginAdmissionOutcome), NexusError> {
        if attempt.host_run_id != self.host_run_id {
            return Err(NexusError::WrongTarget);
        }
        let level = self.validate_dispatch_plugin(plugin)?;
        let auth_mode = self.slot(attempt.slot_id)?.spec().auth_mode;
        let mut auth_buf = AuthBuffer::<N>::new();
        let admitted = self.admit_prepared_auth_into(attempt, verified_conn, &mut auth_buf)?;
        self.invoke_plugin_with_admitted(
            plugin,
            level,
            auth_mode,
            admitted,
            AttemptCancellationProbe::Dispatch(attempt),
            &mut auth_buf,
        )
    }

    /// Executes a single prepared route dispatch through a trusted [`HostPluginAdapter`]
    /// (`rust-sdk.md` §宿主插件, `11-routing.md` §3).
    pub fn execute_plugin_route_dispatch<const N: usize>(
        &self,
        plugin: &dyn HostPluginAdapter,
        attempt: &PreparedRouteAttempt,
        verified_conn: &VerifiedConnection,
    ) -> Result<(AdmittedDispatch, PluginAdmissionOutcome), NexusError> {
        if attempt.host_run_id != self.host_run_id {
            return Err(NexusError::WrongTarget);
        }
        let level = self.validate_dispatch_plugin(plugin)?;
        let auth_mode = self.slot(attempt.slot_id)?.spec().auth_mode;
        let mut auth_buf = AuthBuffer::<N>::new();
        let admitted = self.admit_route_attempt_into(attempt, verified_conn, &mut auth_buf)?;
        self.invoke_plugin_with_admitted(
            plugin,
            level,
            auth_mode,
            admitted,
            AttemptCancellationProbe::Route(attempt),
            &mut auth_buf,
        )
    }

    /// <summary>尝试持有宿主登记，插件描述回调同样不得等待自身排空。</summary>
    fn validate_dispatch_plugin(
        &self,
        plugin: &dyn HostPluginAdapter,
    ) -> Result<keynexus_types::IntegrationLevel, NexusError> {
        if self.host_gate.is_stop_requested() {
            return Err(NexusError::RuntimeStopping);
        }
        self.enter_callback_scope(|| validate_plugin_boundary(plugin))
    }

    /// <summary>仅向插件借出当前尝试的只读取消信号和临时认证，返回后立即清理。</summary>
    fn invoke_plugin_with_admitted<const N: usize>(
        &self,
        plugin: &dyn HostPluginAdapter,
        level: keynexus_types::IntegrationLevel,
        auth_mode: keynexus_types::AuthMode,
        admitted: AdmittedDispatch,
        probe: AttemptCancellationProbe<'_>,
        auth_buf: &mut AuthBuffer<N>,
    ) -> Result<(AdmittedDispatch, PluginAdmissionOutcome), NexusError> {
        let request = PluginAdmissionRequest {
            verified_destination: admitted.destination.clone(),
            auth_mode,
            operation: admitted.operation,
            provider_model_id: admitted.provider_model_id.clone(),
            credential_rev: admitted.admission.credential_rev,
            integration_level: level,
        };
        let cancel = PluginCancellationToken::from_probe(&probe);
        let result = self.enter_callback_scope(|| {
            plugin.send_with_admitted_auth(&request, auth_buf.as_bytes(), &cancel)
        });
        auth_buf.clear();
        let outcome = result?;
        Ok((admitted, outcome))
    }
}

#[inline]
fn ensure_setting_dispatchable(entry: &SettingEntry) -> Result<(), NexusError> {
    if entry.local_disabled || entry.storage_blocked {
        return Err(NexusError::Forbidden);
    }
    if !matches!(entry.projection_state, ProjectionApplyState::Applied) {
        return Err(NexusError::Unavailable);
    }
    Ok(())
}

/// <summary>来源登记、启动恢复或切换尚未结束时，路由准备与准入都不能抢先派发。</summary>
fn ensure_route_source_state_allows_managed(profile: &ProfileInner) -> Result<(), NexusError> {
    profile.check_source_dispatch()?;
    match &profile.source_state {
        keynexus_types::SourceIntentState::Unselected
        | keynexus_types::SourceIntentState::Active(SelectedSource::Nexus { .. }) => Ok(()),
        keynexus_types::SourceIntentState::PendingSwitch { .. } => Err(NexusError::Busy),
        keynexus_types::SourceIntentState::BlockedPendingConfirmation { .. }
        | keynexus_types::SourceIntentState::Active(
            SelectedSource::Existing { .. } | SelectedSource::NoAuth(_),
        ) => Err(NexusError::Forbidden),
    }
}

fn required_use_grant_of(
    use_authority: SettingUseAuthority,
) -> Option<(ControlRuntimeId, GrantId)> {
    match use_authority {
        SettingUseAuthority::IndependentLocal { .. } => None,
        SettingUseAuthority::GrantDependent {
            control_runtime,
            grant_id,
            ..
        } => Some((control_runtime, grant_id)),
    }
}

fn verify_saved_binding(
    setting: &SettingEntry,
    record: &keynexus_types::PersistedMetadataRecord,
) -> Result<(), NexusError> {
    if setting.source_slot_id != Some(record.slot_id)
        || !setting.binding.as_ref().is_some_and(|binding| {
            binding.binding_id == record.binding_id && binding.destination == record.destination
        })
    {
        return Err(NexusError::DestinationMismatch);
    }
    Ok(())
}

fn has_other_slot_users<'a>(
    mut settings: impl Iterator<Item = &'a SettingEntry>,
    setting_id: SettingId,
    slot_id: SlotId,
) -> bool {
    settings.any(|setting| {
        setting.setting_id != setting_id
            && setting.source_slot_id == Some(slot_id)
            && setting.use_authority.is_some()
    })
}

/// Trusted local administration handle scoped to one slot within a [`LocalNexusRuntime`].
pub struct LocalSlotAdmin {
    host_run_id: HostRunId,
    slot: Arc<SlotCore>,
    host_gate: Arc<RuntimeGate>,
    write_pool: Arc<BoundedPool>,
    view_pool: Arc<BoundedPool>,
    subscriptions: Arc<SubscriptionHub>,
    audit_log: Arc<BoundedHostAuditLog>,
    #[cfg(feature = "control")]
    active_control: Arc<Mutex<Option<Arc<ControlRuntimeInner>>>>,
    #[cfg(feature = "control")]
    profiles: Arc<BTreeMap<ProfileId, Arc<ProfileDirectory>>>,
}

impl LocalSlotAdmin {
    /// Returns the owning host runtime identifier.
    #[must_use]
    pub const fn host_run_id(&self) -> HostRunId {
        self.host_run_id
    }

    /// Returns the managed slot identifier.
    #[must_use]
    pub fn slot_id(&self) -> SlotId {
        self.slot.slot_id()
    }

    /// Sets or replaces this slot's local baseline credential (`SetLocal`).
    pub fn set_local(&self, if_rev: u64, secret: SecretInput<'_>) -> Result<u64, NexusError> {
        let started = std::time::Instant::now();
        let reg = self.host_gate.register()?;
        let prepared = self
            .slot
            .prepare_local_set(if_rev, secret, &self.write_pool)?;
        let rev = self.slot.set_local(&reg, prepared)?;
        self.subscriptions.notify_change();
        self.audit_log.record_best_effort(HostAuditEvent {
            host_run_id: self.host_run_id,
            instance_id: None,
            slot_id: Some(self.slot.slot_id()),
            actor: HostAuditActor::Local,
            action: HostAuditAction::SetLocal,
            rev: Some(rev),
            credential_rev: Some(rev),
            outcome: HostAuditOutcome::Ok,
            elapsed_us: started.elapsed().as_micros() as u64,
        });
        Ok(rev)
    }

    /// Clears this slot's local baseline value or fences an already-blocked slot (`ClearLocal`).
    pub fn clear_local(&self, if_rev: u64) -> Result<u64, NexusError> {
        let started = std::time::Instant::now();
        let reg = self.host_gate.register()?;
        let rev = self.slot.clear_local(&reg, if_rev)?;
        self.subscriptions.notify_change();
        self.audit_log.record_best_effort(HostAuditEvent {
            host_run_id: self.host_run_id,
            instance_id: None,
            slot_id: Some(self.slot.slot_id()),
            actor: HostAuditActor::Local,
            action: HostAuditAction::ClearLocal,
            rev: Some(rev),
            credential_rev: None,
            outcome: HostAuditOutcome::Ok,
            elapsed_us: started.elapsed().as_micros() as u64,
        });
        Ok(rev)
    }

    /// Emergency stop (`BlockAndDisarm`), bypassing ordinary registration, control queues and clocks.
    /// After committing, it attempts a non-blocking enqueue into the local audit ring.
    pub fn block_and_disarm(&self) -> Result<u64, NexusError> {
        let started = std::time::Instant::now();
        let (rev, revoked_grants) = self.slot.block_and_disarm_returning_grants()?;
        #[cfg(feature = "control")]
        self.cleanup_revoked_grants_best_effort(&revoked_grants);
        #[cfg(not(feature = "control"))]
        let _ = revoked_grants;
        self.subscriptions.notify_change();
        // 槽锁已释放，急停只尝试写入本地审计环，不等待外部后端。
        self.audit_log.record_emergency(HostAuditEvent {
            host_run_id: self.host_run_id,
            instance_id: None,
            slot_id: Some(self.slot.slot_id()),
            actor: HostAuditActor::Local,
            action: HostAuditAction::BlockAndDisarm,
            rev: Some(rev),
            credential_rev: None,
            outcome: HostAuditOutcome::Ok,
            elapsed_us: started.elapsed().as_micros() as u64,
        });
        Ok(rev)
    }

    /// Permanently closes this slot (`CloseSlot`).
    pub fn close_slot(&self) -> Result<(), NexusError> {
        let started = std::time::Instant::now();
        let revoked_grants = self.slot.close_slot_returning_grants()?;
        self.finish_close(started, revoked_grants, None);
        Ok(())
    }

    /// <summary>两种关槽共用提交后的清理、通知和审计；已持目录登记时沿用，否则仅为外部审计尝试登记。</summary>
    fn finish_close(
        &self,
        started: std::time::Instant,
        revoked_grants: keynexus_core::slot::RevokedSlotGrants,
        registration: Option<&Registration>,
    ) {
        #[cfg(feature = "control")]
        self.cleanup_revoked_grants_best_effort(&revoked_grants);
        #[cfg(not(feature = "control"))]
        let _ = revoked_grants;
        self.subscriptions.notify_change();
        let event = HostAuditEvent {
            host_run_id: self.host_run_id,
            instance_id: None,
            slot_id: Some(self.slot.slot_id()),
            actor: HostAuditActor::Local,
            action: HostAuditAction::CloseSlot,
            rev: None,
            credential_rev: None,
            outcome: HostAuditOutcome::Ok,
            elapsed_us: started.elapsed().as_micros() as u64,
        };
        match registration {
            Some(registration) => {
                debug_assert!(registration.belongs_to(&self.host_gate));
                self.audit_log.record_best_effort(event);
            }
            None => self
                .audit_log
                .record_best_effort_after_unregistered_commit(event),
        }
    }

    #[cfg(feature = "control")]
    fn cleanup_revoked_grants_best_effort(&self, revoked: &[Option<(ControlRuntimeId, GrantId)>]) {
        if revoked.iter().all(Option::is_none) {
            return;
        }
        // Always clone and drop `active_control` lock BEFORE touching `profile.inner` to avoid AB-BA deadlock.
        let ctrl = self
            .active_control
            .lock()
            .ok()
            .and_then(|guard| guard.clone());
        let profile = self.profiles.get(&self.slot.spec().profile_id);
        for (control_runtime_id, grant_id) in revoked.iter().flatten().copied() {
            if let Some(ctrl_inner) = ctrl.as_ref() {
                if ctrl_inner.control_runtime_id == control_runtime_id {
                    ctrl_inner.clear_grant_cursors(grant_id);
                }
            }
            if let Some(profile) = profile {
                profile.clear_grant_acls(control_runtime_id, grant_id);
            }
        }
    }

    /// Previews which unexpired grants will regain or lose effective capabilities — and whether
    /// external credential writes will pause or remain paused — before committing a proposed
    /// [`SlotAccessPolicy`] (`15-visibility-getkey-sharing-hotreload.md` §公有、私有及操作开关).
    pub fn preview_policy_change_impact(
        &self,
        proposed: SlotAccessPolicy,
    ) -> Result<PolicyChangeImpact, NexusError> {
        proposed.validate()?;
        let snap = self.snapshot()?;
        let current = snap.access_policy;
        let will_pause_external_writes =
            snap.external_writes_allowed && !proposed.allows_external_credential_write();
        let external_writes_stay_paused =
            !snap.external_writes_allowed || will_pause_external_writes;

        let grants = self.list_grants()?;
        let mut affected_grants = Vec::new();
        for grant in grants {
            let before = grant.capabilities.effective_under(current);
            let after = grant.capabilities.effective_under(proposed);
            let regained = after.difference(before);
            let revoked = before.difference(after);
            if !regained.is_empty() || !revoked.is_empty() {
                affected_grants.push(GrantPolicyImpact {
                    grant_id: grant.grant_id,
                    host_display_name: grant.host_display_name,
                    holds_active_lease: grant.holds_active_lease,
                    regains_get_key_eligibility: regained.get_key,
                    regained_capabilities: regained,
                    revoked_capabilities: revoked,
                });
            }
        }

        Ok(PolicyChangeImpact {
            slot_id: self.slot.slot_id(),
            current_policy: current,
            proposed_policy: proposed,
            will_pause_external_writes,
            external_writes_stay_paused,
            affected_grants,
        })
    }

    /// Atomically updates this slot's access policy (`SetAccessPolicy`).
    pub fn set_access_policy(
        &self,
        if_rev: u64,
        policy: SlotAccessPolicy,
    ) -> Result<u64, NexusError> {
        let started = std::time::Instant::now();
        let reg = self.host_gate.register()?;
        let rev = self.slot.set_access_policy(&reg, if_rev, policy)?;
        self.subscriptions.notify_change();
        self.audit_log.record_best_effort(HostAuditEvent {
            host_run_id: self.host_run_id,
            instance_id: None,
            slot_id: Some(self.slot.slot_id()),
            actor: HostAuditActor::Local,
            action: HostAuditAction::SetAccessPolicy,
            rev: Some(rev),
            credential_rev: None,
            outcome: HostAuditOutcome::Ok,
            elapsed_us: started.elapsed().as_micros() as u64,
        });
        Ok(rev)
    }

    /// Updates this slot's trusted organization policy gate.
    pub fn set_organization_allows(&self, allowed: bool) -> Result<(), NexusError> {
        let reg = self.host_gate.register()?;
        self.slot.set_organization_allows(&reg, allowed)?;
        self.subscriptions.notify_change();
        Ok(())
    }

    /// Pauses temporary external credential writes without revoking grants (`PauseExternal`).
    pub fn pause_external(&self, if_rev: u64) -> Result<u64, NexusError> {
        let started = std::time::Instant::now();
        let reg = self.host_gate.register()?;
        let rev = self.slot.pause_external(&reg, if_rev)?;
        self.subscriptions.notify_change();
        self.audit_log.record_best_effort(HostAuditEvent {
            host_run_id: self.host_run_id,
            instance_id: None,
            slot_id: Some(self.slot.slot_id()),
            actor: HostAuditActor::Local,
            action: HostAuditAction::PauseExternal,
            rev: Some(rev),
            credential_rev: None,
            outcome: HostAuditOutcome::Ok,
            elapsed_us: started.elapsed().as_micros() as u64,
        });
        Ok(rev)
    }

    /// Enables temporary external credential writes when control is ready and policy allows (`AllowExternal`).
    ///
    /// Returns [`NexusError::Unavailable`] when built without the `control` feature (`04-protocol.md` §5).
    pub fn allow_external(&self, if_rev: u64) -> Result<u64, NexusError> {
        #[cfg(feature = "control")]
        {
            let started = std::time::Instant::now();
            let host_reg = self.host_gate.register()?;
            let ctrl_inner = self
                .active_control
                .lock()
                .map_err(|_| NexusError::Unavailable)?
                .clone()
                .ok_or(NexusError::Unavailable)?;
            let instance_id = ctrl_inner.control_runtime_id.instance_id;
            let ctrl = ControlRuntime { inner: ctrl_inner };
            let (control_runtime, control_reg, _clock_guard) = ctrl.register_control_op()?;
            let rev = self.slot.allow_external_with_control(
                &host_reg,
                &control_reg,
                if_rev,
                true,
                control_runtime,
            )?;
            self.subscriptions.notify_change();
            self.audit_log.record_best_effort(HostAuditEvent {
                host_run_id: self.host_run_id,
                instance_id: Some(instance_id),
                slot_id: Some(self.slot.slot_id()),
                actor: HostAuditActor::Local,
                action: HostAuditAction::AllowExternal,
                rev: Some(rev),
                credential_rev: None,
                outcome: HostAuditOutcome::Ok,
                elapsed_us: started.elapsed().as_micros() as u64,
            });
            Ok(rev)
        }
        #[cfg(not(feature = "control"))]
        {
            let _ = if_rev;
            let _host_reg = self.host_gate.register()?;
            Err(NexusError::Unavailable)
        }
    }

    /// Trusted local revocation of one grant (`RemoveGrant`), independent of control clocks.
    ///
    /// Also cleans up per-grant pagination cursors and object ACLs in the active control epoch.
    pub fn remove_grant(&self, expected_grant_id: GrantId) -> Result<(u64, bool), NexusError> {
        let started = std::time::Instant::now();
        let (rev, removed) = self.slot.remove_grant(expected_grant_id)?;
        if removed {
            #[cfg(feature = "control")]
            {
                // Release `active_control` lock before locking `profile.inner` (`profile -> active_control` order).
                let ctrl = self
                    .active_control
                    .lock()
                    .ok()
                    .and_then(|guard| guard.clone());
                if let Some(ctrl) = ctrl {
                    ctrl.clear_grant_cursors(expected_grant_id);
                    if let Some(profile) = self.profiles.get(&self.slot.spec().profile_id) {
                        profile.clear_grant_acls(ctrl.control_runtime_id, expected_grant_id);
                    }
                }
            }
            self.subscriptions.notify_change();
            self.audit_log
                .record_best_effort_after_unregistered_commit(HostAuditEvent {
                    host_run_id: self.host_run_id,
                    instance_id: None,
                    slot_id: Some(self.slot.slot_id()),
                    actor: HostAuditActor::Local,
                    action: HostAuditAction::RemoveGrant,
                    rev: Some(rev),
                    credential_rev: None,
                    outcome: HostAuditOutcome::Ok,
                    elapsed_us: started.elapsed().as_micros() as u64,
                });
        }
        Ok((rev, removed))
    }

    /// Associates or updates a trusted host [`OwnerId`] on an existing grant (`15` §多 KeyScout 共享与独立编辑).
    /// <summary>按原授权更新关联，废止该授权的旧目录和自有模型分页，不改槽版本、草稿归属和历史结果。</summary>
    pub fn set_grant_owner_id(
        &self,
        grant_id: GrantId,
        owner_id: Option<OwnerId>,
    ) -> Result<(), NexusError> {
        #[cfg(feature = "control")]
        {
            let profile = self
                .profiles
                .get(&self.slot.spec().profile_id)
                .ok_or(NexusError::NotFound)?;
            // 与分页的取样和发送前复核保持相同的配置锁、槽锁顺序。改派失败不能废止原分页。
            let mut inner = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
            // 控制期清理先清槽再清目录。持有配置锁时取得当前代际，释放控制引用锁后再取槽锁。
            // 本地解除关联不占控制请求名额。
            let control_runtime = self
                .active_control
                .lock()
                .map_err(|_| NexusError::Unavailable)?
                .as_ref()
                .map(|control| control.control_runtime_id)
                .ok_or(NexusError::NotFound)?;
            self.slot.set_grant_owner_id(grant_id, owner_id)?;
            inner.observe_grant_owner(control_runtime, grant_id, self.slot.slot_id(), owner_id);
            drop(inner);
            self.subscriptions.notify_change();
            Ok(())
        }
        #[cfg(not(feature = "control"))]
        {
            self.slot.set_grant_owner_id(grant_id, owner_id)
        }
    }

    /// Lists live grants on this slot for the trusted host management UI (`10-multi-control.md`).
    pub fn list_grants(&self) -> Result<Vec<GrantSummary>, NexusError> {
        #[cfg(feature = "control")]
        {
            let ctrl = self
                .active_control
                .lock()
                .map_err(|_| NexusError::Unavailable)?
                .clone();
            let Some(ctrl) = ctrl else {
                return Ok(Vec::new());
            };
            self.slot
                .list_grants(ctrl.control_runtime_id, &ctrl.clock_guard)
        }
        #[cfg(not(feature = "control"))]
        {
            Ok(Vec::new())
        }
    }

    /// Sets an optional host-local UI display label for one grant (never sent on wire).
    pub fn set_grant_host_display_name(
        &self,
        grant_id: GrantId,
        display_name: Option<String>,
    ) -> Result<(), NexusError> {
        self.slot
            .set_grant_host_display_name(grant_id, display_name)
    }

    /// Trusted local viewing of the current API key into a dedicated [`RevealBuffer`].
    ///
    /// Always clears `out` and enforces `N >= MAX_API_KEY_LEN` (4096 B) upfront without disclosing
    /// key length (`04-protocol.md` §4). Automatically checks control epoch & clock dependency when
    /// the slot holds a `Leased` value (including a concurrent `Baseline -> Leased` transition).
    pub fn get_key_into<const N: usize>(
        &self,
        expected_credential_rev: u64,
        out: &mut RevealBuffer<N>,
    ) -> Result<usize, NexusError> {
        out.clear();
        if N < keynexus_types::limits::MAX_API_KEY_LEN {
            return Err(NexusError::BufferTooSmall);
        }
        let reg = self.host_gate.register()?;
        let (state, _) = self.slot.state_and_credential_rev()?;
        if state != SlotStateKind::Leased {
            match self
                .slot
                .get_key_into(&reg, &self.view_pool, expected_credential_rev, out)
            {
                Err(NexusError::Unavailable)
                    if self
                        .slot
                        .state_and_credential_rev()
                        .is_ok_and(|(s, _)| s == SlotStateKind::Leased) =>
                {
                    // Concurrent `Baseline -> Leased` transition raced after our initial state peek;
                    // fall through to the control-epoch verification path once.
                }
                other => return other,
            }
        }
        #[cfg(feature = "control")]
        {
            let ctrl_inner = self
                .active_control
                .lock()
                .map_err(|_| NexusError::Unavailable)?
                .clone()
                .ok_or(NexusError::Unavailable)?;
            let ctrl = ControlRuntime { inner: ctrl_inner };
            let (control_runtime, control_reg, clock_guard) = ctrl.register_control_op()?;
            let ctx = ControlAdmissionContext {
                control_registration: &control_reg,
                control_runtime,
                clock: &clock_guard,
                required_use_grant: None,
            };
            self.slot.get_key_into_with_control(
                &reg,
                Some(ctx),
                &self.view_pool,
                expected_credential_rev,
                out,
            )
        }
        #[cfg(not(feature = "control"))]
        {
            Err(NexusError::Unavailable)
        }
    }

    /// Returns a non-secret public snapshot of this slot.
    pub fn snapshot(&self) -> Result<SlotSnapshot, NexusError> {
        self.slot.snapshot()
    }
}

#[cfg(test)]
mod setting_commit_tests {
    use super::*;
    use crate::NexusBuilder;
    use keynexus_types::{AllowedOperations, AuthMode, BindingId, EndpointId, ProviderId};

    /// <summary>取快照后允许目录继续变化。失败须及时释放引用，重试重读目录且超限时不做部分清理。</summary>
    #[test]
    fn shutdown_snapshot_unlocks_before_cleanup_and_releases_failed_batch() {
        let (runtime, _, _, _) = two_local_settings();
        let slots = RwLock::new(runtime.slots.read().unwrap().clone());
        let expected: Vec<_> = slots.read().unwrap().keys().copied().collect();
        assert_eq!(expected.len(), 2);
        let retained = Arc::clone(&slots.read().unwrap()[&expected[0]]);
        let before = Arc::strong_count(&retained);
        let completion = ShutdownCompletion::default();
        let now = ShutdownDeadline::from_millis(0);
        let mut visited = Vec::new();
        let failed = completion.finish(now, || {
            for_each_shutdown_slot(&slots, |slot| {
                visited.push(slot.slot_id());
                if visited.len() == 1 {
                    // 使用副本模拟控制期退场时仍在工作的宿主，不修改运行期的真实目录。
                    slots.try_write().unwrap().clear();
                    return Ok(());
                }
                Err(NexusError::Unavailable)
            })
        });
        assert_eq!(failed, Err(NexusError::Unavailable));
        assert_eq!(visited, expected);
        assert!(!completion.is_complete());
        assert_eq!(Arc::strong_count(&retained), before - 1);

        // 故意构造无法由正式入口发布的超限目录，不能静默截断后发布 Stopped。
        for index in 0..=MAX_SLOTS_PER_HOST {
            let id = SlotId::from_bytes([u8::try_from(index + 1).unwrap(); 16]);
            slots.write().unwrap().insert(id, Arc::clone(&retained));
        }
        let overflow = completion.finish(now, || {
            for_each_shutdown_slot(&slots, |_| panic!("超限时不得清理部分槽"))
        });
        assert_eq!(overflow, Err(NexusError::CapacityExhausted));
        assert!(!completion.is_complete());
        slots.write().unwrap().clear();
        slots
            .write()
            .unwrap()
            .insert(retained.slot_id(), Arc::clone(&retained));
        visited.clear();
        completion
            .finish(now, || {
                for_each_shutdown_slot(&slots, |slot| {
                    visited.push(slot.slot_id());
                    Ok(())
                })
            })
            .unwrap();
        assert_eq!(visited, [retained.slot_id()]);
        assert!(completion.is_complete());
        assert_eq!(Arc::strong_count(&retained), before);
    }

    /// <summary>建立有合成凭证的固定对话，供宿主停止与对话封闭的交错回归使用。</summary>
    fn runtime_with_fixed_conversation() -> (LocalNexusRuntime, ConversationId) {
        fixed_conversation_with_authority(|_, _, _| {})
    }

    /// <summary>在建立固定对话前配置该设置的运行使用权。</summary>
    fn fixed_conversation_with_authority(
        configure: impl FnOnce(&LocalNexusRuntime, &ProfileId, &RegisteredLocalSetting),
    ) -> (LocalNexusRuntime, ConversationId) {
        let (runtime, profile, setting, _) = two_local_settings();
        let operation = OperationKind::OpenAiResponses;
        let snapshot = runtime
            .setting_snapshot(&profile, setting.setting_id)
            .unwrap();
        let (model, _) = runtime
            .add_model(
                &profile,
                setting.setting_id,
                snapshot.setting_rev,
                ModelSpec {
                    provider_model_id: ProviderModelId::new("turn-model").unwrap(),
                    label: DisplayLabel::new("Turn model").unwrap(),
                    operations: AllowedOperations::single(operation),
                    enabled: true,
                },
            )
            .unwrap();
        runtime
            .local_admin(setting.slot_id)
            .unwrap()
            .set_local(0, SecretInput::from_bytes(b"synthetic-turn").unwrap())
            .unwrap();
        configure(&runtime, &profile, &setting);
        let leaf = ConversationLeaf {
            setting_id: setting.setting_id,
            model_entry_id: model,
            operation,
        };
        let id = runtime
            .create_conversation(&profile, ConversationTargetMode::FixedLeaf(leaf))
            .unwrap();
        (runtime, id)
    }

    /// <summary>保留本地凭证，并把回合使用权绑定到当前控制期的合成授权。</summary>
    #[cfg(feature = "control")]
    fn runtime_with_grant_dependent_conversation() -> (LocalNexusRuntime, ConversationId) {
        use keynexus_core::ManualClock;
        use keynexus_types::{CertFingerprint, GrantCapabilities, OfferId, PairingOffer};

        fixed_conversation_with_authority(|runtime, profile, setting| {
            let control = runtime
                .start_control(ControlStartConfig {
                    clock: ManualClock::new(1_000),
                    server_ca_der: vec![0x30, 0x82, 0x01, 0x0a],
                    server_leaf_sha256: CertFingerprint::from_bytes([0xaa; 32]),
                    registry_label: None,
                })
                .unwrap();
            let epoch = control.control_runtime_id();
            control.mark_listener_ready(epoch).unwrap();
            let admin = runtime.local_admin(setting.slot_id).unwrap();
            admin
                .set_access_policy(
                    admin.snapshot().unwrap().rev,
                    SlotAccessPolicy {
                        pair: true,
                        inspect: true,
                        ..SlotAccessPolicy::private()
                    },
                )
                .unwrap();
            let pending = control
                .import_pairing_offer(
                    profile,
                    setting.slot_id,
                    PairingOffer {
                        offer_id: OfferId::from_bytes([1; 16]),
                        instance_id: epoch.instance_id,
                        epoch: epoch.epoch,
                        client_ca_der: vec![0x30, 0x82, 0x01, 0x0b],
                        client_leaf_sha256: CertFingerprint::from_bytes([2; 32]),
                    },
                    GrantCapabilities {
                        inspect: true,
                        ..GrantCapabilities::empty()
                    },
                    30_000,
                    None,
                )
                .unwrap();
            let (_, material) = control.approve_grant(&pending).unwrap();
            let binding = runtime.slot_bindings.read().unwrap()[&setting.slot_id].clone();
            runtime
                .approve_setting_binding_and_use(
                    profile,
                    setting.setting_id,
                    binding,
                    setting.slot_id,
                    Some((epoch, material.approval.grant_id)),
                )
                .unwrap();
        })
    }

    /// <summary>满表先报告目标核验错误；关闭清除待决提议，新对话不继承旧标识及提议。</summary>
    #[test]
    fn conversation_capacity_recycles_closed_entry_without_masking_target_validation() {
        use crate::conversation::PendingSwitchDropProbe;
        use keynexus_types::limits::MAX_CONVERSATIONS_PER_HOST;
        use std::sync::{TryLockError, mpsc};
        use std::thread;

        let (runtime, first) = runtime_with_fixed_conversation();
        let initial = runtime.conversation_state(first).unwrap();
        let ConversationTargetMode::FixedLeaf(leaf) = initial.target_mode else {
            panic!("预期固定目标");
        };
        let profile = initial.profile_id.clone();
        let mut ids = Vec::with_capacity(MAX_CONVERSATIONS_PER_HOST);
        ids.push(first);
        while ids.len() < MAX_CONVERSATIONS_PER_HOST {
            ids.push(
                runtime
                    .create_conversation(&profile, ConversationTargetMode::FixedLeaf(leaf))
                    .unwrap(),
            );
        }
        assert_eq!(
            runtime.create_conversation(&profile, ConversationTargetMode::FixedLeaf(leaf)),
            Err(NexusError::CapacityExhausted)
        );

        let invalid = ConversationLeaf {
            setting_id: leaf.setting_id,
            model_entry_id: ModelEntryId::from_bytes([0xEE; 16]),
            operation: leaf.operation,
        };
        assert_eq!(
            runtime.create_conversation(&profile, ConversationTargetMode::FixedLeaf(invalid)),
            Err(NexusError::NoModelSelected)
        );

        let closed = ids.swap_remove(7);
        let proposal = runtime
            .propose_conversation_switch(
                closed,
                ConversationTargetMode::FixedLeaf(leaf),
                MigrationContextPolicy::ApprovedLocalSummary {
                    approved_categories: vec!["summary".to_owned()],
                },
                true,
            )
            .unwrap();
        assert_eq!(
            runtime.conversation_state(closed).unwrap().pending_proposal,
            Some(proposal.clone())
        );
        let (report, observation) = mpsc::channel();
        let manager = Arc::downgrade(&runtime.conversations);
        {
            let mut conversations = runtime.conversations.inner.lock().unwrap();
            let pending = conversations
                .conversations
                .get_mut(&closed)
                .unwrap()
                .pending_proposal
                .as_mut()
                .unwrap();
            pending.drop_probe = Some(PendingSwitchDropProbe(Box::new(move || {
                let held_during_drop = manager.upgrade().is_some_and(|manager| {
                    thread::scope(|scope| {
                        scope
                            .spawn(|| {
                                matches!(manager.inner.try_lock(), Err(TryLockError::WouldBlock))
                            })
                            .join()
                            .unwrap()
                    })
                });
                let _ = report.send(held_during_drop);
            })));
        }
        runtime.close_conversation(closed).unwrap();
        assert_eq!(observation.try_recv(), Ok(true));
        assert!(runtime.conversations.inner.try_lock().is_ok());
        assert_eq!(
            runtime.conversation_state(closed),
            Err(NexusError::NotFound)
        );
        let replacement = runtime
            .create_conversation(&profile, ConversationTargetMode::FixedLeaf(leaf))
            .unwrap();
        assert_ne!(replacement, closed);
        assert_eq!(
            runtime
                .conversation_state(replacement)
                .unwrap()
                .pending_proposal,
            None
        );
        assert_eq!(
            runtime.cancel_conversation_switch(closed, proposal.proposal_id),
            Err(NexusError::NotFound)
        );
        runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
        runtime.close_conversation(replacement).unwrap();
        assert_eq!(
            runtime.resource_watermarks().unwrap().active_conversations,
            MAX_CONVERSATIONS_PER_HOST - 1
        );
    }

    /// <summary>两个正式建立入口均不得在宿主停止先于短许可时发布；原对话与登记计数保持可收尾。</summary>
    #[test]
    fn conversation_creation_rejects_registered_call_when_shutdown_wins() {
        use std::thread;
        use std::time::{Duration, Instant};

        for from_selection in [false, true] {
            let (runtime, original_id) = runtime_with_fixed_conversation();
            let original = runtime.conversation_state(original_id).unwrap();
            let ConversationTargetMode::FixedLeaf(leaf) = original.target_mode else {
                panic!("预期固定目标");
            };
            let selection = runtime
                .confirm_selection(
                    0,
                    SelectionSpec {
                        profile_id: original.profile_id.clone(),
                        setting_id: leaf.setting_id,
                        model_entry_id: Some(leaf.model_entry_id),
                        operation: leaf.operation,
                    },
                )
                .unwrap();
            let baseline = runtime.active_registrations();
            thread::scope(|scope| {
                let conversations = runtime.conversations.inner.lock().unwrap();
                let creation = scope.spawn(|| {
                    if from_selection {
                        runtime.create_conversation_from_selection(&selection)
                    } else {
                        runtime.create_conversation(&original.profile_id, original.target_mode)
                    }
                });
                let deadline = Instant::now() + Duration::from_secs(5);
                while runtime.active_registrations() == baseline && Instant::now() < deadline {
                    thread::yield_now();
                }
                let registered = runtime.active_registrations();

                let shutdown = scope.spawn(|| runtime.request_stop());
                let deadline = Instant::now() + Duration::from_secs(5);
                while !runtime.host_gate.is_stop_requested() && Instant::now() < deadline {
                    thread::yield_now();
                }
                let stopping = runtime.host_gate.is_stop_requested();
                drop(conversations);
                let result = creation.join().unwrap();
                shutdown.join().unwrap();

                assert_eq!(registered, baseline + 1, "from_selection={from_selection}");
                assert!(stopping, "from_selection={from_selection}");
                assert_eq!(result, Err(NexusError::RuntimeStopping));
            });
            assert_eq!(runtime.active_registrations(), baseline);
            assert_eq!(
                runtime.resource_watermarks().unwrap().active_conversations,
                1
            );
            assert_eq!(runtime.conversation_state(original_id), Ok(original));
            runtime.close_conversation(original_id).unwrap();
            assert_eq!(
                runtime.resource_watermarks().unwrap().active_conversations,
                0
            );
            runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
            assert_eq!(runtime.lifecycle_state(), RuntimeLifecycleState::Stopped);
        }
    }

    /// <summary>检查点改选失败时，原选择、阻断原因与待决提议必须一同保留。</summary>
    #[test]
    fn turn_checkpoint_selection_exhaustion_keeps_original_target() {
        let (runtime, conversation) = runtime_with_fixed_conversation();
        let original = runtime.conversation_state(conversation).unwrap();
        let ConversationTargetMode::FixedLeaf(leaf) = original.target_mode else {
            panic!("预期固定目标");
        };
        let group = runtime
            .register_route_group(&original.profile_id, vec![leaf])
            .unwrap();
        let follow = ConversationTargetMode::FollowRouteGroup {
            group_id: group.group_id,
        };
        {
            let mut inner = runtime.conversations.inner.lock().unwrap();
            let record = inner.conversations.get_mut(&conversation).unwrap();
            record.selection_rev = u64::MAX - 2;
        }
        let first = runtime.open_conversation_turn(conversation).unwrap();
        runtime
            .cancel_conversation_turn(conversation, first.turn_id)
            .unwrap();
        assert_eq!(
            runtime.acknowledge_blocked_turn_checkpoint(conversation, Some(follow), true),
            Ok(u64::MAX - 1)
        );
        let second = runtime.open_conversation_turn(conversation).unwrap();
        runtime
            .cancel_conversation_turn(conversation, second.turn_id)
            .unwrap();
        runtime
            .propose_conversation_switch(
                conversation,
                original.target_mode,
                MigrationContextPolicy::EmptyContext,
                false,
            )
            .unwrap();
        let blocked = runtime.conversation_state(conversation).unwrap();
        assert_eq!(blocked.target_mode, follow);
        assert_eq!(
            runtime.acknowledge_blocked_turn_checkpoint(
                conversation,
                Some(original.target_mode),
                true,
            ),
            Err(NexusError::Unavailable)
        );
        assert_eq!(runtime.conversation_state(conversation).unwrap(), blocked);
        assert_eq!(
            runtime.acknowledge_blocked_turn_checkpoint(conversation, None, true),
            Ok(u64::MAX - 1)
        );
        let idle = runtime.conversation_state(conversation).unwrap();
        assert_eq!(idle.target_mode, follow);
        assert_eq!(idle.turn_state, TurnState::Idle);
        assert!(idle.pending_proposal.is_none());
        runtime.close_conversation(conversation).unwrap();
    }

    /// <summary>最后一个可用历史版本只提交一次，后续开轮不得复用版本或占用活动名额。</summary>
    #[test]
    fn turn_history_exhaustion_rejects_open_before_new_work() {
        let (runtime, conversation) = runtime_with_fixed_conversation();
        {
            let mut inner = runtime.conversations.inner.lock().unwrap();
            let record = inner.conversations.get_mut(&conversation).unwrap();
            record.settled_history_rev = u64::MAX - 2;
        }
        let last = runtime.open_conversation_turn(conversation).unwrap();
        assert_eq!(
            runtime.complete_conversation_turn(conversation, last.turn_id),
            Ok(u64::MAX - 1)
        );
        let idle = runtime.conversation_state(conversation).unwrap();
        assert_eq!(idle.turn_state, TurnState::Idle);
        assert_eq!(
            runtime.open_conversation_turn(conversation),
            Err(NexusError::Unavailable)
        );
        assert_eq!(runtime.conversation_state(conversation).unwrap(), idle);
        runtime.close_conversation(conversation).unwrap();
    }

    /// <summary>只关闭宿主门控，暂不封闭对话，确定性覆盖停止与回合排空之间的窗口。</summary>
    #[test]
    fn turn_completion_cannot_advance_history_after_host_gate_stops() {
        let (runtime, id) = runtime_with_fixed_conversation();
        let first = runtime.open_conversation_turn(id).unwrap().turn_id;
        assert_eq!(runtime.complete_conversation_turn(id, first), Ok(1));

        let second = runtime.open_conversation_turn(id).unwrap().turn_id;
        let ticket = runtime
            .issue_conditional_turn_ticket(id, second, 100, 50)
            .unwrap();
        let registered_before_stop = runtime.host_gate.register().unwrap();
        runtime.host_gate.request_stop();
        assert_eq!(
            runtime.complete_conversation_turn(id, second),
            Err(NexusError::RuntimeStopping)
        );
        assert_eq!(
            runtime
                .conversations
                .complete_turn(&registered_before_stop, id, second),
            Err(NexusError::RuntimeStopping)
        );
        registered_before_stop.finish();
        let state = runtime.conversation_state(id).unwrap();
        assert_eq!(state.turn_state, TurnState::Active { turn_id: second });
        assert_eq!(state.settled_history_rev, 1);
        assert_eq!(
            runtime
                .conversations
                .inner
                .lock()
                .unwrap()
                .conditional_tickets,
            [crate::conversation::IssuedTicket {
                ticket,
                issued_at_ms: 100,
            }]
        );

        runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
        let state = runtime.conversation_state(id).unwrap();
        assert_eq!(
            state.turn_state,
            TurnState::Blocked {
                reason: TurnBlockedReason::Cancelled
            }
        );
        assert_eq!(state.settled_history_rev, 1);
        assert!(
            runtime
                .conversations
                .inner
                .lock()
                .unwrap()
                .conditional_tickets
                .is_empty()
        );
    }

    /// <summary>停止先关宿主门控时，回合入口不能将拒绝新工作误记成撤权或抢先清退票据。</summary>
    #[test]
    fn turn_rechecks_leave_sealing_to_host_shutdown() {
        assert_turn_rechecks_on_stop(
            runtime_with_fixed_conversation,
            |runtime| runtime.host_gate.request_stop(),
            None,
        );
    }

    /// <summary>依赖控制授权的回合也应把宿主停机与授权撤销分开。</summary>
    #[cfg(feature = "control")]
    #[test]
    fn grant_dependent_turn_rechecks_leave_sealing_to_host_shutdown() {
        assert_turn_rechecks_on_stop(
            runtime_with_grant_dependent_conversation,
            |runtime| runtime.host_gate.request_stop(),
            None,
        );
    }

    /// <summary>仅关闭控制期时，回合核验必须封闭受影响的回合，并允许原工作结算。</summary>
    #[cfg(feature = "control")]
    #[test]
    fn grant_dependent_turn_rechecks_seal_on_control_only_stop() {
        assert_turn_rechecks_on_stop(
            runtime_with_grant_dependent_conversation,
            |runtime| runtime.active_control().unwrap().request_stop(),
            Some(NexusError::Forbidden),
        );
    }

    /// <summary>宿主先关闭许可时，已准备步骤不能输出认证或抢先封闭本地回合。</summary>
    #[test]
    fn turn_admission_leaves_sealing_to_host_shutdown() {
        check_turn_admission_on_stop(runtime_with_fixed_conversation, None);
    }

    /// <summary>两级准入须区分宿主停止和仅控制期停止，即使短许可报相同错误。</summary>
    #[cfg(feature = "control")]
    #[test]
    fn grant_dependent_turn_admission_distinguishes_host_and_control_shutdown() {
        check_turn_admission_on_stop(runtime_with_grant_dependent_conversation, None);
        check_turn_admission_on_stop(
            runtime_with_grant_dependent_conversation,
            Some(|runtime| runtime.active_control().unwrap().request_stop()),
        );
    }

    /// <summary>控制期登记满额只拒绝新工作，原轮、票据与步骤可在名额释放后继续使用。</summary>
    #[cfg(feature = "control")]
    #[test]
    fn grant_dependent_turn_rechecks_preserve_turn_on_control_capacity() {
        use keynexus_types::limits::{MAX_API_KEY_LEN, MAX_CONTROL_REGISTRATIONS};

        let (runtime, conversation) = runtime_with_grant_dependent_conversation();
        let binding = runtime.open_conversation_turn(conversation).unwrap();
        let turn = binding.turn_id;
        let original_step = runtime.prepare_turn_step(conversation, turn).unwrap();
        assert!(original_step.holds_control_resources());
        let ticket = runtime
            .issue_conditional_turn_ticket(conversation, turn, 100, 50)
            .unwrap();
        let control = runtime.active_control().unwrap();
        let held: Vec<_> = (1..MAX_CONTROL_REGISTRATIONS)
            .map(|_| control.register_control_op().unwrap().1)
            .collect();
        assert_eq!(
            control.register_control_op().err(),
            Some(NexusError::CapacityExhausted)
        );
        let baseline = runtime.active_registrations();
        let before = runtime.conversation_state(conversation).unwrap();

        assert_eq!(
            runtime.prepare_turn_step(conversation, turn).err(),
            Some(NexusError::CapacityExhausted)
        );
        assert_eq!(runtime.conversation_state(conversation).unwrap(), before);
        assert_eq!(
            runtime.register_turn_tool_action(conversation, turn),
            Err(NexusError::CapacityExhausted)
        );
        assert_eq!(runtime.conversation_state(conversation).unwrap(), before);
        assert_eq!(
            runtime.issue_conditional_turn_ticket(conversation, turn, 101, 50),
            Err(NexusError::CapacityExhausted)
        );
        assert_eq!(runtime.conversation_state(conversation).unwrap(), before);
        assert!(!original_step.is_cancelled());
        assert_eq!(runtime.active_registrations(), baseline);
        assert_eq!(
            runtime.profile_in_flight_dispatches(&binding.profile_id),
            Ok(1)
        );

        drop(held);
        runtime
            .prepare_turn_step(conversation, turn)
            .unwrap()
            .finish();
        let tool = runtime
            .register_turn_tool_action(conversation, turn)
            .unwrap();
        let replacement = runtime
            .issue_conditional_turn_ticket(conversation, turn, 102, 50)
            .unwrap();
        assert_ne!(replacement.ticket_id, ticket.ticket_id);
        let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
        let (attempt, admitted) = runtime
            .admit_conditional_turn_ticket_with_egress_guarded_into(
                &ticket,
                &turn_evidence(&binding.destination),
                &EgressNetworkPolicy::public_direct(),
                103,
                &mut auth,
            )
            .unwrap();
        assert_eq!(admitted.admission.credential_rev, binding.credential_rev);
        assert_eq!(auth.as_bytes(), b"synthetic-turn");
        auth.clear();
        attempt.finish();
        original_step.finish();
        assert_eq!(
            runtime.settle_turn_tool_action(conversation, turn, tool, ToolActionOutcome::Succeeded),
            Ok(TurnState::Active { turn_id: turn })
        );
        assert_eq!(
            runtime.complete_conversation_turn(conversation, turn),
            Ok(1)
        );
        assert_eq!(runtime.active_registrations(), 0);
        runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
    }

    /// <summary>仅为回合登记测试模拟新建公网直连。真实传输由适配器提供握手和对端证据。</summary>
    fn turn_evidence(destination: &CanonicalDestination) -> DialedConnectionEvidence {
        DialedConnectionEvidence {
            dialed_destination: destination.clone(),
            resolved_ip: [93, 184, 216, 34].into(),
            verified_tls_server_name: destination.tls_server_name().to_owned(),
            tls_chain_verified: true,
            tls_boundary: keynexus_types::TlsBoundary::Direct,
            proxy_authority: None,
            followed_redirect: false,
            reused_from_pool: false,
            pool_policy_epoch: 0,
            current_policy_epoch: 0,
        }
    }

    /// <summary>在连接证据已构造、认证尚未复制时关闭门控，直接核对原轮与原登记的归属。</summary>
    fn check_turn_admission_on_stop(
        make_runtime: impl FnOnce() -> (LocalNexusRuntime, ConversationId),
        stop_control_only: Option<fn(&LocalNexusRuntime)>,
    ) {
        let (runtime, conversation) = make_runtime();
        let binding = runtime.open_conversation_turn(conversation).unwrap();
        let turn = binding.turn_id;
        let attempt = runtime.prepare_turn_step(conversation, turn).unwrap();
        let tool = runtime
            .register_turn_tool_action(conversation, turn)
            .unwrap();
        let ticket = runtime
            .issue_conditional_turn_ticket(conversation, turn, 100, 50)
            .unwrap();
        let verified = VerifiedConnection::verify_with_egress_policy(
            &attempt,
            &turn_evidence(&binding.destination),
            &EgressNetworkPolicy::public_direct(),
        )
        .unwrap();
        let admin = runtime.local_admin(binding.slot_id).unwrap();
        let before = admin.snapshot().unwrap();
        let registrations = runtime.active_registrations();
        if let Some(stop_control) = stop_control_only {
            stop_control(&runtime);
        } else {
            runtime.host_gate.request_stop();
        }

        let mut out = AuthBuffer::<{ keynexus_types::limits::MAX_API_KEY_LEN }>::new();
        assert_eq!(
            runtime.admit_prepared_auth_record_into(&attempt, &verified, &mut out),
            Err(NexusError::RuntimeStopping)
        );
        assert!(out.is_empty());
        assert_eq!(admin.snapshot().unwrap(), before);
        assert_eq!(runtime.active_registrations(), registrations);
        let reason = if stop_control_only.is_some() {
            assert!(!runtime.host_gate.is_stop_requested());
            TurnBlockedReason::AuthorityRevoked
        } else {
            assert_eq!(
                runtime.conversation_state(conversation).unwrap().turn_state,
                TurnState::Active { turn_id: turn }
            );
            assert!(!attempt.is_cancelled());
            assert_eq!(
                runtime
                    .conversations
                    .inner
                    .lock()
                    .unwrap()
                    .conditional_tickets,
                [crate::conversation::IssuedTicket {
                    ticket,
                    issued_at_ms: 100,
                }]
            );
            runtime.request_stop();
            TurnBlockedReason::Cancelled
        };
        assert!(attempt.is_cancelled());
        assert!(
            runtime
                .conversations
                .inner
                .lock()
                .unwrap()
                .conditional_tickets
                .is_empty()
        );
        assert_eq!(
            runtime.conversation_state(conversation).unwrap().turn_state,
            TurnState::Draining { turn_id: turn }
        );
        attempt.finish();
        assert_eq!(
            runtime.settle_turn_tool_action(conversation, turn, tool, ToolActionOutcome::Succeeded),
            Ok(TurnState::Blocked { reason })
        );
        assert_eq!(
            runtime
                .conversation_state(conversation)
                .unwrap()
                .settled_history_rev,
            0
        );
        assert_eq!(runtime.active_registrations(), 0);
        runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
    }

    /// <summary>先登记再暂停入口，分别核对宿主停机和控制失权后的拒绝、封闭与排空。</summary>
    fn assert_turn_rechecks_on_stop(
        make_runtime: impl Fn() -> (LocalNexusRuntime, ConversationId),
        close_gate: impl Fn(&LocalNexusRuntime),
        control_error: Option<NexusError>,
    ) {
        type Recheck = fn(&LocalNexusRuntime, ConversationId, TurnId) -> Result<(), NexusError>;
        let rechecks: [(&str, Recheck); 3] = [
            ("准备步骤", |runtime, conversation, turn| {
                runtime.prepare_turn_step(conversation, turn).map(drop)
            }),
            ("登记工具", |runtime, conversation, turn| {
                runtime
                    .register_turn_tool_action(conversation, turn)
                    .map(|_| ())
            }),
            ("签发票据", |runtime, conversation, turn| {
                runtime
                    .issue_conditional_turn_ticket(conversation, turn, 101, 50)
                    .map(drop)
            }),
        ];

        for (label, recheck) in rechecks {
            let (runtime, conversation) = make_runtime();
            let turn = runtime
                .open_conversation_turn(conversation)
                .unwrap()
                .turn_id;
            let pending = runtime.prepare_turn_step(conversation, turn).unwrap();
            let tool = runtime
                .register_turn_tool_action(conversation, turn)
                .unwrap();
            let ticket = runtime
                .issue_conditional_turn_ticket(conversation, turn, 100, 50)
                .unwrap();
            let baseline = runtime.active_registrations();
            std::thread::scope(|scope| {
                let inner = runtime.conversations.inner.lock().unwrap();
                let call = scope.spawn(|| recheck(&runtime, conversation, turn));
                let wait_until = std::time::Instant::now() + std::time::Duration::from_secs(5);
                while runtime.active_registrations() == baseline
                    && std::time::Instant::now() < wait_until
                {
                    std::thread::yield_now();
                }
                let registered = runtime.active_registrations();
                close_gate(&runtime);
                drop(inner);
                assert_eq!(registered, baseline + 1, "{label}未登记");
                assert_eq!(
                    call.join().unwrap(),
                    Err(control_error.unwrap_or(NexusError::RuntimeStopping)),
                    "{label}"
                );
            });

            assert_eq!(runtime.active_registrations(), baseline, "{label}");
            let reason = if control_error.is_some() {
                assert!(!runtime.host_gate.is_stop_requested());
                TurnBlockedReason::AuthorityRevoked
            } else {
                assert_eq!(
                    runtime.conversation_state(conversation).unwrap().turn_state,
                    TurnState::Active { turn_id: turn },
                    "{label}改变了原轮状态"
                );
                assert!(!pending.is_cancelled(), "{label}抢先封闭了原轮");
                assert_eq!(
                    runtime
                        .conversations
                        .inner
                        .lock()
                        .unwrap()
                        .conditional_tickets,
                    [crate::conversation::IssuedTicket {
                        ticket,
                        issued_at_ms: 100,
                    }],
                    "{label}抢先清退了原票据"
                );
                runtime.request_stop();
                TurnBlockedReason::Cancelled
            };
            assert!(pending.is_cancelled());
            assert!(
                runtime
                    .conversations
                    .inner
                    .lock()
                    .unwrap()
                    .conditional_tickets
                    .is_empty()
            );
            assert_eq!(
                runtime.conversation_state(conversation).unwrap().turn_state,
                TurnState::Draining { turn_id: turn }
            );
            pending.finish();
            let blocked = TurnState::Blocked { reason };
            assert_eq!(
                runtime.settle_turn_tool_action(
                    conversation,
                    turn,
                    tool,
                    ToolActionOutcome::Succeeded
                ),
                Ok(blocked)
            );
            assert_eq!(
                runtime
                    .conversation_state(conversation)
                    .unwrap()
                    .settled_history_rev,
                0
            );
            assert_eq!(runtime.active_registrations(), 0);
            runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
        }
    }

    /// <summary>登记两个独立设置，便于精确安排本地改绑与关槽的先后顺序。</summary>
    fn two_local_settings() -> (
        LocalNexusRuntime,
        ProfileId,
        RegisteredLocalSetting,
        RegisteredLocalSetting,
    ) {
        let mut builder = NexusBuilder::new(ApplicationId::new("test.setting.close").unwrap());
        let profile = builder
            .register_profile(
                ProfileId::new("work").unwrap(),
                DisplayLabel::new("Work").unwrap(),
            )
            .unwrap();
        builder
            .register_profile(
                ProfileId::new("other").unwrap(),
                DisplayLabel::new("Other").unwrap(),
            )
            .unwrap();
        let mut register = |seed| {
            builder
                .register_local_setting(
                    &profile,
                    LocalSettingSpec {
                        label: DisplayLabel::new(format!("Setting {seed}")).unwrap(),
                        slot_label: None,
                        binding: ProviderBinding {
                            binding_id: BindingId::from_bytes([seed; 16]),
                            provider_id: ProviderId::new("provider").unwrap(),
                            endpoint_id: EndpointId::new("primary").unwrap(),
                            destination: CanonicalDestination::parse_https(
                                "https://api.example.test/v1",
                            )
                            .unwrap(),
                            auth_mode: AuthMode::ApiKey,
                            allowed_operations: AllowedOperations::single(
                                OperationKind::OpenAiResponses,
                            ),
                        },
                        access_policy: SlotAccessPolicy::private(),
                        initial_models: Vec::new(),
                    },
                )
                .unwrap()
        };
        let a = register(1);
        let b = register(2);
        (builder.start_local().unwrap().runtime, profile, a, b)
    }

    /// <summary>在解析设置与申请名额之间改变派发版本或删除该行，两类任务都不能重新占额。</summary>
    #[test]
    fn late_catalog_registration_rechecks_the_resolved_setting_before_reserving() {
        let (runtime, profile, a, _) = two_local_settings();
        let directory = runtime.profile(&profile).unwrap();
        let refresh = runtime
            .begin_catalog_refresh(
                &profile,
                a.setting_id,
                CatalogQueryScope::public_reference(None),
            )
            .unwrap();
        let key = refresh.isolation_key().clone();
        refresh.cancel();
        let reserve = |expected| {
            let refresh_id =
                CatalogTaskId::from_bytes(next_attempt_bytes(runtime.host_run_id).unwrap());
            let probe_id =
                ProbeTaskId::from_bytes(next_attempt_bytes(runtime.host_run_id).unwrap());
            let probe = ActiveProbeState {
                attempt: None,
                profile_id: profile.clone(),
                setting_id: a.setting_id,
                slot_id: a.slot_id,
                binding_id: key.binding_id,
                dispatch_rev: key.dispatch_rev,
                auth_generation: key.auth_generation,
                use_auth_id: key.use_auth_id,
                required_use_grant: None,
                probe_kind: ProbeKind::TestBaseUrl,
                operation: None,
                model_entry_id: None,
                provider_model_id: None,
            };
            assert_eq!(
                runtime
                    .catalogs
                    .reserve_refresh_slot(
                        directory,
                        refresh_id,
                        key.clone(),
                        CatalogSourceKind::PublicReference,
                        None
                    )
                    .err(),
                Some(expected)
            );
            assert_eq!(
                runtime
                    .catalogs
                    .reserve_probe_slot(directory, probe_id, probe),
                Err(expected)
            );
            assert_eq!(
                runtime.catalog_active_operation_counts(&profile),
                Ok((0, 0))
            );
        };
        runtime.revoke_setting_use(&profile, a.setting_id).unwrap();
        reserve(NexusError::Conflict);
        runtime.delete_setting(&profile, a.setting_id).unwrap();
        reserve(NexusError::NotFound);
        let catalogs = runtime.catalogs.inner.lock().unwrap();
        assert!(!catalogs.refresh_generations.contains_key(&a.setting_id));
        assert!(!catalogs.probe_evidences.contains_key(&a.setting_id));
    }

    /// <summary>一行可以占用两个探测名额。删除后逆序释放旧票据，不得影响同配置的新任务。</summary>
    #[test]
    fn deleting_setting_reclaims_all_probes_exactly_once() {
        let (runtime, profile, a, b) = two_local_settings();
        let probe = |id| {
            runtime
                .begin_probe(&profile, id, ProbeKind::TestBaseUrl, None, None, false)
                .unwrap()
        };
        let first = probe(a.setting_id);
        let second = probe(a.setting_id);
        runtime.delete_setting(&profile, a.setting_id).unwrap();
        assert_eq!(
            runtime.catalog_active_operation_counts(&profile),
            Ok((0, 0))
        );
        let replacement = probe(b.setting_id);
        second.cancel();
        assert_eq!(
            runtime.commit_probe_evidence(first, ProbeResultCode::Cancelled, 0),
            Err(NexusError::Conflict)
        );
        assert_eq!(
            runtime.catalog_active_operation_counts(&profile),
            Ok((1, 1))
        );
        runtime
            .commit_probe_evidence(replacement, ProbeResultCode::Verified, 1)
            .unwrap();
        assert_eq!(
            runtime.catalog_active_operation_counts(&profile),
            Ok((0, 0))
        );
        assert!(
            runtime
                .probe_evidences(&profile, a.setting_id)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            runtime
                .probe_evidences(&profile, b.setting_id)
                .unwrap()
                .len(),
            1
        );
    }

    /// <summary>同槽两行各自保存刷新结果。错配置删除不动任务，正确删除只归还本行名额。</summary>
    #[test]
    fn deleting_setting_preserves_sibling_on_same_slot_and_reuses_only_returned_capacity() {
        let (runtime, profile, a, b) = two_local_settings();
        let binding = runtime
            .setting_snapshot(&profile, a.setting_id)
            .unwrap()
            .binding
            .unwrap();
        runtime
            .approve_setting_binding_and_use(&profile, b.setting_id, binding, a.slot_id, None)
            .unwrap();
        let refresh = |id| {
            runtime
                .begin_catalog_refresh(&profile, id, CatalogQueryScope::public_reference(None))
                .unwrap()
        };
        let probe =
            |id| runtime.begin_probe(&profile, id, ProbeKind::TestBaseUrl, None, None, false);
        let mut first = refresh(a.setting_id);
        let mut second = refresh(b.setting_id);
        let page = |index, next| CatalogPageDraft {
            page_index: index,
            items: vec![keynexus_types::CatalogModelItem::new(
                ProviderModelId::new("shared-model").unwrap(),
                None,
                AllowedOperations::single(OperationKind::OpenAiResponses),
            )],
            decoded_bytes: 128,
            next_page_token: next,
            truncated: false,
        };
        let token = UpstreamPageToken::new("more").unwrap();
        let publish = |ticket: &mut CatalogRefreshTicket| {
            runtime
                .commit_catalog_refresh_page(ticket, page(0, Some(token.clone())), false)
                .unwrap()
        };
        let left = publish(&mut first);
        let right = publish(&mut second);
        let first_attempt = runtime
            .prepare_catalog_page_attempt(&first, Some(&token))
            .unwrap();
        let second_attempt = runtime
            .prepare_catalog_page_attempt(&second, Some(&token))
            .unwrap();
        let mut changes = runtime.subscribe().unwrap();
        assert_eq!(
            runtime.delete_setting(&ProfileId::new("other").unwrap(), a.setting_id),
            Err(NexusError::NotFound)
        );
        assert_eq!(changes.wait_change(std::time::Duration::ZERO), Ok(None));
        assert!(!first_attempt.is_cancelled());
        assert_eq!(
            runtime.catalog_cached_bytes(),
            Ok(left.cached_bytes + right.cached_bytes)
        );
        assert_eq!(probe(b.setting_id).err(), Some(NexusError::Busy));

        runtime.delete_setting(&profile, a.setting_id).unwrap();
        assert!(first_attempt.is_cancelled());
        assert!(!second_attempt.is_cancelled());
        assert_eq!(runtime.catalog_cached_bytes(), Ok(right.cached_bytes));
        assert_eq!(
            runtime.catalog_snapshot(&profile, b.setting_id),
            Ok(Some(right))
        );
        assert_eq!(
            runtime.catalog_active_operation_counts(&profile),
            Ok((1, 1))
        );
        let replacement = probe(b.setting_id).unwrap();
        // 旧票据析构和重复删除不能再扣一次，也不能影响新登记的探测。
        drop(first);
        assert_eq!(
            runtime.delete_setting(&profile, a.setting_id),
            Err(NexusError::NotFound)
        );
        assert_eq!(
            runtime.catalog_active_operation_counts(&profile),
            Ok((2, 2))
        );
        assert_eq!(probe(b.setting_id).err(), Some(NexusError::Busy));
        runtime
            .commit_probe_evidence(replacement, ProbeResultCode::Verified, 1)
            .unwrap();
        let completed = runtime
            .commit_catalog_refresh_page(&mut second, page(1, None), true)
            .unwrap();
        assert_eq!(completed.pages_fetched, 2);
        assert_eq!(
            runtime.catalog_active_operation_counts(&profile),
            Ok((0, 0))
        );
        assert_eq!(runtime.catalog_cached_bytes(), Ok(completed.cached_bytes));
        let catalogs = runtime.catalogs.inner.lock().unwrap();
        assert!(!catalogs.refresh_generations.contains_key(&a.setting_id));
        assert!(catalogs.refresh_generations.contains_key(&b.setting_id));
    }

    /// <summary>登记与解析完成后先关闭来源槽，迟到的批准不得覆盖仍在使用的另一个来源。</summary>
    #[test]
    fn prepared_binding_cannot_commit_after_the_source_has_closed() {
        let (runtime, profile, a, b) = two_local_settings();
        let directory = runtime.profile(&profile).unwrap();
        let registration = runtime.host_gate.register().unwrap();
        let slot = runtime.slot(a.slot_id).unwrap();
        let binding = runtime
            .setting_snapshot(&profile, a.setting_id)
            .unwrap()
            .binding
            .unwrap();
        let original = runtime.setting_snapshot(&profile, b.setting_id).unwrap();
        assert_eq!(
            runtime.close_canonical_slot(&profile, a.slot_id, true),
            Ok(1)
        );
        assert_eq!(
            directory.approve_setting_binding_and_use(
                &registration,
                b.setting_id,
                binding,
                &slot,
                UseAuthId::from_bytes([3; 16]),
                None,
            ),
            Err(NexusError::Closed)
        );
        assert_eq!(
            runtime.setting_snapshot(&profile, b.setting_id).unwrap(),
            original
        );
    }

    /// <summary>让最后一个依赖的版本先耗尽，确认失败不会关槽，也不会撤销前一行或耗尽行。</summary>
    #[test]
    fn exhausted_dispatch_revision_leaves_all_references_and_slot_unchanged() {
        let (runtime, profile, a, b) = two_local_settings();
        let binding = runtime
            .setting_snapshot(&profile, a.setting_id)
            .unwrap()
            .binding
            .unwrap();
        runtime
            .approve_setting_binding_and_use(&profile, b.setting_id, binding, a.slot_id, None)
            .unwrap();
        let last = a.setting_id.max(b.setting_id);
        let directory = runtime.profile(&profile).unwrap();
        directory
            .inner
            .lock()
            .unwrap()
            .settings
            .get_mut(&last)
            .unwrap()
            .dispatch_rev = u64::MAX - 1;
        let admin = runtime.local_admin(a.slot_id).unwrap();
        let slot_before = admin.snapshot().unwrap();
        let before = runtime.list_settings(&profile).unwrap();
        assert_eq!(
            runtime.close_canonical_slot(&profile, a.slot_id, false),
            Err(NexusError::Conflict)
        );
        assert_eq!(
            runtime.close_canonical_slot(&profile, a.slot_id, true),
            Err(NexusError::Unavailable)
        );
        assert_eq!(admin.snapshot().unwrap(), slot_before);
        assert_eq!(runtime.list_settings(&profile).unwrap(), before);
        assert!(runtime.drain_host_audit_events().unwrap().is_empty());
    }
}
