use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use keynexus_core::{AttemptAdmission, ControlAdmissionContext, PoolLease, Registration};
use keynexus_types::limits::{
    CATALOG_PAGE_TIMEOUT_MS, CATALOG_ROUND_TIMEOUT_MS, MAX_CATALOG_PAGES_PER_ROUND,
    MAX_HOST_CONCURRENT_PROBES, MAX_HOST_REFERENCE_CATALOG_CACHE_BYTES,
    MAX_PROBE_EVIDENCES_PER_SETTING, MAX_PROFILE_CONCURRENT_PROBES,
    MAX_SETTING_CONCURRENT_REFRESHES,
};
use keynexus_types::{
    AttemptId, AuthGeneration, BindingId, CanonicalDestination, CatalogCompleteness,
    CatalogIsolationKey, CatalogModelItem, CatalogPageDraft, CatalogSnapshot, CatalogSourceKind,
    CatalogSourceRef, CatalogTaskId, ControlRuntimeId, GrantId, HostRunId, ModelEntryId,
    NexusError, OperationKind, ProbeEvidence, ProbeKind, ProbeResultCode, ProbeTaskId, ProfileId,
    ProviderModelId, SettingId, SlotId, UpstreamPageToken, UseAuthId,
};

use crate::directory::{ProfileDirectory, ProfileDispatchToken};
use crate::dispatch::PreparedControlAttempt;
use crate::subscription::SubscriptionHub;

/// <summary>本地抓取预算独立于授权时钟。每页从可开始处理时计时，整轮截止固定。</summary>
#[derive(Clone, Copy)]
struct RefreshBudget {
    round_end: Instant,
    page_end: Instant,
}

impl RefreshBudget {
    /// <summary>首页包含从刷新登记到提交期间的排队、连接和解析耗时。</summary>
    fn new(now: Instant) -> Result<Self, NexusError> {
        let round_end = now
            .checked_add(Duration::from_millis(CATALOG_ROUND_TIMEOUT_MS))
            .ok_or(NexusError::Unavailable)?;
        Self::page(now, round_end)
    }

    /// <summary>续页不能延长整轮期限。满额或错误令牌重试也不能重置本页预算。</summary>
    fn page(now: Instant, round_end: Instant) -> Result<Self, NexusError> {
        let page_end = now
            .checked_add(Duration::from_millis(CATALOG_PAGE_TIMEOUT_MS))
            .ok_or(NexusError::Unavailable)?
            .min(round_end);
        Ok(Self {
            round_end,
            page_end,
        })
    }

    /// <summary>在提交点重新取时，恰好命中截止也不能发布迟到页。</summary>
    fn advance(self, now: Instant) -> Result<Self, NexusError> {
        if now >= self.page_end {
            return Err(NexusError::Conflict);
        }
        Self::page(now, self.round_end)
    }
}

pub(crate) struct ActiveRefreshState {
    pub(crate) isolation_key: CatalogIsolationKey,
    pub(crate) source_kind: CatalogSourceKind,
    pub(crate) pages_fetched: usize,
    // 按页保存已接受的下一页令牌，最多八个。无令牌页也占一个下标。
    continuations: Vec<Option<UpstreamPageToken>>,
    budget: RefreshBudget,
    attempt: Option<Arc<AttemptAdmission>>,
    // 当前轮与已发布缓存共享不可变前缀。缓存被逐出后仍能续页，释放轮次时一起归还。
    prefix: Option<Arc<CatalogSnapshot>>,
    pub(crate) truncated: bool,
    pub(crate) required_use_grant: Option<(ControlRuntimeId, GrantId)>,
}

impl ActiveRefreshState {
    /// <summary>令牌只对本轮紧邻的下一页有效，首页必须没有令牌。</summary>
    fn check_preparation(&self, token: Option<&UpstreamPageToken>) -> Result<(), NexusError> {
        if self.pages_fetched >= MAX_CATALOG_PAGES_PER_ROUND {
            return Err(NexusError::LimitExceeded);
        }
        if self.attempt.is_some() || token != self.continuations.last().and_then(Option::as_ref) {
            return Err(NexusError::Conflict);
        }
        Ok(())
    }

    /// <summary>与槽内单次准入共用原子状态，封闭旧页且保留尝试自己的排空登记。</summary>
    fn retire_attempt(&mut self) {
        if let Some(attempt) = self.attempt.take() {
            attempt.cancel();
        }
    }
}

pub(crate) struct ActiveProbeState {
    pub(crate) attempt: Option<Arc<AttemptAdmission>>,
    pub(crate) profile_id: ProfileId,
    pub(crate) setting_id: SettingId,
    pub(crate) slot_id: SlotId,
    pub(crate) binding_id: BindingId,
    pub(crate) dispatch_rev: u64,
    pub(crate) auth_generation: AuthGeneration,
    pub(crate) use_auth_id: Option<UseAuthId>,
    pub(crate) required_use_grant: Option<(ControlRuntimeId, GrantId)>,
    pub(crate) probe_kind: ProbeKind,
    pub(crate) operation: Option<OperationKind>,
    pub(crate) model_entry_id: Option<ModelEntryId>,
    pub(crate) provider_model_id: Option<ProviderModelId>,
}

pub(crate) struct PublishedCatalogEntry {
    pub(crate) snapshot: Arc<CatalogSnapshot>,
    pub(crate) lru_tick: u64,
    pub(crate) required_use_grant: Option<(ControlRuntimeId, GrantId)>,
}

/// <summary>有界候选页在取得配置锁及短许可前构建。验证失败时完整丢弃。</summary>
pub(crate) struct PreparedCatalogPage {
    snapshot: Arc<CatalogSnapshot>,
    truncated: bool,
    continuation: Option<UpstreamPageToken>,
}

/// <summary>保持被替换页的所有权，直到释放业务锁及短许可。</summary>
pub(crate) struct RetiredCatalogPage {
    _prefix: Option<Arc<CatalogSnapshot>>,
    _entry: Option<PublishedCatalogEntry>,
}

/// <summary>被删除设置的在途前缀、缓存和历史可能各自持有模型列表，统一移到业务锁外释放。</summary>
pub(crate) struct RetiredSettingCatalog {
    _refresh: Option<ActiveRefreshState>,
    _entry: Option<PublishedCatalogEntry>,
    _evidences: Option<VecDeque<StoredProbeEvidence>>,
}

pub(crate) struct StoredProbeEvidence {
    pub(crate) evidence: ProbeEvidence,
    pub(crate) required_use_grant: Option<(ControlRuntimeId, GrantId)>,
}

pub(crate) struct CatalogManagerInner {
    pub(crate) host_active_ops: usize,
    pub(crate) profile_active_ops: BTreeMap<ProfileId, usize>,
    pub(crate) setting_active_refreshes: BTreeMap<SettingId, CatalogTaskId>,
    pub(crate) refresh_generations: BTreeMap<SettingId, u64>,
    pub(crate) active_refreshes: BTreeMap<CatalogTaskId, ActiveRefreshState>,
    pub(crate) active_probes: BTreeMap<ProbeTaskId, ActiveProbeState>,
    pub(crate) published_catalogs: HashMap<SettingId, PublishedCatalogEntry>,
    pub(crate) total_cached_bytes: usize,
    pub(crate) max_cache_bytes: usize,
    pub(crate) lru_clock: u64,
    pub(crate) probe_evidences: BTreeMap<SettingId, VecDeque<StoredProbeEvidence>>,
}

/// Authoritative host coordinator for provider catalog refresh budgets, two-phase
/// catalog publication, LRU non-authoritative reference cache eviction, and
/// non-secret probe evidence (`16-provider-catalog.md`, KF-14).
///
/// Lock ordering invariant: `CatalogManager -> ProfileDirectory -> single SlotCore -> CommitPermit(s)`.
pub(crate) struct CatalogManager {
    pub(crate) inner: Mutex<CatalogManagerInner>,
    subscriptions: Arc<SubscriptionHub>,
}

impl CatalogManager {
    pub(crate) fn new(subscriptions: Arc<SubscriptionHub>) -> Arc<Self> {
        let inner = Mutex::new(CatalogManagerInner {
            host_active_ops: 0,
            profile_active_ops: BTreeMap::new(),
            setting_active_refreshes: BTreeMap::new(),
            refresh_generations: BTreeMap::new(),
            active_refreshes: BTreeMap::new(),
            active_probes: BTreeMap::new(),
            published_catalogs: HashMap::new(),
            total_cached_bytes: 0,
            max_cache_bytes: MAX_HOST_REFERENCE_CATALOG_CACHE_BYTES,
            lru_clock: 0,
            probe_evidences: BTreeMap::new(),
        });
        drop(inner.lock());
        Arc::new(Self {
            inner,
            subscriptions,
        })
    }

    pub(crate) fn set_max_cache_bytes(&self, max_bytes: usize) -> Result<(), NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        if max_bytes > MAX_HOST_REFERENCE_CATALOG_CACHE_BYTES {
            return Err(NexusError::LimitExceeded);
        }
        inner.max_cache_bytes = max_bytes;
        evict_cache_to_budget(&mut inner, None);
        Ok(())
    }

    /// <summary>取得目录锁后复核解析阶段捕获的设置。删除也先取目录锁，直到占额完成都不会插入其间。</summary>
    fn lock_for_registration(
        &self,
        profile: &ProfileDirectory,
        setting_id: SettingId,
        dispatch_rev: u64,
    ) -> Result<MutexGuard<'_, CatalogManagerInner>, NexusError> {
        let inner = self.lock_current()?;
        let directory = profile.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let entry = directory
            .settings
            .get(&setting_id)
            .ok_or(NexusError::NotFound)?;
        if entry.dispatch_rev != dispatch_rev {
            return Err(NexusError::Conflict);
        }
        Ok(inner)
    }

    /// <summary>只给仍在原配置中的设置登记刷新。首次核对来源期间无需持有全宿主目录锁。</summary>
    pub(crate) fn reserve_refresh_slot(
        &self,
        profile: &ProfileDirectory,
        task_id: CatalogTaskId,
        isolation_key: CatalogIsolationKey,
        source_kind: CatalogSourceKind,
        required_use_grant: Option<(ControlRuntimeId, GrantId)>,
    ) -> Result<CatalogIsolationKey, NexusError> {
        let mut inner = self.lock_for_registration(
            profile,
            isolation_key.setting_id,
            isolation_key.dispatch_rev,
        )?;
        Self::reserve_refresh_locked(
            &mut inner,
            task_id,
            isolation_key,
            source_kind,
            required_use_grant,
        )
    }

    /// <summary>在目录锁内按同一隔离键分配轮次和名额。</summary>
    fn reserve_refresh_locked(
        inner: &mut CatalogManagerInner,
        task_id: CatalogTaskId,
        mut isolation_key: CatalogIsolationKey,
        source_kind: CatalogSourceKind,
        required_use_grant: Option<(ControlRuntimeId, GrantId)>,
    ) -> Result<CatalogIsolationKey, NexusError> {
        let profile_id = &isolation_key.profile_id;
        let setting_id = isolation_key.setting_id;
        if inner.host_active_ops >= MAX_HOST_CONCURRENT_PROBES {
            return Err(NexusError::Busy);
        }
        let profile_count = inner
            .profile_active_ops
            .get(profile_id)
            .copied()
            .unwrap_or(0);
        if profile_count >= MAX_PROFILE_CONCURRENT_PROBES {
            return Err(NexusError::Busy);
        }
        if inner.setting_active_refreshes.contains_key(&setting_id)
            && MAX_SETTING_CONCURRENT_REFRESHES <= 1
        {
            return Err(NexusError::Busy);
        }

        let budget = RefreshBudget::new(Instant::now())?;
        let gen_entry = inner.refresh_generations.entry(setting_id).or_insert(0);
        *gen_entry = gen_entry
            .checked_add(1)
            .ok_or(NexusError::CapacityExhausted)?;
        isolation_key.refresh_generation = *gen_entry;

        inner.host_active_ops += 1;
        *inner
            .profile_active_ops
            .entry(profile_id.clone())
            .or_insert(0) += 1;
        inner.setting_active_refreshes.insert(setting_id, task_id);
        inner.active_refreshes.insert(
            task_id,
            ActiveRefreshState {
                isolation_key: isolation_key.clone(),
                source_kind,
                pages_fetched: 0,
                continuations: Vec::with_capacity(MAX_CATALOG_PAGES_PER_ROUND),
                budget,
                attempt: None,
                prefix: None,
                truncated: false,
                required_use_grant,
            },
        );
        Ok(isolation_key)
    }

    /// <summary>新任务占额或读取目录前，清退已过期的轮次。最多检查四个在途任务。</summary>
    pub(crate) fn lock_current(&self) -> Result<MutexGuard<'_, CatalogManagerInner>, NexusError> {
        loop {
            let inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
            let now = Instant::now();
            let expired = inner
                .active_refreshes
                .iter()
                .find(|(_, state)| {
                    now >= state.budget.page_end
                        || state
                            .attempt
                            .as_ref()
                            .is_some_and(|attempt| attempt.is_cancelled())
                })
                .map(|(id, _)| *id);
            let Some(task_id) = expired else {
                return Ok(inner);
            };
            self.retire_refresh(inner, task_id);
        }
    }

    /// <summary>取消或超时仅封存同一任务的已发布前缀，不覆盖其他代际的目录。</summary>
    fn retire_refresh(
        &self,
        mut inner: MutexGuard<'_, CatalogManagerInner>,
        task_id: CatalogTaskId,
    ) {
        let Some(mut state) = Self::take_refresh_locked(&mut inner, task_id) else {
            return;
        };
        let setting_id = state.isolation_key.setting_id;
        let changed = inner
            .published_catalogs
            .get_mut(&setting_id)
            .is_some_and(|entry| {
                if entry.snapshot.task_id != task_id
                    || entry.snapshot.completeness != CatalogCompleteness::Loading
                {
                    return false;
                }
                // 缓存持有同一前缀，先释放暂存引用，通常无需复制任何模型。
                state.prefix = None;
                Arc::make_mut(&mut entry.snapshot).completeness =
                    CatalogCompleteness::PartialTruncated;
                true
            });
        // 锁外释放暂存页和通知订阅者。旧票据及传输尝试仍各自持有宿主登记。
        drop(inner);
        drop(state);
        if changed {
            self.subscriptions.notify_change();
        }
    }

    /// <summary>只有取到原任务的一方能封闭尝试并归还名额。保留前缀供调用者决定封存或清理。</summary>
    fn take_refresh_locked(
        inner: &mut CatalogManagerInner,
        task_id: CatalogTaskId,
    ) -> Option<ActiveRefreshState> {
        let mut state = inner.active_refreshes.remove(&task_id)?;
        state.retire_attempt();
        inner
            .setting_active_refreshes
            .remove(&state.isolation_key.setting_id);
        decrement_op_counts(inner, &state.isolation_key.profile_id);
        Some(state)
    }

    /// <summary>仅在设置移除成功后调用。标识在宿主内不复用，无需保留该行的刷新代际或部分结果。</summary>
    pub(crate) fn retire_setting_locked(
        inner: &mut CatalogManagerInner,
        setting_id: SettingId,
    ) -> RetiredSettingCatalog {
        let refresh = inner
            .setting_active_refreshes
            .get(&setting_id)
            .copied()
            .and_then(|id| Self::take_refresh_locked(inner, id));
        inner.refresh_generations.remove(&setting_id);
        // 宿主至多四项在途。同一行可持有多张探测票据，逐个沿用正常结束路径，不分配临时列表。
        while let Some(id) = inner
            .active_probes
            .iter()
            .find_map(|(id, state)| (state.setting_id == setting_id).then_some(*id))
        {
            Self::finish_probe_locked(inner, id);
        }
        RetiredSettingCatalog {
            _refresh: refresh,
            _entry: remove_cached_catalog(inner, setting_id),
            _evidences: inner.probe_evidences.remove(&setting_id),
        }
    }

    /// <summary>显式取消和票据析构共用清理路径，过期票据再次释放不会重复扣减。</summary>
    pub(crate) fn release_refresh(&self, task_id: CatalogTaskId) {
        if let Ok(inner) = self.inner.lock() {
            self.retire_refresh(inner, task_id);
        }
    }

    /// <summary>在探测登记时预留历史容量，失败不占用宿主或配置名额。</summary>
    pub(crate) fn reserve_probe_slot(
        &self,
        profile: &ProfileDirectory,
        probe_task_id: ProbeTaskId,
        state: ActiveProbeState,
    ) -> Result<(), NexusError> {
        let mut inner =
            self.lock_for_registration(profile, state.setting_id, state.dispatch_rev)?;
        if inner.host_active_ops >= MAX_HOST_CONCURRENT_PROBES {
            return Err(NexusError::Busy);
        }
        let profile_count = inner
            .profile_active_ops
            .get(&state.profile_id)
            .copied()
            .unwrap_or(0);
        if profile_count >= MAX_PROFILE_CONCURRENT_PROBES {
            return Err(NexusError::Busy);
        }

        // 同一设置的票据可逆序提交。为每张在途票据留位，满额后复用最旧的位置。
        let pending = inner
            .active_probes
            .values()
            .filter(|task| task.setting_id == state.setting_id)
            .count()
            + 1;
        let list = inner.probe_evidences.entry(state.setting_id).or_default();
        let additional = pending.min(MAX_PROBE_EVIDENCES_PER_SETTING.saturating_sub(list.len()));
        if list.try_reserve(additional).is_err() {
            // 并存票据已有预留，只有首次建表时才能清掉空队列。
            if pending == 1 && list.is_empty() {
                inner.probe_evidences.remove(&state.setting_id);
            }
            return Err(NexusError::CapacityExhausted);
        }
        inner.host_active_ops += 1;
        *inner
            .profile_active_ops
            .entry(state.profile_id.clone())
            .or_insert(0) += 1;
        inner.active_probes.insert(probe_task_id, state);
        Ok(())
    }

    pub(crate) fn release_probe(&self, probe_task_id: ProbeTaskId) {
        if let Ok(mut inner) = self.inner.lock() {
            Self::finish_probe_locked(&mut inner, probe_task_id);
        }
    }

    /// <summary>短许可外回收任务与计数。最后一张票据未留下证据时归还空队列。</summary>
    pub(crate) fn finish_probe_locked(inner: &mut CatalogManagerInner, id: ProbeTaskId) {
        let Some(state) = inner.active_probes.remove(&id) else {
            return;
        };
        if let Some(attempt) = state.attempt {
            attempt.cancel();
        }
        decrement_op_counts(inner, &state.profile_id);
        if inner
            .probe_evidences
            .get(&state.setting_id)
            .is_some_and(VecDeque::is_empty)
            && !inner
                .active_probes
                .values()
                .any(|other| other.setting_id == state.setting_id)
        {
            inner.probe_evidences.remove(&state.setting_id);
        }
    }

    /// <summary>在资源预约成功后绑定探测尝试，一份确认只允许准备一次发送。</summary>
    pub(crate) fn claim_probe_attempt(
        &self,
        task_id: ProbeTaskId,
    ) -> Result<Arc<AttemptAdmission>, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let state = inner
            .active_probes
            .get_mut(&task_id)
            .ok_or(NexusError::Conflict)?;
        if state.attempt.is_some() {
            return Err(NexusError::Conflict);
        }
        let attempt = Arc::new(AttemptAdmission::default());
        state.attempt = Some(Arc::clone(&attempt));
        Ok(attempt)
    }

    /// <summary>仅核对活跃页和令牌，资源预约前不占用尝试。</summary>
    /// Read-only validation before preparing a page attempt so transient failures (e.g., busy
    /// attempt/control pools) never consume the continuation before an attempt is actually created.
    pub(crate) fn inspect_refresh_for_page(
        &self,
        task_id: CatalogTaskId,
        next_page_token: Option<&UpstreamPageToken>,
    ) -> Result<usize, NexusError> {
        let inner = self.lock_current()?;
        let state = inner
            .active_refreshes
            .get(&task_id)
            .ok_or(NexusError::Conflict)?;
        state.check_preparation(next_page_token)?;
        Ok(state.pages_fetched)
    }

    /// <summary>资源就绪后在目录锁内重新检查，确保同页只有一个准备者成功。</summary>
    /// Commits the page reservation once attempt preparation succeeds, re-verifying the task
    /// is still active at the expected page and the token is the exact continuation.
    pub(crate) fn claim_page_attempt(
        &self,
        task_id: CatalogTaskId,
        expected_page_index: usize,
        next_page_token: Option<&UpstreamPageToken>,
    ) -> Result<Arc<AttemptAdmission>, NexusError> {
        let mut inner = self.lock_current()?;
        let state = inner
            .active_refreshes
            .get_mut(&task_id)
            .ok_or(NexusError::Conflict)?;
        if state.pages_fetched != expected_page_index {
            return Err(NexusError::Conflict);
        }
        state.check_preparation(next_page_token)?;
        let attempt = Arc::new(AttemptAdmission::with_deadline(state.budget.page_end));
        state.attempt = Some(Arc::clone(&attempt));
        Ok(attempt)
    }

    /// Pre-validates a page draft against an active refresh task while holding `CatalogManager`.
    /// <summary>只复制仍在预算内的有序前缀，准备期间不改动任务、令牌或已发布缓存。</summary>
    pub(crate) fn prepare_page_locked(
        inner: &mut CatalogManagerInner,
        task_id: CatalogTaskId,
        page_draft: CatalogPageDraft,
        is_final: bool,
    ) -> Result<PreparedCatalogPage, NexusError> {
        let state = inner
            .active_refreshes
            .get(&task_id)
            .ok_or(NexusError::Conflict)?;
        if page_draft.page_index != state.pages_fetched {
            return Err(NexusError::Conflict);
        }
        if state.pages_fetched >= MAX_CATALOG_PAGES_PER_ROUND {
            return Err(NexusError::LimitExceeded);
        }
        if let Some(next) = &page_draft.next_page_token {
            if state
                .continuations
                .iter()
                .flatten()
                .any(|seen| seen == next)
            {
                return Err(NexusError::Conflict);
            }
        }
        let pages_fetched = state.pages_fetched + 1;
        let previous = state
            .prefix
            .as_ref()
            .map_or(&[][..], |prior| prior.items.as_slice());
        let mut items =
            Vec::<CatalogModelItem>::with_capacity(previous.len() + page_draft.items.len());
        let mut cached_bytes = 0usize;
        let mut dropped_for_cache_cap = false;
        // If max_cache_bytes shrank since an earlier page, trim tail items to stay within cap.
        // 从头计量并在首个放不下的模型处停止，防止跳过被裁掉的旧项再追加新项。
        for item in previous.iter().cloned().chain(page_draft.items) {
            let next_bytes = cached_bytes.saturating_add(item.effective_bytes());
            if next_bytes > inner.max_cache_bytes {
                dropped_for_cache_cap = true;
                break;
            }
            cached_bytes = next_bytes;
            items.push(item);
        }
        // 正好填满时没有空间容纳后继页的模型。真正的末页仍可完整发布。
        let hit_cache_cap =
            dropped_for_cache_cap || (!is_final && cached_bytes == inner.max_cache_bytes);
        let hit_page_cap = pages_fetched >= MAX_CATALOG_PAGES_PER_ROUND
            && (page_draft.next_page_token.is_some() || !is_final);
        // If the caller stopped early (`is_final == true`) while upstream still advertised
        // another page (`next_page_token.is_some()`), report `PartialTruncated` instead of
        // misclassifying the bounded sample as complete (`16-provider-catalog.md`).
        let early_final_with_more = is_final && page_draft.next_page_token.is_some();
        let truncated = state.truncated
            || page_draft.truncated
            || hit_cache_cap
            || hit_page_cap
            || early_final_with_more;
        let keep_loading = !(is_final || hit_page_cap || hit_cache_cap);
        if keep_loading && page_draft.next_page_token.is_none() {
            return Err(NexusError::InvalidArgument);
        }
        let completeness = if keep_loading {
            CatalogCompleteness::Loading
        } else if truncated {
            CatalogCompleteness::PartialTruncated
        } else if items.is_empty() {
            CatalogCompleteness::CompleteEmpty
        } else {
            CatalogCompleteness::CompleteNonEmpty
        };
        // 保持目录锁直到提交，确保预留的表容量不会被并发发布使用。
        if !inner
            .published_catalogs
            .contains_key(&state.isolation_key.setting_id)
        {
            inner
                .published_catalogs
                .try_reserve(1)
                .map_err(|_| NexusError::CapacityExhausted)?;
        }
        Ok(PreparedCatalogPage {
            snapshot: Arc::new(CatalogSnapshot {
                task_id,
                isolation_key: state.isolation_key.clone(),
                source_kind: state.source_kind,
                completeness,
                items,
                pages_fetched,
                cached_bytes,
                is_stale: false,
            }),
            truncated,
            continuation: page_draft.next_page_token,
        })
    }

    /// Stages and publishes a validated catalog page atomically while the caller holds
    /// `CatalogManager -> ProfileDirectory -> CommitPermit` (`16-provider-catalog.md`).
    /// <summary>短许可只保护最终取时、取消排序及引用替换。调用者在许可外清理旧页和缓存。</summary>
    pub(crate) fn publish_page_locked(
        inner: &mut CatalogManagerInner,
        page: &mut PreparedCatalogPage,
    ) -> Result<RetiredCatalogPage, NexusError> {
        let snapshot = &page.snapshot;
        let task_id = snapshot.task_id;
        let setting_id = snapshot.isolation_key.setting_id;
        let state = inner
            .active_refreshes
            .get_mut(&task_id)
            .ok_or(NexusError::Conflict)?;
        if state.pages_fetched + 1 != snapshot.pages_fetched {
            return Err(NexusError::Conflict);
        }
        // 等待配置锁和槽锁也计入本页预算，必须在任何状态变更之前复核。
        let next_budget = state.budget.advance(Instant::now())?;
        // 读取取消位后再写会留下竞争窗口。只有先封闭尝试的一方能决定本页结果。
        if state
            .attempt
            .as_ref()
            .is_some_and(|attempt| !attempt.try_close())
        {
            return Err(NexusError::Conflict);
        }
        let prior = state.prefix.take();
        let required_use_grant = state.required_use_grant;
        if snapshot.completeness == CatalogCompleteness::Loading {
            state.attempt = None;
            state.budget = next_budget;
            state.pages_fetched = snapshot.pages_fetched;
            state.prefix = Some(Arc::clone(snapshot));
            state.truncated = page.truncated;
            state.continuations.push(page.continuation.take());
        }
        inner.lru_clock = inner.lru_clock.saturating_add(1);
        let entry = PublishedCatalogEntry {
            snapshot: Arc::clone(snapshot),
            lru_tick: inner.lru_clock,
            required_use_grant,
        };
        let old_entry = if let Some(previous) = inner.published_catalogs.get_mut(&setting_id) {
            Some(std::mem::replace(previous, entry))
        } else {
            inner.published_catalogs.insert(setting_id, entry)
        };
        let old_bytes = old_entry
            .as_ref()
            .map_or(0, |entry| entry.snapshot.cached_bytes);
        inner.total_cached_bytes = inner.total_cached_bytes - old_bytes + snapshot.cached_bytes;
        Ok(RetiredCatalogPage {
            _prefix: prior,
            _entry: old_entry,
        })
    }

    /// <summary>仍持有目录锁，释放已完成轮次的并发名额，确保读者只会看到预算内的缓存。</summary>
    pub(crate) fn finish_page_locked(
        inner: &mut CatalogManagerInner,
        page: PreparedCatalogPage,
    ) -> Arc<CatalogSnapshot> {
        let snapshot = page.snapshot;
        let setting_id = snapshot.isolation_key.setting_id;
        // Publish into bounded host reference cache, evicting LRU entries from OTHER settings
        // first if total_cached_bytes would exceed max_cache_bytes. Manual models and ACLs live
        // in ProfileDirectory and are NEVER evicted.
        evict_cache_to_budget(inner, Some(setting_id));
        if snapshot.completeness != CatalogCompleteness::Loading {
            inner.active_refreshes.remove(&snapshot.task_id);
            inner.setting_active_refreshes.remove(&setting_id);
            decrement_op_counts(inner, &snapshot.isolation_key.profile_id);
        }
        snapshot
    }

    /// <summary>在槽锁和短许可内封闭尝试，移交两份已备好的模型名。旧记录在锁外释放。</summary>
    pub(crate) fn commit_probe_evidence_locked(
        inner: &mut CatalogManagerInner,
        probe_task_id: ProbeTaskId,
        host_run_id: HostRunId,
        result_code: ProbeResultCode,
        duration_ms: u64,
        return_model: &mut Option<ProviderModelId>,
    ) -> Result<(ProbeEvidence, Option<StoredProbeEvidence>), NexusError> {
        let state = inner
            .active_probes
            .get_mut(&probe_task_id)
            .ok_or(NexusError::Conflict)?;
        let list = inner
            .probe_evidences
            .get_mut(&state.setting_id)
            .ok_or(NexusError::Conflict)?;
        if list.len() < MAX_PROBE_EVIDENCES_PER_SETTING && list.len() == list.capacity() {
            return Err(NexusError::CapacityExhausted);
        }
        // 取消先于提交时，只能记录已取消，不能将迟到的成功解释为当前探测证据。
        if let Some(attempt) = &state.attempt {
            if !attempt.try_close() && result_code != ProbeResultCode::Cancelled {
                return Err(NexusError::Conflict);
            }
        }

        // 本入口只接受 NexusSlot。配置标识共享不可变文本，模型名分别来自任务和票据。
        let evidence = |provider_model_id| ProbeEvidence {
            probe_task_id,
            host_run_id,
            profile_id: state.profile_id.clone(),
            setting_id: state.setting_id,
            source_id: CatalogSourceRef::NexusSlot(state.slot_id),
            binding_id: state.binding_id,
            dispatch_rev: state.dispatch_rev,
            auth_generation: state.auth_generation,
            use_auth_id: state.use_auth_id,
            probe_kind: state.probe_kind,
            operation: state.operation,
            model_entry_id: state.model_entry_id,
            provider_model_id,
            result_code,
            duration_ms,
            is_stale: false,
        };
        let retired = if list.len() >= MAX_PROBE_EVIDENCES_PER_SETTING {
            list.pop_front()
        } else {
            None
        };
        list.push_back(StoredProbeEvidence {
            evidence: evidence(state.provider_model_id.take()),
            required_use_grant: state.required_use_grant,
        });
        Ok((evidence(return_model.take()), retired))
    }

    pub(crate) fn active_operation_counts(
        &self,
        profile_id: &ProfileId,
    ) -> Result<(usize, usize), NexusError> {
        let inner = self.lock_current()?;
        let profile = inner
            .profile_active_ops
            .get(profile_id)
            .copied()
            .unwrap_or(0);
        Ok((inner.host_active_ops, profile))
    }

    pub(crate) fn total_cached_bytes(&self) -> Result<usize, NexusError> {
        let inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        Ok(inner.total_cached_bytes)
    }

    pub(crate) fn host_active_counts(&self) -> Result<(usize, usize), NexusError> {
        let inner = self.lock_current()?;
        Ok((inner.active_refreshes.len(), inner.active_probes.len()))
    }
}

fn decrement_op_counts(inner: &mut CatalogManagerInner, profile_id: &ProfileId) {
    inner.host_active_ops = inner.host_active_ops.saturating_sub(1);
    if let Some(count) = inner.profile_active_ops.get_mut(profile_id) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            inner.profile_active_ops.remove(profile_id);
        }
    }
}

fn evict_cache_to_budget(inner: &mut CatalogManagerInner, protected: Option<SettingId>) {
    while inner.total_cached_bytes > inner.max_cache_bytes {
        let victim = inner
            .published_catalogs
            .iter()
            .filter(|(sid, _)| Some(**sid) != protected)
            .min_by_key(|(_, entry)| entry.lru_tick)
            .map(|(sid, _)| *sid);
        let Some(victim_id) = victim else {
            break;
        };
        remove_cached_catalog(inner, victim_id);
    }
}

/// <summary>逐出和删除共用同一计量点。仅在缓存仍持有该页时扣除字节，在途前缀不重复计费。</summary>
fn remove_cached_catalog(
    inner: &mut CatalogManagerInner,
    setting_id: SettingId,
) -> Option<PublishedCatalogEntry> {
    let removed = inner.published_catalogs.remove(&setting_id)?;
    inner.total_cached_bytes = inner
        .total_cached_bytes
        .saturating_sub(removed.snapshot.cached_bytes);
    Some(removed)
}

/// Active host-tracked handle for one bounded provider catalog refresh round (`16-provider-catalog.md`).
///
/// Holds a host [`Registration`] until finalized, cancelled, or dropped. The refresh
/// concurrency reservation is also reclaimed when the host observes an expired deadline.
pub struct CatalogRefreshTicket {
    pub(crate) task_id: CatalogTaskId,
    pub(crate) isolation_key: CatalogIsolationKey,
    pub(crate) source_kind: CatalogSourceKind,
    pub(crate) destination: CanonicalDestination,
    pub(crate) slot_id: Option<SlotId>,
    pub(crate) manager: Arc<CatalogManager>,
    pub(crate) registration: Option<Registration>,
    pub(crate) released: bool,
}

impl CatalogRefreshTicket {
    /// Returns the host-minted refresh task identifier.
    #[must_use]
    pub const fn task_id(&self) -> CatalogTaskId {
        self.task_id
    }

    /// Returns the captured isolation key for this refresh round.
    #[must_use]
    pub fn isolation_key(&self) -> &CatalogIsolationKey {
        &self.isolation_key
    }

    /// Returns the catalog source kind (`AuthenticatedList` or `PublicReference`).
    #[must_use]
    pub const fn source_kind(&self) -> CatalogSourceKind {
        self.source_kind
    }

    /// Returns the approved canonical HTTPS destination for this setting's binding.
    #[must_use]
    pub fn destination(&self) -> &CanonicalDestination {
        &self.destination
    }

    /// Cancels this refresh round and releases its concurrency budget and host registration.
    pub fn cancel(mut self) {
        self.manager.release_refresh(self.task_id);
        self.released = true;
        drop(self);
    }
}

impl Drop for CatalogRefreshTicket {
    fn drop(&mut self) {
        if !self.released {
            self.manager.release_refresh(self.task_id);
            self.released = true;
        }
    }
}

/// Single-page fetch attempt prepared from an active [`CatalogRefreshTicket`].
///
/// Authenticated pages MUST be re-admitted per page against a [`crate::VerifiedConnection`];
/// public reference pages never read or transmit credentials.
pub struct CatalogPageAttempt {
    pub(crate) host_run_id: HostRunId,
    pub(crate) attempt_id: AttemptId,
    pub(crate) task_id: CatalogTaskId,
    pub(crate) profile_id: ProfileId,
    pub(crate) setting_id: SettingId,
    pub(crate) slot_id: Option<SlotId>,
    pub(crate) binding_id: BindingId,
    pub(crate) destination: CanonicalDestination,
    pub(crate) dispatch_rev: u64,
    pub(crate) use_auth_id: Option<UseAuthId>,
    pub(crate) expected_credential_rev: Option<u64>,
    pub(crate) page_index: usize,
    pub(crate) requires_auth: bool,
    pub(crate) _attempt_lease: Option<PoolLease>,
    pub(crate) _profile_dispatch: Option<ProfileDispatchToken>,
    pub(crate) control: Option<PreparedControlAttempt>,
    pub(crate) admission: Arc<AttemptAdmission>,
    pub(crate) registration: Registration,
}

impl CatalogPageAttempt {
    #[must_use]
    pub const fn host_run_id(&self) -> HostRunId {
        self.host_run_id
    }

    #[must_use]
    pub const fn attempt_id(&self) -> AttemptId {
        self.attempt_id
    }

    #[must_use]
    pub const fn task_id(&self) -> CatalogTaskId {
        self.task_id
    }

    #[must_use]
    pub const fn page_index(&self) -> usize {
        self.page_index
    }

    #[must_use]
    pub const fn requires_auth(&self) -> bool {
        self.requires_auth
    }

    #[must_use]
    pub fn destination(&self) -> &CanonicalDestination {
        &self.destination
    }

    /// <summary>适配器在连接和读取前获取剩余时间。取消、翻页或到期时返回零。</summary>
    ///
    /// 公开参考页和认证页共用此预算。适配器负责限制传输等待，宿主在准入和提交时复核。
    #[must_use]
    pub fn remaining_budget(&self) -> Duration {
        if self.is_cancelled() {
            return Duration::ZERO;
        }
        self.admission.deadline().map_or(Duration::ZERO, |end| {
            end.saturating_duration_since(Instant::now())
        })
    }

    pub fn cancel(&self) {
        self.admission.cancel();
    }

    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.admission.is_cancelled()
    }

    pub(crate) fn control_admission_context(&self) -> Option<ControlAdmissionContext<'_>> {
        self.control
            .as_ref()
            .map(PreparedControlAttempt::as_admission_context)
    }

    pub fn finish(self) {
        drop(self);
    }
}

/// Active host-tracked handle for one provider/protocol probe (`16-provider-catalog.md`).
pub struct ProbeTicket {
    pub(crate) probe_task_id: ProbeTaskId,
    pub(crate) host_run_id: HostRunId,
    pub(crate) profile_id: ProfileId,
    pub(crate) setting_id: SettingId,
    pub(crate) slot_id: Option<SlotId>,
    pub(crate) binding_id: BindingId,
    pub(crate) destination: CanonicalDestination,
    pub(crate) dispatch_rev: u64,
    pub(crate) auth_generation: AuthGeneration,
    pub(crate) use_auth_id: Option<UseAuthId>,
    pub(crate) probe_kind: ProbeKind,
    pub(crate) operation: Option<OperationKind>,
    pub(crate) model_entry_id: Option<ModelEntryId>,
    pub(crate) provider_model_id: Option<ProviderModelId>,
    pub(crate) requires_auth: bool,
    pub(crate) manager: Arc<CatalogManager>,
    pub(crate) registration: Registration,
    pub(crate) released: bool,
}

impl ProbeTicket {
    #[must_use]
    pub const fn probe_task_id(&self) -> ProbeTaskId {
        self.probe_task_id
    }

    #[must_use]
    pub const fn probe_kind(&self) -> ProbeKind {
        self.probe_kind
    }

    #[must_use]
    pub const fn requires_auth(&self) -> bool {
        self.requires_auth
    }

    #[must_use]
    pub fn destination(&self) -> &CanonicalDestination {
        &self.destination
    }

    #[must_use]
    pub const fn auth_generation(&self) -> AuthGeneration {
        self.auth_generation
    }

    #[must_use]
    pub const fn operation(&self) -> Option<OperationKind> {
        self.operation
    }

    #[must_use]
    pub const fn model_entry_id(&self) -> Option<ModelEntryId> {
        self.model_entry_id
    }

    #[must_use]
    pub fn provider_model_id(&self) -> Option<&ProviderModelId> {
        self.provider_model_id.as_ref()
    }

    pub fn cancel(mut self) {
        self.manager.release_probe(self.probe_task_id);
        self.released = true;
        drop(self);
    }
}

impl Drop for ProbeTicket {
    fn drop(&mut self) {
        if !self.released {
            self.manager.release_probe(self.probe_task_id);
            self.released = true;
        }
    }
}

/// Single authenticated probe attempt prepared from an active [`ProbeTicket`].
pub struct ProbeAttempt {
    pub(crate) host_run_id: HostRunId,
    pub(crate) attempt_id: AttemptId,
    pub(crate) probe_task_id: ProbeTaskId,
    pub(crate) profile_id: ProfileId,
    pub(crate) setting_id: SettingId,
    pub(crate) slot_id: SlotId,
    pub(crate) binding_id: BindingId,
    pub(crate) destination: CanonicalDestination,
    pub(crate) dispatch_rev: u64,
    pub(crate) use_auth_id: UseAuthId,
    pub(crate) expected_credential_rev: u64,
    pub(crate) model_entry_id: Option<ModelEntryId>,
    pub(crate) provider_model_id: Option<ProviderModelId>,
    pub(crate) operation: Option<OperationKind>,
    pub(crate) _attempt_lease: PoolLease,
    pub(crate) _profile_dispatch: ProfileDispatchToken,
    pub(crate) control: Option<PreparedControlAttempt>,
    pub(crate) admission: Arc<AttemptAdmission>,
    pub(crate) registration: Registration,
}

impl ProbeAttempt {
    #[must_use]
    pub const fn host_run_id(&self) -> HostRunId {
        self.host_run_id
    }

    #[must_use]
    pub const fn attempt_id(&self) -> AttemptId {
        self.attempt_id
    }

    #[must_use]
    pub const fn probe_task_id(&self) -> ProbeTaskId {
        self.probe_task_id
    }

    #[must_use]
    pub fn destination(&self) -> &CanonicalDestination {
        &self.destination
    }

    pub fn cancel(&self) {
        self.admission.cancel();
    }

    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.admission.is_cancelled()
    }

    pub(crate) fn control_admission_context(&self) -> Option<ControlAdmissionContext<'_>> {
        self.control
            .as_ref()
            .map(PreparedControlAttempt::as_admission_context)
    }

    pub fn finish(self) {
        drop(self);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keynexus_types::CatalogQueryScope;

    /// <summary>固定瞬时值验证边界，不依赖线程休眠或测试机调度。</summary>
    #[test]
    fn page_deadlines_are_exclusive_and_never_extend_the_round() {
        let start = Instant::now();
        let mut budget = RefreshBudget::new(start).unwrap();
        let end = start + Duration::from_secs(30);
        assert_eq!(budget.round_end, end);
        assert_eq!(budget.page_end, start + Duration::from_secs(5));
        assert_eq!(
            budget.advance(budget.page_end).err(),
            Some(NexusError::Conflict)
        );
        // 连续六页各耗时 4.9 秒，第七页仅剩 600 毫秒。
        for index in 1..=6 {
            budget = budget
                .advance(start + Duration::from_millis(4_900 * index))
                .unwrap();
            assert_eq!(budget.round_end, end);
        }
        assert_eq!(budget.page_end, end);
        assert!(budget.advance(end - Duration::from_millis(1)).is_ok());
        assert_eq!(budget.advance(end).err(), Some(NexusError::Conflict));
    }

    /// <summary>模拟首个已发布页之后到期，保留前缀并让原设置立即开始下一轮。</summary>
    #[test]
    fn expiry_seals_only_the_old_prefix_and_returns_the_reservation_once() {
        let subscriptions = SubscriptionHub::new();
        let manager = CatalogManager::new(Arc::clone(&subscriptions));
        let profile = ProfileId::new("default").unwrap();
        let setting = SettingId::from_bytes([1; 16]);
        let old = CatalogTaskId::from_bytes([2; 16]);
        let new = CatalogTaskId::from_bytes([3; 16]);
        let reserve = |id| {
            let mut inner = manager.lock_current()?;
            CatalogManager::reserve_refresh_locked(
                &mut inner,
                id,
                CatalogIsolationKey {
                    host_run_id: HostRunId::from_bytes([4; 16]),
                    profile_id: profile.clone(),
                    setting_id: setting,
                    source_id: CatalogSourceRef::NexusSlot(SlotId::from_bytes([5; 16])),
                    binding_id: BindingId::from_bytes([6; 16]),
                    dispatch_rev: 1,
                    auth_generation: AuthGeneration::Unauthenticated,
                    refresh_generation: 0,
                    query_scope: CatalogQueryScope::public_reference(None),
                    use_auth_id: None,
                },
                CatalogSourceKind::PublicReference,
                None,
            )
        };
        let first = reserve(old).unwrap();
        let token = UpstreamPageToken::new("page2").unwrap();
        let draft = |page_index, next_page_token| CatalogPageDraft {
            page_index,
            items: Vec::new(),
            decoded_bytes: 32,
            next_page_token,
            truncated: false,
        };
        {
            let mut inner = manager.lock_current().unwrap();
            let mut page = CatalogManager::prepare_page_locked(
                &mut inner,
                old,
                draft(0, Some(token.clone())),
                false,
            )
            .unwrap();
            let _old = CatalogManager::publish_page_locked(&mut inner, &mut page).unwrap();
            CatalogManager::finish_page_locked(&mut inner, page);
        }
        let attempt = manager.claim_page_attempt(old, 1, Some(&token)).unwrap();
        let mut changes = subscriptions.subscribe().unwrap();
        {
            let mut inner = manager.inner.lock().unwrap();
            let mut page =
                CatalogManager::prepare_page_locked(&mut inner, old, draft(1, None), true).unwrap();
            // 模拟任务通过初检，等待业务锁时越过截止，不能把旧前缀改写为完整目录。
            inner
                .active_refreshes
                .get_mut(&old)
                .unwrap()
                .budget
                .page_end = Instant::now();
            assert_eq!(
                CatalogManager::publish_page_locked(&mut inner, &mut page).err(),
                Some(NexusError::Conflict)
            );
            assert_eq!(inner.published_catalogs[&setting].snapshot.pages_fetched, 1);
        }
        let next = reserve(new).unwrap();
        assert_eq!(next.refresh_generation, first.refresh_generation + 1);
        assert!(changes.wait_change(Duration::ZERO).unwrap().is_some());
        assert!(attempt.is_cancelled());
        assert_eq!(
            manager.inspect_refresh_for_page(old, Some(&token)),
            Err(NexusError::Conflict)
        );
        manager.release_refresh(old);
        assert_eq!(manager.active_operation_counts(&profile), Ok((1, 1)));
        assert_eq!(manager.inspect_refresh_for_page(new, None), Ok(0));
        let inner = manager.lock_current().unwrap();
        let snapshot = &inner.published_catalogs[&setting].snapshot;
        assert_eq!(snapshot.task_id, old);
        assert_eq!(snapshot.completeness, CatalogCompleteness::PartialTruncated);
        drop(inner);
        manager.release_refresh(new);
        assert_eq!(manager.active_operation_counts(&profile), Ok((0, 0)));
        assert_eq!(changes.wait_change(Duration::ZERO), Ok(None));
    }
}
