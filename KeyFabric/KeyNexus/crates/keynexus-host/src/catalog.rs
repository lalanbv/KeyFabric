use std::collections::{BTreeMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};

use keynexus_core::{AttemptAdmission, ControlAdmissionContext, PoolLease, Registration};
use keynexus_types::limits::{
    MAX_CATALOG_PAGES_PER_ROUND, MAX_HOST_CONCURRENT_PROBES,
    MAX_HOST_REFERENCE_CATALOG_CACHE_BYTES, MAX_PROBE_EVIDENCES_PER_SETTING,
    MAX_PROFILE_CONCURRENT_PROBES, MAX_SETTING_CONCURRENT_REFRESHES,
};
use keynexus_types::{
    AttemptId, AuthGeneration, BindingId, CanonicalDestination, CatalogCompleteness,
    CatalogIsolationKey, CatalogModelItem, CatalogPageDraft, CatalogSnapshot, CatalogSourceKind,
    CatalogSourceRef, CatalogTaskId, ControlRuntimeId, GrantId, HostRunId, ModelEntryId,
    NexusError, OperationKind, ProbeEvidence, ProbeKind, ProbeResultCode, ProbeTaskId, ProfileId,
    ProviderModelId, SettingId, SlotId, UpstreamPageToken, UseAuthId,
};

use crate::directory::ProfileDispatchToken;
use crate::dispatch::PreparedControlAttempt;

pub(crate) struct ActiveRefreshState {
    pub(crate) isolation_key: CatalogIsolationKey,
    pub(crate) source_kind: CatalogSourceKind,
    pub(crate) pages_fetched: usize,
    pub(crate) seen_tokens: HashSet<String>,
    pub(crate) staged_items: Vec<CatalogModelItem>,
    pub(crate) staged_bytes: usize,
    pub(crate) truncated: bool,
    pub(crate) required_use_grant: Option<(ControlRuntimeId, GrantId)>,
}

pub(crate) struct ActiveProbeState {
    pub(crate) profile_id: ProfileId,
    pub(crate) setting_id: SettingId,
    pub(crate) source_id: CatalogSourceRef,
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
    pub(crate) snapshot: CatalogSnapshot,
    pub(crate) lru_tick: u64,
    pub(crate) required_use_grant: Option<(ControlRuntimeId, GrantId)>,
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
    pub(crate) published_catalogs: BTreeMap<SettingId, PublishedCatalogEntry>,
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
}

impl CatalogManager {
    pub(crate) fn new() -> Arc<Self> {
        let inner = Mutex::new(CatalogManagerInner {
            host_active_ops: 0,
            profile_active_ops: BTreeMap::new(),
            setting_active_refreshes: BTreeMap::new(),
            refresh_generations: BTreeMap::new(),
            active_refreshes: BTreeMap::new(),
            active_probes: BTreeMap::new(),
            published_catalogs: BTreeMap::new(),
            total_cached_bytes: 0,
            max_cache_bytes: MAX_HOST_REFERENCE_CATALOG_CACHE_BYTES,
            lru_clock: 0,
            probe_evidences: BTreeMap::new(),
        });
        drop(inner.lock());
        Arc::new(Self { inner })
    }

    pub(crate) fn set_max_cache_bytes(&self, max_bytes: usize) -> Result<(), NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        inner.max_cache_bytes = max_bytes;
        evict_cache_to_budget(&mut inner, None);
        Ok(())
    }

    pub(crate) fn reserve_refresh_slot(
        &self,
        profile_id: &ProfileId,
        setting_id: SettingId,
        task_id: CatalogTaskId,
        mut isolation_key: CatalogIsolationKey,
        source_kind: CatalogSourceKind,
        required_use_grant: Option<(ControlRuntimeId, GrantId)>,
    ) -> Result<CatalogIsolationKey, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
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
                seen_tokens: HashSet::new(),
                staged_items: Vec::new(),
                staged_bytes: 0,
                truncated: false,
                required_use_grant,
            },
        );
        Ok(isolation_key)
    }

    pub(crate) fn release_refresh(&self, task_id: CatalogTaskId) {
        if let Ok(mut inner) = self.inner.lock() {
            if let Some(state) = inner.active_refreshes.remove(&task_id) {
                let setting_id = state.isolation_key.setting_id;
                if inner.setting_active_refreshes.get(&setting_id) == Some(&task_id) {
                    inner.setting_active_refreshes.remove(&setting_id);
                }
                decrement_op_counts(&mut inner, &state.isolation_key.profile_id);
            }
        }
    }

    pub(crate) fn reserve_probe_slot(
        &self,
        probe_task_id: ProbeTaskId,
        state: ActiveProbeState,
    ) -> Result<(), NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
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
            if let Some(state) = inner.active_probes.remove(&probe_task_id) {
                decrement_op_counts(&mut inner, &state.profile_id);
            }
        }
    }

    /// Read-only validation before preparing a page attempt so transient failures (e.g., busy
    /// attempt/control pools) never poison `seen_tokens` before an attempt is actually created.
    pub(crate) fn inspect_refresh_for_page(
        &self,
        task_id: CatalogTaskId,
        next_page_token: Option<&UpstreamPageToken>,
    ) -> Result<(usize, CatalogIsolationKey, CatalogSourceKind), NexusError> {
        let inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let state = inner
            .active_refreshes
            .get(&task_id)
            .ok_or(NexusError::Conflict)?;
        if state.pages_fetched >= MAX_CATALOG_PAGES_PER_ROUND {
            return Err(NexusError::LimitExceeded);
        }
        if let Some(token) = next_page_token {
            if state.seen_tokens.contains(token.as_str()) {
                return Err(NexusError::Conflict);
            }
        }
        Ok((
            state.pages_fetched,
            state.isolation_key.clone(),
            state.source_kind,
        ))
    }

    /// Commits `next_page_token` into `seen_tokens` once page attempt preparation succeeds,
    /// re-verifying the task is still active at `expected_page_index` and not cyclic.
    pub(crate) fn commit_page_token(
        &self,
        task_id: CatalogTaskId,
        expected_page_index: usize,
        next_page_token: Option<&UpstreamPageToken>,
    ) -> Result<(), NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let state = inner
            .active_refreshes
            .get_mut(&task_id)
            .ok_or(NexusError::Conflict)?;
        if state.pages_fetched != expected_page_index {
            return Err(NexusError::Conflict);
        }
        if state.pages_fetched >= MAX_CATALOG_PAGES_PER_ROUND {
            return Err(NexusError::LimitExceeded);
        }
        if let Some(token) = next_page_token {
            if !state.seen_tokens.insert(token.as_str().to_owned()) {
                return Err(NexusError::Conflict);
            }
        }
        Ok(())
    }

    /// Pre-validates a page draft against an active refresh task while holding `CatalogManager`.
    pub(crate) fn validate_page_commit_locked(
        inner: &CatalogManagerInner,
        task_id: CatalogTaskId,
        page_draft: &CatalogPageDraft,
    ) -> Result<(), NexusError> {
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
        if let Some(ref next_tok) = page_draft.next_page_token {
            if state.seen_tokens.contains(next_tok.as_str()) {
                return Err(NexusError::Conflict);
            }
        }
        Ok(())
    }

    /// Stages and publishes a validated catalog page atomically while the caller holds
    /// `CatalogManager -> ProfileDirectory -> CommitPermit` (`16-provider-catalog.md`).
    pub(crate) fn stage_and_publish_page_locked(
        inner: &mut CatalogManagerInner,
        task_id: CatalogTaskId,
        page_draft: CatalogPageDraft,
        is_final: bool,
    ) -> Result<CatalogSnapshot, NexusError> {
        Self::validate_page_commit_locked(inner, task_id, &page_draft)?;
        let max_cache_bytes = inner.max_cache_bytes;
        let (required_use_grant, snapshot, finished, setting_id, new_bytes) = {
            let state = inner
                .active_refreshes
                .get_mut(&task_id)
                .ok_or(NexusError::Conflict)?;

            let mut hit_cache_cap = false;
            for item in page_draft.items {
                let item_bytes = item.effective_bytes();
                if state.staged_bytes.saturating_add(item_bytes) > max_cache_bytes {
                    state.truncated = true;
                    hit_cache_cap = true;
                    break;
                }
                state.staged_bytes = state.staged_bytes.saturating_add(item_bytes);
                state.staged_items.push(item);
            }
            // If max_cache_bytes shrank since an earlier page, trim tail items to stay within cap.
            while state.staged_bytes > max_cache_bytes {
                hit_cache_cap = true;
                if let Some(dropped) = state.staged_items.pop() {
                    state.staged_bytes =
                        state.staged_bytes.saturating_sub(dropped.effective_bytes());
                    state.truncated = true;
                } else {
                    state.staged_bytes = 0;
                    state.truncated = true;
                    break;
                }
            }

            state.pages_fetched += 1;
            if page_draft.truncated {
                state.truncated = true;
            }

            let hit_page_cap = state.pages_fetched >= MAX_CATALOG_PAGES_PER_ROUND
                && (page_draft.next_page_token.is_some() || !is_final);
            // If the caller stopped early (`is_final == true`) while upstream still advertised
            // another page (`next_page_token.is_some()`), report `PartialTruncated` instead of
            // misclassifying the bounded sample as complete (`16-provider-catalog.md`).
            let early_final_with_more = is_final && page_draft.next_page_token.is_some();
            if hit_page_cap || early_final_with_more {
                state.truncated = true;
            }
            let finished = is_final || hit_page_cap || hit_cache_cap;

            let completeness = if !finished {
                CatalogCompleteness::Loading
            } else if state.truncated {
                CatalogCompleteness::PartialTruncated
            } else if state.staged_items.is_empty() {
                CatalogCompleteness::CompleteEmpty
            } else {
                CatalogCompleteness::CompleteNonEmpty
            };

            let snapshot = CatalogSnapshot {
                task_id,
                isolation_key: state.isolation_key.clone(),
                source_kind: state.source_kind,
                completeness,
                items: state.staged_items.clone(),
                pages_fetched: state.pages_fetched,
                cached_bytes: state.staged_bytes,
                is_stale: false,
            };

            (
                state.required_use_grant,
                snapshot,
                finished,
                state.isolation_key.setting_id,
                state.staged_bytes,
            )
        };

        // Publish into bounded host reference cache, evicting LRU entries from OTHER settings
        // first if total_cached_bytes would exceed max_cache_bytes. Manual models and ACLs live
        // in ProfileDirectory and are NEVER evicted.
        if let Some(prev) = inner.published_catalogs.remove(&setting_id) {
            inner.total_cached_bytes = inner
                .total_cached_bytes
                .saturating_sub(prev.snapshot.cached_bytes);
        }
        inner.lru_clock = inner.lru_clock.saturating_add(1);
        let tick = inner.lru_clock;
        inner.total_cached_bytes = inner.total_cached_bytes.saturating_add(new_bytes);
        inner.published_catalogs.insert(
            setting_id,
            PublishedCatalogEntry {
                snapshot: snapshot.clone(),
                lru_tick: tick,
                required_use_grant,
            },
        );
        evict_cache_to_budget(inner, Some(setting_id));

        if finished {
            if let Some(state) = inner.active_refreshes.remove(&task_id) {
                if inner.setting_active_refreshes.get(&setting_id) == Some(&task_id) {
                    inner.setting_active_refreshes.remove(&setting_id);
                }
                decrement_op_counts(inner, &state.isolation_key.profile_id);
            }
        }

        Ok(snapshot)
    }

    pub(crate) fn commit_probe_evidence_locked(
        inner: &mut CatalogManagerInner,
        probe_task_id: ProbeTaskId,
        host_run_id: HostRunId,
        result_code: ProbeResultCode,
        duration_ms: u64,
    ) -> Result<ProbeEvidence, NexusError> {
        let state = inner
            .active_probes
            .remove(&probe_task_id)
            .ok_or(NexusError::Conflict)?;
        decrement_op_counts(inner, &state.profile_id);

        let evidence = ProbeEvidence {
            probe_task_id,
            host_run_id,
            profile_id: state.profile_id,
            setting_id: state.setting_id,
            source_id: state.source_id,
            binding_id: state.binding_id,
            dispatch_rev: state.dispatch_rev,
            auth_generation: state.auth_generation,
            use_auth_id: state.use_auth_id,
            probe_kind: state.probe_kind,
            operation: state.operation,
            model_entry_id: state.model_entry_id,
            provider_model_id: state.provider_model_id,
            result_code,
            duration_ms,
            is_stale: false,
        };

        let list = inner.probe_evidences.entry(state.setting_id).or_default();
        if list.len() >= MAX_PROBE_EVIDENCES_PER_SETTING {
            list.pop_front();
        }
        list.push_back(StoredProbeEvidence {
            evidence: evidence.clone(),
            required_use_grant: state.required_use_grant,
        });
        Ok(evidence)
    }

    pub(crate) fn active_operation_counts(
        &self,
        profile_id: &ProfileId,
    ) -> Result<(usize, usize), NexusError> {
        let inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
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
        let inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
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
        if let Some(removed) = inner.published_catalogs.remove(&victim_id) {
            inner.total_cached_bytes = inner
                .total_cached_bytes
                .saturating_sub(removed.snapshot.cached_bytes);
        }
    }
}

/// Active host-tracked handle for one bounded provider catalog refresh round (`16-provider-catalog.md`).
///
/// Holds a host [`Registration`] and concurrency budget reservations until finalized,
/// cancelled, or dropped.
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
    pub(crate) admission: AttemptAdmission,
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
    pub(crate) admission: AttemptAdmission,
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
