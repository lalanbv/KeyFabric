use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};

use keynexus_core::{AttemptAdmission, ControlAdmissionContext, PoolLease, Registration, sha256};
use keynexus_types::limits::{
    MAX_ROUTE_GROUP_DEPTH, MAX_ROUTE_GROUP_DIRECT_MEMBERS, MAX_ROUTE_GROUP_EXPANDED_LEAVES,
    MAX_ROUTE_GROUPS_PER_PROFILE, MAX_ROUTE_PROJECTION_BYTES, MAX_ROUTE_RECEIPTS_PER_ROUTE,
    MAX_ROUTE_TOTAL_EDGES, MAX_ROUTES_PER_PROFILE,
};
use keynexus_types::{
    AllowedOperations, AttemptId, BindingId, CanonicalDestination, ControlRuntimeId, GrantId,
    HostRunId, IntegrationLevel, ModelEntryId, NexusError, OperationKind, PreparedRouteProjection,
    ProfileId, ProjectionDigest, ProviderModelId, RouteAdapterId, RouteAliasTarget, RouteDraft,
    RouteEntryState, RouteGroupId, RouteGroupMemberRef, RouteId, RouteInstallReceipt,
    RouteLeafTarget, RouteMode, RoutePolicyKind, RouteProjectionSnapshot, RouteProjectionTicket,
    SettingId, SlotId, UseAuthId, VersionLabel,
};

use crate::directory::ProfileDispatchToken;
use crate::dispatch::PreparedControlAttempt;

const ROUTE_PROJECTION_DIGEST_DOMAIN: &[u8] = b"keyfabric/0/route-projection\0";

/// Computes the canonical, deterministic, non-secret SHA-256 [`ProjectionDigest`] for a
/// [`RouteDraft`] (`11-routing.md` §3).
///
/// Never hashes display labels or secret key material.
#[must_use]
pub fn compute_route_projection_digest(draft: &RouteDraft) -> ProjectionDigest {
    let mut buf = Vec::with_capacity(512);
    buf.extend_from_slice(ROUTE_PROJECTION_DIGEST_DOMAIN);
    buf.extend_from_slice(draft.route_id.as_bytes());
    push_len_prefixed(&mut buf, draft.profile_id.as_str().as_bytes());
    buf.extend_from_slice(draft.adapter_id.as_bytes());
    push_len_prefixed(&mut buf, draft.source_version.as_str().as_bytes());
    buf.push(match draft.mode {
        RouteMode::Direct => 1,
        RouteMode::GatewayEntry => 2,
        RouteMode::Aggregation => 3,
        RouteMode::Group => 4,
    });
    buf.push(match draft.verification_level {
        IntegrationLevel::NexusHost => 1,
        IntegrationLevel::RouteEgress => 2,
        IntegrationLevel::Gateway => 3,
        IntegrationLevel::Bridge => 4,
        IntegrationLevel::Manual => 5,
    });
    let ops = draft.allowed_operations.canonical_operations();
    buf.extend_from_slice(&(ops.len() as u32).to_be_bytes());
    for op in ops {
        buf.push(op.tag());
    }

    buf.extend_from_slice(&(draft.aliases.len() as u32).to_be_bytes());
    for alias in &draft.aliases {
        push_len_prefixed(&mut buf, alias.wire_model_id.as_str().as_bytes());
        buf.push(u8::from(alias.is_explicit_default));
        buf.push(u8::from(alias.enabled));
        match alias.target {
            RouteAliasTarget::Leaf(leaf) => {
                buf.push(1);
                push_leaf(&mut buf, &leaf);
            }
            RouteAliasTarget::Group(gid) => {
                buf.push(2);
                buf.extend_from_slice(gid.as_bytes());
            }
        }
    }

    buf.extend_from_slice(&(draft.groups.len() as u32).to_be_bytes());
    for group in &draft.groups {
        buf.extend_from_slice(group.group_id.as_bytes());
        match &group.public_alias {
            Some(alias) => {
                buf.push(1);
                push_len_prefixed(&mut buf, alias.as_str().as_bytes());
            }
            None => buf.push(0),
        }
        buf.push(u8::from(group.enabled));
        buf.push(match group.policy_kind {
            RoutePolicyKind::Order => 1,
            RoutePolicyKind::Weight => 2,
            RoutePolicyKind::Manual => 3,
            RoutePolicyKind::OpaqueExternal => 4,
        });
        buf.extend_from_slice(&(group.members.len() as u32).to_be_bytes());
        for member in &group.members {
            match member {
                RouteGroupMemberRef::Leaf(leaf) => {
                    buf.push(1);
                    push_leaf(&mut buf, leaf);
                }
                RouteGroupMemberRef::NestedGroup(gid) => {
                    buf.push(2);
                    buf.extend_from_slice(gid.as_bytes());
                }
            }
        }
    }

    ProjectionDigest::from_bytes(sha256(&buf))
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn push_leaf(out: &mut Vec<u8>, leaf: &RouteLeafTarget) {
    out.extend_from_slice(leaf.setting_id.as_bytes());
    out.extend_from_slice(leaf.model_entry_id.as_bytes());
    out.extend_from_slice(leaf.binding_id.as_bytes());
    out.push(leaf.operation.tag());
    out.push(u8::from(leaf.is_gateway_entry));
    out.push(u8::from(leaf.opaque_downstream_accepted));
}

/// Computes a deterministic conservative lower bound on the memory footprint of `draft`
/// so a caller-supplied `estimated_projection_bytes` cannot under-report budget usage.
fn minimum_projection_bytes(draft: &RouteDraft) -> usize {
    let mut bytes: usize = 128usize
        .saturating_add(draft.profile_id.as_str().len())
        .saturating_add(draft.source_version.as_str().len());
    for alias in &draft.aliases {
        bytes = bytes
            .saturating_add(64)
            .saturating_add(alias.wire_model_id.as_str().len());
    }
    for group in &draft.groups {
        bytes = bytes
            .saturating_add(64)
            .saturating_add(group.public_alias.as_ref().map_or(0, |a| a.as_str().len()))
            .saturating_add(group.members.len().saturating_mul(64));
    }
    bytes
}

/// Off-lock helper compiling an approved [`RouteDraft`] into an immutable
/// [`PreparedRouteProjection`] carrying its canonical non-secret [`ProjectionDigest`].
pub fn compile_route_projection(draft: &RouteDraft) -> Result<PreparedRouteProjection, NexusError> {
    let plan = validate_and_compile_draft(draft)?;
    let estimated_bytes = draft
        .estimated_projection_bytes
        .max(minimum_projection_bytes(draft));
    Ok(PreparedRouteProjection {
        route_id: draft.route_id,
        adapter_id: draft.adapter_id,
        source_version: draft.source_version.clone(),
        digest: plan.projection.digest,
        estimated_bytes,
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct StructuralAliasScope {
    pub(crate) enabled: bool,
    pub(crate) is_explicit_default: bool,
    pub(crate) is_group_target: bool,
    pub(crate) leaves: BTreeSet<RouteLeafTarget>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct StructuralGroupScope {
    pub(crate) enabled: bool,
    pub(crate) public_alias: Option<String>,
    pub(crate) is_opaque_external: bool,
    pub(crate) direct_members: BTreeSet<RouteGroupMemberRef>,
    pub(crate) active_leaves: BTreeSet<RouteLeafTarget>,
}

/// Canonical structural scope used to verify `pure_preference_only` updates (`11-routing.md` §3).
///
/// Captures every non-preference structural dimension: adapter identity, mode, verification level,
/// allowed operations, alias target kind (`Leaf` vs `Group`) and expanded leaf set, group
/// public alias, opaque-external status, direct member set (nested topology), and full active leaf set.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct StructuralScope {
    pub(crate) adapter_id: RouteAdapterId,
    pub(crate) mode: RouteMode,
    pub(crate) verification_level: IntegrationLevel,
    pub(crate) allowed_operations: AllowedOperations,
    pub(crate) aliases: BTreeMap<String, StructuralAliasScope>,
    pub(crate) groups: BTreeMap<RouteGroupId, StructuralGroupScope>,
    pub(crate) all_leaves: BTreeSet<RouteLeafTarget>,
}

/// Pre-indexed alias target stored in an [`ActiveRouteProjection`] for `O(log N)` lookup.
#[derive(Clone, Debug)]
pub(crate) struct AliasProjection {
    pub(crate) enabled: bool,
    pub(crate) leaves: Box<[RouteLeafTarget]>,
}

/// Immutable verified leaf dependency snapshot captured at approval and re-verified at publish.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ApprovedLeafDependency {
    pub(crate) leaf: RouteLeafTarget,
    pub(crate) slot_id: SlotId,
    pub(crate) dispatch_rev: u64,
    pub(crate) use_auth_id: UseAuthId,
    pub(crate) required_use_grant: Option<(ControlRuntimeId, GrantId)>,
}

/// Immutable compiled projection actively serving requests on a route (`11-routing.md` §3).
///
/// Hot-path admission uses `active_leaves.binary_search(&leaf)` with ZERO group traversal
/// and ZERO heap allocations.
#[derive(Clone)]
pub(crate) struct ActiveRouteProjection {
    pub(crate) digest: ProjectionDigest,
    pub(crate) structural_scope: StructuralScope,
    pub(crate) aliases: BTreeMap<String, AliasProjection>,
    pub(crate) explicit_default: Option<AliasProjection>,
    pub(crate) group_count: usize,
    /// Sorted unique authorized leaves across the entire route for zero-alloc binary search.
    pub(crate) active_leaves: Box<[RouteLeafTarget]>,
}

pub(crate) struct PendingRouteIntent {
    pub(crate) ticket: RouteProjectionTicket,
    pub(crate) candidate_projection: ActiveRouteProjection,
    pub(crate) candidate_adapter_id: RouteAdapterId,
    pub(crate) candidate_source_version: VersionLabel,
    pub(crate) candidate_mode: RouteMode,
    pub(crate) candidate_verification_level: IntegrationLevel,
    pub(crate) leaf_dependencies: Vec<ApprovedLeafDependency>,
}

pub(crate) struct RouteRecord {
    pub(crate) profile_id: ProfileId,
    pub(crate) route_id: RouteId,
    pub(crate) adapter_id: RouteAdapterId,
    pub(crate) source_version: VersionLabel,
    pub(crate) mode: RouteMode,
    pub(crate) verification_level: IntegrationLevel,
    pub(crate) state: RouteEntryState,
    pub(crate) active_route_rev: u64,
    pub(crate) last_issued_target_rev: u64,
    pub(crate) route_intent_gen: u64,
    pub(crate) active_projection: Option<ActiveRouteProjection>,
    pub(crate) pending_intent: Option<PendingRouteIntent>,
    pub(crate) install_receipts: VecDeque<RouteInstallReceipt>,
}

impl RouteRecord {
    pub(crate) fn record_install_receipt(&mut self, receipt: RouteInstallReceipt) {
        if self.install_receipts.len() >= MAX_ROUTE_RECEIPTS_PER_ROUTE {
            let _ = self.install_receipts.pop_front();
        }
        self.install_receipts.push_back(receipt);
    }

    pub(crate) fn receipt_for_intent(&self, route_intent_gen: u64) -> Option<RouteInstallReceipt> {
        self.install_receipts
            .iter()
            .rev()
            .find(|r| r.route_intent_gen == route_intent_gen)
            .cloned()
    }

    pub(crate) fn references_any_setting(&self, setting_ids: &[SettingId]) -> bool {
        let Some(proj) = &self.active_projection else {
            return false;
        };
        proj.active_leaves
            .iter()
            .any(|leaf| setting_ids.contains(&leaf.setting_id))
    }

    pub(crate) fn snapshot(&self, host_run_id: HostRunId) -> RouteProjectionSnapshot {
        let (alias_count, group_count, expanded_leaf_count) = match &self.active_projection {
            Some(proj) => (
                proj.aliases.len() + usize::from(proj.explicit_default.is_some()),
                proj.group_count,
                proj.active_leaves.len(),
            ),
            None => (0, 0, 0),
        };
        RouteProjectionSnapshot {
            host_run_id,
            profile_id: self.profile_id.clone(),
            route_id: self.route_id,
            adapter_id: self.adapter_id,
            source_version: self.source_version.clone(),
            mode: self.mode,
            state: self.state,
            verification_level: self.verification_level,
            active_route_rev: self.active_route_rev,
            route_intent_gen: self.route_intent_gen,
            pending_target_rev: self
                .pending_intent
                .as_ref()
                .map(|p| p.ticket.target_route_rev),
            alias_count,
            group_count,
            expanded_leaf_count,
        }
    }
}

/// Validated non-secret graph compilation result produced before host approval commit.
pub(crate) struct ValidatedRoutePlan {
    pub(crate) projection: ActiveRouteProjection,
    pub(crate) unique_leaves: Vec<RouteLeafTarget>,
}

/// Validates all structural, cycle, depth, edge, leaf, alias, and gateway invariants on `draft`
/// (`11-routing.md` §2-4) and compiles its pre-indexed [`ActiveRouteProjection`].
pub(crate) fn validate_and_compile_draft(
    draft: &RouteDraft,
) -> Result<ValidatedRoutePlan, NexusError> {
    if !draft.uninterpreted_semantics.is_empty() {
        return Err(NexusError::InvalidArgument);
    }
    if draft.allowed_operations.is_empty() {
        return Err(NexusError::InvalidArgument);
    }
    if draft
        .estimated_projection_bytes
        .max(minimum_projection_bytes(draft))
        > MAX_ROUTE_PROJECTION_BYTES
    {
        return Err(NexusError::LimitExceeded);
    }
    if matches!(
        draft.verification_level,
        IntegrationLevel::Bridge | IntegrationLevel::Manual
    ) {
        return Err(NexusError::Forbidden);
    }
    // `11-routing.md` §1: `Gateway` verification level proves first-hop gateway entry only and
    // cannot be declared on a non-gateway route mode (`Group`/`Direct`/`Alias`).
    if draft.verification_level == IntegrationLevel::Gateway
        && draft.mode != RouteMode::GatewayEntry
    {
        return Err(NexusError::InvalidArgument);
    }
    if draft.groups.len() > MAX_ROUTE_GROUPS_PER_PROFILE {
        return Err(NexusError::LimitExceeded);
    }

    // 1. Index groups, validate direct member limits, total edges, and duplicate members.
    let mut group_map: BTreeMap<RouteGroupId, &keynexus_types::RouteGroupDef> = BTreeMap::new();
    let mut total_edges: usize = 0;
    for group in &draft.groups {
        if group_map.insert(group.group_id, group).is_some() {
            return Err(NexusError::AlreadyExists);
        }
        if group.members.len() > MAX_ROUTE_GROUP_DIRECT_MEMBERS {
            return Err(NexusError::LimitExceeded);
        }
        if group.enabled && group.members.is_empty() {
            return Err(NexusError::InvalidArgument);
        }
        total_edges = total_edges
            .checked_add(group.members.len())
            .ok_or(NexusError::LimitExceeded)?;
        if total_edges > MAX_ROUTE_TOTAL_EDGES {
            return Err(NexusError::LimitExceeded);
        }
        let mut seen_members = BTreeSet::new();
        for member in &group.members {
            if !seen_members.insert(*member) {
                return Err(NexusError::InvalidArgument);
            }
            if let RouteGroupMemberRef::Leaf(leaf) = member {
                validate_leaf_static(leaf, draft.allowed_operations)?;
            }
        }
    }

    // 2. DFS cycle detection, nesting depth <= 8 (accounting for memoized subtree height),
    //    expanded distinct leaf cap <= 256 per group, and disabled nested group isolation.
    let mut expanded_groups: BTreeMap<RouteGroupId, ExpandedGroup> = BTreeMap::new();
    for &gid in group_map.keys() {
        let mut visiting = BTreeSet::new();
        let expanded = expand_group_dfs(gid, 1, &group_map, &mut visiting, &mut expanded_groups)?;
        if group_map[&gid].enabled && expanded.active_leaves.is_empty() {
            return Err(NexusError::InvalidArgument);
        }
    }

    // 3. Validate aliases (unique exact case-sensitive wireModelId, at most one explicit default,
    //    no missing group target, valid leaf operations & gateway opt-in).
    let mut aliases: BTreeMap<String, AliasProjection> = BTreeMap::new();
    let mut explicit_default: Option<AliasProjection> = None;
    let mut scope_aliases: BTreeMap<String, StructuralAliasScope> = BTreeMap::new();
    let mut all_leaves: BTreeSet<RouteLeafTarget> = BTreeSet::new();

    if draft.aliases.is_empty() && draft.groups.is_empty() {
        return Err(NexusError::InvalidArgument);
    }

    for alias in &draft.aliases {
        let is_group_target = matches!(alias.target, RouteAliasTarget::Group(_));
        let target_leaves: BTreeSet<RouteLeafTarget> = match alias.target {
            RouteAliasTarget::Leaf(leaf) => {
                validate_leaf_static(&leaf, draft.allowed_operations)?;
                let mut set = BTreeSet::new();
                set.insert(leaf);
                set
            }
            RouteAliasTarget::Group(gid) => {
                let group = group_map.get(&gid).ok_or(NexusError::NotFound)?;
                if alias.enabled && !group.enabled {
                    return Err(NexusError::InvalidArgument);
                }
                expanded_groups
                    .get(&gid)
                    .map(|e| e.active_leaves.clone())
                    .ok_or(NexusError::NotFound)?
            }
        };

        let key = alias.wire_model_id.as_str().to_owned();
        if scope_aliases
            .insert(
                key.clone(),
                StructuralAliasScope {
                    enabled: alias.enabled,
                    is_explicit_default: alias.is_explicit_default,
                    is_group_target,
                    leaves: target_leaves.clone(),
                },
            )
            .is_some()
        {
            return Err(NexusError::AlreadyExists);
        }

        let sorted_vec: Vec<RouteLeafTarget> = target_leaves.iter().copied().collect();
        let proj = AliasProjection {
            enabled: alias.enabled,
            leaves: sorted_vec.into_boxed_slice(),
        };

        if alias.is_explicit_default {
            if explicit_default.is_some() {
                return Err(NexusError::AlreadyExists);
            }
            explicit_default = Some(proj);
        } else {
            aliases.insert(key, proj);
        }

        if alias.enabled {
            all_leaves.extend(target_leaves);
        }
    }

    let mut scope_groups: BTreeMap<RouteGroupId, StructuralGroupScope> = BTreeMap::new();
    for (&gid, group) in &group_map {
        let expanded = expanded_groups.get(&gid);
        let active = expanded
            .map(|e| e.active_leaves.clone())
            .unwrap_or_default();
        if group.enabled {
            all_leaves.extend(active.iter().copied());
        }
        let direct_members: BTreeSet<RouteGroupMemberRef> = group.members.iter().copied().collect();
        scope_groups.insert(
            gid,
            StructuralGroupScope {
                enabled: group.enabled,
                public_alias: group.public_alias.as_ref().map(|a| a.as_str().to_owned()),
                is_opaque_external: matches!(
                    group.policy_kind,
                    keynexus_types::RoutePolicyKind::OpaqueExternal
                ),
                direct_members,
                active_leaves: active,
            },
        );
    }

    if all_leaves.is_empty() {
        return Err(NexusError::InvalidArgument);
    }
    if draft.mode == RouteMode::GatewayEntry && all_leaves.iter().any(|leaf| !leaf.is_gateway_entry)
    {
        return Err(NexusError::InvalidArgument);
    }

    let unique_leaves: Vec<RouteLeafTarget> = all_leaves.iter().copied().collect();
    let digest = compute_route_projection_digest(draft);
    let structural_scope = StructuralScope {
        adapter_id: draft.adapter_id,
        mode: draft.mode,
        verification_level: draft.verification_level,
        allowed_operations: draft.allowed_operations,
        aliases: scope_aliases,
        groups: scope_groups,
        all_leaves,
    };

    Ok(ValidatedRoutePlan {
        projection: ActiveRouteProjection {
            digest,
            structural_scope,
            aliases,
            explicit_default,
            group_count: draft.groups.len(),
            active_leaves: unique_leaves.clone().into_boxed_slice(),
        },
        unique_leaves,
    })
}

fn validate_leaf_static(
    leaf: &RouteLeafTarget,
    allowed_ops: AllowedOperations,
) -> Result<(), NexusError> {
    if !allowed_ops.contains(leaf.operation) {
        return Err(NexusError::OperationNotAllowed);
    }
    if leaf.is_gateway_entry && !leaf.opaque_downstream_accepted {
        return Err(NexusError::Forbidden);
    }
    Ok(())
}

#[derive(Clone)]
struct ExpandedGroup {
    height: usize,
    structural_leaves: BTreeSet<RouteLeafTarget>,
    active_leaves: BTreeSet<RouteLeafTarget>,
}

fn expand_group_dfs(
    group_id: RouteGroupId,
    depth: usize,
    group_map: &BTreeMap<RouteGroupId, &keynexus_types::RouteGroupDef>,
    visiting: &mut BTreeSet<RouteGroupId>,
    memo: &mut BTreeMap<RouteGroupId, ExpandedGroup>,
) -> Result<ExpandedGroup, NexusError> {
    if depth > MAX_ROUTE_GROUP_DEPTH {
        return Err(NexusError::LimitExceeded);
    }
    if !visiting.insert(group_id) {
        // Cycle detected!
        return Err(NexusError::InvalidArgument);
    }
    if let Some(cached) = memo.get(&group_id) {
        visiting.remove(&group_id);
        // Re-check combined depth even when hitting memoized subtrees so descending
        // RouteGroupId sort order can never bypass MAX_ROUTE_GROUP_DEPTH.
        if depth.saturating_add(cached.height).saturating_sub(1) > MAX_ROUTE_GROUP_DEPTH {
            return Err(NexusError::LimitExceeded);
        }
        return Ok(cached.clone());
    }

    let group = group_map.get(&group_id).ok_or(NexusError::NotFound)?;
    let mut max_child_height: usize = 0;
    let mut structural_leaves = BTreeSet::new();
    let mut active_leaves = BTreeSet::new();
    for member in &group.members {
        match member {
            RouteGroupMemberRef::Leaf(leaf) => {
                structural_leaves.insert(*leaf);
                if group.enabled {
                    active_leaves.insert(*leaf);
                }
            }
            RouteGroupMemberRef::NestedGroup(nested_id) => {
                let Some(nested_group) = group_map.get(nested_id) else {
                    visiting.remove(&group_id);
                    return Err(NexusError::NotFound);
                };
                let nested = expand_group_dfs(*nested_id, depth + 1, group_map, visiting, memo)?;
                max_child_height = max_child_height.max(nested.height);
                structural_leaves.extend(nested.structural_leaves);
                // Disabled nested groups never leak active leaves into an enabled parent.
                if group.enabled && nested_group.enabled {
                    active_leaves.extend(nested.active_leaves);
                }
            }
        }
        if structural_leaves.len() > MAX_ROUTE_GROUP_EXPANDED_LEAVES {
            visiting.remove(&group_id);
            return Err(NexusError::LimitExceeded);
        }
    }

    visiting.remove(&group_id);
    let expanded = ExpandedGroup {
        height: 1usize.saturating_add(max_child_height),
        structural_leaves,
        active_leaves,
    };
    memo.insert(group_id, expanded.clone());
    Ok(expanded)
}

pub(crate) struct RouteManagerInner {
    pub(crate) routes: BTreeMap<RouteId, RouteRecord>,
    pub(crate) profile_route_counts: BTreeMap<ProfileId, usize>,
}

/// Authoritative host coordinator for route projection approvals, single-use installation
/// tickets, active pre-indexed projections, and hot-path verification (`11-routing.md`, KF-17).
///
/// Lock ordering invariant: `RouteManager -> ProfileDirectory -> single SlotCore -> CommitPermit(s)`.
pub(crate) struct RouteManager {
    pub(crate) inner: Mutex<RouteManagerInner>,
}

impl RouteManager {
    pub(crate) fn new() -> Arc<Self> {
        let inner = Mutex::new(RouteManagerInner {
            routes: BTreeMap::new(),
            profile_route_counts: BTreeMap::new(),
        });
        drop(inner.lock());
        Arc::new(Self { inner })
    }

    pub(crate) fn enforce_profile_route_cap(
        inner: &RouteManagerInner,
        profile_id: &ProfileId,
        route_id: RouteId,
    ) -> Result<(), NexusError> {
        if inner.routes.contains_key(&route_id) {
            return Ok(());
        }
        let count = inner
            .profile_route_counts
            .get(profile_id)
            .copied()
            .unwrap_or(0);
        if count >= MAX_ROUTES_PER_PROFILE {
            return Err(NexusError::CapacityExhausted);
        }
        Ok(())
    }
}

/// Single-attempt route dispatch handle prepared by a trusted sender after choosing a concrete
/// leaf from an active [`RouteProjectionSnapshot`] (`11-routing.md` §3, `rust-sdk.md`).
pub struct PreparedRouteAttempt {
    pub(crate) host_run_id: HostRunId,
    pub(crate) attempt_id: AttemptId,
    pub(crate) profile_id: ProfileId,
    pub(crate) route_id: RouteId,
    pub(crate) route_rev: u64,
    pub(crate) selection_rev: u64,
    pub(crate) leaf: RouteLeafTarget,
    pub(crate) provider_model_id: ProviderModelId,
    pub(crate) slot_id: SlotId,
    pub(crate) destination: CanonicalDestination,
    pub(crate) dispatch_rev: u64,
    pub(crate) use_auth_id: UseAuthId,
    pub(crate) credential_rev: Option<u64>,
    pub(crate) _attempt_lease: PoolLease,
    pub(crate) _profile_dispatch: ProfileDispatchToken,
    pub(crate) control: Option<PreparedControlAttempt>,
    pub(crate) admission: AttemptAdmission,
    pub(crate) registration: Registration,
}

impl PreparedRouteAttempt {
    #[must_use]
    pub const fn host_run_id(&self) -> HostRunId {
        self.host_run_id
    }

    #[must_use]
    pub const fn attempt_id(&self) -> AttemptId {
        self.attempt_id
    }

    #[must_use]
    pub const fn route_id(&self) -> RouteId {
        self.route_id
    }

    #[must_use]
    pub const fn route_rev(&self) -> u64 {
        self.route_rev
    }

    #[must_use]
    pub const fn selection_rev(&self) -> u64 {
        self.selection_rev
    }

    #[must_use]
    pub const fn leaf(&self) -> RouteLeafTarget {
        self.leaf
    }

    #[must_use]
    pub fn provider_model_id(&self) -> &ProviderModelId {
        &self.provider_model_id
    }

    #[must_use]
    pub const fn slot_id(&self) -> SlotId {
        self.slot_id
    }

    #[must_use]
    pub const fn binding_id(&self) -> BindingId {
        self.leaf.binding_id
    }

    #[must_use]
    pub const fn setting_id(&self) -> SettingId {
        self.leaf.setting_id
    }

    #[must_use]
    pub const fn model_entry_id(&self) -> ModelEntryId {
        self.leaf.model_entry_id
    }

    #[must_use]
    pub const fn operation(&self) -> OperationKind {
        self.leaf.operation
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

    pub fn release_control_resources(&mut self) {
        if self.control.is_some() && self.admission.admitted_rev().is_none() {
            self.cancel();
        }
        self.control = None;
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
