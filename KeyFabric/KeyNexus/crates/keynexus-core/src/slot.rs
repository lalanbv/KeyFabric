use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use keynexus_types::limits::CLOSED_REV;
use keynexus_types::{
    AdmissionRecord, BindingId, HostRunId, NexusError, SlotAccessPolicy, SlotId, SlotSnapshot,
    SlotSpec, SlotStateKind,
};

use crate::gate::{Registration, RuntimeGate};
use crate::pool::{BoundedPool, PoolLease};
use crate::secret::{AuthBuffer, RevealBuffer, SecretBuffer, SecretInput};

/// Lightweight zero-allocation proof of the verified destination bound to an attempt.
///
/// Constructed by the trusted host/transport boundary before invoking [`SlotCore::admit_auth_into`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedDestinationRef {
    pub host_run_id: HostRunId,
    pub slot_id: SlotId,
    pub binding_id: BindingId,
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

struct SlotInner {
    state: SlotStateKind,
    rev: u64,
    policy_rev: u64,
    credential_rev: Option<u64>,
    last_admitted_credential_rev: Option<u64>,
    access_policy: SlotAccessPolicy,
    external_writes_allowed: bool,
    change_seq: u64,
    secret: SecretBuffer,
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
            external_writes_allowed: false,
            change_seq: 0,
            secret: SecretBuffer::empty(),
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
    }

    fn enter_closed(&mut self) {
        self.clear_active_value();
        self.access_policy = SlotAccessPolicy::private();
        self.external_writes_allowed = false;
        self.state = SlotStateKind::Closed;
        self.rev = CLOSED_REV;
        self.change_seq = self.change_seq.saturating_add(1);
    }

    fn advance_rev(&mut self) -> Result<u64, NexusError> {
        self.require_open()?;
        let next = self.rev + 1;
        if next == CLOSED_REV {
            self.enter_closed();
            return Err(NexusError::Unavailable);
        }
        self.rev = next;
        self.change_seq = self.change_seq.saturating_add(1);
        Ok(next)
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
    inner: Mutex<SlotInner>,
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
        let inner = Mutex::new(SlotInner::new(policy));
        // Touch the mutex once during cold-path construction so platforms whose
        // `std::sync::Mutex` lazily allocates an immovable OS lock on first use
        // (e.g. macOS) never allocate on the first hot-path admission.
        drop(inner.lock());
        Ok(Self {
            host_run_id,
            slot_id,
            spec,
            host_gate,
            write_in_flight: Arc::new(AtomicBool::new(false)),
            inner,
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
    pub fn set_local(
        &self,
        registration: &Registration,
        mut prepared: PreparedLocalSet,
    ) -> Result<u64, NexusError> {
        let decision = self.commit_prepared_set(registration, &prepared);
        prepared.clear();
        decision
    }

    fn commit_prepared_set(
        &self,
        registration: &Registration,
        prepared: &PreparedLocalSet,
    ) -> Result<u64, NexusError> {
        if !registration.belongs_to(&self.host_gate) {
            return Err(NexusError::WrongTarget);
        }
        if prepared.host_run_id != self.host_run_id || prepared.slot_id != self.slot_id {
            return Err(NexusError::WrongTarget);
        }
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = registration.try_permit()?;
        inner.require_open()?;
        if prepared.if_rev != inner.rev {
            return Err(NexusError::Conflict);
        }
        if prepared.secret.is_empty() {
            return Err(NexusError::InvalidSecretLength);
        }
        let rev = inner.advance_rev()?;
        inner.secret.copy_from_secret(&prepared.secret);
        inner.state = SlotStateKind::Baseline;
        inner.credential_rev = Some(rev);
        inner.external_writes_allowed = false;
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
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = registration.try_permit()?;
        inner.require_open()?;
        if inner.rev != if_rev || inner.state == SlotStateKind::Leased {
            return Err(NexusError::Conflict);
        }
        let rev = inner.advance_rev()?;
        inner.clear_active_value();
        inner.state = SlotStateKind::Blocked;
        inner.external_writes_allowed = false;
        Ok(rev)
    }

    /// Unconditional emergency stop (`BlockAndDisarm`).
    ///
    /// Never waits on control queues, ordinary registration pools, external clocks, or I/O.
    /// Closes all external switches, clears any active value, enters `Blocked`, and advances
    /// `rev` even when already `Blocked` (`04-protocol.md` §3, `27-runtime-lifecycle-contract.md`).
    pub fn block_and_disarm(&self) -> Result<u64, NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        inner.require_open()?;
        let rev = inner.advance_rev()?;
        inner.clear_active_value();
        let private = SlotAccessPolicy::private();
        if inner.access_policy != private {
            inner.access_policy = private;
            inner.policy_rev = rev;
        }
        inner.external_writes_allowed = false;
        inner.state = SlotStateKind::Blocked;
        Ok(rev)
    }

    /// Permanently terminates this slot (`CloseSlot`), clearing secrets and entering `Closed`.
    pub fn close_slot(&self) -> Result<(), NexusError> {
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        inner.require_open()?;
        inner.enter_closed();
        Ok(())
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
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = registration.try_permit()?;
        inner.require_open()?;
        if inner.rev != if_rev {
            return Err(NexusError::Conflict);
        }
        if inner.access_policy == policy {
            return Ok(inner.rev);
        }
        let rev = inner.advance_rev()?;
        inner.access_policy = policy;
        inner.policy_rev = rev;
        if !policy.allows_external_credential_write() {
            inner.external_writes_allowed = false;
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
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = registration.try_permit()?;
        inner.require_open()?;
        if inner.rev != if_rev {
            return Err(NexusError::Conflict);
        }
        if !inner.external_writes_allowed {
            return Ok(inner.rev);
        }
        let rev = inner.advance_rev()?;
        inner.external_writes_allowed = false;
        Ok(rev)
    }

    /// Enables temporary external credential writes when control is ready and policy allows (`AllowExternal`).
    pub fn allow_external(
        &self,
        registration: &Registration,
        if_rev: u64,
        control_ready: bool,
    ) -> Result<u64, NexusError> {
        if !registration.belongs_to(&self.host_gate) {
            return Err(NexusError::WrongTarget);
        }
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = registration.try_permit()?;
        inner.require_open()?;
        if inner.rev != if_rev {
            return Err(NexusError::Conflict);
        }
        if !control_ready {
            return Err(NexusError::Unavailable);
        }
        if !inner.access_policy.allows_external_credential_write() {
            return Err(NexusError::Forbidden);
        }
        if inner.external_writes_allowed {
            return Ok(inner.rev);
        }
        let rev = inner.advance_rev()?;
        inner.external_writes_allowed = true;
        Ok(rev)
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
        out.clear();
        if !registration.belongs_to(&self.host_gate) {
            return Err(NexusError::WrongTarget);
        }
        let _view_lease = view_pool.try_reserve()?;
        let inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = registration.try_permit()?;
        inner.require_open()?;
        let current = inner.credential_rev.ok_or(NexusError::NoCurrentValue)?;
        if current != expected_credential_rev {
            return Err(NexusError::Conflict);
        }
        out.write_from_secret(&inner.secret)
    }

    /// Hot-path credential admission into a caller-owned [`AuthBuffer`].
    ///
    /// Performs zero heap allocations on both success and failure in initialized builds.
    /// Always clears `out` before any check, verifies exact host/slot/binding identity,
    /// acquires a non-blocking short commit permit inside the slot lock, and updates
    /// `last_admitted_credential_rev` only after the complete secret copy succeeds.
    pub fn admit_auth_into<const N: usize>(
        &self,
        registration: &Registration,
        verified: VerifiedDestinationRef,
        expected_credential_rev: Option<u64>,
        out: &mut AuthBuffer<N>,
    ) -> Result<AdmissionRecord, NexusError> {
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
        let mut inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        let _permit = registration.try_permit()?;
        inner.require_open()?;
        if inner.state != SlotStateKind::Baseline {
            return Err(match inner.state {
                SlotStateKind::Blocked => NexusError::NoCurrentValue,
                SlotStateKind::Leased => NexusError::Unavailable,
                SlotStateKind::Closed => NexusError::Closed,
                SlotStateKind::Baseline => unreachable!(),
            });
        }
        let current = inner.credential_rev.ok_or(NexusError::NoCurrentValue)?;
        if let Some(expected) = expected_credential_rev {
            if expected != current {
                return Err(NexusError::Conflict);
            }
        }
        let len = out.write_from_secret(&inner.secret)?;
        if inner.last_admitted_credential_rev != Some(current) {
            inner.last_admitted_credential_rev = Some(current);
            inner.change_seq = inner.change_seq.saturating_add(1);
        }
        Ok(AdmissionRecord {
            host_run_id: self.host_run_id,
            slot_id: self.slot_id,
            credential_rev: current,
            len,
        })
    }

    /// Returns a non-secret public snapshot of this slot's current authoritative state.
    pub fn snapshot(&self) -> Result<SlotSnapshot, NexusError> {
        let inner = self.inner.lock().map_err(|_| NexusError::Unavailable)?;
        Ok(SlotSnapshot {
            host_run_id: self.host_run_id,
            profile_id: self.spec.profile_id.clone(),
            slot_id: self.slot_id,
            binding_id: self.spec.binding_id,
            provider_id: self.spec.provider_id.clone(),
            endpoint_id: self.spec.endpoint_id.clone(),
            slot_label: self.spec.slot_label.clone(),
            auth_mode: self.spec.auth_mode,
            state: inner.state,
            rev: inner.rev,
            policy_rev: inner.policy_rev,
            credential_rev: inner.credential_rev,
            last_admitted_credential_rev: inner.last_admitted_credential_rev,
            external_writes_allowed: inner.external_writes_allowed,
            access_policy: inner.access_policy,
            change_seq: inner.change_seq,
        })
    }

    /// Test-only helper to verify the `u64::MAX` revision ceiling transition without
    /// stepping `2^64 - 1` times.
    #[cfg(test)]
    pub(crate) fn set_rev_for_ceiling_test(&self, rev: u64) {
        let mut inner = self.inner.lock().unwrap();
        inner.rev = rev;
    }

    #[cfg(test)]
    pub(crate) fn secret_is_zeroed_for_test(&self) -> bool {
        let inner = self.inner.lock().unwrap();
        inner.secret.is_empty() && inner.secret.raw_bytes_for_test().iter().all(|&b| b == 0)
    }
}
