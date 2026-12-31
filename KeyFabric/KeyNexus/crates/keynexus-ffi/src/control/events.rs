//! What a host learns without asking for every value again: that something has changed, and what
//! was recorded. Nothing in here is secret.

use std::sync::TryLockError;

use keynexus_host::Subscription;
use keynexus_types::{
    HostAuditAction, HostAuditActor, HostAuditEvent, HostAuditOutcome, HostRunId,
    KeyReadAuditEvent, TargetAddress,
};

use super::*;
use crate::abi::KF_FORBIDDEN;

pub struct kf_subscription_t {
    /// Held for as long as a call waits.
    waiting: Mutex<Subscription>,
    calls: AtomicUsize,
    child: Child,
}

impl Handle for kf_subscription_t {
    fn is_unused(&self) -> bool {
        self.calls.load(Ordering::SeqCst) == 0
    }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_subscription_open(
    nexus: *mut kf_nexus_t,
    out_subscription: *mut *mut kf_subscription_t,
) -> kf_status_t {
    // SAFETY: by the caller.
    let (owner, nexus) = match unsafe { (out_handle(out_subscription), shared(nexus)) } {
        (Ok(owner), Ok(nexus)) => (owner, nexus),
        _ => return KF_INVALID_ARGUMENT,
    };
    nexus.call(|root| {
        let subscription = kf_subscription_t {
            waiting: Mutex::new(root.runtime.subscribe().map_err(status)?),
            calls: AtomicUsize::new(0),
            child: Child::new(root),
        };
        give(owner, subscription);
        Ok(())
    })
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_subscription_wait(
    subscription: *mut kf_subscription_t,
    timeout_ms: u32,
    out_seq: *mut u64,
) -> kf_status_t {
    // SAFETY: by the caller, for all pointers in this function.
    let this = match unsafe { shared(subscription) } {
        Ok(this) => this,
        Err(status) => return status,
    };
    let _call = Count::new(&this.calls);
    this.child.0.call(|| {
        // SAFETY: see above.
        let out_seq = unsafe { zeroed(out_seq) }?;
        let mut waiting = match this.waiting.try_lock() {
            Ok(waiting) => waiting,
            Err(TryLockError::Poisoned(waiting)) => waiting.into_inner(),
            Err(TryLockError::WouldBlock) => return Err(KF_BUSY),
        };
        let seq = waiting
            .wait_change(Duration::from_millis(timeout_ms.into()))
            .map_err(status)?
            .ok_or(KF_TIMED_OUT)?;
        // SAFETY: checked above.
        unsafe { *out_seq = seq };
        Ok(())
    })
}

/// # Safety
/// See the header: `owner` is null, or holds null or a handle nobody uses from now on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_subscription_release(
    owner: *mut *mut kf_subscription_t,
) -> kf_status_t {
    // SAFETY: by the caller.
    unsafe { free(owner) }
}

/// An empty list with room for exactly `room` items. The host fills whatever room there is, and
/// an ordinary list may have more than it was asked for: those events would be lost.
fn exactly<T: Clone>(room: usize, any: T) -> Vec<T> {
    let mut list = vec![any; room].into_boxed_slice().into_vec();
    list.clear();
    list
}

const fn action(action: HostAuditAction) -> u32 {
    match action {
        HostAuditAction::SetLocal => KF_AUDIT_SET_KEY,
        HostAuditAction::ClearLocal => KF_AUDIT_CLEAR_KEY,
        HostAuditAction::BlockAndDisarm => KF_AUDIT_BLOCK_AND_DISARM,
        HostAuditAction::CloseSlot => KF_AUDIT_CLOSE_SLOT,
        HostAuditAction::SetAccessPolicy => KF_AUDIT_SET_ACCESS,
        HostAuditAction::AllowExternal => KF_AUDIT_ALLOW_EXTERNAL,
        HostAuditAction::PauseExternal => KF_AUDIT_PAUSE_EXTERNAL,
        HostAuditAction::ApproveGrant => KF_AUDIT_APPROVE_GRANT,
        HostAuditAction::RemoveGrant => KF_AUDIT_REMOVE_GRANT,
        HostAuditAction::GetKeyPermittedReturn => KF_AUDIT_KEY_READ,
        HostAuditAction::SourceSwitch => KF_AUDIT_SOURCE_SWITCH,
        HostAuditAction::SettingProjectionPublish => KF_AUDIT_SETTING_PUBLISHED,
        HostAuditAction::RouteProjectionPublish => KF_AUDIT_ROUTE_PUBLISHED,
        HostAuditAction::ConditionalTurnAdmit => KF_AUDIT_TURN_ADMITTED,
    }
}

const fn outcome(outcome: HostAuditOutcome) -> kf_status_t {
    match outcome {
        HostAuditOutcome::Ok => KF_OK,
        HostAuditOutcome::Forbidden => KF_FORBIDDEN,
        HostAuditOutcome::Conflict => KF_CONFLICT,
        HostAuditOutcome::Busy => KF_BUSY,
        HostAuditOutcome::Unavailable => KF_UNAVAILABLE,
    }
}

fn audit_event(event: &HostAuditEvent) -> kf_audit_event_t {
    let grant_id = match event.actor {
        HostAuditActor::Local => None,
        HostAuditActor::ControlGrant(grant_id) => Some(grant_id),
    };
    kf_audit_event_t {
        rev: event.rev.unwrap_or(0),
        credential_rev: event.credential_rev.unwrap_or(0),
        elapsed_us: event.elapsed_us,
        action: action(event.action),
        outcome: outcome(event.outcome),
        has_instance: event.instance_id.is_some().into(),
        has_slot: event.slot_id.is_some().into(),
        has_grant: grant_id.is_some().into(),
        reserved: [0; 5],
        instance_id: event
            .instance_id
            .map_or_else(kf_id16_t::default, |id| kf_id16_t::new(id.as_bytes())),
        slot_id: event
            .slot_id
            .map_or_else(kf_id16_t::default, |id| kf_id16_t::new(id.as_bytes())),
        grant_id: grant_id.map_or_else(kf_id16_t::default, |id| kf_id16_t::new(id.as_bytes())),
    }
}

/// # Safety
/// See the header: `items` has room for `capacity` items, `out_lost` may be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_nexus_drain_audit(
    nexus: *mut kf_nexus_t,
    items: *mut kf_audit_event_t,
    capacity: usize,
    out_count: *mut usize,
    out_lost: *mut u64,
) -> kf_status_t {
    // SAFETY: by the caller, for all pointers in this function.
    match unsafe { shared(nexus) } {
        Ok(nexus) => nexus.call(|root| {
            // SAFETY: see above.
            let out_count = unsafe { zeroed(out_count) }?;
            if !out_lost.is_null() {
                // SAFETY: see above.
                unsafe { zeroed(out_lost) }?;
            }
            // SAFETY: see above.
            unsafe { out_items(items, capacity) }?;
            // Everything that can fail comes before the events are taken.
            let lost = root.runtime.resource_watermarks().map_err(status)?;
            let any = HostAuditEvent {
                host_run_id: HostRunId::from_bytes([0; 16]),
                instance_id: None,
                slot_id: None,
                actor: HostAuditActor::Local,
                action: HostAuditAction::SetLocal,
                rev: None,
                credential_rev: None,
                outcome: HostAuditOutcome::Ok,
                elapsed_us: 0,
            };
            let mut taken = exactly(capacity.min(MAX_HOST_AUDIT_EVENTS), any);
            root.runtime
                .drain_host_audit_events_into(&mut taken)
                .map_err(status)?;
            for (at, event) in taken.iter().enumerate() {
                // SAFETY: `at` is less than `capacity`.
                unsafe { items.add(at).write(audit_event(event)) };
            }
            // SAFETY: checked above.
            unsafe {
                *out_count = taken.len();
                if !out_lost.is_null() {
                    *out_lost = lost.audit_dropped_events;
                }
            }
            Ok(())
        }),
        Err(status) => status,
    }
}

fn key_read(event: &KeyReadAuditEvent) -> kf_key_read_t {
    kf_key_read_t {
        recorded_at_ms: event.recorded_at_ms,
        policy_rev: event.policy_rev,
        credential_rev: event.credential_rev,
        slot_id: kf_id16_t::new(event.target.slot_id.as_bytes()),
        grant_id: kf_id16_t::new(event.grant_id.as_bytes()),
        client_leaf_sha256: *event.client_leaf_sha256.as_bytes(),
        profile_id: kf_text64_t::new(event.target.profile_id.as_str()),
        reserved_tail: [0; 7],
    }
}

/// # Safety
/// See the header: `items` has room for `capacity` items.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_control_drain_key_reads(
    control: *mut kf_control_t,
    items: *mut kf_key_read_t,
    capacity: usize,
    out_count: *mut usize,
) -> kf_status_t {
    // SAFETY: by the caller, for all pointers in this function.
    match unsafe { shared(control) } {
        Ok(control) => control.call(|_, epoch| {
            // SAFETY: see above.
            let out_count = unsafe { zeroed(out_count) }?;
            // SAFETY: see above.
            unsafe { out_items(items, capacity) }?;
            let id = epoch.control.control_runtime_id();
            let any = KeyReadAuditEvent {
                target: TargetAddress {
                    instance_id: id.instance_id,
                    epoch: id.epoch,
                    profile_id: ProfileId::new("any").map_err(status)?,
                    slot_id: SlotId::from_bytes([0; 16]),
                },
                grant_id: GrantId::from_bytes([0; 16]),
                client_leaf_sha256: CertFingerprint::from_bytes([0; 32]),
                policy_rev: 0,
                credential_rev: 0,
                recorded_at_ms: 0,
            };
            let mut taken = exactly(capacity.min(MAX_KEY_READ_AUDIT_EVENTS), any);
            epoch
                .control
                .drain_key_read_audit_events_into(&mut taken)
                .map_err(status)?;
            for (at, event) in taken.iter().enumerate() {
                // SAFETY: `at` is less than `capacity`.
                unsafe { items.add(at).write(key_read(event)) };
            }
            // SAFETY: checked above.
            unsafe { *out_count = taken.len() };
            Ok(())
        }),
        Err(status) => status,
    }
}
