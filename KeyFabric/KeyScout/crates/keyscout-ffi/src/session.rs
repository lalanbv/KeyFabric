//! One paired grant: its description, snapshots, writes and recovery.

use keyscout_core::{ApiKeyRef, LeaseView, Outcome, SlotSnapshot, WriteIntent, WriteState};
use keyscout_transport::{Recovered, ScoutError, ScoutSession, WriteReport};
use keyscout_types::{AcquireMode, Capability, CredentialRev, LeaseTtl, Rev, SlotState};

use crate::abi::*;
use crate::guard::{Checked, Versioned, bytes, copy_out, free, kf_target_session_t, out, shared};

/// Runs `f` with the session behind a pointer.
///
/// # Safety
/// `session` is null or a living handle.
pub(crate) unsafe fn with(
    session: *mut kf_target_session_t,
    panicked: kf_status_t,
    f: impl FnOnce(&ScoutSession) -> Checked<()>,
) -> kf_status_t {
    // SAFETY: by the caller.
    match unsafe { shared(session) } {
        Ok(session) => session.call_or(panicked, f),
        Err(status) => status,
    }
}

const fn capability(capability: Capability) -> u32 {
    match capability {
        Capability::Inspect => KF_CAP_INSPECT,
        Capability::Write => KF_CAP_WRITE,
        Capability::Renew => KF_CAP_RENEW,
        Capability::GetKey => KF_CAP_GET_KEY,
        Capability::PreviewConfig => KF_CAP_PREVIEW_CONFIG,
        Capability::EditOwnSettings => KF_CAP_EDIT_OWN_SETTINGS,
    }
}

fn capabilities(contains: impl Fn(Capability) -> bool) -> u32 {
    Capability::ALL
        .into_iter()
        .filter(|c| contains(*c))
        .fold(0, |bits, c| bits | capability(c))
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_target_session_info(
    session: *mut kf_target_session_t,
    out_info: *mut kf_session_info_t,
) -> kf_status_t {
    let read = |session: &ScoutSession| {
        // SAFETY: by the caller.
        let out = unsafe { Versioned::new(out_info) }?;
        let target = session.target();
        let binding = session.binding();
        let setting = binding.and_then(|binding| binding.setting_id);
        let granted = session.capabilities();
        out.set(kf_session_info_t {
            size: 0,
            version: 0,
            capabilities: capabilities(|c| granted.contains(c)),
            has_binding: binding.is_some().into(),
            has_setting: setting.is_some().into(),
            reserved: [0; 2],
            instance_id: target.instance_id.into(),
            epoch: target.epoch.into(),
            slot_id: target.slot_id.into(),
            grant_id: target.grant_id.into(),
            binding_id: binding.map_or(kf_id16_t::default(), |b| b.binding_id.into()),
            setting_id: setting.map_or(kf_id16_t::default(), Into::into),
            profile_id: (&target.profile_id).into(),
            reserved_tail: [0; 3],
        });
        Ok(())
    };
    // SAFETY: by the caller.
    unsafe { with(session, KF_UNAVAILABLE, read) }
}

/// # Safety
/// See the header: `buffer` has room for `capacity` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_target_session_binding_text(
    session: *mut kf_target_session_t,
    field: u32,
    buffer: *mut u8,
    capacity: usize,
    out_len: *mut usize,
) -> kf_status_t {
    let read = |session: &ScoutSession| {
        let binding = session.binding().ok_or(KF_NOT_FOUND)?;
        let text = match field {
            KF_BINDING_AUDIENCE => Some(binding.audience.as_str()),
            KF_BINDING_BASE_URL => Some(binding.base_url.as_str()),
            KF_BINDING_DIALECT => Some(binding.dialect.as_str()),
            KF_BINDING_API_VERSION => binding.api_version.as_deref(),
            KF_BINDING_AUTH_SCHEME => Some(binding.auth_scheme.wire_name()),
            KF_BINDING_SCOPE => binding.scope.as_deref(),
            KF_BINDING_TLS_BOUNDARY => Some(binding.tls_boundary.wire_name()),
            _ => return Err(KF_INVALID_ARGUMENT),
        };
        let text = text.ok_or(KF_NOT_FOUND)?;
        // SAFETY: by the caller.
        unsafe { copy_out(text.as_bytes(), buffer, capacity, out_len) }
    };
    // SAFETY: by the caller.
    unsafe { with(session, KF_UNAVAILABLE, read) }
}

fn snapshot(slot: &SlotSnapshot) -> kf_slot_snapshot_t {
    let rev = |rev: Option<CredentialRev>| rev.map_or(0, CredentialRev::get);
    let (lease, lease_id, lease_remaining_ms) = match slot.lease {
        None => (KF_LEASE_NONE, kf_id16_t::default(), 0),
        Some(LeaseView::Own {
            lease_id,
            remaining_ms,
        }) => (KF_LEASE_OWN, lease_id.into(), remaining_ms),
        Some(LeaseView::Other { remaining_ms }) => {
            (KF_LEASE_OTHER, kf_id16_t::default(), remaining_ms)
        }
    };
    let mut present = 0;
    let mut optional = |text: Option<kf_text64_t>, bit: u32| {
        if text.is_some() {
            present |= bit;
        }
        text.unwrap_or(kf_text64_t::EMPTY)
    };
    let display_name = optional(
        slot.display_name.as_ref().map(Into::into),
        KF_HAS_DISPLAY_NAME,
    );
    let application_version = optional(
        slot.application_version.as_ref().map(Into::into),
        KF_HAS_APPLICATION_VERSION,
    );
    let sdk_version = optional(
        slot.keynexus_sdk_version.as_ref().map(Into::into),
        KF_HAS_SDK_VERSION,
    );
    let slot_label = optional(slot.slot_label.as_ref().map(Into::into), KF_HAS_SLOT_LABEL);
    kf_slot_snapshot_t {
        size: 0,
        version: 0,
        rev: slot.rev,
        policy_rev: slot.policy_rev,
        credential_rev: rev(slot.credential_rev),
        last_admitted_credential_rev: rev(slot.last_admitted_credential_rev),
        state: match slot.state {
            SlotState::Blocked => KF_SLOT_BLOCKED,
            SlotState::Baseline => KF_SLOT_BASELINE,
            SlotState::Leased => KF_SLOT_LEASED,
        },
        capabilities: capabilities(|c| slot.capabilities.contains(c)),
        lease,
        lease_remaining_ms,
        present,
        external_writes_allowed: slot.external_writes_allowed.into(),
        reserved: [0; 3],
        lease_id,
        instance_id: slot.instance_id.into(),
        epoch: slot.epoch.into(),
        slot_id: slot.slot_id.into(),
        profile_id: (&slot.profile_id).into(),
        application_id: (&slot.application_id).into(),
        provider_id: (&slot.provider_id).into(),
        endpoint_id: (&slot.endpoint_id).into(),
        display_name,
        application_version,
        sdk_version,
        slot_label,
    }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_scout_get_slot(
    session: *mut kf_target_session_t,
    out_snapshot: *mut kf_slot_snapshot_t,
) -> kf_status_t {
    let read = |session: &ScoutSession| {
        // SAFETY: by the caller.
        let out = unsafe { Versioned::new(out_snapshot) }?;
        out.set(snapshot(&*session.get_slot().map_err(status)?));
        Ok(())
    };
    // SAFETY: by the caller.
    unsafe { with(session, KF_UNAVAILABLE, read) }
}

pub(crate) const NOTHING_SENT: kf_write_report_t = kf_write_report_t {
    size: 0,
    version: 0,
    kind: KF_WRITE_NOT_SENT,
    outcome: KF_OUTCOME_NONE,
    host_error: KF_HOST_ERROR_NONE,
    reserved: 0,
    seq: 0,
    rev: 0,
    lease_id: kf_id16_t { bytes: [0; 16] },
    setting_id: kf_id16_t { bytes: [0; 16] },
    model_entry_id: kf_id16_t { bytes: [0; 16] },
};

fn settled(seq: u64, outcome: Outcome) -> kf_write_report_t {
    let report = kf_write_report_t {
        kind: KF_WRITE_SETTLED,
        seq,
        ..NOTHING_SENT
    };
    match outcome {
        Outcome::Conflict => kf_write_report_t {
            outcome: KF_OUTCOME_CONFLICT,
            ..report
        },
        Outcome::Acquired { rev, lease_id } => kf_write_report_t {
            outcome: KF_OUTCOME_ACQUIRED,
            rev,
            lease_id: lease_id.into(),
            ..report
        },
        Outcome::Revised { rev } => kf_write_report_t {
            outcome: KF_OUTCOME_REVISED,
            rev,
            ..report
        },
        Outcome::SettingCreated { setting_id } => kf_write_report_t {
            outcome: KF_OUTCOME_SETTING_CREATED,
            setting_id: setting_id.into(),
            ..report
        },
        Outcome::UpdatedSetting {
            setting_id,
            setting_rev,
            model_entry_id,
        } => kf_write_report_t {
            outcome: KF_OUTCOME_SETTING_UPDATED,
            rev: setting_rev,
            setting_id: setting_id.into(),
            model_entry_id: model_entry_id.map_or(kf_id16_t::default(), Into::into),
            ..report
        },
    }
}

/// The status that goes with a settled report.
const fn decided(report: &kf_write_report_t) -> Checked<()> {
    if report.outcome == KF_OUTCOME_CONFLICT {
        Err(KF_CONFLICT)
    } else {
        Ok(())
    }
}

/// The status and the report of one write.
pub(crate) fn reported(
    result: Result<WriteReport, ScoutError>,
) -> (kf_status_t, kf_write_report_t) {
    match result {
        Err(error) => (status(error), NOTHING_SENT),
        Ok(WriteReport::Settled { seq, outcome }) => {
            let report = settled(seq.get(), outcome);
            (decided(&report).err().unwrap_or(KF_OK), report)
        }
        Ok(WriteReport::Refused { seq, code }) => {
            let report = kf_write_report_t {
                kind: KF_WRITE_REFUSED,
                host_error: host_error(code),
                seq: seq.get(),
                ..NOTHING_SENT
            };
            (refused(code), report)
        }
        Ok(WriteReport::Unknown { seq }) => {
            let report = kf_write_report_t {
                kind: KF_WRITE_UNKNOWN,
                seq: seq.get(),
                ..NOTHING_SENT
            };
            (KF_UNKNOWN_RESULT, report)
        }
    }
}

/// Sends the write `intent` builds.
///
/// # Safety
/// `session` is null or a living handle, `out_report` is null or valid as in the header.
pub(crate) unsafe fn write<'a>(
    session: *mut kf_target_session_t,
    out_report: *mut kf_write_report_t,
    intent: impl FnOnce() -> Checked<WriteIntent<'a>>,
) -> kf_status_t {
    let send = |session: &ScoutSession| {
        // SAFETY: by the caller.
        let out = unsafe { Versioned::new(out_report) }?;
        let intent = intent()?;
        // Stands if a panic interrupts the call below.
        out.set(kf_write_report_t {
            kind: KF_WRITE_UNKNOWN,
            ..NOTHING_SENT
        });
        let (status, report) = reported(session.write(intent));
        out.set(report);
        match status {
            KF_OK => Ok(()),
            status => Err(status),
        }
    };
    // SAFETY: by the caller.
    unsafe { with(session, KF_UNKNOWN_RESULT, send) }
}

pub(crate) fn ttl(ms: u32) -> Checked<LeaseTtl> {
    LeaseTtl::from_millis(ms).map_err(|_| KF_INVALID_ARGUMENT)
}

pub(crate) const fn acquire_mode(mode: u32) -> Checked<AcquireMode> {
    match mode {
        KF_ACQUIRE_UNLEASED => Ok(AcquireMode::Unleased),
        KF_ACQUIRE_REPLACE => Ok(AcquireMode::Replace),
        _ => Err(KF_INVALID_ARGUMENT),
    }
}

/// # Safety
/// The view describes readable memory during `'a`.
pub(crate) unsafe fn api_key<'a>(view: kf_bytes_view_t) -> Checked<ApiKeyRef<'a>> {
    // SAFETY: by the caller.
    ApiKeyRef::new(unsafe { bytes(view) }?).map_err(|_| KF_INVALID_ARGUMENT)
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_scout_acquire(
    session: *mut kf_target_session_t,
    if_rev: u64,
    mode: u32,
    ttl_ms: u32,
    key: kf_bytes_view_t,
    out_report: *mut kf_write_report_t,
) -> kf_status_t {
    let intent = || {
        Ok(WriteIntent::Acquire {
            if_rev: Rev(if_rev),
            mode: acquire_mode(mode)?,
            ttl: ttl(ttl_ms)?,
            // SAFETY: by the caller.
            api_key: unsafe { api_key(key) }?,
        })
    };
    // SAFETY: by the caller.
    unsafe { write(session, out_report, intent) }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_scout_rotate(
    session: *mut kf_target_session_t,
    if_rev: u64,
    lease_id: *const kf_id16_t,
    key: kf_bytes_view_t,
    out_report: *mut kf_write_report_t,
) -> kf_status_t {
    let intent = || {
        Ok(WriteIntent::Rotate {
            if_rev: Rev(if_rev),
            // SAFETY: by the caller.
            lease_id: (*unsafe { shared(lease_id) }?).into(),
            // SAFETY: by the caller.
            api_key: unsafe { api_key(key) }?,
        })
    };
    // SAFETY: by the caller.
    unsafe { write(session, out_report, intent) }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_scout_renew(
    session: *mut kf_target_session_t,
    if_rev: u64,
    lease_id: *const kf_id16_t,
    ttl_ms: u32,
    out_report: *mut kf_write_report_t,
) -> kf_status_t {
    let intent = || {
        Ok(WriteIntent::Renew {
            if_rev: Rev(if_rev),
            // SAFETY: by the caller.
            lease_id: (*unsafe { shared(lease_id) }?).into(),
            ttl: ttl(ttl_ms)?,
        })
    };
    // SAFETY: by the caller.
    unsafe { write(session, out_report, intent) }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_scout_release_lease(
    session: *mut kf_target_session_t,
    if_rev: u64,
    lease_id: *const kf_id16_t,
    out_report: *mut kf_write_report_t,
) -> kf_status_t {
    let intent = || {
        Ok(WriteIntent::Release {
            if_rev: Rev(if_rev),
            // SAFETY: by the caller.
            lease_id: (*unsafe { shared(lease_id) }?).into(),
        })
    };
    // SAFETY: by the caller.
    unsafe { write(session, out_report, intent) }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_scout_recover(
    session: *mut kf_target_session_t,
    still_wanted: u8,
    out_report: *mut kf_write_report_t,
) -> kf_status_t {
    let ask = |session: &ScoutSession| {
        // SAFETY: by the caller.
        let out = unsafe { Versioned::new(out_report) }?;
        let still_wanted = match still_wanted {
            0 => false,
            1 => true,
            _ => return Err(KF_INVALID_ARGUMENT),
        };
        match session.recover(still_wanted).map_err(status)? {
            Recovered::Settled { seq, outcome } => {
                let report = settled(seq.get(), outcome);
                out.set(report);
                decided(&report)
            }
            Recovered::OutcomeExpired { seq } => {
                out.set(kf_write_report_t {
                    kind: KF_WRITE_OUTCOME_EXPIRED,
                    seq: seq.get(),
                    ..NOTHING_SENT
                });
                Err(KF_EXPIRED)
            }
            Recovered::Unknown { seq } => {
                out.set(kf_write_report_t {
                    kind: KF_WRITE_UNKNOWN,
                    seq: seq.get(),
                    ..NOTHING_SENT
                });
                Err(KF_UNKNOWN_RESULT)
            }
        }
    };
    // SAFETY: by the caller.
    unsafe { with(session, KF_UNKNOWN_RESULT, ask) }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_target_session_state(
    session: *mut kf_target_session_t,
    out_state: *mut kf_session_state_t,
) -> kf_status_t {
    let read = |session: &ScoutSession| {
        // SAFETY: by the caller.
        let out = unsafe { Versioned::new(out_state) }?;
        // First, because it also closes a window that has run out.
        let recovery = session.recovery().map_err(status)?;
        let (state, seq, error) = match session.write_state().map_err(status)? {
            WriteState::Ready { next } => (KF_STATE_READY, next.get(), KF_HOST_ERROR_NONE),
            WriteState::InFlight { seq } => (KF_STATE_IN_FLIGHT, seq.get(), KF_HOST_ERROR_NONE),
            WriteState::Unknown { seq } => (KF_STATE_UNKNOWN, seq.get(), KF_HOST_ERROR_NONE),
            WriteState::RefreshNeeded { seq } => {
                (KF_STATE_REFRESH_NEEDED, seq.get(), KF_HOST_ERROR_NONE)
            }
            WriteState::ConfirmNeeded { seq } => {
                (KF_STATE_CONFIRM_NEEDED, seq.get(), KF_HOST_ERROR_NONE)
            }
            WriteState::Mismatch { seq, code } => (KF_STATE_MISMATCH, seq.get(), host_error(code)),
            WriteState::Exhausted => (KF_STATE_EXHAUSTED, 0, KF_HOST_ERROR_NONE),
        };
        out.set(kf_session_state_t {
            size: 0,
            version: 0,
            seq,
            state,
            host_error: error,
            has_recovery: recovery.is_some().into(),
            window_open: recovery.is_some_and(|r| r.window_open).into(),
            queries_left: recovery.map_or(0, |r| r.queries_left),
            input_retained: recovery.is_some_and(|r| r.input_retained).into(),
            reserved: [0; 4],
        });
        Ok(())
    };
    // SAFETY: by the caller.
    unsafe { with(session, KF_UNAVAILABLE, read) }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_scout_confirm_new_intent(
    session: *mut kf_target_session_t,
    out_confirmed: *mut u8,
) -> kf_status_t {
    let confirm = |session: &ScoutSession| {
        // SAFETY: by the caller.
        let out_confirmed = unsafe { out(out_confirmed) }?;
        // SAFETY: checked above.
        unsafe { *out_confirmed = 0 };
        let confirmed = session.confirm_new_intent().map_err(status)?;
        // SAFETY: checked above.
        unsafe { *out_confirmed = confirmed.into() };
        Ok(())
    };
    // SAFETY: by the caller.
    unsafe { with(session, KF_UNAVAILABLE, confirm) }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_target_session_close(session: *mut kf_target_session_t) -> kf_status_t {
    let close = |session: &ScoutSession| {
        session.close();
        Ok(())
    };
    // SAFETY: by the caller.
    unsafe { with(session, KF_UNAVAILABLE, close) }
}

/// # Safety
/// See the header: `owner` is null, or holds null or a session nobody uses from now on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_target_session_release(
    owner: *mut *mut kf_target_session_t,
) -> kf_status_t {
    // SAFETY: by the caller.
    unsafe { free(owner) }
}
