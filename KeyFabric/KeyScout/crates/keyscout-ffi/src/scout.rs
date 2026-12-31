//! The runtime and its pairings. See `include/keyscout.h` for what callers may rely on.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use keyscout_core::{RuntimeId, TrustedTarget, decode_directed_target};
use keyscout_transport::{Pairing, ScoutBuilder, ScoutLimits, ScoutSession};
use keyscout_types::ProfileId;

use crate::abi::{
    KF_BUFFER_TOO_SMALL, KF_INVALID_ARGUMENT, KF_SCOUT_ABI_VERSION, kf_bytes_view_t,
    kf_candidate_t, kf_id16_t, kf_scout_limits_t, kf_status_t, kf_text64_t, kf_trusted_target_t,
    material, status,
};
use crate::clock::SystemClock;
use crate::guard::{
    Checked, bytes, clear, copy_out, free, give, kf_pairing_t, kf_scout_t, kf_target_session_t,
    out, out_handle, run, shared, versioned,
};

#[unsafe(no_mangle)]
pub extern "C" fn kf_scout_abi_version() -> u32 {
    KF_SCOUT_ABI_VERSION
}

fn limits_from(given: &kf_scout_limits_t) -> ScoutLimits {
    ScoutLimits {
        pending_offers: given.pending_offers as usize,
        sessions: given.sessions as usize,
        offer_ttl: Duration::from_millis(given.offer_ttl_ms.into()),
        exchange_timeout: Duration::from_millis(given.exchange_timeout_ms.into()),
    }
}

/// # Safety
/// See the header: `limits` is null or readable, `out_scout` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_scout_create(
    limits: *const kf_scout_limits_t,
    out_scout: *mut *mut kf_scout_t,
) -> kf_status_t {
    run(|| {
        // SAFETY: by the caller.
        let owner = unsafe { out_handle(out_scout) }?;
        let limits = if limits.is_null() {
            ScoutLimits::default()
        } else {
            // SAFETY: by the caller.
            limits_from(&unsafe { versioned(limits) }?)
        };
        let scout = ScoutBuilder::new(Arc::new(SystemClock))
            .runtime_limits(limits)
            .build()
            .map_err(status)?;
        give(owner, kf_scout_t::new(scout));
        Ok(())
    })
}

/// # Safety
/// See the header: `items` has room for `capacity` candidates.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_scout_discover(
    scout: *mut kf_scout_t,
    items: *mut kf_candidate_t,
    capacity: usize,
    out_count: *mut usize,
    out_partial: *mut u8,
) -> kf_status_t {
    // SAFETY: by the caller, for all pointers in this function.
    let scout = match unsafe { shared(scout) } {
        Ok(scout) => scout,
        Err(status) => return status,
    };
    scout.call(|root| {
        // SAFETY: see above.
        let (out_count, out_partial) = unsafe { (out(out_count)?, out(out_partial)?) };
        // SAFETY: checked above.
        unsafe {
            *out_count = 0;
            *out_partial = 0;
        }
        if items.is_null() && capacity != 0 {
            return Err(KF_INVALID_ARGUMENT);
        }
        // SAFETY: by the caller.
        unsafe { clear(items, capacity) };
        let found = root.scout.discover().map_err(status)?;
        // SAFETY: checked above.
        unsafe {
            *out_count = found.candidates.len();
            *out_partial = found.partial.into();
        }
        if found.candidates.len() > capacity {
            return Err(KF_BUFFER_TOO_SMALL);
        }
        for (at, candidate) in found.candidates.iter().enumerate() {
            let item = kf_candidate_t {
                instance_id: candidate.runtime.instance_id.into(),
                epoch: candidate.runtime.epoch.into(),
                label: candidate
                    .label
                    .as_ref()
                    .map_or(kf_text64_t::EMPTY, Into::into),
                has_label: candidate.label.is_some().into(),
            };
            // SAFETY: `at` is below `capacity`, and the type has an alignment of one.
            unsafe { items.add(at).write(item) };
        }
        Ok(())
    })
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_scout_tidy(scout: *mut kf_scout_t) -> kf_status_t {
    // SAFETY: by the caller.
    match unsafe { shared(scout) } {
        Ok(scout) => scout.call(|root| {
            root.scout.tidy();
            Ok(())
        }),
        Err(status) => status,
    }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_scout_stop(scout: *mut kf_scout_t, timeout_ms: u32) -> kf_status_t {
    // SAFETY: by the caller.
    match unsafe { shared(scout) } {
        Ok(scout) => scout.call(|root| {
            let timeout = Duration::from_millis(timeout_ms.into());
            root.scout.stop(timeout).map_err(status)?;
            root.stopped.store(true, Ordering::SeqCst);
            Ok(())
        }),
        Err(status) => status,
    }
}

/// # Safety
/// See the header: `owner` is null, or holds null or a runtime nobody uses from now on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_scout_destroy(owner: *mut *mut kf_scout_t) -> kf_status_t {
    // SAFETY: by the caller.
    unsafe { free(owner) }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_directed_target_decode(
    locator: kf_bytes_view_t,
    out_instance_id: *mut kf_id16_t,
    out_epoch: *mut kf_id16_t,
) -> kf_status_t {
    run(|| {
        // SAFETY: by the caller.
        let (out_instance_id, out_epoch) = unsafe { (out(out_instance_id)?, out(out_epoch)?) };
        // SAFETY: by the caller.
        let runtime = decode_directed_target(unsafe { bytes(locator) }?).map_err(material)?;
        // SAFETY: checked above.
        unsafe {
            *out_instance_id = runtime.instance_id.into();
            *out_epoch = runtime.epoch.into();
        }
        Ok(())
    })
}

fn trusted(target: &kf_trusted_target_t) -> Checked<TrustedTarget> {
    let profile_id = target.profile_id.as_str().ok_or(KF_INVALID_ARGUMENT)?;
    Ok(TrustedTarget {
        runtime: RuntimeId {
            instance_id: target.instance_id.into(),
            epoch: target.epoch.into(),
        },
        profile_id: ProfileId::new(profile_id).map_err(|_| KF_INVALID_ARGUMENT)?,
        slot_id: target.slot_id.into(),
    })
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_pairing_begin(
    scout: *mut kf_scout_t,
    target: *const kf_trusted_target_t,
    out_pairing: *mut *mut kf_pairing_t,
) -> kf_status_t {
    // SAFETY: by the caller.
    let (owner, scout) = match unsafe { (out_handle(out_pairing), shared(scout)) } {
        (Ok(owner), Ok(scout)) => (owner, scout),
        _ => return KF_INVALID_ARGUMENT,
    };
    scout.call(|root| {
        // SAFETY: by the caller.
        let target = trusted(unsafe { shared(target) }?)?;
        let pairing = root.scout.begin_pairing(target).map_err(status)?;
        give(owner, kf_pairing_t::new(pairing, root));
        Ok(())
    })
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_pairing_begin_new_slot(
    scout: *mut kf_scout_t,
    instance_id: *const kf_id16_t,
    epoch: *const kf_id16_t,
    out_pairing: *mut *mut kf_pairing_t,
) -> kf_status_t {
    // SAFETY: by the caller.
    let (owner, scout) = match unsafe { (out_handle(out_pairing), shared(scout)) } {
        (Ok(owner), Ok(scout)) => (owner, scout),
        _ => return KF_INVALID_ARGUMENT,
    };
    scout.call(|root| {
        // SAFETY: by the caller.
        let (instance_id, epoch) = unsafe { (*shared(instance_id)?, *shared(epoch)?) };
        let runtime = RuntimeId {
            instance_id: instance_id.into(),
            epoch: epoch.into(),
        };
        let pairing = root.scout.begin_pairing_new_slot(runtime).map_err(status)?;
        give(owner, kf_pairing_t::new(pairing, root));
        Ok(())
    })
}

/// # Safety
/// See the header: `buffer` has room for `capacity` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_pairing_offer(
    pairing: *mut kf_pairing_t,
    buffer: *mut u8,
    capacity: usize,
    out_len: *mut usize,
) -> kf_status_t {
    // SAFETY: by the caller.
    match unsafe { shared(pairing) } {
        Ok(pairing) => pairing.call(|pairing| {
            let offer = pairing.public_offer().map_err(status)?;
            // SAFETY: by the caller.
            unsafe { copy_out(&offer, buffer, capacity, out_len) }
        }),
        Err(status) => status,
    }
}

/// # Safety
/// See the header: `binding` is null or points to a view.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_pairing_complete(
    pairing: *mut kf_pairing_t,
    approval: kf_bytes_view_t,
    binding: *const kf_bytes_view_t,
    out_session: *mut *mut kf_target_session_t,
) -> kf_status_t {
    // SAFETY: by the caller.
    unsafe {
        import(
            pairing,
            approval,
            binding,
            out_session,
            |pairing, approval, binding| pairing.complete(approval, binding).map_err(status),
        )
    }
}

/// # Safety
/// See the header: `binding` is null or points to a view.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_pairing_complete_new_slot(
    pairing: *mut kf_pairing_t,
    target: *const kf_trusted_target_t,
    approval: kf_bytes_view_t,
    binding: *const kf_bytes_view_t,
    out_session: *mut *mut kf_target_session_t,
) -> kf_status_t {
    // SAFETY: by the caller.
    unsafe {
        import(
            pairing,
            approval,
            binding,
            out_session,
            |pairing, approval, binding| {
                let target = trusted(shared(target)?)?;
                pairing
                    .complete_new_slot(target, approval, binding)
                    .map_err(status)
            },
        )
    }
}

/// # Safety
/// As for `kf_pairing_complete`.
unsafe fn import(
    pairing: *mut kf_pairing_t,
    approval: kf_bytes_view_t,
    binding: *const kf_bytes_view_t,
    out_session: *mut *mut kf_target_session_t,
    complete: impl FnOnce(&Pairing, &[u8], Option<&[u8]>) -> Checked<ScoutSession>,
) -> kf_status_t {
    // SAFETY: by the caller.
    let (owner, handle) = match unsafe { (out_handle(out_session), shared(pairing)) } {
        (Ok(owner), Ok(pairing)) => (owner, pairing),
        _ => return KF_INVALID_ARGUMENT,
    };
    handle.call(|pairing| {
        // SAFETY: by the caller.
        let approval = unsafe { bytes(approval) }?;
        let binding = if binding.is_null() {
            None
        } else {
            // SAFETY: by the caller.
            Some(unsafe { bytes(*shared(binding)?) }?)
        };
        let session = complete(pairing, approval, binding)?;
        give(owner, kf_target_session_t::new(session, &handle.child.0));
        Ok(())
    })
}

/// # Safety
/// See the header: `owner` is null, or holds null or a pairing nobody uses from now on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_pairing_release(owner: *mut *mut kf_pairing_t) -> kf_status_t {
    // SAFETY: by the caller.
    unsafe { free(owner) }
}
