//! One managed request: prepared before dialing, admitted once on the connection that was
//! verified, and finished after its response has been cleaned up.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use keynexus_core::AuthBuffer;
use keynexus_host::{DialedConnectionEvidence, VerifiedConnection};
use keynexus_types::limits::MAX_API_KEY_LEN;
use keynexus_types::{CanonicalDestination, EgressNetworkPolicy, ProfileId};

use crate::abi::{
    KF_CANCELLED, KF_FORBIDDEN, KF_INVALID_ARGUMENT, kf_admission_t, kf_attempt_info_t,
    kf_auth_buffer_t, kf_bytes_view_t, kf_connection_evidence_t, kf_egress_policy_t, kf_id16_t,
    kf_status_t, kf_text64_t, kf_text256_t, operation_bit, status, tls_boundary,
};
use crate::guard::{
    Checked, Versioned, bytes, copy_out, flag, free, give, kf_attempt_t, kf_nexus_t, out,
    out_handle, shared, text, versioned,
};
use crate::slot::Delivery;

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_attempt_prepare(
    nexus: *mut kf_nexus_t,
    profile_id: *const kf_text64_t,
    out_attempt: *mut *mut kf_attempt_t,
) -> kf_status_t {
    // SAFETY: by the caller.
    let (owner, nexus) = match unsafe { (out_handle(out_attempt), shared(nexus)) } {
        (Ok(owner), Ok(nexus)) => (owner, nexus),
        _ => return KF_INVALID_ARGUMENT,
    };
    nexus.call(|root| {
        // SAFETY: by the caller.
        let profile_id = text(unsafe { shared(profile_id) }?)?;
        let profile_id = ProfileId::new(profile_id).map_err(status)?;
        let attempt = root
            .runtime
            .prepare_selected_dispatch(&profile_id)
            .map_err(status)?;
        give(owner, kf_attempt_t::new(attempt, root));
        Ok(())
    })
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_attempt_info(
    attempt: *mut kf_attempt_t,
    out_info: *mut kf_attempt_info_t,
) -> kf_status_t {
    // SAFETY: by the caller, for all pointers in this function.
    match unsafe { shared(attempt) } {
        Ok(attempt) => attempt.call(|_, attempt| {
            // SAFETY: see above.
            let out_info = unsafe { Versioned::new(out_info) }?;
            out_info.update(|out| {
                out.credential_rev = attempt.credential_rev().unwrap_or(0);
                out.selection_rev = attempt.selection_rev();
                out.dispatch_rev = attempt.dispatch_rev();
                out.operation = operation_bit(attempt.operation());
                out.attempt_id = kf_id16_t::new(attempt.attempt_id().as_bytes());
                out.setting_id = kf_id16_t::new(attempt.setting_id().as_bytes());
                out.model_entry_id = kf_id16_t::new(attempt.model_entry_id().as_bytes());
                out.slot_id = kf_id16_t::new(attempt.slot_id().as_bytes());
                out.binding_id = kf_id16_t::new(attempt.binding_id().as_bytes());
                out.provider_model_id = kf_text256_t::new(attempt.provider_model_id().as_str());
            });
            Ok(())
        }),
        Err(status) => status,
    }
}

/// # Safety
/// See the header: `buffer` has room for `capacity` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_attempt_base_url(
    attempt: *mut kf_attempt_t,
    buffer: *mut u8,
    capacity: usize,
    out_len: *mut usize,
) -> kf_status_t {
    // SAFETY: by the caller.
    match unsafe { shared(attempt) } {
        Ok(attempt) => attempt.call(|_, attempt| {
            let url = attempt.destination().canonical_url();
            // SAFETY: by the caller.
            unsafe { copy_out(url.as_bytes(), buffer, capacity, out_len) }
        }),
        Err(status) => status,
    }
}

/// # Safety
/// The view is readable during `'a`.
unsafe fn view_text<'a>(view: kf_bytes_view_t) -> Checked<&'a str> {
    // SAFETY: by the caller.
    let bytes = unsafe { bytes(view) }?;
    core::str::from_utf8(bytes).map_err(|_| KF_INVALID_ARGUMENT)
}

/// An empty text is none.
///
/// # Safety
/// The view is readable.
unsafe fn authority(view: kf_bytes_view_t) -> Checked<Option<String>> {
    // SAFETY: by the caller.
    let text = unsafe { view_text(view) }?;
    Ok((!text.is_empty()).then(|| text.to_owned()))
}

fn peer_ip(given: &kf_connection_evidence_t) -> Checked<IpAddr> {
    let ip = given.peer_ip;
    match given.peer_ip_len {
        4 if ip[4..] == [0; 12] => Ok(Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]).into()),
        16 => Ok(Ipv6Addr::from(ip).into()),
        _ => Err(KF_INVALID_ARGUMENT),
    }
}

/// # Safety
/// The views in `given` are readable.
unsafe fn evidence(given: &kf_connection_evidence_t) -> Checked<DialedConnectionEvidence> {
    // SAFETY: by the caller.
    let (base_url, server_name, proxy_authority) = unsafe {
        (
            view_text(given.dialed_base_url)?,
            view_text(given.tls_server_name)?,
            authority(given.proxy_authority)?,
        )
    };
    Ok(DialedConnectionEvidence {
        dialed_destination: CanonicalDestination::parse_https(base_url).map_err(status)?,
        resolved_ip: peer_ip(given)?,
        verified_tls_server_name: server_name.to_owned(),
        tls_chain_verified: flag(given.tls_chain_verified)?,
        tls_boundary: tls_boundary(given.tls_boundary).ok_or(KF_INVALID_ARGUMENT)?,
        proxy_authority,
        followed_redirect: flag(given.followed_redirect)?,
        reused_from_pool: flag(given.reused_from_pool)?,
        pool_policy_epoch: given.pool_policy_epoch,
        current_policy_epoch: given.current_policy_epoch,
    })
}

/// # Safety
/// The view in `given` is readable.
unsafe fn egress_policy(given: &kf_egress_policy_t) -> Checked<EgressNetworkPolicy> {
    let policy = EgressNetworkPolicy {
        allow_loopback: flag(given.allow_loopback)?,
        allow_private_network: flag(given.allow_private_network)?,
        allow_link_local: flag(given.allow_link_local)?,
        allow_cgnat: flag(given.allow_cgnat)?,
        tls_boundary: tls_boundary(given.tls_boundary).ok_or(KF_INVALID_ARGUMENT)?,
        // SAFETY: by the caller.
        approved_proxy_authority: unsafe { authority(given.approved_proxy_authority) }?,
    };
    policy.validate().map_err(status)?;
    Ok(policy)
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_attempt_admit_auth(
    attempt: *mut kf_attempt_t,
    connection: *const kf_connection_evidence_t,
    policy: *const kf_egress_policy_t,
    buffer: *mut kf_auth_buffer_t,
    out_admission: *mut kf_admission_t,
) -> kf_status_t {
    // Before anything else, so that no error leaves an older key behind.
    // SAFETY: by the caller, for all pointers in this function.
    let delivery = match unsafe { Delivery::wiped(buffer) } {
        Ok(delivery) => delivery,
        Err(status) => return status,
    };
    // SAFETY: see above.
    let attempt = match unsafe { shared(attempt) } {
        Ok(attempt) => attempt,
        Err(status) => return status,
    };
    attempt.call(|runtime, attempt| {
        // SAFETY: see above.
        let out_admission = unsafe { out(out_admission) }?;
        // SAFETY: checked above.
        unsafe { *out_admission = kf_admission_t::default() };
        // The attempt is not used up by any of the checks up to the admission itself.
        delivery.fits_any_key()?;
        // SAFETY: see above.
        let (connection, policy) = unsafe {
            (
                evidence(&versioned(connection)?)?,
                egress_policy(&versioned(policy)?)?,
            )
        };
        let connection =
            VerifiedConnection::verify_with_egress_policy(attempt, &connection, &policy)
                .map_err(status)?;
        // Wiped on drop, also during a panic.
        let mut key = AuthBuffer::<MAX_API_KEY_LEN>::new();
        let admitted = runtime
            .admit_prepared_auth_record_into(attempt, &connection, &mut key)
            .map_err(|error| match status(error) {
                KF_FORBIDDEN if attempt.is_cancelled() => KF_CANCELLED,
                other => other,
            })?;
        delivery.fill(key.as_bytes())?;
        // SAFETY: checked above.
        unsafe { (*out_admission).credential_rev = admitted.credential_rev };
        Ok(())
    })
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_attempt_cancel(attempt: *mut kf_attempt_t) -> kf_status_t {
    // SAFETY: by the caller.
    match unsafe { shared(attempt) } {
        Ok(attempt) => attempt.call(|_, attempt| {
            attempt.cancel();
            Ok(())
        }),
        Err(status) => status,
    }
}

/// # Safety
/// See the header: `owner` is null, or holds null or an attempt nobody uses from now on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_attempt_finish(owner: *mut *mut kf_attempt_t) -> kf_status_t {
    // Dropping the handle finishes the attempt and returns its registration.
    // SAFETY: by the caller.
    unsafe { free(owner) }
}
