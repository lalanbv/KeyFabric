//! Local administration of one slot, and the two buffers a key is delivered to.

use core::slice;

use keynexus_core::{RevealBuffer, SecretInput};
use keynexus_types::SlotId;
use zeroize::Zeroize;

use crate::abi::{
    KF_BUFFER_TOO_SMALL, KF_INVALID_ARGUMENT, KF_MAX_KEY_BYTES, kf_auth_buffer_t, kf_bytes_view_t,
    kf_id16_t, kf_local_slot_t, kf_reveal_buffer_t, kf_status_t, kf_text64_t, slot_state, status,
};
use crate::guard::{
    Checked, Versioned, bytes, free, give, kf_local_admin_t, kf_nexus_t, out, out_handle, run,
    shared,
};

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_local_admin_open(
    nexus: *mut kf_nexus_t,
    slot_id: *const kf_id16_t,
    out_admin: *mut *mut kf_local_admin_t,
) -> kf_status_t {
    // SAFETY: by the caller.
    let (owner, nexus) = match unsafe { (out_handle(out_admin), shared(nexus)) } {
        (Ok(owner), Ok(nexus)) => (owner, nexus),
        _ => return KF_INVALID_ARGUMENT,
    };
    nexus.call(|root| {
        // SAFETY: by the caller.
        let slot_id = SlotId::from_bytes(unsafe { shared(slot_id) }?.bytes);
        let admin = root.runtime.local_admin(slot_id).map_err(status)?;
        give(owner, kf_local_admin_t::new(admin, root));
        Ok(())
    })
}

/// # Safety
/// See the header: `owner` is null, or holds null or a handle nobody uses from now on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_local_admin_release(owner: *mut *mut kf_local_admin_t) -> kf_status_t {
    // SAFETY: by the caller.
    unsafe { free(owner) }
}

/// # Safety
/// `out_rev` is null or writable.
unsafe fn zeroed_rev(out_rev: *mut u64) -> Checked<*mut u64> {
    // SAFETY: by the caller.
    let out_rev = unsafe { out(out_rev) }?;
    // SAFETY: checked above.
    unsafe { *out_rev = 0 };
    Ok(out_rev)
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_local_set_key(
    admin: *mut kf_local_admin_t,
    if_rev: u64,
    key: kf_bytes_view_t,
    out_rev: *mut u64,
) -> kf_status_t {
    // SAFETY: by the caller, for all pointers in this function.
    match unsafe { shared(admin) } {
        Ok(admin) => admin.call(|admin| {
            // SAFETY: see above.
            let out_rev = unsafe { zeroed_rev(out_rev) }?;
            // SAFETY: see above.
            let key = SecretInput::from_bytes(unsafe { bytes(key) }?).map_err(status)?;
            let rev = admin.set_local(if_rev, key).map_err(status)?;
            // SAFETY: checked above.
            unsafe { *out_rev = rev };
            Ok(())
        }),
        Err(status) => status,
    }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_local_clear_key(
    admin: *mut kf_local_admin_t,
    if_rev: u64,
    out_rev: *mut u64,
) -> kf_status_t {
    // SAFETY: by the caller, for all pointers in this function.
    match unsafe { shared(admin) } {
        Ok(admin) => admin.call(|admin| {
            // SAFETY: see above.
            let out_rev = unsafe { zeroed_rev(out_rev) }?;
            let rev = admin.clear_local(if_rev).map_err(status)?;
            // SAFETY: checked above.
            unsafe { *out_rev = rev };
            Ok(())
        }),
        Err(status) => status,
    }
}

/// # Safety
/// See the header: `out_rev` may be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_local_block_and_disarm(
    admin: *mut kf_local_admin_t,
    out_rev: *mut u64,
) -> kf_status_t {
    // SAFETY: by the caller, for all pointers in this function.
    match unsafe { shared(admin) } {
        Ok(admin) => admin.call(|admin| {
            // Nothing about the output may keep the emergency stop from happening.
            // SAFETY: see above.
            let out_rev = unsafe { zeroed_rev(out_rev) };
            let rev = admin.block_and_disarm().map_err(status)?;
            if let Ok(out_rev) = out_rev {
                // SAFETY: checked above.
                unsafe { *out_rev = rev };
            }
            Ok(())
        }),
        Err(status) => status,
    }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_local_slot_snapshot(
    admin: *mut kf_local_admin_t,
    out_slot: *mut kf_local_slot_t,
) -> kf_status_t {
    // SAFETY: by the caller, for all pointers in this function.
    match unsafe { shared(admin) } {
        Ok(admin) => admin.call(|admin| {
            // SAFETY: see above.
            let out_slot = unsafe { Versioned::new(out_slot) }?;
            let now = admin.snapshot().map_err(status)?;
            out_slot.update(|out| {
                out.rev = now.rev;
                out.policy_rev = now.policy_rev;
                out.credential_rev = now.credential_rev.unwrap_or(0);
                out.last_admitted_credential_rev = now.last_admitted_credential_rev.unwrap_or(0);
                out.change_seq = now.change_seq;
                out.state = slot_state(now.state);
                out.external_writes_allowed = now.external_writes_allowed.into();
                out.slot_id = kf_id16_t::new(now.slot_id.as_bytes());
                out.binding_id = kf_id16_t::new(now.binding_id.as_bytes());
                out.profile_id = kf_text64_t::new(now.profile_id.as_str());
                out.provider_id = kf_text64_t::new(now.provider_id.as_str());
                out.endpoint_id = kf_text64_t::new(now.endpoint_id.as_str());
            });
            Ok(())
        }),
        Err(status) => status,
    }
}

/// A buffer of the caller that a key is delivered to.
pub(crate) trait KeyBuffer {
    /// The place of `len`, then `ptr` and `capacity`.
    ///
    /// # Safety
    /// `this` is valid, and `ptr` and `capacity` are initialised.
    unsafe fn parts(this: *mut Self) -> (*mut usize, *mut u8, usize);
}

macro_rules! key_buffer {
    ($($name:ident),*) => {$(
        impl KeyBuffer for $name {
            unsafe fn parts(this: *mut Self) -> (*mut usize, *mut u8, usize) {
                // SAFETY: by the caller. `len` may be uninitialised, so only its place is taken.
                unsafe { (&raw mut (*this).len, (*this).ptr, (*this).capacity) }
            }
        }
    )*};
}

key_buffer!(kf_auth_buffer_t, kf_reveal_buffer_t);

/// A checked, wiped buffer of the caller. `len` stays zero until the key is complete.
pub(crate) struct Delivery {
    len: *mut usize,
    ptr: *mut u8,
    capacity: usize,
}

impl Delivery {
    /// # Safety
    /// `buffer` is null or valid, and describes `capacity` writable bytes.
    pub(crate) unsafe fn wiped<T: KeyBuffer>(buffer: *mut T) -> Checked<Self> {
        // SAFETY: by the caller.
        let buffer = unsafe { out(buffer) }?;
        // SAFETY: checked above.
        let (len, ptr, capacity) = unsafe { T::parts(buffer) };
        // SAFETY: as above.
        unsafe { len.write(0) };
        if (ptr.is_null() && capacity != 0) || capacity > isize::MAX as usize {
            return Err(KF_INVALID_ARGUMENT);
        }
        if capacity != 0 {
            // SAFETY: writable by the caller. The first write initialises the bytes, the second
            // one cannot be left out by the compiler.
            unsafe {
                ptr.write_bytes(0, capacity);
                slice::from_raw_parts_mut(ptr, capacity).zeroize();
            }
        }
        Ok(Self { len, ptr, capacity })
    }

    /// Any key must fit, or the size of the buffer would tell its length.
    pub(crate) fn fits_any_key(&self) -> Checked<()> {
        if self.capacity < KF_MAX_KEY_BYTES as usize {
            return Err(KF_BUFFER_TOO_SMALL);
        }
        Ok(())
    }

    pub(crate) fn fill(&self, key: &[u8]) -> Checked<()> {
        if key.len() > self.capacity {
            return Err(KF_BUFFER_TOO_SMALL);
        }
        // SAFETY: it fits, see above; `wiped` has checked the pointers.
        unsafe {
            core::ptr::copy_nonoverlapping(key.as_ptr(), self.ptr, key.len());
            self.len.write(key.len());
        }
        Ok(())
    }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_local_get_key_into(
    admin: *mut kf_local_admin_t,
    expected_credential_rev: u64,
    buffer: *mut kf_reveal_buffer_t,
) -> kf_status_t {
    // Before anything else, so that no error leaves an older key behind.
    // SAFETY: by the caller.
    let delivery = match unsafe { Delivery::wiped(buffer) } {
        Ok(delivery) => delivery,
        Err(status) => return status,
    };
    // SAFETY: by the caller.
    match unsafe { shared(admin) } {
        Ok(admin) => admin.call(|admin| {
            delivery.fits_any_key()?;
            // Wiped on drop, also during a panic.
            let mut key: RevealBuffer = RevealBuffer::new();
            admin
                .get_key_into(expected_credential_rev, &mut key)
                .map_err(status)?;
            delivery.fill(key.as_bytes())
        }),
        Err(status) => status,
    }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_auth_buffer_clear(buffer: *mut kf_auth_buffer_t) {
    // SAFETY: by the caller.
    let _ = run(|| unsafe { Delivery::wiped(buffer) }.map(|_| ()));
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_reveal_buffer_clear(buffer: *mut kf_reveal_buffer_t) {
    // SAFETY: by the caller.
    let _ = run(|| unsafe { Delivery::wiped(buffer) }.map(|_| ()));
}
