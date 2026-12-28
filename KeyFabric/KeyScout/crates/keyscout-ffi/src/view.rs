//! One approved look at the key, and the buffer it is delivered to.

#![allow(non_camel_case_types)]

use core::num::NonZeroU32;
use core::ptr;
use core::slice;
use std::sync::atomic::{AtomicUsize, Ordering};

use keyscout_core::{KeyReadApproval, RevealBuffer};
use keyscout_transport::KeyCancel;
use keyscout_types::CredentialRev;
use zeroize::Zeroize;

use crate::abi::{
    KF_BUFFER_TOO_SMALL, KF_INVALID_ARGUMENT, KF_MAX_KEY_BYTES, kf_id16_t, kf_reveal_buffer_t,
    kf_status_t, status,
};
use crate::guard::{
    Checked, Count, Handle, free, give, kf_target_session_t, out, out_handle, run, shared,
};

/// The host's approval of one read together with the means to cancel that read.
pub struct kf_key_read_approval_t {
    approval: KeyReadApproval,
    timeout_ms: NonZeroU32,
    cancel: KeyCancel,
    calls: AtomicUsize,
}

impl Handle for kf_key_read_approval_t {
    fn is_unused(&self) -> bool {
        self.calls.load(Ordering::SeqCst) == 0
    }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_key_read_approval_create(
    read_id: *const kf_id16_t,
    expected_credential_rev: u64,
    timeout_ms: u32,
    out_approval: *mut *mut kf_key_read_approval_t,
) -> kf_status_t {
    run(|| {
        // SAFETY: by the caller.
        let owner = unsafe { out_handle(out_approval) }?;
        // SAFETY: by the caller.
        let read_id = *unsafe { shared(read_id) }?;
        let approval = kf_key_read_approval_t {
            approval: KeyReadApproval {
                read_id: read_id.into(),
                expected_credential_rev: CredentialRev::new(expected_credential_rev)
                    .map_err(|_| KF_INVALID_ARGUMENT)?,
            },
            timeout_ms: NonZeroU32::new(timeout_ms).ok_or(KF_INVALID_ARGUMENT)?,
            cancel: KeyCancel::new(),
            calls: AtomicUsize::new(0),
        };
        give(owner, approval);
        Ok(())
    })
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_key_read_approval_cancel(
    approval: *const kf_key_read_approval_t,
    out_cancelled: *mut u8,
) -> kf_status_t {
    run(|| {
        // SAFETY: by the caller.
        let (approval, out_cancelled) = unsafe { (shared(approval)?, out(out_cancelled)?) };
        let _call = Count::new(&approval.calls);
        // SAFETY: checked above.
        unsafe { *out_cancelled = approval.cancel.cancel().into() };
        Ok(())
    })
}

/// # Safety
/// See the header: `owner` is null, or holds null or an approval nobody uses from now on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_key_read_approval_release(
    owner: *mut *mut kf_key_read_approval_t,
) -> kf_status_t {
    // SAFETY: by the caller.
    unsafe { free(owner) }
}

/// A checked, wiped buffer of the caller. `len` stays zero until the key is complete.
struct Reveal {
    buffer: *mut kf_reveal_buffer_t,
    ptr: *mut u8,
    capacity: usize,
}

impl Reveal {
    /// # Safety
    /// `buffer` is null or valid, and describes `capacity` writable bytes.
    unsafe fn wiped(buffer: *mut kf_reveal_buffer_t) -> Checked<Self> {
        // SAFETY: by the caller.
        let buffer = unsafe { out(buffer) }?;
        // SAFETY: checked above. `len` may be uninitialised, so it is only written.
        let (ptr, capacity) = unsafe {
            (&raw mut (*buffer).len).write(0);
            ((*buffer).ptr, (*buffer).capacity)
        };
        if (ptr.is_null() && capacity != 0) || capacity > isize::MAX as usize {
            return Err(KF_INVALID_ARGUMENT);
        }
        let this = Self {
            buffer,
            ptr,
            capacity,
        };
        this.wipe();
        Ok(this)
    }

    fn wipe(&self) {
        if self.capacity != 0 {
            // SAFETY: writable by the caller of `wiped`. The first write initialises the
            // bytes, the second one cannot be left out by the compiler.
            unsafe {
                self.ptr.write_bytes(0, self.capacity);
                slice::from_raw_parts_mut(self.ptr, self.capacity).zeroize();
            }
        }
    }

    fn fill(&self, key: &[u8]) {
        // SAFETY: `get_key` checked that the longest key fits. `buffer` is valid.
        unsafe {
            ptr::copy_nonoverlapping(key.as_ptr(), self.ptr, key.len());
            (&raw mut (*self.buffer).len).write(key.len());
        }
    }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_scout_get_key_into(
    session: *mut kf_target_session_t,
    approval: *const kf_key_read_approval_t,
    buffer: *mut kf_reveal_buffer_t,
) -> kf_status_t {
    // Before anything else, so that no error leaves an older key behind.
    // SAFETY: by the caller.
    let reveal = match unsafe { Reveal::wiped(buffer) } {
        Ok(reveal) => reveal,
        Err(status) => return status,
    };
    // SAFETY: by the caller.
    let (session, approval) = match unsafe { (shared(session), shared(approval)) } {
        (Ok(session), Ok(approval)) => (session, approval),
        _ => return KF_INVALID_ARGUMENT,
    };
    let _view = Count::new(&approval.calls);
    session.call(|session| {
        // Any key must fit, or the size of the buffer would tell its length.
        if reveal.capacity < KF_MAX_KEY_BYTES as usize {
            return Err(KF_BUFFER_TOO_SMALL);
        }
        // Wiped on drop, also during a panic.
        let mut key = RevealBuffer::new();
        session
            .get_key_into(
                approval.approval,
                approval.timeout_ms,
                &approval.cancel,
                &mut key,
            )
            .map_err(status)?;
        reveal.fill(key.as_bytes());
        Ok(())
    })
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_reveal_buffer_clear(buffer: *mut kf_reveal_buffer_t) {
    // SAFETY: by the caller.
    let _ = run(|| unsafe { Reveal::wiped(buffer) }.map(|_| ()));
}
