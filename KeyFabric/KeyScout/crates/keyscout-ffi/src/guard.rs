//! What every function of the boundary goes through: pointer checks, the count of running calls
//! and living handles, and the end of a panic.

#![allow(non_camel_case_types)]

use core::mem;
use core::ptr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use keyscout_transport::{Pairing, Scout, ScoutError, ScoutSession};

use crate::abi::{
    KF_BUFFER_TOO_SMALL, KF_BUSY, KF_INVALID_ARGUMENT, KF_OK, KF_STRUCT_VERSION, KF_UNAVAILABLE,
    Sized32, kf_bytes_view_t, kf_status_t, status,
};

pub(crate) type Checked<T> = Result<T, kf_status_t>;

/// What a runtime's handles share.
pub(crate) struct Root {
    pub(crate) scout: Scout,
    calls: AtomicUsize,
    /// Pairings and sessions that have not been released.
    children: AtomicUsize,
    /// A stop has succeeded.
    pub(crate) stopped: AtomicBool,
}

pub struct kf_scout_t {
    pub(crate) root: Arc<Root>,
}

/// Fields drop in order: what the handle holds goes before it stops counting.
pub struct kf_pairing_t {
    pub(crate) pairing: Pairing,
    calls: AtomicUsize,
    pub(crate) child: Child,
}

pub struct kf_target_session_t {
    pub(crate) session: ScoutSession,
    calls: AtomicUsize,
    child: Child,
}

/// Counts one living handle.
pub(crate) struct Child(pub(crate) Arc<Root>);

impl Child {
    pub(crate) fn new(root: &Arc<Root>) -> Self {
        root.children.fetch_add(1, Ordering::SeqCst);
        Self(Arc::clone(root))
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        self.0.children.fetch_sub(1, Ordering::SeqCst);
    }
}

pub(crate) struct Count<'a>(&'a AtomicUsize);

impl<'a> Count<'a> {
    pub(crate) fn new(calls: &'a AtomicUsize) -> Self {
        calls.fetch_add(1, Ordering::SeqCst);
        Self(calls)
    }
}

impl Drop for Count<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl kf_scout_t {
    pub(crate) fn new(scout: Scout) -> Self {
        Self {
            root: Arc::new(Root {
                scout,
                calls: AtomicUsize::new(0),
                children: AtomicUsize::new(0),
                stopped: AtomicBool::new(false),
            }),
        }
    }

    pub(crate) fn call(&self, f: impl FnOnce(&Arc<Root>) -> Checked<()>) -> kf_status_t {
        self.call_or(KF_UNAVAILABLE, f)
    }

    /// `panicked` is the status after a panic: a write may have been sent by then.
    pub(crate) fn call_or(
        &self,
        panicked: kf_status_t,
        f: impl FnOnce(&Arc<Root>) -> Checked<()>,
    ) -> kf_status_t {
        self.root.call(panicked, || f(&self.root))
    }

    fn is_free(&self) -> bool {
        self.root.stopped.load(Ordering::SeqCst)
            && self.root.children.load(Ordering::SeqCst) == 0
            && self.root.calls.load(Ordering::SeqCst) == 0
    }
}

impl kf_pairing_t {
    pub(crate) fn new(pairing: Pairing, root: &Arc<Root>) -> Self {
        Self {
            pairing,
            calls: AtomicUsize::new(0),
            child: Child::new(root),
        }
    }

    pub(crate) fn call(&self, f: impl FnOnce(&Pairing) -> Checked<()>) -> kf_status_t {
        let _call = Count::new(&self.calls);
        self.child.0.call(KF_UNAVAILABLE, || f(&self.pairing))
    }
}

impl kf_target_session_t {
    pub(crate) fn new(session: ScoutSession, root: &Arc<Root>) -> Self {
        Self {
            session,
            calls: AtomicUsize::new(0),
            child: Child::new(root),
        }
    }

    pub(crate) fn call(&self, f: impl FnOnce(&ScoutSession) -> Checked<()>) -> kf_status_t {
        self.call_or(KF_UNAVAILABLE, f)
    }

    /// `panicked` is the status after a panic: a write may have been sent by then.
    pub(crate) fn call_or(
        &self,
        panicked: kf_status_t,
        f: impl FnOnce(&ScoutSession) -> Checked<()>,
    ) -> kf_status_t {
        let _call = self.count();
        self.child.0.call(panicked, || f(&self.session))
    }

    /// Keeps the handle from being released, for a call that is not one of its own.
    pub(crate) fn count(&self) -> Count<'_> {
        Count::new(&self.calls)
    }
}

impl Root {
    /// Runs one call. After a panic the runtime takes no new ones; stop and destroy still work.
    fn call(&self, panicked: kf_status_t, f: impl FnOnce() -> Checked<()>) -> kf_status_t {
        let _call = Count::new(&self.calls);
        contain(f).unwrap_or_else(|| {
            let _ = contain(|| self.scout.stop(Duration::ZERO));
            panicked
        })
    }
}

/// The status of a call that belongs to no runtime.
pub(crate) fn run(f: impl FnOnce() -> Checked<()>) -> kf_status_t {
    contain(f).unwrap_or(KF_UNAVAILABLE)
}

trait Status {
    fn status(self) -> kf_status_t;
}

impl Status for Checked<()> {
    fn status(self) -> kf_status_t {
        self.err().unwrap_or(KF_OK)
    }
}

impl Status for Result<(), ScoutError> {
    fn status(self) -> kf_status_t {
        self.map_err(status).status()
    }
}

/// `None` after a panic. Its payload is leaked, because dropping it may panic again.
fn contain<R: Status>(f: impl FnOnce() -> R) -> Option<kf_status_t> {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(result) => Some(result.status()),
        Err(payload) => {
            mem::forget(payload);
            None
        }
    }
}

/// A handle type that can be given up while nothing uses it.
pub(crate) trait Handle {
    fn is_unused(&self) -> bool;
}

impl Handle for kf_scout_t {
    fn is_unused(&self) -> bool {
        self.is_free()
    }
}

impl Handle for kf_pairing_t {
    fn is_unused(&self) -> bool {
        self.calls.load(Ordering::SeqCst) == 0
    }
}

impl Handle for kf_target_session_t {
    fn is_unused(&self) -> bool {
        self.calls.load(Ordering::SeqCst) == 0
    }
}

/// Frees the handle and empties `owner`, or leaves both as they are and returns `KF_BUSY`. An
/// owner that is already empty is fine.
///
/// # Safety
/// `owner` is null or valid, and `*owner` is null or a handle from [`give`] that nobody uses
/// from now on.
pub(crate) unsafe fn free<T: Handle>(owner: *mut *mut T) -> kf_status_t {
    run(|| {
        // SAFETY: by the caller.
        let owner = unsafe { out(owner) }?;
        // SAFETY: checked above.
        let handle = unsafe { *owner };
        if handle.is_null() {
            return Ok(());
        }
        // SAFETY: a living handle by the caller.
        if !unsafe { shared(handle) }?.is_unused() {
            return Err(KF_BUSY);
        }
        // SAFETY: checked above. Emptied first, so that a panic below cannot free it twice.
        unsafe { *owner = ptr::null_mut() };
        // SAFETY: it came from `Box::into_raw` and has no other user.
        drop(unsafe { Box::from_raw(handle) });
        Ok(())
    })
}

/// Hands `handle` to the caller.
pub(crate) fn give<T>(owner: *mut *mut T, handle: T) {
    // SAFETY: every caller has passed `owner` through `out_handle`.
    unsafe { *owner = Box::into_raw(Box::new(handle)) };
}

/// # Safety
/// `pointer` is null or valid for reads during `'a`.
pub(crate) unsafe fn shared<'a, T>(pointer: *const T) -> Checked<&'a T> {
    if pointer.is_null() {
        return Err(KF_INVALID_ARGUMENT);
    }
    if !pointer.is_aligned() {
        return Err(KF_INVALID_ARGUMENT);
    }
    // SAFETY: by the caller.
    Ok(unsafe { &*pointer })
}

/// Only checks; the memory may be uninitialised.
///
/// # Safety
/// `pointer` is null or valid for writes.
pub(crate) unsafe fn out<T>(pointer: *mut T) -> Checked<*mut T> {
    if pointer.is_null() {
        return Err(KF_INVALID_ARGUMENT);
    }
    if !pointer.is_aligned() {
        return Err(KF_INVALID_ARGUMENT);
    }
    Ok(pointer)
}

/// Empties the place for a new handle, so that it never keeps an old value after an error.
///
/// # Safety
/// `owner` is null or valid for writes.
pub(crate) unsafe fn out_handle<T>(owner: *mut *mut T) -> Checked<*mut *mut T> {
    // SAFETY: by the caller.
    let owner = unsafe { out(owner) }?;
    // SAFETY: checked above.
    unsafe { *owner = ptr::null_mut() };
    Ok(owner)
}

/// # Safety
/// The view describes memory that is readable during `'a`, unless it is null.
pub(crate) unsafe fn bytes<'a>(view: kf_bytes_view_t) -> Checked<&'a [u8]> {
    if view.len == 0 {
        return Ok(&[]);
    }
    if view.ptr.is_null() || view.len > isize::MAX as usize {
        return Err(KF_INVALID_ARGUMENT);
    }
    // SAFETY: by the caller, and the length is in range.
    Ok(unsafe { core::slice::from_raw_parts(view.ptr, view.len) })
}

/// A writable structure whose header says that the caller knows this version.
pub(crate) struct Versioned<T>(*mut T);

impl<T: Sized32> Versioned<T> {
    /// Checks the header and clears everything behind it.
    ///
    /// # Safety
    /// `pointer` is null or valid for reading the header and for writing `size` bytes.
    pub(crate) unsafe fn new(pointer: *mut T) -> Checked<Self> {
        // SAFETY: by the caller.
        let pointer = unsafe { out(pointer) }?;
        // SAFETY: by the caller.
        unsafe { check_header(pointer) }?;
        let this = Self(pointer);
        // SAFETY: zero is valid for every `Sized32`.
        this.set(unsafe { mem::zeroed() });
        Ok(this)
    }

    /// Bytes behind the known part stay untouched, and so does `size`.
    pub(crate) fn set(&self, mut value: T) {
        // SAFETY: the header was checked by `new`.
        value.set_header(unsafe { self.0.cast::<u32>().read() });
        // SAFETY: valid for writes, see `new`.
        unsafe { self.0.write(value) };
    }
}

/// Reads a structure the caller filled in.
///
/// # Safety
/// `pointer` is null or valid for reading `size` bytes.
pub(crate) unsafe fn versioned<T: Sized32>(pointer: *const T) -> Checked<T> {
    if pointer.is_null() {
        return Err(KF_INVALID_ARGUMENT);
    }
    if !pointer.is_aligned() {
        return Err(KF_INVALID_ARGUMENT);
    }
    // SAFETY: by the caller.
    unsafe { check_header(pointer) }?;
    // SAFETY: at least as large as `T`.
    Ok(unsafe { pointer.read() })
}

/// # Safety
/// `pointer` is valid for reading the header.
unsafe fn check_header<T: Sized32>(pointer: *const T) -> Checked<()> {
    // SAFETY: by the caller; both members come first.
    let [size, version] = unsafe { pointer.cast::<[u32; 2]>().read() };
    if size as usize >= size_of::<T>() && version == KF_STRUCT_VERSION {
        Ok(())
    } else {
        Err(KF_INVALID_ARGUMENT)
    }
}

/// Zeroes the caller's memory before it is used.
///
/// # Safety
/// `items` is valid for writing `capacity` items, or `capacity` is zero.
pub(crate) unsafe fn clear<T>(items: *mut T, capacity: usize) {
    if capacity != 0 {
        // SAFETY: by the caller.
        unsafe { items.write_bytes(0, capacity) };
    }
}

/// Copies `text` out after clearing the buffer. One that is too small stays empty and learns the
/// needed length.
///
/// # Safety
/// `buffer` is null or valid for writing `capacity` bytes, `out_len` is null or valid.
pub(crate) unsafe fn copy_out(
    text: &[u8],
    buffer: *mut u8,
    capacity: usize,
    out_len: *mut usize,
) -> Checked<()> {
    // SAFETY: by the caller.
    let out_len = unsafe { out(out_len) }?;
    if buffer.is_null() && capacity != 0 {
        return Err(KF_INVALID_ARGUMENT);
    }
    // SAFETY: checked above.
    unsafe {
        *out_len = text.len();
        clear(buffer, capacity);
    }
    if capacity < text.len() {
        return Err(KF_BUFFER_TOO_SMALL);
    }
    if !text.is_empty() {
        // SAFETY: `capacity` suffices, and the source is not the caller's memory.
        unsafe { ptr::copy_nonoverlapping(text.as_ptr(), buffer, text.len()) };
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use keyscout_core::{RuntimeId, TrustedTarget};
    use keyscout_transport::ScoutBuilder;
    use keyscout_types::{Id16, ProfileId};

    use super::*;
    use crate::abi::{KF_STOPPED, KF_UNKNOWN_RESULT};
    use crate::clock::SystemClock;
    use crate::scout::{kf_pairing_release, kf_scout_destroy, kf_scout_stop, kf_scout_tidy};

    fn target() -> TrustedTarget {
        TrustedTarget {
            runtime: RuntimeId {
                instance_id: Id16::from_bytes([1; 16]),
                epoch: Id16::from_bytes([2; 16]),
            },
            profile_id: ProfileId::new("prod.main").unwrap(),
            slot_id: Id16::from_bytes([3; 16]),
        }
    }

    /// A payload that panics once more when it is dropped.
    struct Bomb;

    impl Drop for Bomb {
        fn drop(&mut self) {
            panic!("dropped");
        }
    }

    #[test]
    fn a_panic_ends_the_runtime_and_nothing_else() {
        let scout = ScoutBuilder::new(Arc::new(SystemClock)).build().unwrap();
        let mut scout = Box::into_raw(Box::new(kf_scout_t::new(scout)));
        // SAFETY: just created.
        let handle = unsafe { &*scout };
        let pairing = handle.root.scout.begin_pairing(target()).unwrap();
        let mut pairing = Box::into_raw(Box::new(kf_pairing_t::new(pairing, &handle.root)));

        let bomb = || handle.call(|_| std::panic::panic_any(Bomb));
        assert_eq!(bomb(), KF_UNAVAILABLE);
        assert!(handle.root.scout.is_stopping());
        assert_eq!(handle.root.calls.load(Ordering::SeqCst), 0);
        // The status a write reports, since it may have been sent.
        assert_eq!(
            handle.root.call(KF_UNKNOWN_RESULT, || panic!("again")),
            KF_UNKNOWN_RESULT
        );
        let begin = handle.call(|root| {
            root.scout.begin_pairing(target()).map_err(status)?;
            Ok(())
        });
        assert_eq!(begin, KF_STOPPED);

        // SAFETY: living handles and valid owners.
        unsafe {
            assert_eq!(kf_scout_tidy(scout), KF_OK);
            // Not stopped by the caller yet, then a pairing is left.
            assert_eq!(kf_scout_destroy(&mut scout), KF_BUSY);
            assert_eq!(kf_scout_stop(scout, 1_000), KF_OK);
            assert_eq!(kf_scout_destroy(&mut scout), KF_BUSY);
            assert_eq!(kf_pairing_release(&mut pairing), KF_OK);
            assert_eq!(kf_scout_destroy(&mut scout), KF_OK);
        }
        assert!(scout.is_null() && pairing.is_null());
    }

    #[test]
    fn a_running_call_keeps_its_handles() {
        let scout = ScoutBuilder::new(Arc::new(SystemClock)).build().unwrap();
        let mut scout = Box::into_raw(Box::new(kf_scout_t::new(scout)));
        // SAFETY: just created.
        let root = Arc::clone(unsafe { &(*scout).root });
        let pairing = root.scout.begin_pairing(target()).unwrap();
        let mut pairing = Box::into_raw(Box::new(kf_pairing_t::new(pairing, &root)));
        // SAFETY: living handles and valid owners. No reference outlives its handle.
        unsafe {
            let during = (*pairing).call(|_| {
                let mut same = pairing;
                assert_eq!(kf_pairing_release(&mut same), KF_BUSY);
                assert_eq!(same, pairing);
                Ok(())
            });
            assert_eq!(during, KF_OK);
            assert_eq!(kf_pairing_release(&mut pairing), KF_OK);
            assert_eq!(kf_scout_stop(scout, 1_000), KF_OK);
            {
                let _call = Count::new(&root.calls);
                assert_eq!(kf_scout_destroy(&mut scout), KF_BUSY);
            }
            assert_eq!(kf_scout_destroy(&mut scout), KF_OK);
        }
    }
}
