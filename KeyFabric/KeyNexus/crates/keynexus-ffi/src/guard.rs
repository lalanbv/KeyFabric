//! What every function of the boundary goes through: pointer checks, the count of running calls
//! and living handles, and the end of a panic.

#![allow(non_camel_case_types)]

use core::mem;
use core::ptr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use keynexus_host::{LocalNexusRuntime, LocalSlotAdmin, PreparedAttempt};

use crate::abi::{
    KF_BUFFER_TOO_SMALL, KF_BUSY, KF_INVALID_ARGUMENT, KF_OK, KF_STRUCT_VERSION, KF_UNAVAILABLE,
    Sized32, kf_bytes_view_t, kf_status_t, kf_text64_t,
};

pub(crate) type Checked<T> = Result<T, kf_status_t>;

/// What a runtime's handles share.
pub(crate) struct Root {
    pub(crate) runtime: LocalNexusRuntime,
    calls: AtomicUsize,
    /// Administration handles and attempts that have not been given back.
    children: AtomicUsize,
    /// A stop has succeeded.
    pub(crate) stopped: AtomicBool,
    #[cfg(all(feature = "control", any(windows, target_os = "linux")))]
    pub(crate) control: crate::control::Place,
}

pub struct kf_nexus_t {
    root: Arc<Root>,
}

/// Fields drop in order: what the handle holds goes before it stops counting.
pub struct kf_local_admin_t {
    admin: LocalSlotAdmin,
    calls: AtomicUsize,
    child: Child,
}

pub struct kf_attempt_t {
    attempt: PreparedAttempt,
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

impl kf_nexus_t {
    pub(crate) fn new(runtime: LocalNexusRuntime) -> Self {
        Self {
            root: Arc::new(Root {
                runtime,
                calls: AtomicUsize::new(0),
                children: AtomicUsize::new(0),
                stopped: AtomicBool::new(false),
                #[cfg(all(feature = "control", any(windows, target_os = "linux")))]
                control: crate::control::Place::default(),
            }),
        }
    }

    pub(crate) fn call(&self, f: impl FnOnce(&Arc<Root>) -> Checked<()>) -> kf_status_t {
        self.root.call(|| f(&self.root))
    }
}

impl kf_local_admin_t {
    pub(crate) fn new(admin: LocalSlotAdmin, root: &Arc<Root>) -> Self {
        Self {
            admin,
            calls: AtomicUsize::new(0),
            child: Child::new(root),
        }
    }

    pub(crate) fn call(&self, f: impl FnOnce(&LocalSlotAdmin) -> Checked<()>) -> kf_status_t {
        self.call_with_root(|_, admin| f(admin))
    }

    pub(crate) fn call_with_root(
        &self,
        f: impl FnOnce(&Root, &LocalSlotAdmin) -> Checked<()>,
    ) -> kf_status_t {
        let _call = Count::new(&self.calls);
        let root = &self.child.0;
        root.call(|| f(root, &self.admin))
    }
}

impl kf_attempt_t {
    pub(crate) fn new(attempt: PreparedAttempt, root: &Arc<Root>) -> Self {
        Self {
            attempt,
            calls: AtomicUsize::new(0),
            child: Child::new(root),
        }
    }

    pub(crate) fn call(
        &self,
        f: impl FnOnce(&LocalNexusRuntime, &PreparedAttempt) -> Checked<()>,
    ) -> kf_status_t {
        let _call = Count::new(&self.calls);
        let root = &self.child.0;
        root.call(|| f(&root.runtime, &self.attempt))
    }
}

impl Root {
    /// Runs one call. After a panic the runtime takes no new ones; the emergency block, stop and
    /// destroy still work.
    pub(crate) fn call(&self, f: impl FnOnce() -> Checked<()>) -> kf_status_t {
        let _call = Count::new(&self.calls);
        contain(f).unwrap_or_else(|| {
            let _ = contain(|| {
                self.runtime.request_stop();
                Ok(())
            });
            KF_UNAVAILABLE
        })
    }
}

/// The status of a call that belongs to no runtime.
pub(crate) fn run(f: impl FnOnce() -> Checked<()>) -> kf_status_t {
    contain(f).unwrap_or(KF_UNAVAILABLE)
}

/// `None` after a panic. Its payload is leaked, because dropping it may panic again.
fn contain(f: impl FnOnce() -> Checked<()>) -> Option<kf_status_t> {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(result) => Some(result.err().unwrap_or(KF_OK)),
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

impl Handle for kf_nexus_t {
    fn is_unused(&self) -> bool {
        self.root.stopped.load(Ordering::SeqCst)
            && self.root.children.load(Ordering::SeqCst) == 0
            && self.root.calls.load(Ordering::SeqCst) == 0
    }
}

impl Handle for kf_local_admin_t {
    fn is_unused(&self) -> bool {
        self.calls.load(Ordering::SeqCst) == 0
    }
}

impl Handle for kf_attempt_t {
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

pub(crate) fn text(text: &kf_text64_t) -> Checked<&str> {
    text.as_str().ok_or(KF_INVALID_ARGUMENT)
}

/// A flag of the caller. Anything but 0 and 1 is a mistake, such as memory that was never set.
pub(crate) const fn flag(value: u8) -> Checked<bool> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(KF_INVALID_ARGUMENT),
    }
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
    fn set(&self, mut value: T) {
        // SAFETY: the header was checked by `new`.
        value.set_header(unsafe { self.0.cast::<u32>().read() });
        // SAFETY: valid for writes, see `new`.
        unsafe { self.0.write(value) };
    }

    /// Fills in a copy and stores it at once.
    pub(crate) fn update(&self, f: impl FnOnce(&mut T)) {
        // SAFETY: `new` has initialised every byte.
        let mut value = unsafe { self.0.read() };
        f(&mut value);
        self.set(value);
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

/// The caller's array. It may be null if it is empty.
///
/// # Safety
/// `items` is valid for reading `count` items during `'a`, or `count` is zero.
pub(crate) unsafe fn items<'a, T>(items: *const T, count: usize) -> Checked<&'a [T]> {
    if count == 0 {
        return Ok(&[]);
    }
    // SAFETY: by the caller.
    let first = unsafe { shared(items) }?;
    if count > isize::MAX as usize / size_of::<T>() {
        return Err(KF_INVALID_ARGUMENT);
    }
    // SAFETY: by the caller, and the length is in range.
    Ok(unsafe { core::slice::from_raw_parts(ptr::from_ref(first), count) })
}

/// Checks and clears the caller's array. It may be null if it has no room.
///
/// # Safety
/// `items` is valid for writing `capacity` items, or `capacity` is zero.
#[cfg(all(feature = "control", any(windows, target_os = "linux")))]
pub(crate) unsafe fn out_items<T>(items: *mut T, capacity: usize) -> Checked<()> {
    if capacity == 0 {
        return Ok(());
    }
    // SAFETY: by the caller.
    unsafe { out(items) }?;
    if capacity > isize::MAX as usize / size_of::<T>() {
        return Err(KF_INVALID_ARGUMENT);
    }
    // SAFETY: by the caller, and the length is in range.
    unsafe { clear(items, capacity) };
    Ok(())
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
    use keynexus_host::NexusBuilder;
    use keynexus_types::ApplicationId;

    use super::*;
    use crate::abi::{KF_STOPPED, status};
    use crate::host::{kf_nexus_destroy, kf_nexus_stop};

    fn nexus() -> *mut kf_nexus_t {
        let builder = NexusBuilder::new(ApplicationId::new("ffi-guard").unwrap());
        let runtime = builder.start_local().unwrap().runtime;
        Box::into_raw(Box::new(kf_nexus_t::new(runtime)))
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
        let mut nexus = nexus();
        // SAFETY: just created.
        let handle = unsafe { &*nexus };
        let bomb = handle.call(|_| std::panic::panic_any(Bomb));
        assert_eq!(bomb, KF_UNAVAILABLE);
        assert_eq!(handle.root.calls.load(Ordering::SeqCst), 0);
        let late = handle.call(|root| root.runtime.subscribe().map(drop).map_err(status));
        assert_eq!(late, KF_STOPPED);
        // SAFETY: living handle and valid owner.
        unsafe {
            // The caller has not stopped it yet.
            assert_eq!(kf_nexus_destroy(&mut nexus), KF_BUSY);
            assert_eq!(kf_nexus_stop(nexus, 1_000), KF_OK);
            assert_eq!(kf_nexus_destroy(&mut nexus), KF_OK);
        }
        assert!(nexus.is_null());
    }

    #[test]
    fn a_running_call_and_a_living_child_keep_the_runtime() {
        let mut nexus = nexus();
        // SAFETY: just created.
        let root = Arc::clone(unsafe { &(*nexus).root });
        // SAFETY: living handle and valid owner. No reference outlives the handle.
        unsafe {
            assert_eq!(kf_nexus_stop(nexus, 1_000), KF_OK);
            {
                let _call = Count::new(&root.calls);
                assert_eq!(kf_nexus_destroy(&mut nexus), KF_BUSY);
            }
            {
                let _child = Child::new(&root);
                assert_eq!(kf_nexus_destroy(&mut nexus), KF_BUSY);
            }
            assert_eq!(kf_nexus_destroy(&mut nexus), KF_OK);
        }
    }
}
