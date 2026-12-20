//! How a stop waits: woken by whatever ends, and never longer than its time limit.

use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError, Weak};
use std::thread::Thread;
use std::time::Duration;

use super::lock;
use crate::exchange::Deadline;

/// Wakes the threads that wait in [`StopLimit::wait_for`].
#[derive(Default)]
pub(super) struct Progress(Mutex<Vec<Weak<Thread>>>);

impl Progress {
    /// To be called after the change. A waiting thread looks again once it is listed, so it
    /// either sees the change or is woken here.
    pub(super) fn notify(&self) {
        lock(&self.0).retain(|thread| thread.upgrade().inspect(|t| t.unpark()).is_some());
    }

    #[cfg(test)]
    pub(super) fn hold(&self) -> impl Drop + '_ {
        lock(&self.0)
    }

    /// Lists this thread until the result is dropped, which takes no lock. `None` if somebody
    /// else has the list right now.
    fn listen(&self) -> Option<Arc<Thread>> {
        let mut threads = match self.0.try_lock() {
            Ok(threads) => threads,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => return None,
        };
        let thread = Arc::new(std::thread::current());
        threads.push(Arc::downgrade(&thread));
        Some(thread)
    }
}

/// The time limit all parts of a stop share. It does not matter as long as nothing had to be
/// waited for. After the first wait, whatever ends past the deadline is too late, in that part
/// and in every later one.
pub(super) struct StopLimit {
    /// What is left until the deadline, if anything.
    pub(super) left: Box<dyn Fn() -> Option<Duration> + Send + Sync>,
    /// Waits at most this long, but returns when the thread is unparked.
    pub(super) park: Box<dyn Fn(Duration) + Send + Sync>,
    pub(super) waited: AtomicBool,
}

impl StopLimit {
    pub(super) fn after(timeout: Duration) -> Self {
        let deadline = Deadline::after(timeout);
        Self {
            left: Box::new(move || deadline.remaining().ok()),
            park: Box::new(std::thread::park_timeout),
            waited: AtomicBool::new(false),
        }
    }

    /// For a caller that has to wait now.
    fn left_to_wait(&self) -> Option<Duration> {
        self.waited.store(true, Ordering::SeqCst);
        (self.left)()
    }

    pub(super) fn is_kept(&self) -> bool {
        !self.waited.load(Ordering::SeqCst) || (self.left)().is_some()
    }

    /// Asks `done` now and after every progress until it holds or the time is up. Returns
    /// whether it held in time. `done` must neither block nor cause progress while it does not
    /// hold. A condition variable would not do: it only returns once it has its lock back,
    /// however long that takes.
    pub(super) fn wait_for(&self, progress: &Progress, mut done: impl FnMut() -> bool) -> bool {
        let mut listed = None;
        while !done() {
            let Some(left) = self.left_to_wait() else {
                return false;
            };
            if listed.is_some() {
                (self.park)(left);
            } else {
                // Ask once more before the first pause: it may have ended before the listing.
                listed = progress.listen();
                if listed.is_none() {
                    std::thread::yield_now();
                }
            }
        }
        self.is_kept()
    }
}

/// A value that a stop may have to wait for. Giving it back counts as progress.
pub(super) struct Watched<T> {
    value: Mutex<T>,
    progress: Arc<Progress>,
}

impl<T> Watched<T> {
    pub(super) fn new(value: T, progress: &Arc<Progress>) -> Self {
        Self {
            value: Mutex::new(value),
            progress: Arc::clone(progress),
        }
    }

    pub(super) fn lock(&self) -> Held<'_, T> {
        self.held(lock(&self.value))
    }

    /// `None` if somebody else has it now. With `true` if the last one to have it panicked;
    /// this is told only once.
    pub(super) fn try_lock(&self) -> Option<(Held<'_, T>, bool)> {
        match self.value.try_lock() {
            Ok(guard) => Some((self.held(guard), false)),
            Err(TryLockError::WouldBlock) => None,
            Err(TryLockError::Poisoned(poisoned)) => {
                self.value.clear_poison();
                Some((self.held(poisoned.into_inner()), true))
            }
        }
    }

    /// Waiting for somebody else to give it back counts as waiting too.
    pub(super) fn lock_within(&self, limit: &StopLimit) -> Option<Held<'_, T>> {
        let mut held = None;
        let in_time = limit.wait_for(&self.progress, || {
            held = self.try_lock();
            held.is_some()
        });
        held.filter(|_| in_time).map(|(held, _)| held)
    }

    fn held<'a>(&'a self, guard: MutexGuard<'a, T>) -> Held<'a, T> {
        Held {
            guard: Some(guard),
            progress: &self.progress,
        }
    }
}

pub(super) struct Held<'a, T> {
    /// Present until the drop.
    guard: Option<MutexGuard<'a, T>>,
    progress: &'a Progress,
}

impl<T> Deref for Held<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.guard.as_ref().expect("held")
    }
}

impl<T> DerefMut for Held<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        self.guard.as_mut().expect("held")
    }
}

impl<T> Drop for Held<'_, T> {
    fn drop(&mut self) {
        // Given back first, then told.
        self.guard = None;
        self.progress.notify();
    }
}
