//! How a stop waits: woken by whatever ends, and never longer than its time limit.

use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError, Weak};
use std::thread::Thread;
use std::time::Duration;

use super::lock;
use crate::exchange::Deadline;

/// Wakes the threads that wait in [`StopLimit::wait_for`].
#[derive(Default)]
pub(super) struct Progress {
    waiters: Mutex<Arc<Waiters>>,
    active: AtomicUsize,
}

/// Maximum number of parked stop callers per runtime. Extra callers recheck within their
/// existing deadline without consuming a registration or treating saturation as completion.
const MAX_STOP_WAITERS: usize = 16;
type Waiters = Vec<Weak<Thread>>;

impl Progress {
    /// To be called after the change. A waiting thread looks again once it is listed, so it
    /// either sees the change or is woken. Every holder of the list wakes current waiters
    /// after unlocking, including when this notification cannot acquire it.
    pub(super) fn notify(&self) {
        drop(self.try_access());
    }

    #[cfg(test)]
    pub(super) fn hold(&self) -> impl Drop + '_ {
        self.try_access().expect("test holds the waiter list")
    }

    /// Lists this thread until the result is dropped, which never waits for the list. `None`
    /// if somebody else has the list right now or all registrations are occupied.
    fn listen(&self) -> Option<Registration<'_>> {
        if self.active.load(Ordering::SeqCst) >= MAX_STOP_WAITERS {
            return None;
        }
        let mut access = self.try_access()?;
        access.remove_retired();
        let threads = access.waiters();
        if threads.len() >= MAX_STOP_WAITERS
            || self.active.load(Ordering::SeqCst) >= MAX_STOP_WAITERS
        {
            return None;
        }
        let thread = Arc::new(std::thread::current());
        Arc::make_mut(threads).push(Arc::downgrade(&thread));
        self.active.fetch_add(1, Ordering::SeqCst);
        Some(Registration {
            progress: self,
            thread: Some(thread),
        })
    }

    /// Acquires the waiter list without waiting, with responsibility for waking on release.
    fn try_access(&self) -> Option<WakeOnRelease<'_>> {
        let threads = match self.waiters.try_lock() {
            Ok(threads) => threads,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => return None,
        };
        Some(WakeOnRelease(Some(threads)))
    }
}

/// Owns a live registration. Dropping it invalidates the weak entry before any cleanup attempt.
struct Registration<'a> {
    progress: &'a Progress,
    thread: Option<Arc<Thread>>,
}

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        self.thread = None;
        self.progress.active.fetch_sub(1, Ordering::SeqCst);
        drop(self.progress.try_access());
    }
}

struct WakeOnRelease<'a>(Option<MutexGuard<'a, Arc<Waiters>>>);

impl WakeOnRelease<'_> {
    fn waiters(&mut self) -> &mut Arc<Waiters> {
        self.0.as_deref_mut().expect("holding the waiter list")
    }

    /// Drops retired entries without copying the snapshot when nothing has retired. A retire
    /// racing with this sweep is still reclaimable by the next access and counts toward the cap.
    fn remove_retired(&mut self) {
        let threads = self.waiters();
        if threads.iter().any(|thread| thread.strong_count() == 0) {
            Arc::make_mut(threads).retain(|thread| thread.strong_count() > 0);
        }
    }
}

impl Drop for WakeOnRelease<'_> {
    fn drop(&mut self) {
        // No new waiter can register while this is held. A notifier that finds us holding
        // the lock can leave: the snapshot is woken only after the lock is free.
        self.remove_retired();
        let threads = self.0.take().expect("holding the waiter list");
        let snapshot = Arc::clone(&threads);
        drop(threads);
        for thread in snapshot.iter().filter_map(Weak::upgrade) {
            thread.unpark();
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    /// A timeout releases its registration even when nothing else reports progress.
    #[test]
    fn repeated_timeouts_retire_waiters_without_an_external_notification() {
        let progress = Progress::default();
        let expired = Arc::new(AtomicBool::new(false));
        for _attempt in 0..64 {
            expired.store(false, Ordering::SeqCst);
            let (check, advance) = (Arc::clone(&expired), Arc::clone(&expired));
            let limit = StopLimit {
                left: Box::new(move || {
                    (!check.load(Ordering::SeqCst)).then_some(Duration::from_micros(900))
                }),
                park: Box::new(move |_| advance.store(true, Ordering::SeqCst)),
                waited: AtomicBool::new(false),
            };
            assert!(!limit.wait_for(&progress, || false));
            assert!(expired.load(Ordering::SeqCst));
            assert!(
                lock(&progress.waiters).is_empty(),
                "retained retired waiter"
            );
        }
    }

    /// A full list does not falsely complete a stop or park an unregistered caller.
    #[test]
    fn saturation_preserves_the_deadline_and_allows_new_registrations_after_retirement() {
        let progress = Progress::default();
        let mut occupied: Vec<_> = (0..MAX_STOP_WAITERS)
            .map(|_| progress.listen().expect("space for a registration"))
            .collect();
        let deadline_reads = Arc::new(AtomicUsize::new(0));
        let readings = Arc::clone(&deadline_reads);
        let limit = StopLimit {
            left: Box::new(move || {
                (readings.fetch_add(1, Ordering::SeqCst) < 3).then_some(Duration::from_micros(900))
            }),
            park: Box::new(|_| panic!("an unregistered caller cannot park")),
            waited: AtomicBool::new(false),
        };
        assert!(progress.listen().is_none());
        assert!(!limit.wait_for(&progress, || false));
        assert_eq!(deadline_reads.load(Ordering::SeqCst), 4);
        assert!(limit.waited.load(Ordering::SeqCst));
        assert_eq!(lock(&progress.waiters).len(), MAX_STOP_WAITERS);
        drop(occupied.pop());
        assert!(progress.listen().is_some());
        drop(occupied);
        assert!(lock(&progress.waiters).is_empty());
    }

    /// Contending retirements finish before the owner releases and reclaims their entries.
    #[test]
    fn more_than_one_waiter_can_retire_while_the_list_is_held() {
        let progress = &Progress::default();
        let timeout = Duration::from_secs(2);
        std::thread::scope(|scope| {
            let mut waiting = Vec::new();
            for _caller in 0..2 {
                let (registered, ready) = mpsc::channel();
                let (release, leave) = mpsc::channel();
                let (released, finished) = mpsc::channel();
                scope.spawn(move || {
                    let registration = progress.listen().expect("space for a registration");
                    registered.send(()).unwrap();
                    if leave.recv_timeout(timeout * 3).is_ok() {
                        drop(registration);
                        released.send(()).unwrap();
                    }
                });
                ready.recv_timeout(timeout).unwrap();
                waiting.push((release, finished));
            }
            assert_eq!(lock(&progress.waiters).len(), 2);
            let holder = progress.hold();
            for (release, _) in &waiting {
                release.send(()).unwrap();
            }
            let retired: Vec<_> = waiting
                .iter()
                .map(|(_, finished)| finished.recv_timeout(timeout))
                .collect();
            drop(holder);
            assert_eq!(retired, [Ok(()), Ok(())]);
            assert!(lock(&progress.waiters).is_empty());
        });
    }

    #[test]
    fn a_list_holder_wakes_waiters_when_a_notifier_cannot_take_it() {
        let progress = &Progress::default();
        let finished = &AtomicBool::new(false);
        let entered = AtomicBool::new(false);
        let timeout = Duration::from_secs(2);
        std::thread::scope(|scope| {
            let (about_to_park, parked) = mpsc::channel();
            let (done, result) = mpsc::channel();
            scope.spawn(move || {
                let limit = StopLimit {
                    park: Box::new(move |left| {
                        if !entered.swap(true, Ordering::SeqCst) {
                            std::thread::park_timeout(Duration::ZERO);
                            about_to_park.send(()).unwrap();
                        }
                        std::thread::park_timeout(left);
                    }),
                    ..StopLimit::after(timeout * 3)
                };
                done.send(limit.wait_for(progress, || finished.load(Ordering::SeqCst)))
                    .unwrap();
            });
            parked.recv_timeout(timeout).unwrap();
            let editor = progress.hold();
            finished.store(true, Ordering::SeqCst);
            let (notified, notification) = mpsc::channel();
            scope.spawn(move || {
                progress.notify();
                notified.send(()).unwrap();
            });
            let before_release = notification.recv_timeout(timeout);
            drop(editor);
            assert_eq!(before_release, Ok(()), "notifier while the list is held");
            assert_eq!(result.recv_timeout(timeout), Ok(true));
        });
    }
}
