//! How a stop waits: woken by whatever ends, and never longer than its time limit.

use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::thread::Thread;
use std::time::Duration;

use super::lock;
use crate::exchange::Deadline;

/// Wakes the threads that wait in [`StopLimit::wait_for`].
pub(super) struct Progress {
    waiters: Mutex<Waiters>,
    // 仅持表锁的一方可置位。等待者退出时只清自己的位，无须再次等待表锁。
    active: AtomicU16,
}

/// Maximum number of parked stop callers per runtime. Extra callers recheck within their
/// existing deadline without consuming a registration or treating saturation as completion.
const MAX_STOP_WAITERS: usize = u16::BITS as usize;

/// <summary>每个运行期共享一张固定表。present 记录已存的句柄，active 记录尚未退出的调用。</summary>
#[derive(Default)]
struct Waiters {
    threads: [Option<Thread>; MAX_STOP_WAITERS],
    present: u16,
}

impl Default for Progress {
    /// <summary>在建立运行期时初始化等待表及延迟创建的系统锁，首次登记不承担初始化成本。</summary>
    fn default() -> Self {
        let waiters = Mutex::new(Waiters::default());
        drop(waiters.try_lock());
        Self {
            waiters,
            active: AtomicU16::new(0),
        }
    }
}

impl Progress {
    /// <summary>报告进展，表锁被占用时由持锁方接手唤醒。</summary>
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

    /// <summary>在固定表中登记当前线程，满员或争用时交给原有截止循环重试。</summary>
    /// Lists this thread until the result is dropped, which never waits for the list. `None`
    /// if somebody else has the list right now or all registrations are occupied.
    fn listen(&self) -> Option<Registration<'_>> {
        if self.active.load(Ordering::SeqCst) == u16::MAX {
            return None;
        }
        let mut access = self.try_access()?;
        let active = self.active.load(Ordering::SeqCst);
        if active == u16::MAX {
            return None;
        }

        // 选槽与发布由同一把锁串行化。旧登记清位后不再访问槽，可直接替换尚未回收的句柄。
        let index = active.trailing_ones() as usize;
        let bit = 1_u16 << index;
        let slots = access.waiters();
        slots.threads[index] = Some(std::thread::current());
        slots.present |= bit;
        // 其他槽可能并发退出，不能把选槽时读到的整张位图写回。
        self.active.fetch_or(bit, Ordering::SeqCst);
        Some(Registration {
            progress: self,
            bit,
        })
    }

    /// <summary>非阻塞地取得等待表，退出访问时统一处理回收和通知。</summary>
    /// Acquires the waiter list without waiting, with responsibility for waking on release.
    fn try_access(&self) -> Option<WakeOnRelease<'_>> {
        let threads = match self.waiters.try_lock() {
            Ok(threads) => threads,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => return None,
        };
        Some(WakeOnRelease {
            guard: Some(threads),
            active: &self.active,
        })
    }
}

/// Owns a live registration. Dropping it invalidates the slot before any cleanup attempt.
struct Registration<'a> {
    progress: &'a Progress,
    bit: u16,
}

impl Drop for Registration<'_> {
    /// <summary>先交还名额。后续清理只读当前位图，不能误删复用同一槽的新登记。</summary>
    fn drop(&mut self) {
        self.progress.active.fetch_and(!self.bit, Ordering::SeqCst);
        drop(self.progress.try_access());
    }
}

struct WakeOnRelease<'a> {
    guard: Option<MutexGuard<'a, Waiters>>,
    active: &'a AtomicU16,
}

impl WakeOnRelease<'_> {
    /// <summary>只在持锁时读写线程句柄。</summary>
    fn waiters(&mut self) -> &mut Waiters {
        self.guard.as_deref_mut().expect("holding the waiter list")
    }
}

impl Drop for WakeOnRelease<'_> {
    /// <summary>在锁内清理已退出的登记并取得固定快照，在释放锁之后唤醒线程。</summary>
    fn drop(&mut self) {
        // No new waiter can register while this is held. A notifier that finds us holding
        // the lock can leave: the snapshot is woken only after the lock is free.
        let mut slots = self.guard.take().expect("holding the waiter list");
        if slots.present == 0 {
            return;
        }

        // A retire racing with this sweep is still reclaimable by the next access.
        let active = self.active.load(Ordering::SeqCst);
        let mut retired = slots.present & !active;
        while retired != 0 {
            slots.threads[retired.trailing_zeros() as usize] = None;
            retired &= retired - 1;
        }
        slots.present = active;
        if active == 0 {
            return;
        }

        // 只有一两个等待者时，按有效位复制句柄即可，避免遍历整张表。两个槽不必相邻。
        if active.count_ones() <= 2 {
            let first = slots.threads[active.trailing_zeros() as usize].clone();
            let remaining = active & (active - 1);
            let second = if remaining == 0 {
                None
            } else {
                slots.threads[remaining.trailing_zeros() as usize].clone()
            };
            drop(slots);
            if let Some(thread) = first {
                thread.unpark();
            }
            if let Some(thread) = second {
                thread.unpark();
            }
            return;
        }

        let snapshot = slots.threads.clone();
        drop(slots);
        for thread in snapshot.iter().flatten() {
            thread.unpark();
        }
    }
}

/// The time limit all parts of a stop share. It does not matter as long as nothing had to be
/// waited for. After the first wait, whatever ends past the deadline is too late, in that part
/// and in every later one.
pub(super) struct StopLimit {
    deadline: Deadline,
    /// What is left until the deadline, if anything.
    #[cfg(test)]
    left: Option<Box<dyn Fn() -> Option<Duration> + Send + Sync>>,
    /// Waits at most this long, but returns when the thread is unparked.
    #[cfg(test)]
    park: Option<Box<dyn Fn(Duration) + Send + Sync>>,
    pub(super) waited: AtomicBool,
}

impl StopLimit {
    pub(super) fn after(timeout: Duration) -> Self {
        Self {
            deadline: Deadline::after(timeout),
            #[cfg(test)]
            left: None,
            #[cfg(test)]
            park: None,
            waited: AtomicBool::new(false),
        }
    }

    /// <summary>仅在测试中替换时钟和等待动作，控制争用与超时的先后顺序。</summary>
    #[cfg(test)]
    pub(super) fn scripted(
        left: impl Fn() -> Option<Duration> + Send + Sync + 'static,
        park: impl Fn(Duration) + Send + Sync + 'static,
        waited: bool,
    ) -> Self {
        Self {
            deadline: Deadline::after(Duration::ZERO),
            left: Some(Box::new(left)),
            park: Some(Box::new(park)),
            waited: AtomicBool::new(waited),
        }
    }

    /// <summary>按同一起点计算剩余时间，不为每次停止分配时钟闭包。</summary>
    pub(super) fn remaining(&self) -> Option<Duration> {
        #[cfg(test)]
        if let Some(left) = &self.left {
            return left();
        }
        self.deadline.remaining().ok()
    }

    /// <summary>挂起当前等待者，收到唤醒后由调用方重新判断完成条件。</summary>
    fn park_for(&self, left: Duration) {
        #[cfg(test)]
        if let Some(park) = &self.park {
            return park(left);
        }
        std::thread::park_timeout(left);
    }

    /// For a caller that has to wait now.
    fn left_to_wait(&self) -> Option<Duration> {
        self.waited.store(true, Ordering::SeqCst);
        self.remaining()
    }

    pub(super) fn is_kept(&self) -> bool {
        !self.waited.load(Ordering::SeqCst) || self.remaining().is_some()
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
                self.park_for(left);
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
    use std::sync::atomic::AtomicUsize;
    use std::sync::mpsc;

    /// <summary>同时核对登记名额和实际保留的线程句柄，不能只验证逻辑计数。</summary>
    fn retained(progress: &Progress) -> usize {
        let slots = lock(&progress.waiters);
        let stored = slots
            .threads
            .iter()
            .enumerate()
            .fold(0_u16, |bits, (index, thread)| {
                bits | (u16::from(thread.is_some()) << index)
            });
        assert_eq!(stored, slots.present);
        assert_eq!(stored, progress.active.load(Ordering::SeqCst));
        stored.count_ones() as usize
    }

    /// <summary>仅腾出一个非首槽时复用原位，其他存活登记不受影响。</summary>
    #[test]
    fn a_hole_in_a_full_list_is_reusable_without_moving_other_waiters() {
        let progress = Progress::default();
        let mut entries: [_; MAX_STOP_WAITERS] = std::array::from_fn(|_| progress.listen());
        assert_eq!(retained(&progress), MAX_STOP_WAITERS);
        let index = MAX_STOP_WAITERS - 2;
        let holder = progress.hold();
        drop(entries[index].take());
        assert_eq!(progress.active.load(Ordering::SeqCst), !(1_u16 << index));
        assert!(progress.listen().is_none());
        drop(holder);
        assert_eq!(retained(&progress), MAX_STOP_WAITERS - 1);
        let replacement = progress.listen().expect("reuse a free slot");
        assert_eq!(replacement.bit, 1_u16 << index);
        drop(entries);
        assert_eq!(retained(&progress), 1);
        drop(replacement);
        assert_eq!(retained(&progress), 0);
    }

    /// <summary>仅有两个不相邻的槽仍在使用时，通知必须到达两位等待者。</summary>
    #[test]
    fn notification_wakes_both_non_adjacent_slots() {
        let progress = &Progress::default();
        let mut entries: [_; MAX_STOP_WAITERS] = std::array::from_fn(|_| progress.listen());
        let timeout = Duration::from_secs(2);
        std::thread::scope(|scope| {
            let mut workers = Vec::new();
            // 两个登记都由主线程保留到收齐结果，排除首位退出时顺带通知了第二位的情况。
            let mut registrations = Vec::new();
            for index in [3, MAX_STOP_WAITERS - 1] {
                drop(entries[index].take());
                let (ready, registered) = mpsc::channel();
                let (start, begin) = mpsc::channel();
                let (armed, waiting) = mpsc::channel();
                let (done, finished) = mpsc::channel();
                scope.spawn(move || {
                    let entry = progress.listen().expect("free registration");
                    assert_eq!(entry.bit, 1_u16 << index);
                    ready.send(entry).unwrap();
                    begin.recv_timeout(timeout).unwrap();
                    // 丢弃登记和释放其余槽时留下的通知，单独核对本轮唤醒。
                    std::thread::park_timeout(Duration::ZERO);
                    armed.send(()).unwrap();
                    std::thread::park_timeout(timeout * 3);
                    done.send(()).unwrap();
                });
                registrations.push(registered.recv_timeout(timeout).unwrap());
                workers.push((start, waiting, finished));
            }
            drop(entries);
            assert_eq!(retained(progress), 2);
            for (start, waiting, _) in &workers {
                start.send(()).unwrap();
                waiting.recv_timeout(timeout).unwrap();
            }
            progress.notify();
            for (_, _, finished) in workers {
                finished.recv_timeout(timeout).unwrap();
            }
        });
        assert_eq!(retained(progress), 0);
    }

    /// <summary>同一线程在等待期间展开异常，登记也应立即归还，可再次用满全部名额。</summary>
    #[test]
    fn unwinding_a_wait_releases_its_registration() {
        let progress = Progress::default();
        let limit = StopLimit::scripted(
            || Some(Duration::from_millis(1)),
            |_| panic!("interrupted wait"),
            false,
        );
        let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            limit.wait_for(&progress, || false)
        }));
        assert!(interrupted.is_err());
        assert_eq!(retained(&progress), 0);
        let entries: [_; MAX_STOP_WAITERS] = std::array::from_fn(|_| progress.listen());
        assert_eq!(retained(&progress), MAX_STOP_WAITERS);
        drop(entries);
        assert_eq!(retained(&progress), 0);
    }

    /// A timeout releases its registration even when nothing else reports progress.
    #[test]
    fn repeated_timeouts_retire_waiters_without_an_external_notification() {
        let progress = Progress::default();
        let expired = Arc::new(AtomicBool::new(false));
        for _attempt in 0..64 {
            expired.store(false, Ordering::SeqCst);
            let (check, advance) = (Arc::clone(&expired), Arc::clone(&expired));
            let limit = StopLimit::scripted(
                move || (!check.load(Ordering::SeqCst)).then_some(Duration::from_micros(900)),
                move |_| advance.store(true, Ordering::SeqCst),
                false,
            );
            assert!(!limit.wait_for(&progress, || false));
            assert!(expired.load(Ordering::SeqCst));
            assert_eq!(retained(&progress), 0, "retained retired waiter");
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
        let limit = StopLimit::scripted(
            move || {
                (readings.fetch_add(1, Ordering::SeqCst) < 3).then_some(Duration::from_micros(900))
            },
            |_| panic!("an unregistered caller cannot park"),
            false,
        );
        assert!(progress.listen().is_none());
        assert!(!limit.wait_for(&progress, || false));
        assert_eq!(deadline_reads.load(Ordering::SeqCst), 4);
        assert!(limit.waited.load(Ordering::SeqCst));
        assert_eq!(retained(&progress), MAX_STOP_WAITERS);
        drop(occupied.pop());
        assert!(progress.listen().is_some());
        drop(occupied);
        assert_eq!(retained(&progress), 0);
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
            assert_eq!(retained(progress), 2);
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
            assert_eq!(retained(progress), 0);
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
                    park: Some(Box::new(move |left| {
                        if !entered.swap(true, Ordering::SeqCst) {
                            std::thread::park_timeout(Duration::ZERO);
                            about_to_park.send(()).unwrap();
                        }
                        std::thread::park_timeout(left);
                    })),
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
