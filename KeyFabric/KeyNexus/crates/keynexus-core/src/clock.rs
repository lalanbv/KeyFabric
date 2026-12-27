use std::sync::atomic::AtomicU8;
use std::sync::{Arc, Mutex};

use keynexus_types::NexusError;

use super::gate::RuntimeGate;

mod notification;
use notification::FaultNotification;

/// Monotonic-with-sleep time sample represented as a conservative interval `[earliest_ms, latest_ms]`.
///
/// Follows `27-runtime-lifecycle-contract.md` §2:
/// - New deadlines are derived conservatively from `earliest_ms + ttl_ms` (checked for overflow).
/// - Admission and validity checks pass only when `latest_ms < deadline_ms`.
/// - Display `remaining_ms` uses conservative floor `deadline_ms.saturating_sub(latest_ms)`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClockSample {
    earliest_ms: u64,
    latest_ms: u64,
}

impl ClockSample {
    /// Constructs an exact sample (`earliest_ms == latest_ms`).
    #[must_use]
    pub const fn exact(now_ms: u64) -> Self {
        Self {
            earliest_ms: now_ms,
            latest_ms: now_ms,
        }
    }

    /// Constructs a bounded-uncertainty interval sample `[earliest_ms, latest_ms]`.
    pub const fn interval(earliest_ms: u64, latest_ms: u64) -> Result<Self, NexusError> {
        if earliest_ms > latest_ms {
            return Err(NexusError::ClockFault);
        }
        Ok(Self {
            earliest_ms,
            latest_ms,
        })
    }

    /// Returns the lower bound of the true elapsed milliseconds.
    #[must_use]
    pub const fn earliest_ms(self) -> u64 {
        self.earliest_ms
    }

    /// Returns the upper bound of the true elapsed milliseconds.
    #[must_use]
    pub const fn latest_ms(self) -> u64 {
        self.latest_ms
    }

    /// Computes a conservative deadline `earliest_ms + ttl_ms`, rejecting overflow.
    pub const fn deadline_after(self, ttl_ms: u64) -> Result<u64, NexusError> {
        match self.earliest_ms.checked_add(ttl_ms) {
            Some(deadline) => Ok(deadline),
            None => Err(NexusError::ClockFault),
        }
    }

    /// Returns true strictly when this sample proves the deadline has not yet been reached
    /// (`latest_ms < deadline_ms`).
    #[must_use]
    pub const fn is_before(self, deadline_ms: u64) -> bool {
        self.latest_ms < deadline_ms
    }

    /// Returns the conservative floor of remaining milliseconds before `deadline_ms`.
    #[must_use]
    pub const fn remaining_ms(self, deadline_ms: u64) -> u64 {
        deadline_ms.saturating_sub(self.latest_ms)
    }
}

/// Abstract monotonic-with-sleep clock source required by KeyNexus control epochs.
///
/// Pure local `Baseline` admission and `BlockAndDisarm` never invoke this trait.
pub trait MonotonicClock: Send + Sync {
    /// Samples the monotonic-with-sleep elapsed clock.
    ///
    /// Returning `Err(_)` signals a clock failure and permanently latches the control
    /// epoch's fault bit via [`ControlClockGuard`].
    fn sample(&self) -> Result<ClockSample, NexusError>;
}

/// Deterministic controllable clock for tests, verification harnesses, and reference hosts.
///
/// Supports exact timestamps, bounded error intervals `[earliest, latest]`, and fault injection.
#[derive(Debug)]
pub struct ManualClock {
    state: Mutex<ManualClockState>,
}

#[derive(Debug)]
struct ManualClockState {
    sample: ClockSample,
    faulted: bool,
}

impl ManualClock {
    /// Creates a manual clock initialized at exact time `now_ms`.
    #[must_use]
    pub fn new(now_ms: u64) -> Arc<Self> {
        let state = Mutex::new(ManualClockState {
            sample: ClockSample::exact(now_ms),
            faulted: false,
        });
        // Initialize mutex during cold-path construction so hot-path leased admission
        // performs zero allocations on macOS.
        drop(state.lock());
        Arc::new(Self { state })
    }

    /// Sets an exact current timestamp.
    pub fn set_exact(&self, now_ms: u64) {
        if let Ok(mut guard) = self.state.lock() {
            guard.sample = ClockSample::exact(now_ms);
        }
    }

    /// Advances both bounds by `delta_ms` (saturating on `u64::MAX`).
    pub fn advance(&self, delta_ms: u64) {
        if let Ok(mut guard) = self.state.lock() {
            let earliest = guard.sample.earliest_ms.saturating_add(delta_ms);
            let latest = guard.sample.latest_ms.saturating_add(delta_ms);
            guard.sample = ClockSample {
                earliest_ms: earliest,
                latest_ms: latest,
            };
        }
    }

    /// Sets an explicit bounded uncertainty interval `[earliest_ms, latest_ms]`.
    pub fn set_interval(&self, earliest_ms: u64, latest_ms: u64) -> Result<(), NexusError> {
        let sample = ClockSample::interval(earliest_ms, latest_ms)?;
        let mut guard = self.state.lock().map_err(|_| NexusError::ClockFault)?;
        guard.sample = sample;
        Ok(())
    }

    /// Marks the underlying clock as faulted so subsequent samples fail with [`NexusError::ClockFault`].
    pub fn set_faulted(&self, faulted: bool) {
        if let Ok(mut guard) = self.state.lock() {
            guard.faulted = faulted;
        }
    }
}

impl MonotonicClock for ManualClock {
    fn sample(&self) -> Result<ClockSample, NexusError> {
        let guard = self.state.lock().map_err(|_| NexusError::ClockFault)?;
        if guard.faulted {
            return Err(NexusError::ClockFault);
        }
        Ok(guard.sample)
    }
}

/// Per-control-epoch clock guard holding a one-shot fault latch (`27-runtime-lifecycle-contract.md` §2).
///
/// Once the clock reports any failure, invalid interval, or explicit fault injection,
/// `faulted` is latched to `true` for the remainder of the control epoch and never cleared.
/// 绑定宿主门控后，初始读数和后续取时都在该宿主回调作用域内执行，防止时钟回调同步等待自身排空。
pub struct ControlClockGuard {
    clock: Arc<dyn MonotonicClock>,
    notification: FaultNotification,
    host_gate: Option<Arc<RuntimeGate>>,
}

impl ControlClockGuard {
    /// Verifies that `clock` produces a valid initial sample before opening a control epoch.
    pub fn verify_and_new(clock: Arc<dyn MonotonicClock>) -> Result<Self, NexusError> {
        Self::verify_and_new_with_host_gate(clock, None)
    }

    /// <summary>用指定宿主门控验证初始读数。此后每次取时都在该宿主回调作用域内执行，回调中的同步停机会立即返回重入错误。</summary>
    /// <remarks>未绑定宿主时保持独立时钟守卫的原有行为。初始读数也处于同一保护内，避免构造期回调提前排空宿主。</remarks>
    pub fn verify_and_new_with_host_gate(
        clock: Arc<dyn MonotonicClock>,
        host_gate: Option<Arc<RuntimeGate>>,
    ) -> Result<Self, NexusError> {
        let initial = if let Some(gate) = &host_gate {
            gate.enter_callback_scope(|| clock.sample())?
        } else {
            clock.sample()?
        };
        ClockSample::interval(initial.earliest_ms(), initial.latest_ms())?;
        Ok(Self {
            clock,
            notification: FaultNotification::default(),
            host_gate,
        })
    }

    /// Samples the clock and checks the one-shot fault latch before and after sampling.
    ///
    /// Performs zero heap allocations on initialized clocks.
    pub fn sample_verified(&self) -> Result<ClockSample, NexusError> {
        if let Some(gate) = &self.host_gate {
            gate.enter_callback_scope(|| self.sample_verified_inner())
        } else {
            self.sample_verified_inner()
        }
    }

    /// <summary>执行实际取时并维护一次性失信闩锁。外层方法负责在调用用户时钟前进入宿主回调作用域。</summary>
    fn sample_verified_inner(&self) -> Result<ClockSample, NexusError> {
        if self.is_faulted() {
            return Err(NexusError::ClockFault);
        }
        let sample = match self.clock.sample() {
            Ok(sample) => match ClockSample::interval(sample.earliest_ms(), sample.latest_ms()) {
                Ok(valid) => valid,
                Err(_) => {
                    self.latch_fault();
                    return Err(NexusError::ClockFault);
                }
            },
            Err(_) => {
                self.latch_fault();
                return Err(NexusError::ClockFault);
            }
        };
        if self.is_faulted() {
            return Err(NexusError::ClockFault);
        }
        Ok(sample)
    }

    /// Computes `sample.deadline_after(ttl_ms)` and permanently latches the epoch fault
    /// bit if arithmetic overflows (`04-protocol.md` §5 #2).
    pub fn deadline_after(&self, sample: ClockSample, ttl_ms: u64) -> Result<u64, NexusError> {
        if self.is_faulted() {
            return Err(NexusError::ClockFault);
        }
        match sample.deadline_after(ttl_ms) {
            Ok(deadline) => Ok(deadline),
            Err(err) => {
                self.latch_fault();
                Err(err)
            }
        }
    }

    /// Permanently latches the control clock fault bit for this control epoch.
    pub fn latch_fault(&self) {
        self.notification.latch();
    }

    /// Installs the one-shot callback that starts this epoch's non-blocking drain.
    ///
    /// The host installs a weak-reference callback after constructing the epoch so a clock
    /// fault cannot keep the host alive. Returning `false` means a handler was already set.
    /// <remarks>首次失信与成功安装中后到的一方同步调用处理器一次。
    /// 处理器应只请求非阻塞退场，不得等待清理完成。</remarks>
    pub fn set_fault_handler(&self, handler: Arc<dyn Fn() + Send + Sync>) -> bool {
        self.notification.install(handler)
    }

    /// Returns true once this control epoch's clock fault latch has been tripped.
    #[must_use]
    pub fn is_faulted(&self) -> bool {
        self.notification.is_faulted()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn interval_clock_enforces_conservative_deadlines_and_overflow() {
        let sample = ClockSample::interval(1_000, 1_050).unwrap();
        let deadline = sample.deadline_after(1_000).unwrap();
        assert_eq!(deadline, 2_000);
        // Conservative remaining is 2000 - 1050 = 950 < 1000.
        assert_eq!(sample.remaining_ms(deadline), 950);
        assert!(sample.is_before(deadline));

        // Straddling interval: earliest < deadline <= latest must be treated as expired.
        let straddling = ClockSample::interval(1_990, 2_000).unwrap();
        assert!(!straddling.is_before(deadline));
        assert_eq!(straddling.remaining_ms(deadline), 0);

        // Overflow is rejected with ClockFault.
        let near_max = ClockSample::exact(u64::MAX - 10);
        assert_eq!(near_max.deadline_after(11), Err(NexusError::ClockFault));

        // Invalid reversed interval fails.
        assert_eq!(ClockSample::interval(100, 99), Err(NexusError::ClockFault));
    }

    #[test]
    fn clock_guard_one_shot_fault_latch_never_recovers() {
        let clock = ManualClock::new(100);
        let guard = ControlClockGuard::verify_and_new(clock.clone()).unwrap();
        assert_eq!(guard.sample_verified(), Ok(ClockSample::exact(100)));

        clock.set_faulted(true);
        assert_eq!(guard.sample_verified(), Err(NexusError::ClockFault));
        assert!(guard.is_faulted());

        // Even if the underlying clock stops reporting errors, the epoch latch stays tripped.
        clock.set_faulted(false);
        assert_eq!(guard.sample_verified(), Err(NexusError::ClockFault));
    }

    /// <summary>绑定宿主门控后，初始读数和后续读数都处于该门控的回调作用域。</summary>
    #[test]
    fn clock_guard_enters_the_bound_host_scope_for_every_sample() {
        struct ScopeClock {
            gate: Arc<crate::RuntimeGate>,
            samples: Arc<AtomicUsize>,
        }

        impl MonotonicClock for ScopeClock {
            fn sample(&self) -> Result<ClockSample, NexusError> {
                assert!(self.gate.is_in_callback_scope());
                self.samples.fetch_add(1, Ordering::Relaxed);
                Ok(ClockSample::exact(100))
            }
        }

        let gate = crate::RuntimeGate::new(1);
        let samples = Arc::new(AtomicUsize::new(0));
        let clock = Arc::new(ScopeClock {
            gate: Arc::clone(&gate),
            samples: Arc::clone(&samples),
        });
        let guard =
            ControlClockGuard::verify_and_new_with_host_gate(clock, Some(Arc::clone(&gate)))
                .unwrap();
        assert_eq!(guard.sample_verified(), Ok(ClockSample::exact(100)));
        assert_eq!(samples.load(Ordering::Relaxed), 2);
        assert!(!gate.is_in_callback_scope());
    }

    #[test]
    fn clock_guard_notifies_fault_handler_once() {
        let guard = ControlClockGuard::verify_and_new(ManualClock::new(100)).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let callback_calls = Arc::clone(&calls);
        assert!(guard.set_fault_handler(Arc::new(move || {
            callback_calls.fetch_add(1, Ordering::Relaxed);
        })));

        assert_eq!(
            guard.deadline_after(ClockSample::exact(u64::MAX), 1),
            Err(NexusError::ClockFault)
        );
        guard.latch_fault();

        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert!(guard.is_faulted());
    }

    #[test]
    fn clock_guard_notifies_a_late_fault_handler_once() {
        let guard = ControlClockGuard::verify_and_new(ManualClock::new(100)).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        guard.latch_fault();
        let callback_calls = Arc::clone(&calls);

        assert!(guard.set_fault_handler(Arc::new(move || {
            callback_calls.fetch_add(1, Ordering::Relaxed);
        })));
        guard.latch_fault();

        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    /// <summary>两种顺序下回调都能看到失信。重入、重复安装和后续采样不得替换或重放回调。</summary>
    #[test]
    fn clock_fault_notification_survives_reentry_and_duplicate_install() {
        for fault_first in [false, true] {
            let guard = Arc::new(ControlClockGuard::verify_and_new(ManualClock::new(10)).unwrap());
            let weak = Arc::downgrade(&guard);
            let calls = Arc::new(AtomicUsize::new(0));
            let count = Arc::clone(&calls);
            if fault_first {
                guard.latch_fault();
            }
            assert!(guard.set_fault_handler(Arc::new(move || {
                let guard = weak.upgrade().unwrap();
                assert!(guard.is_faulted());
                assert_eq!(count.fetch_add(1, Ordering::Relaxed), 0);
                guard.latch_fault();
                assert!(!guard.set_fault_handler(Arc::new(|| panic!("不能替换当前处理器"))));
            })));
            assert_eq!(guard.is_faulted(), fault_first);
            assert_eq!(calls.load(Ordering::Relaxed), usize::from(fault_first));
            assert!(!guard.set_fault_handler(Arc::new(|| panic!("不能重放失信通知"))));
            guard.latch_fault();
            assert_eq!(guard.sample_verified(), Err(NexusError::ClockFault));
            assert_eq!(calls.load(Ordering::Relaxed), 1);
            assert_eq!(Arc::strong_count(&guard), 1);
        }
    }

    /// <summary>两个安装者与首次失信竞争，只有返回成功的处理器可以被调用一次。</summary>
    #[test]
    fn clock_fault_only_notifies_the_winning_installer() {
        let guard = ControlClockGuard::verify_and_new(ManualClock::new(10)).unwrap();
        let calls = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
        let install = |index: usize| {
            let calls = Arc::clone(&calls);
            guard.set_fault_handler(Arc::new(move || {
                calls[index].fetch_add(1, Ordering::Relaxed);
            }))
        };
        let installed = std::thread::scope(|scope| {
            let first = scope.spawn(|| install(0));
            let second = scope.spawn(|| install(1));
            guard.latch_fault();
            [first.join().unwrap(), second.join().unwrap()]
        });
        assert_ne!(installed[0], installed[1]);
        guard.latch_fault();
        for (counter, won) in calls.iter().zip(installed) {
            assert_eq!(counter.load(Ordering::Relaxed), usize::from(won));
        }
    }
}
