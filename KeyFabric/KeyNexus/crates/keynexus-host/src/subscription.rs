use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use keynexus_types::NexusError;
use keynexus_types::limits::MAX_LOCAL_SUBSCRIPTIONS;

/// <summary>所有有效订阅共用当前水位。计数仅包含当前代际，句柄各自保存已读水位。</summary>
struct SubscriptionState {
    generation: Option<u64>,
    global_seq: u64,
    closed: bool,
    active: usize,
}

/// Bounded non-secret local notification hub (`15-visibility-getkey-sharing-hotreload.md`,
/// `18-implementation-review.md` §版本与提交点).
///
/// Coalesces watermarks per subscriber (`change_seq`) and never carries secrets.
/// After the last valid `change_seq` (`u64::MAX`), the next notification terminates that generation
/// with [`NexusError::CursorStale`] (prompting a full snapshot re-fetch and fresh subscription).
/// Exhaustion never prevents `BlockAndDisarm` or other state mutations from taking effect.
pub(crate) struct SubscriptionHub {
    max_subscriptions: usize,
    state: Mutex<SubscriptionState>,
    changed: Condvar,
}

impl SubscriptionHub {
    pub(crate) fn new() -> Arc<Self> {
        let state = Mutex::new(SubscriptionState {
            generation: Some(1),
            global_seq: 0,
            closed: false,
            active: 0,
        });
        // 即使没有订阅或数据变更，宿主首次关闭也要锁定水位并通知等待者。
        if cfg!(target_vendor = "apple") {
            drop(state.lock());
        }
        Arc::new(Self {
            max_subscriptions: MAX_LOCAL_SUBSCRIPTIONS,
            state,
            changed: crate::shutdown::shutdown_signal(),
        })
    }

    /// <summary>在同一把锁下领取当前代际的名额和初始水位。</summary>
    pub(crate) fn subscribe(self: &Arc<Self>) -> Result<Subscription, NexusError> {
        let mut state = self.state.lock().map_err(|_| NexusError::Unavailable)?;
        if state.closed {
            return Err(NexusError::RuntimeStopping);
        }
        let generation = state.generation.ok_or(NexusError::Unavailable)?;
        if state.active >= self.max_subscriptions {
            return Err(NexusError::CapacityExhausted);
        }
        state.active += 1;
        Ok(Subscription {
            hub: Arc::clone(self),
            generation,
            last_seen_seq: state.global_seq,
        })
    }

    /// <summary>发布共享水位。代际耗尽时在同一次提交中失效旧句柄并归还全部名额。</summary>
    pub(crate) fn notify_change(&self) -> u64 {
        let Ok(mut state) = self.state.lock() else {
            return 0;
        };
        // 宿主取消订阅后，迟到的控制期清理既不能发布新水位，也不能使最后的水位换代失效。
        if state.closed {
            return 0;
        }
        let Some(generation) = state.generation else {
            return 0;
        };
        if let Some(next_seq) = state.global_seq.checked_add(1) {
            state.global_seq = next_seq;
        } else {
            // `18-implementation-review.md` §版本与提交点:
            // Cursor exhausted at u64::MAX -> terminate this subscription generation so listeners
            // re-fetch snapshots and re-subscribe; never wrap or block revocation!
            state.generation = generation.checked_add(1);
            state.global_seq = 0;
            state.active = 0;
        }
        self.changed.notify_all();
        state.global_seq
    }

    /// <summary>在发布锁下冻结代际与水位，取消全部登记并唤醒等待者。</summary>
    pub(crate) fn close_all(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.closed = true;
            state.active = 0;
            self.changed.notify_all();
        }
    }

    /// <summary>旧代际的名额已全部归还，迟到析构只可释放其自身代际的登记。</summary>
    fn unsubscribe(&self, generation: u64) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        // 关闭也会批量归还名额，但保留代际供领取未读水位。
        if !state.closed && state.generation == Some(generation) {
            state.active -= 1;
        }
    }

    /// <summary>只统计仍能接收新发布的登记，不含已取消但尚未析构的句柄。</summary>
    pub(crate) fn active_count(&self) -> usize {
        self.state.lock().map(|state| state.active).unwrap_or(0)
    }
}

/// Local non-secret change-watermark subscription handle.
pub struct Subscription {
    hub: Arc<SubscriptionHub>,
    generation: u64,
    last_seen_seq: u64,
}

impl Subscription {
    /// Returns the subscription generation identifier (changes if cursor space exhausts).
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Returns the last observed `change_seq` watermark.
    #[must_use]
    pub const fn last_seen_seq(&self) -> u64 {
        self.last_seen_seq
    }

    /// Waits up to `timeout` for a newer `change_seq` watermark, returning:
    /// - `Ok(Some(seq))` on change,
    /// - `Ok(None)` on timeout,
    /// - `Err(NexusError::CursorStale)` if this subscription generation exhausted `u64::MAX`
    ///   (caller MUST re-fetch authoritative snapshots and re-subscribe),
    /// - `Err(NexusError::RuntimeStopping)` when the host shuts down.
    /// <summary>每次醒来先复核代际，再领取最新水位。超时与停机同时发生时仍先复核状态。</summary>
    /// 关闭前已发布的未读水位仍可领取一次。返回停止错误后不会再收到更新。
    pub fn wait_change(&mut self, timeout: Duration) -> Result<Option<u64>, NexusError> {
        let started = Instant::now();
        let mut state = self.hub.state.lock().map_err(|_| NexusError::Unavailable)?;
        loop {
            if state.generation != Some(self.generation) {
                return Err(NexusError::CursorStale);
            }
            if state.global_seq > self.last_seen_seq {
                self.last_seen_seq = state.global_seq;
                return Ok(Some(self.last_seen_seq));
            }
            if state.closed {
                return Err(NexusError::RuntimeStopping);
            }
            let remaining = timeout.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                return Ok(None);
            }
            let (next_state, _) = self
                .hub
                .changed
                .wait_timeout(state, remaining)
                .map_err(|_| NexusError::Unavailable)?;
            state = next_state;
        }
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        self.hub.unsubscribe(self.generation);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_exhaustion_terminates_old_generation_and_allows_fresh_subscription() {
        let hub = SubscriptionHub::new();
        {
            let mut state = hub.state.lock().unwrap();
            state.global_seq = u64::MAX - 1;
        }
        let mut old_sub = hub.subscribe().unwrap();
        assert_eq!(old_sub.generation(), 1);
        assert_eq!(old_sub.last_seen_seq(), u64::MAX - 1);

        // Advance to u64::MAX: old subscriber observes final valid seq.
        assert_eq!(hub.notify_change(), u64::MAX);
        assert_eq!(
            old_sub.wait_change(Duration::from_millis(10)),
            Ok(Some(u64::MAX))
        );

        // Next notification exhausts generation 1 instead of wrapping or stalling silently!
        assert_eq!(hub.notify_change(), 0);
        assert_eq!(
            old_sub.wait_change(Duration::from_millis(10)),
            Err(NexusError::CursorStale)
        );

        // Fresh subscriber joins generation 2 cleanly and receives subsequent updates!
        let mut new_sub = hub.subscribe().unwrap();
        assert_eq!(new_sub.generation(), 2);
        assert_eq!(new_sub.last_seen_seq(), 0);
        assert_eq!(hub.notify_change(), 1);
        assert_eq!(new_sub.wait_change(Duration::from_millis(10)), Ok(Some(1)));
        // Old subscriber stays terminated even after generation 2 advances.
        assert_eq!(
            old_sub.wait_change(Duration::from_millis(10)),
            Err(NexusError::CursorStale)
        );
    }

    /// <summary>淘汰满额旧代际时立即回收名额，迟到析构不能减少新代际的占用。</summary>
    #[test]
    fn exhausted_generation_releases_every_slot_for_replacement_subscriptions() {
        let hub = SubscriptionHub::new();
        let mut old_subscriptions = (0..MAX_LOCAL_SUBSCRIPTIONS)
            .map(|_| hub.subscribe().unwrap())
            .collect::<Vec<_>>();
        assert!(matches!(
            hub.subscribe(),
            Err(NexusError::CapacityExhausted)
        ));
        hub.state.lock().unwrap().global_seq = u64::MAX;
        assert_eq!(hub.notify_change(), 0);
        assert_eq!(hub.active_count(), 0);

        let mut replacements = (0..MAX_LOCAL_SUBSCRIPTIONS)
            .map(|_| hub.subscribe().unwrap())
            .collect::<Vec<_>>();
        for old_sub in &mut old_subscriptions {
            assert_eq!(
                old_sub.wait_change(Duration::ZERO),
                Err(NexusError::CursorStale)
            );
        }
        drop(old_subscriptions);
        assert_eq!(hub.active_count(), MAX_LOCAL_SUBSCRIPTIONS);
        assert!(matches!(
            hub.subscribe(),
            Err(NexusError::CapacityExhausted)
        ));
        assert_eq!(hub.notify_change(), 1);
        assert_eq!(hub.notify_change(), 2);
        for replacement in &mut replacements {
            assert_eq!(replacement.wait_change(Duration::ZERO), Ok(Some(2)));
            assert_eq!(replacement.wait_change(Duration::ZERO), Ok(None));
        }
        drop(replacements);
        assert_eq!(hub.active_count(), 0);
    }

    /// <summary>最后一个代际的最终水位仍可读取，耗尽后不得复用该代际。</summary>
    #[test]
    fn exhausted_last_generation_cannot_be_reused() {
        let hub = SubscriptionHub::new();
        {
            let mut state = hub.state.lock().unwrap();
            state.generation = Some(u64::MAX);
            state.global_seq = u64::MAX - 1;
        }
        let mut sub = hub.subscribe().unwrap();
        assert_eq!(sub.generation(), u64::MAX);
        assert_eq!(hub.notify_change(), u64::MAX);
        assert_eq!(sub.wait_change(Duration::ZERO), Ok(Some(u64::MAX)));
        assert_eq!(hub.notify_change(), 0);
        assert_eq!(hub.active_count(), 0);
        assert_eq!(
            sub.wait_change(Duration::ZERO),
            Err(NexusError::CursorStale)
        );
        assert_eq!(hub.notify_change(), 0);
        assert!(matches!(hub.subscribe(), Err(NexusError::Unavailable)));

        hub.close_all();
        assert_eq!(
            sub.wait_change(Duration::ZERO),
            Err(NexusError::CursorStale)
        );
        assert!(matches!(hub.subscribe(), Err(NexusError::RuntimeStopping)));
    }

    /// <summary>最终水位可各领取一次。晚到通知不能再推进、换代或改变已经返回的停止错误。</summary>
    #[test]
    fn shutdown_freezes_the_last_published_watermark() {
        let hub = SubscriptionHub::new();
        let mut stale = hub.subscribe().unwrap();
        hub.state.lock().unwrap().global_seq = u64::MAX;
        assert_eq!(hub.notify_change(), 0);

        hub.state.lock().unwrap().global_seq = u64::MAX - 1;
        let mut pending = hub.subscribe().unwrap();
        assert_eq!(hub.notify_change(), u64::MAX);
        let mut current = hub.subscribe().unwrap();
        hub.close_all();
        assert_eq!(
            current.wait_change(Duration::ZERO),
            Err(NexusError::RuntimeStopping)
        );
        assert_eq!(hub.notify_change(), 0);
        assert_eq!(pending.wait_change(Duration::ZERO), Ok(Some(u64::MAX)));
        assert_eq!(
            pending.wait_change(Duration::ZERO),
            Err(NexusError::RuntimeStopping)
        );
        assert_eq!(
            current.wait_change(Duration::ZERO),
            Err(NexusError::RuntimeStopping)
        );
        assert_eq!(
            stale.wait_change(Duration::ZERO),
            Err(NexusError::CursorStale)
        );
        assert_eq!(hub.active_count(), 0);
        drop((pending, current, stale));
        assert_eq!(hub.active_count(), 0);
    }

    /// <summary>在发布锁内报到，发布方必须等最后一人进入条件等待并释放锁后才能推进水位。</summary>
    fn publish_to_parked(hub: &SubscriptionHub, subscribers: &[Subscription]) -> u64 {
        let (ready, waiting) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            for sub in subscribers {
                let ready = ready.clone();
                scope.spawn(move || {
                    let mut state = hub.state.lock().unwrap();
                    ready.send(()).unwrap();
                    let started = Instant::now();
                    // 允许虚假唤醒。即使超时后发现水位已经改变，也不能把超时当作主动唤醒。
                    while state.generation == Some(sub.generation())
                        && state.global_seq == sub.last_seen_seq()
                    {
                        let left = Duration::from_secs(10).saturating_sub(started.elapsed());
                        let (next, timeout) = hub.changed.wait_timeout(state, left).unwrap();
                        if timeout.timed_out() || left.is_zero() {
                            drop(next);
                            panic!("发布未及时唤醒全部订阅者");
                        }
                        state = next;
                    }
                });
            }
            drop(ready);
            for _ in subscribers {
                waiting.recv_timeout(Duration::from_secs(5)).unwrap();
            }
            hub.notify_change()
        })
    }

    /// <summary>无人时仍推进水位。新订阅者从当前水位起步，只能领取一次唤醒它的新发布。</summary>
    #[test]
    fn publication_wakes_parked_subscribers_after_empty_updates() {
        let hub = SubscriptionHub::new();
        assert_eq!(hub.notify_change(), 1);
        assert_eq!(hub.notify_change(), 2);
        let mut subscribers: [_; 4] = std::array::from_fn(|_| hub.subscribe().unwrap());
        for sub in &mut subscribers {
            assert_eq!(sub.last_seen_seq(), 2);
            assert_eq!(sub.wait_change(Duration::ZERO), Ok(None));
        }
        assert_eq!(publish_to_parked(&hub, &subscribers), 3);
        for sub in &mut subscribers {
            assert_eq!(sub.wait_change(Duration::ZERO), Ok(Some(3)));
            assert_eq!(sub.wait_change(Duration::ZERO), Ok(None));
        }
        drop(subscribers);
        assert_eq!(hub.active_count(), 0);
        assert_eq!(hub.notify_change(), 4);
        assert_eq!(hub.subscribe().unwrap().last_seen_seq(), 4);
    }

    /// <summary>换代先归还全部名额，仍须唤醒旧等待者。旧句柄迟到析构不得取走新代名额。</summary>
    #[test]
    fn rollover_wakes_parked_subscribers_before_late_drop() {
        let hub = SubscriptionHub::new();
        hub.state.lock().unwrap().global_seq = u64::MAX - 1;
        assert_eq!(hub.notify_change(), u64::MAX);
        let mut old: [_; 4] = std::array::from_fn(|_| hub.subscribe().unwrap());
        for sub in &old {
            assert_eq!(sub.generation(), 1);
            assert_eq!(sub.last_seen_seq(), u64::MAX);
        }
        assert_eq!(publish_to_parked(&hub, &old), 0);
        assert_eq!(hub.active_count(), 0);
        let mut fresh = hub.subscribe().unwrap();
        assert_eq!(fresh.generation(), 2);
        assert_eq!(fresh.last_seen_seq(), 0);
        for sub in &mut old {
            assert_eq!(
                sub.wait_change(Duration::ZERO),
                Err(NexusError::CursorStale)
            );
        }
        drop(old);
        assert_eq!(hub.active_count(), 1);
        assert_eq!(hub.notify_change(), 1);
        hub.close_all();
        assert_eq!(hub.active_count(), 0);
        assert_eq!(hub.notify_change(), 0);
        assert_eq!(fresh.wait_change(Duration::ZERO), Ok(Some(1)));
        assert_eq!(
            fresh.wait_change(Duration::ZERO),
            Err(NexusError::RuntimeStopping)
        );
        assert!(matches!(hub.subscribe(), Err(NexusError::RuntimeStopping)));
    }

    /// <summary>确保全部等待者都进入同一个条件变量，关闭必须主动唤醒每个人。</summary>
    #[test]
    fn closure_wakes_all_parked_subscribers() {
        let hub = SubscriptionHub::new();
        let (ready, waiting) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            for _ in 0..4 {
                let mut sub = hub.subscribe().unwrap();
                let ready = ready.clone();
                let hub = &hub;
                scope.spawn(move || {
                    // 锁内报到。关闭方只有在最后一名等待者原子释放锁后才能进入。
                    let mut state = hub.state.lock().unwrap();
                    ready.send(()).unwrap();
                    let started = Instant::now();
                    while !state.closed {
                        let left = Duration::from_secs(10).saturating_sub(started.elapsed());
                        let (next, timeout) = hub.changed.wait_timeout(state, left).unwrap();
                        if timeout.timed_out() || left.is_zero() {
                            drop(next);
                            panic!("关闭未及时唤醒全部订阅者");
                        }
                        state = next;
                    }
                    drop(state);
                    assert_eq!(
                        sub.wait_change(Duration::ZERO),
                        Err(NexusError::RuntimeStopping)
                    );
                });
            }
            drop(ready);
            for _ in 0..4 {
                waiting.recv_timeout(Duration::from_secs(5)).unwrap();
            }
            hub.close_all();
        });
        assert_eq!(hub.active_count(), 0);
    }
}
