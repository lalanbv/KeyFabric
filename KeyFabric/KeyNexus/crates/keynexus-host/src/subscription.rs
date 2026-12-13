use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use keynexus_types::NexusError;
use keynexus_types::limits::MAX_LOCAL_SUBSCRIPTIONS;

struct SubscriberEntry {
    generation: u64,
    latest_seq: u64,
    exhausted: bool,
    closed: bool,
}

struct SubscriptionState {
    next_id: u64,
    generation: u64,
    global_seq: u64,
    closed: bool,
    subscribers: HashMap<u64, SubscriberEntry>,
}

/// Bounded non-secret local notification hub (`15-visibility-getkey-sharing-hotreload.md`,
/// `18-implementation-review.md` §版本与提交点).
///
/// Coalesces watermarks per subscriber (`change_seq`) and never carries secrets.
/// When the monotonic `change_seq` reaches `u64::MAX`, active subscribers of that generation are
/// terminated with [`NexusError::CursorStale`] (prompting a full snapshot re-fetch and fresh
/// subscription) without ever blocking `BlockAndDisarm` or state mutations.
pub(crate) struct SubscriptionHub {
    max_subscriptions: usize,
    state: Mutex<SubscriptionState>,
    changed: Condvar,
}

impl SubscriptionHub {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            max_subscriptions: MAX_LOCAL_SUBSCRIPTIONS,
            state: Mutex::new(SubscriptionState {
                next_id: 1,
                generation: 1,
                global_seq: 0,
                closed: false,
                subscribers: HashMap::new(),
            }),
            changed: Condvar::new(),
        })
    }

    pub(crate) fn subscribe(self: &Arc<Self>) -> Result<Subscription, NexusError> {
        let mut state = self.state.lock().map_err(|_| NexusError::Unavailable)?;
        if state.closed {
            return Err(NexusError::RuntimeStopping);
        }
        if state.subscribers.len() >= self.max_subscriptions {
            return Err(NexusError::CapacityExhausted);
        }
        let id = state.next_id;
        state.next_id = state
            .next_id
            .checked_add(1)
            .ok_or(NexusError::Unavailable)?;
        let generation = state.generation;
        let initial_seq = state.global_seq;
        state.subscribers.insert(
            id,
            SubscriberEntry {
                generation,
                latest_seq: initial_seq,
                exhausted: false,
                closed: false,
            },
        );
        Ok(Subscription {
            hub: Arc::clone(self),
            id,
            generation,
            last_seen_seq: initial_seq,
        })
    }

    pub(crate) fn notify_change(&self) -> u64 {
        let Ok(mut state) = self.state.lock() else {
            return 0;
        };
        if let Some(next_seq) = state.global_seq.checked_add(1) {
            state.global_seq = next_seq;
            let current_gen = state.generation;
            for entry in state.subscribers.values_mut() {
                if entry.generation == current_gen {
                    entry.latest_seq = next_seq;
                }
            }
            self.changed.notify_all();
            next_seq
        } else {
            // `18-implementation-review.md` §版本与提交点:
            // Cursor exhausted at u64::MAX -> terminate this subscription generation so listeners
            // re-fetch snapshots and re-subscribe; never wrap or block revocation!
            let exhausted_gen = state.generation;
            for entry in state.subscribers.values_mut() {
                if entry.generation == exhausted_gen {
                    entry.exhausted = true;
                }
            }
            state.generation = state.generation.saturating_add(1);
            state.global_seq = 0;
            self.changed.notify_all();
            0
        }
    }

    pub(crate) fn close_all(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.closed = true;
            for entry in state.subscribers.values_mut() {
                entry.closed = true;
            }
            self.changed.notify_all();
        }
    }

    fn unsubscribe(&self, id: u64) {
        if let Ok(mut state) = self.state.lock() {
            state.subscribers.remove(&id);
        }
    }

    pub(crate) fn active_count(&self) -> usize {
        self.state.lock().map(|s| s.subscribers.len()).unwrap_or(0)
    }
}

/// Local non-secret change-watermark subscription handle.
pub struct Subscription {
    hub: Arc<SubscriptionHub>,
    id: u64,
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
    pub fn wait_change(&mut self, timeout: Duration) -> Result<Option<u64>, NexusError> {
        let until = Instant::now().checked_add(timeout);
        let mut state = self.hub.state.lock().map_err(|_| NexusError::Unavailable)?;
        loop {
            let Some(entry) = state.subscribers.get(&self.id) else {
                return Err(NexusError::RuntimeStopped);
            };
            if entry.exhausted {
                return Err(NexusError::CursorStale);
            }
            if entry.latest_seq > self.last_seen_seq {
                self.last_seen_seq = entry.latest_seq;
                return Ok(Some(self.last_seen_seq));
            }
            if entry.closed || state.closed {
                return Err(NexusError::RuntimeStopping);
            }
            let remaining = match until {
                Some(end) => end.saturating_duration_since(Instant::now()),
                None => timeout,
            };
            if remaining.is_zero() {
                return Ok(None);
            }
            let (next_state, wait_res) = self
                .hub
                .changed
                .wait_timeout(state, remaining)
                .map_err(|_| NexusError::Unavailable)?;
            state = next_state;
            if wait_res.timed_out() {
                let Some(entry) = state.subscribers.get(&self.id) else {
                    return Err(NexusError::RuntimeStopped);
                };
                if entry.exhausted {
                    return Err(NexusError::CursorStale);
                }
                if entry.latest_seq > self.last_seen_seq {
                    self.last_seen_seq = entry.latest_seq;
                    return Ok(Some(self.last_seen_seq));
                }
                if entry.closed || state.closed {
                    return Err(NexusError::RuntimeStopping);
                }
                return Ok(None);
            }
        }
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        self.hub.unsubscribe(self.id);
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
}
