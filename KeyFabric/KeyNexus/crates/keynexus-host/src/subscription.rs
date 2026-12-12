use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use keynexus_types::NexusError;
use keynexus_types::limits::MAX_LOCAL_SUBSCRIPTIONS;

struct SubscriberEntry {
    latest_seq: u64,
    closed: bool,
}

struct SubscriptionState {
    next_id: u64,
    global_seq: u64,
    closed: bool,
    subscribers: HashMap<u64, SubscriberEntry>,
}

/// Bounded non-secret local notification hub (`15-visibility-getkey-sharing-hotreload.md`).
///
/// Coalesces watermarks per subscriber (`change_seq`) and never carries secrets.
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
        let initial_seq = state.global_seq;
        state.subscribers.insert(
            id,
            SubscriberEntry {
                latest_seq: initial_seq,
                closed: false,
            },
        );
        Ok(Subscription {
            hub: Arc::clone(self),
            id,
            last_seen_seq: initial_seq,
        })
    }

    pub(crate) fn notify_change(&self) -> u64 {
        let Ok(mut state) = self.state.lock() else {
            return 0;
        };
        state.global_seq = state.global_seq.saturating_add(1);
        let seq = state.global_seq;
        for entry in state.subscribers.values_mut() {
            entry.latest_seq = seq;
        }
        self.changed.notify_all();
        seq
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
    last_seen_seq: u64,
}

impl Subscription {
    /// Returns the last observed `change_seq` watermark.
    #[must_use]
    pub const fn last_seen_seq(&self) -> u64 {
        self.last_seen_seq
    }

    /// Waits up to `timeout` for a newer `change_seq` watermark, returning `Ok(Some(seq))`
    /// on change, `Ok(None)` on timeout, or `Err(RuntimeStopping)` when the host shuts down.
    pub fn wait_change(&mut self, timeout: Duration) -> Result<Option<u64>, NexusError> {
        let until = Instant::now().checked_add(timeout);
        let mut state = self.hub.state.lock().map_err(|_| NexusError::Unavailable)?;
        loop {
            let Some(entry) = state.subscribers.get(&self.id) else {
                return Err(NexusError::RuntimeStopped);
            };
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
