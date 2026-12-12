//! Bounded non-secret host security audit log and pluggable durable audit sink
//! (`05-security.md` §秘密生命周期与事件响应 #4).
//!
//! Guarantees:
//! - Events carry only opaque identifiers, action, version numbers, outcome code, and
//!   elapsed microseconds; never `readId`, secrets, secret lengths, auth headers, or raw errors.
//! - Audit recording always happens OUTSIDE slot locks and NEVER blocks or fails local
//!   emergency revocation (`BlockAndDisarm`).
//! - When organization policy requires durable audit for external `GetKey`
//!   (`require_durable_audit_for_get_key == true`), external `GetKey` approval and commit
//!   fail closed unless a durable [`HostAuditSink`] is registered.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use keynexus_types::limits::MAX_HOST_AUDIT_EVENTS;
use keynexus_types::{HostAuditEvent, NexusError};

/// Pluggable host audit sink invoked outside slot locks (`05-security.md` §4).
pub trait HostAuditSink: Send + Sync {
    /// Returns true ONLY when this sink provides organization-approved durable storage.
    fn is_durable(&self) -> bool;

    /// Records one non-secret [`HostAuditEvent`].
    fn record(&self, event: &HostAuditEvent) -> Result<(), NexusError>;
}

/// Bounded in-memory host audit ring with optional external sink and durable-audit policy.
pub(crate) struct BoundedHostAuditLog {
    events: Mutex<VecDeque<HostAuditEvent>>,
    sink: Mutex<Option<Arc<dyn HostAuditSink>>>,
    require_durable_for_get_key: AtomicBool,
    dropped_events: AtomicU64,
    sink_failures: AtomicU64,
}

impl BoundedHostAuditLog {
    pub(crate) fn new() -> Arc<Self> {
        let events = Mutex::new(VecDeque::with_capacity(MAX_HOST_AUDIT_EVENTS));
        drop(events.lock());
        let sink = Mutex::new(None);
        drop(sink.lock());
        Arc::new(Self {
            events,
            sink,
            require_durable_for_get_key: AtomicBool::new(false),
            dropped_events: AtomicU64::new(0),
            sink_failures: AtomicU64::new(0),
        })
    }

    pub(crate) fn set_sink(&self, sink: Option<Arc<dyn HostAuditSink>>) -> Result<(), NexusError> {
        let prev = {
            let mut guard = self.sink.lock().map_err(|_| NexusError::Unavailable)?;
            core::mem::replace(&mut *guard, sink)
        };
        drop(prev);
        Ok(())
    }

    pub(crate) fn set_require_durable_for_get_key(&self, required: bool) {
        self.require_durable_for_get_key
            .store(required, Ordering::Release);
    }

    /// Checks whether organization durable-audit policy currently permits external `GetKey`.
    #[cfg(feature = "control")]
    pub(crate) fn verify_external_get_key_policy(&self) -> Result<(), NexusError> {
        if !self.require_durable_for_get_key.load(Ordering::Acquire) {
            return Ok(());
        }
        let guard = self.sink.lock().map_err(|_| NexusError::Unavailable)?;
        match guard.as_ref() {
            Some(sink) if sink.is_durable() => Ok(()),
            _ => Err(NexusError::Forbidden),
        }
    }

    /// Records an external `GetKey` permitted-return event outside slot locks.
    ///
    /// When `require_durable_for_get_key` is enabled, a missing/non-durable sink or a sink
    /// write failure fails closed (`Unavailable`/`Forbidden`) rather than silently degrading
    /// (`05-security.md` §4).
    #[cfg(feature = "control")]
    pub(crate) fn record_external_get_key_event(
        &self,
        event: HostAuditEvent,
    ) -> Result<(), NexusError> {
        let require_durable = self.require_durable_for_get_key.load(Ordering::Acquire);
        let sink = self
            .sink
            .lock()
            .map_err(|_| NexusError::Unavailable)?
            .clone();
        if require_durable {
            let Some(durable_sink) = sink.filter(|s| s.is_durable()) else {
                return Err(NexusError::Forbidden);
            };
            if durable_sink.record(&event).is_err() {
                self.sink_failures.fetch_add(1, Ordering::Relaxed);
                return Err(NexusError::Unavailable);
            }
            if let Ok(mut ring) = self.events.lock() {
                if ring.len() >= MAX_HOST_AUDIT_EVENTS {
                    let _ = ring.pop_front();
                    self.dropped_events.fetch_add(1, Ordering::Relaxed);
                }
                ring.push_back(event);
            }
            return Ok(());
        }
        self.record_best_effort(event);
        Ok(())
    }

    /// Records a non-secret audit event in the bounded ring and forwards best-effort to the
    /// configured sink (if any). Never fails or blocks local revocation.
    pub(crate) fn record_best_effort(&self, event: HostAuditEvent) {
        if let Ok(mut ring) = self.events.lock() {
            if ring.len() >= MAX_HOST_AUDIT_EVENTS {
                let _ = ring.pop_front();
                self.dropped_events.fetch_add(1, Ordering::Relaxed);
            }
            ring.push_back(event);
        }
        let sink = self.sink.lock().ok().and_then(|g| g.clone());
        if let Some(sink) = sink {
            if sink.record(&event).is_err() {
                self.sink_failures.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Drains all buffered [`HostAuditEvent`] entries in FIFO order.
    pub(crate) fn drain(&self) -> Result<Vec<HostAuditEvent>, NexusError> {
        let mut ring = self.events.lock().map_err(|_| NexusError::Unavailable)?;
        Ok(ring.drain(..).collect())
    }

    pub(crate) fn dropped_count(&self) -> u64 {
        self.dropped_events.load(Ordering::Acquire)
    }

    pub(crate) fn sink_failure_count(&self) -> u64 {
        self.sink_failures.load(Ordering::Acquire)
    }
}
