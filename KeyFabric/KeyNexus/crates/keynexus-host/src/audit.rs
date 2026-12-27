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

use keynexus_core::RuntimeGate;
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
    host_gate: Arc<RuntimeGate>,
    events: Mutex<VecDeque<HostAuditEvent>>,
    sink: Mutex<Option<Arc<dyn HostAuditSink>>>,
    require_durable_for_get_key: AtomicBool,
    dropped_events: AtomicU64,
    sink_failures: AtomicU64,
}

impl BoundedHostAuditLog {
    /// <summary>绑定宿主的回调作用域，防止审计后端在记录期间同步等待自己排空。</summary>
    pub(crate) fn new(host_gate: Arc<RuntimeGate>) -> Arc<Self> {
        let events = Mutex::new(VecDeque::with_capacity(MAX_HOST_AUDIT_EVENTS));
        drop(events.lock());
        let sink = Mutex::new(None);
        drop(sink.lock());
        Arc::new(Self {
            host_gate,
            events,
            sink,
            require_durable_for_get_key: AtomicBool::new(false),
            dropped_events: AtomicU64::new(0),
            sink_failures: AtomicU64::new(0),
        })
    }

    /// <summary>以宿主登记覆盖配置交换及旧后端析构，所有新旧引用析构都受回调保护。</summary>
    /// <remarks>先进入回调作用域再登记。停止先行时，被拒绝的新引用也在作用域内析构。</remarks>
    pub(crate) fn set_sink(&self, sink: Option<Arc<dyn HostAuditSink>>) -> Result<(), NexusError> {
        self.host_gate.enter_callback_scope(|| {
            let _registration = self.host_gate.register()?;
            let prev = {
                let mut guard = self.sink.lock().map_err(|_| NexusError::Unavailable)?;
                core::mem::replace(&mut *guard, sink)
            };
            drop(prev);
            Ok(())
        })
    }

    pub(crate) fn set_require_durable_for_get_key(&self, required: bool) {
        self.require_durable_for_get_key
            .store(required, Ordering::Release);
    }

    /// Checks whether organization durable-audit policy currently permits external `GetKey`.
    #[cfg(feature = "control")]
    pub(crate) fn verify_external_get_key_policy(
        &self,
        host: &RuntimeGate,
    ) -> Result<(), NexusError> {
        if !self.require_durable_for_get_key.load(Ordering::Acquire) {
            return Ok(());
        }
        host.enter_callback_scope(|| self.durable_sink().map(drop))
    }

    /// <summary>在锁外调用后端。若检查期间配置已切换，拒绝沿用旧实例的检查结果。</summary>
    #[cfg(feature = "control")]
    fn durable_sink(&self) -> Result<Arc<dyn HostAuditSink>, NexusError> {
        let sink = self
            .sink
            .lock()
            .map_err(|_| NexusError::Unavailable)?
            .clone()
            .ok_or(NexusError::Forbidden)?;
        if !sink.is_durable() {
            return Err(NexusError::Forbidden);
        }
        // 不重试用户回调，避免后端持续切换时无界等待。引用在配置锁外析构。
        let current = self.sink.lock().map_err(|_| NexusError::Unavailable)?;
        if !current
            .as_ref()
            .is_some_and(|active| Arc::ptr_eq(active, &sink))
        {
            return Err(NexusError::Forbidden);
        }
        Ok(sink)
    }

    /// Records an external `GetKey` permitted-return event outside slot locks.
    ///
    /// When `require_durable_for_get_key` is enabled, a missing/non-durable sink or a sink
    /// write failure fails closed (`Unavailable`/`Forbidden`) rather than silently degrading
    /// (`05-security.md` §4).
    #[cfg(feature = "control")]
    pub(crate) fn record_external_get_key_event(
        &self,
        host: &RuntimeGate,
        event: HostAuditEvent,
    ) -> Result<(), NexusError> {
        if self.require_durable_for_get_key.load(Ordering::Acquire) {
            host.enter_callback_scope(|| {
                let durable_sink = self.durable_sink()?;
                if durable_sink.record(&event).is_err() {
                    self.sink_failures.fetch_add(1, Ordering::Relaxed);
                    return Err(NexusError::Unavailable);
                }
                Ok(())
            })?;
            self.push_event(event);
            return Ok(());
        }
        // 没有后端时省去回调栈初始化。后端引用的析构也在回调保护范围内。
        self.push_event(event);
        let sink = self
            .sink
            .lock()
            .map_err(|_| NexusError::Unavailable)?
            .clone();
        if let Some(sink) = sink {
            host.enter_callback_scope(|| self.forward_best_effort(sink, &event));
        }
        Ok(())
    }

    /// <summary>普通事件可以等待环锁，再写入预分配队列。</summary>
    fn push_event(&self, event: HostAuditEvent) {
        if let Ok(mut ring) = self.events.lock() {
            self.push_into_ring(&mut ring, event);
        }
    }

    /// <summary>复用预分配容量，满环时覆盖最旧事件并计为一次丢弃。</summary>
    fn push_into_ring(&self, ring: &mut VecDeque<HostAuditEvent>, event: HostAuditEvent) {
        if ring.len() >= MAX_HOST_AUDIT_EVENTS {
            let _ = ring.pop_front();
            self.dropped_events.fetch_add(1, Ordering::Relaxed);
        }
        ring.push_back(event);
    }

    /// <summary>急停提交后只尝试一次入环。环锁竞争或中毒时丢弃当前事件，不访问外部后端。</summary>
    pub(crate) fn record_emergency(&self, event: HostAuditEvent) {
        if let Ok(mut ring) = self.events.try_lock() {
            self.push_into_ring(&mut ring, event);
        } else {
            self.dropped_events.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Records a non-secret audit event in the bounded ring and forwards best-effort to the
    /// configured sink (if any) before returning.
    pub(crate) fn record_best_effort(&self, event: HostAuditEvent) {
        self.push_event(event);
        self.forward_event_best_effort(event);
    }

    /// <summary>为未持登记的本地提交保留本地事件，仅在可取得宿主登记时调用外部后端。</summary>
    /// <remarks>登记失败不改变已提交结果，也不让外部后端或其析构越过停机边界。</remarks>
    pub(crate) fn record_best_effort_after_unregistered_commit(&self, event: HostAuditEvent) {
        self.push_event(event);
        let Ok(_registration) = self.host_gate.register() else {
            return;
        };
        self.forward_event_best_effort(event);
    }

    /// <summary>在调用方登记或新建登记的保护下，于配置锁外转发一次普通审计事件。</summary>
    fn forward_event_best_effort(&self, event: HostAuditEvent) {
        let sink = self.sink.lock().ok().and_then(|g| g.clone());
        if let Some(sink) = sink {
            // 无后端时无需初始化回调栈。外接后端在锁外执行，析构同样受重入保护。
            self.host_gate
                .enter_callback_scope(|| self.forward_best_effort(sink, &event));
        }
    }

    /// <summary>非强制审计只累计写入失败次数，不影响已提交的操作。</summary>
    fn forward_best_effort(&self, sink: Arc<dyn HostAuditSink>, event: &HostAuditEvent) {
        if sink.record(event).is_err() {
            self.sink_failures.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Drains all buffered [`HostAuditEvent`] entries in FIFO order.
    pub(crate) fn drain(&self) -> Result<Vec<HostAuditEvent>, NexusError> {
        let mut ring = self.events.lock().map_err(|_| NexusError::Unavailable)?;
        Ok(ring.drain(..).collect())
    }

    /// <summary>锁内仅按输出的剩余容量搬运队首事件，不分配或调用外部后端。</summary>
    pub(crate) fn drain_into(&self, output: &mut Vec<HostAuditEvent>) -> Result<usize, NexusError> {
        let available = output.capacity() - output.len();
        if available == 0 {
            return Ok(0);
        }
        let mut ring = self.events.lock().map_err(|_| NexusError::Unavailable)?;
        let count = available.min(ring.len());
        output.extend(ring.drain(..count));
        Ok(count)
    }

    pub(crate) fn dropped_count(&self) -> u64 {
        self.dropped_events.load(Ordering::Acquire)
    }

    pub(crate) fn sink_failure_count(&self) -> u64 {
        self.sink_failures.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod emergency_tests {
    use super::*;
    use keynexus_types::{HostAuditAction, HostAuditActor, HostAuditOutcome, HostRunId};

    /// <summary>锁被占用时保留环内容并累计丢弃，恢复后满环只覆盖最旧事件。</summary>
    #[test]
    fn emergency_audit_skips_contended_ring_and_preserves_fifo_after_overflow() {
        let log = BoundedHostAuditLog::new(RuntimeGate::new(1));
        let event = |rev| HostAuditEvent {
            host_run_id: HostRunId::from_bytes([1; 16]),
            instance_id: None,
            slot_id: None,
            actor: HostAuditActor::Local,
            action: HostAuditAction::BlockAndDisarm,
            rev: Some(rev),
            credential_rev: None,
            outcome: HostAuditOutcome::Ok,
            elapsed_us: 0,
        };
        let filled = MAX_HOST_AUDIT_EVENTS as u64;
        for rev in 1..=filled {
            log.record_emergency(event(rev));
        }
        assert_eq!(log.dropped_count(), 0);

        let ring = log.events.lock().unwrap();
        let capacity = ring.capacity();
        log.record_emergency(event(filled + 1));
        assert_eq!(log.dropped_count(), 1);
        assert!(ring.iter().copied().eq((1..=filled).map(event)));
        drop(ring);

        log.record_emergency(event(filled + 2));
        assert_eq!(log.dropped_count(), 2);
        let expected = (2..=filled).chain(core::iter::once(filled + 2));
        assert!(log.drain().unwrap().into_iter().eq(expected.map(event)));
        assert_eq!(log.events.lock().unwrap().capacity(), capacity);
    }
}

#[cfg(all(test, feature = "control"))]
mod tests {
    use super::*;
    use std::sync::Weak;

    /// <summary>用非阻塞检查模拟回调重设审计后端，避免回归时卡住测试进程。</summary>
    struct ReconfiguringSink(Weak<BoundedHostAuditLog>);

    impl HostAuditSink for ReconfiguringSink {
        /// <summary>持久性检查期间卸载自身，旧配置不能继续通过审核。</summary>
        fn is_durable(&self) -> bool {
            let log = self.0.upgrade().unwrap();
            assert!(log.sink.try_lock().is_ok(), "持久性回调仍持有配置锁");
            log.set_sink(None).unwrap();
            true
        }

        /// <summary>配置失效后无需实际写入。</summary>
        fn record(&self, _: &HostAuditEvent) -> Result<(), NexusError> {
            panic!("不应向已卸载的后端写入")
        }
    }

    /// <summary>回调可重入配置操作。卸载后仍强制持久审计时拒绝本次批准。</summary>
    #[test]
    fn durable_check_allows_reconfiguration_and_rejects_removed_sink() {
        let host = RuntimeGate::new(1);
        let log = BoundedHostAuditLog::new(Arc::clone(&host));
        log.set_require_durable_for_get_key(true);
        log.set_sink(Some(Arc::new(ReconfiguringSink(Arc::downgrade(&log)))))
            .unwrap();
        assert_eq!(
            log.verify_external_get_key_policy(&host),
            Err(NexusError::Forbidden)
        );
        assert_eq!(
            log.verify_external_get_key_policy(&host),
            Err(NexusError::Forbidden)
        );
    }
}
