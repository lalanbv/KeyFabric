use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};

use keynexus_core::SlotCore;
use keynexus_types::limits::MAX_SLOTS_PER_HOST;
use keynexus_types::{NexusError, RuntimeLifecycleState, ShutdownDeadline, SlotId};

pub(crate) struct ShutdownCompletion {
    complete: AtomicBool,
    finalizing: Mutex<bool>,
    changed: Condvar,
}

/// <summary>在对象发布前准备退场通知。macOS 会在第一次通知时分配底层条件变量。</summary>
pub(crate) fn shutdown_signal() -> Condvar {
    let changed = Condvar::new();
    if cfg!(target_vendor = "apple") {
        changed.notify_all();
    }
    changed
}

impl Default for ShutdownCompletion {
    /// <summary>冷构造时准备独占清理锁和完成通知，首次关停无需为同步对象分配。</summary>
    fn default() -> Self {
        let finalizing = Mutex::new(false);
        if cfg!(target_vendor = "apple") {
            drop(finalizing.lock());
        }
        Self {
            complete: AtomicBool::new(false),
            finalizing,
            changed: shutdown_signal(),
        }
    }
}

impl ShutdownCompletion {
    pub(crate) fn is_complete(&self) -> bool {
        self.complete.load(Ordering::Acquire)
    }

    pub(crate) fn state(&self, stop_requested: bool) -> RuntimeLifecycleState {
        if self.is_complete() {
            RuntimeLifecycleState::Stopped
        } else if stop_requested {
            RuntimeLifecycleState::Draining
        } else {
            RuntimeLifecycleState::Serving
        }
    }

    pub(crate) fn finish(
        &self,
        deadline: ShutdownDeadline,
        cleanup: impl FnOnce() -> Result<(), NexusError>,
    ) -> Result<(), NexusError> {
        let finalizing = self
            .finalizing
            .lock()
            .map_err(|_| NexusError::Unavailable)?;
        let (mut finalizing, _) = self
            .changed
            .wait_timeout_while(finalizing, deadline.as_duration(), |busy| {
                *busy && !self.is_complete()
            })
            .map_err(|_| NexusError::Unavailable)?;
        if self.is_complete() {
            return Ok(());
        }
        if *finalizing {
            return Err(NexusError::ShutdownTimeout);
        }
        *finalizing = true;
        drop(finalizing);

        let _claim = CleanupClaim(self);
        cleanup()?;
        self.complete.store(true, Ordering::Release);
        Ok(())
    }
}

struct CleanupClaim<'a>(&'a ShutdownCompletion);

impl Drop for CleanupClaim<'_> {
    fn drop(&mut self) {
        if let Ok(mut finalizing) = self.0.finalizing.lock() {
            *finalizing = false;
            self.0.changed.notify_all();
        }
    }
}

/// <summary>在目录读锁内一次取得当前槽集合，放锁后再按原顺序逐槽清理。</summary>
/// <remarks>控制期退场时宿主仍可运行，不能边清理边重读目录。只保留槽引用，不复制槽内数据。</remarks>
pub(crate) fn for_each_shutdown_slot(
    slots: &RwLock<BTreeMap<SlotId, Arc<SlotCore>>>,
    mut clear: impl FnMut(&SlotCore) -> Result<(), NexusError>,
) -> Result<(), NexusError> {
    let mut snapshot = [const { None }; MAX_SLOTS_PER_HOST];
    let count = {
        let guard = slots.read().map_err(|_| NexusError::Unavailable)?;
        let count = guard.len();
        // 若构建或动态登记违反容量合同，不得截断清单后报告已停止。
        let entries = snapshot
            .get_mut(..count)
            .ok_or(NexusError::CapacityExhausted)?;
        for (entry, slot) in entries.iter_mut().zip(guard.values()) {
            *entry = Some(Arc::clone(slot));
        }
        count
    };
    // 按次归还引用。中途失败时余下引用自动释放，原关停流程仍可重试。
    for slot in snapshot[..count].iter_mut().filter_map(Option::take) {
        clear(&slot)?;
    }
    Ok(())
}
