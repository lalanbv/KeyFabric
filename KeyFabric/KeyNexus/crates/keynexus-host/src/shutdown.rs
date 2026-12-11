use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex};

use keynexus_types::{NexusError, RuntimeLifecycleState, ShutdownDeadline};

#[derive(Default)]
pub(crate) struct ShutdownCompletion {
    complete: AtomicBool,
    finalizing: Mutex<bool>,
    changed: Condvar,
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
