//! One write each to several slots, a few at a time (`10-multi-control.md` §6).

use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use keyscout_core::{Outcome, WriteIntent};
use keyscout_types::{ErrorCode, Rev, Seq, Target};

use super::session::{ScoutSession, WriteReport};
use super::{Scout, ScoutError};

pub const MAX_BATCH_ITEMS: usize = 32;
/// The host lets at most 4 connections wait for their `BindTarget`.
pub const MAX_BATCH_WIDTH: usize = 4;

/// One confirmed write. The same slot may appear only once in a batch.
#[derive(Clone, Copy)]
pub struct BatchItem<'a> {
    pub session: &'a ScoutSession,
    pub intent: WriteIntent<'a>,
}

/// Keeps items that have not started from starting. What was sent is not taken back.
#[derive(Debug, Default)]
pub struct BatchCancel(AtomicBool);

impl BatchCancel {
    #[must_use]
    pub const fn new() -> Self {
        Self(AtomicBool::new(false))
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BatchOutcome {
    Settled {
        seq: Seq,
        outcome: Outcome,
    },
    Refused {
        seq: Seq,
        code: ErrorCode,
    },
    /// Recover it through its own session.
    Unknown {
        seq: Seq,
    },
    /// Nothing was sent and no `seq` was used: the reason, or `None` if the batch was cancelled
    /// first.
    NotAttempted(Option<ScoutError>),
}

/// What became of one item. Holds no key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BatchResult {
    /// Includes the `grantId`.
    pub target: Target,
    pub if_rev: Rev,
    pub outcome: BatchOutcome,
}

const fn if_rev(intent: &WriteIntent<'_>) -> Rev {
    match intent {
        WriteIntent::Acquire { if_rev, .. }
        | WriteIntent::Rotate { if_rev, .. }
        | WriteIntent::Renew { if_rev, .. }
        | WriteIntent::Release { if_rev, .. }
        | WriteIntent::CreateSetting { if_rev, .. }
        | WriteIntent::CopySetting { if_rev, .. }
        | WriteIntent::UpdateOwnSetting { if_rev, .. } => *if_rev,
    }
}

/// The grant does not count: two grants on one slot still share its `rev`.
fn same_slot(a: &Target, b: &Target) -> bool {
    a.instance_id == b.instance_id
        && a.epoch == b.epoch
        && a.profile_id == b.profile_id
        && a.slot_id == b.slot_id
}

fn names_a_slot_twice(items: &[BatchItem<'_>]) -> bool {
    #[cfg(test)]
    COMPARED.set(COMPARED.get() + 1);
    items.iter().enumerate().any(|(at, item)| {
        items[..at]
            .iter()
            .any(|earlier| same_slot(earlier.session.target(), item.session.target()))
    })
}

#[cfg(test)]
thread_local! {
    /// How often this thread compared the items of a batch.
    pub(super) static COMPARED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl Scout {
    /// Runs `items` in order on up to `width` threads and returns one result each, in the same
    /// order. Items neither wait for nor undo each other; nothing is retried, rolled back or
    /// copied to another slot. Returns when all started items have ended.
    ///
    /// # Errors
    /// [`ScoutError::InvalidBatch`]. Nothing was sent. A stopped runtime reports each
    /// unstarted item without spawning workers.
    pub fn run_batch(
        &self,
        items: &[BatchItem<'_>],
        width: usize,
        cancel: &BatchCancel,
    ) -> Result<Vec<BatchResult>, ScoutError> {
        // First what costs nothing, so that the comparison of pairs has a bound.
        if !(1..=MAX_BATCH_ITEMS).contains(&items.len()) || !(1..=MAX_BATCH_WIDTH).contains(&width)
        {
            return Err(ScoutError::InvalidBatch);
        }
        let ours =
            |item: &BatchItem<'_>| std::ptr::eq(item.session.shared().gate(), &*self.inner.gate);
        if !items.iter().all(ours) || names_a_slot_twice(items) {
            return Err(ScoutError::InvalidBatch);
        }
        // 批次登记覆盖派工、线程回收和结果归集。每项仍独立检查停止状态。
        let Ok(_batch) = self.inner.gate.enter() else {
            return Ok(items
                .iter()
                .map(|item| BatchResult {
                    target: *item.session.target(),
                    if_rev: if_rev(&item.intent),
                    outcome: BatchOutcome::NotAttempted(
                        (!cancel.0.load(Ordering::SeqCst)).then_some(ScoutError::Stopping),
                    ),
                })
                .collect());
        };
        let next = AtomicUsize::new(0);
        // 项数已经校验，固定槽只在本次调用的栈上存活，返回值仍按实际项数分配。
        let outcomes: [OnceLock<BatchOutcome>; MAX_BATCH_ITEMS] =
            [const { OnceLock::new() }; MAX_BATCH_ITEMS];
        std::thread::scope(|scope| {
            for _ in 0..width.min(items.len()) {
                scope.spawn(|| {
                    loop {
                        let at = next.fetch_add(1, Ordering::SeqCst);
                        let (Some(item), Some(slot)) = (items.get(at), outcomes.get(at)) else {
                            return;
                        };
                        let outcome = if cancel.0.load(Ordering::SeqCst) {
                            BatchOutcome::NotAttempted(None)
                        } else {
                            attempt(item)
                        };
                        let _ = slot.set(outcome);
                    }
                });
            }
        });
        Ok(items
            .iter()
            .zip(outcomes)
            .map(|(item, outcome)| BatchResult {
                target: *item.session.target(),
                if_rev: if_rev(&item.intent),
                outcome: outcome
                    .into_inner()
                    .unwrap_or(BatchOutcome::NotAttempted(None)),
            })
            .collect())
    }
}

fn attempt(item: &BatchItem<'_>) -> BatchOutcome {
    match item.session.shared().write(item.intent) {
        Ok(WriteReport::Settled { seq, outcome }) => BatchOutcome::Settled { seq, outcome },
        Ok(WriteReport::Refused { seq, code }) => BatchOutcome::Refused { seq, code },
        Ok(WriteReport::Unknown { seq }) => BatchOutcome::Unknown { seq },
        Err(error) => BatchOutcome::NotAttempted(Some(error)),
    }
}
