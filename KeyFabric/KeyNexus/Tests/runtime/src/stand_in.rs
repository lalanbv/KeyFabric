//! Stand-in admission subject for calibrating the harness.
//!
//! It does the kind of work the gate in `Docs/27` §4 counts for an
//! initialized admission (take the slot lock, read the real clock, check
//! revocation, presence and deadline, copy into a caller buffer, update one
//! observation counter) and nothing else. It is not KeyNexus, models no
//! grants, leases or registrations, and its numbers only show that the method
//! runs and what the harness itself costs on a machine.

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::latency::elapsed_ns;

/// Largest key the slot stores (`Docs/27` §4 candidate: 4096 bytes).
pub const KEY_CAPACITY: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rejection {
    Revoked,
    Empty,
    Expired,
    BufferTooSmall,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Admission {
    /// Bytes written to the front of the output buffer.
    Admitted(usize),
    /// The output buffer was not written.
    Rejected(Rejection),
}

struct SlotState {
    key: [u8; KEY_CAPACITY],
    key_len: usize,
    deadline: Instant,
    revoked: bool,
    admitted: u64,
    rejected: u64,
}

pub struct StandInSlot {
    state: Mutex<SlotState>,
}

impl Default for StandInSlot {
    fn default() -> Self {
        Self::new()
    }
}

impl StandInSlot {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(SlotState {
                key: [0; KEY_CAPACITY],
                key_len: 0,
                deadline: Instant::now(),
                revoked: false,
                admitted: 0,
                rejected: 0,
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, SlotState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Cold path: stores `key` valid for `ttl` from now and clears revocation.
    /// Panics on keys longer than [`KEY_CAPACITY`] or an unrepresentable
    /// deadline; scenarios use fixed synthetic values.
    pub fn set_key(&self, key: &[u8], ttl: Duration) {
        let mut state = self.lock();
        state.key.fill(0);
        state.key[..key.len()].copy_from_slice(key);
        state.key_len = key.len();
        state.deadline = Instant::now()
            .checked_add(ttl)
            .expect("scenario deadline fits");
        state.revoked = false;
    }

    pub fn revoke(&self) {
        self.lock().revoked = true;
    }

    /// Admitted and rejected counts so far.
    pub fn observations(&self) -> (u64, u64) {
        let state = self.lock();
        (state.admitted, state.rejected)
    }

    /// Hot path. Writes the key to the front of `out` only when admitted.
    pub fn admit_into(&self, out: &mut [u8]) -> Admission {
        let mut state = self.lock();
        Self::decide(&mut state, out)
    }

    /// As [`Self::admit_into`], also returning the nanoseconds spent waiting
    /// for the slot lock. The extra clock reads perturb the operation, so use
    /// it only in its own lock-wait round.
    pub fn admit_into_with_lock_wait(&self, out: &mut [u8]) -> (Admission, u64) {
        let start = Instant::now();
        let mut state = self.lock();
        let waited = elapsed_ns(start);
        (Self::decide(&mut state, out), waited)
    }

    fn decide(state: &mut SlotState, out: &mut [u8]) -> Admission {
        let now = Instant::now();
        let result = if state.revoked {
            Admission::Rejected(Rejection::Revoked)
        } else if state.key_len == 0 {
            Admission::Rejected(Rejection::Empty)
        } else if now >= state.deadline {
            Admission::Rejected(Rejection::Expired)
        } else if out.len() < state.key_len {
            Admission::Rejected(Rejection::BufferTooSmall)
        } else {
            out[..state.key_len].copy_from_slice(&state.key[..state.key_len]);
            Admission::Admitted(state.key_len)
        };
        match result {
            Admission::Admitted(_) => state.admitted += 1,
            Admission::Rejected(_) => state.rejected += 1,
        }
        result
    }
}

/// Synthetic key bytes of length `len`; never a real credential.
pub fn synthetic_key(len: usize) -> Vec<u8> {
    const PATTERN: &[u8] = b"synthetic-kf05-perf-";
    PATTERN.iter().copied().cycle().take(len).collect()
}

/// Calibration scenarios required by `Docs/07`: the typical and the longest
/// key on success, and the empty, expired and revoked rejections.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scenario {
    Admit256,
    Admit4096,
    RejectEmpty,
    RejectExpired,
    RejectRevoked,
}

impl Scenario {
    pub const ALL: [Self; 5] = [
        Self::Admit256,
        Self::Admit4096,
        Self::RejectEmpty,
        Self::RejectExpired,
        Self::RejectRevoked,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Admit256 => "admit-256",
            Self::Admit4096 => "admit-4096",
            Self::RejectEmpty => "reject-empty",
            Self::RejectExpired => "reject-expired",
            Self::RejectRevoked => "reject-revoked",
        }
    }

    /// What every operation of this scenario must return.
    pub fn expected(self) -> Admission {
        match self {
            Self::Admit256 => Admission::Admitted(256),
            Self::Admit4096 => Admission::Admitted(KEY_CAPACITY),
            Self::RejectEmpty => Admission::Rejected(Rejection::Empty),
            Self::RejectExpired => Admission::Rejected(Rejection::Expired),
            Self::RejectRevoked => Admission::Rejected(Rejection::Revoked),
        }
    }

    /// A slot in this scenario's state. Valid keys last one hour, far longer
    /// than any round.
    pub fn prepare(self) -> StandInSlot {
        const VALID_FOR: Duration = Duration::from_secs(3600);
        let slot = StandInSlot::new();
        match self {
            Self::Admit256 => slot.set_key(&synthetic_key(256), VALID_FOR),
            Self::Admit4096 => slot.set_key(&synthetic_key(KEY_CAPACITY), VALID_FOR),
            Self::RejectEmpty => {}
            Self::RejectExpired => slot.set_key(&synthetic_key(256), Duration::ZERO),
            Self::RejectRevoked => {
                slot.set_key(&synthetic_key(256), VALID_FOR);
                slot.revoke();
            }
        }
        slot
    }
}

/// Checks `outcome` and clears what it wrote, as a caller hands the buffer on
/// and wipes it. Panics on an unexpected outcome so that a broken scenario
/// cannot pass as fast.
pub fn settle(outcome: Admission, expected: Admission, out: &mut [u8]) {
    assert_eq!(outcome, expected, "stand-in scenario drifted");
    if let Admission::Admitted(len) = outcome {
        // Keep the successful copy observable before the caller buffer is
        // wiped. This matters when the example and this crate are built with
        // LTO, which can otherwise see through the copy-then-clear sequence.
        std::hint::black_box(&out[..len]);
        out[..len].fill(0);
        // Keep the wipe observable as well as the copied bytes above.
        std::hint::black_box(&*out);
    }
}

/// One measured operation: admit, then [`settle`].
pub fn admit_and_clear(slot: &StandInSlot, out: &mut [u8], expected: Admission) {
    let outcome = slot.admit_into(out);
    settle(outcome, expected, out);
}
