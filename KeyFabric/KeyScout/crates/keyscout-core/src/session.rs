//! `TargetSession`: one controller's view of one bound grant (`04-protocol.md` §2, §5;
//! `write-recovery.md`; `KeyScout/Docs/rust-sdk.md`).
//!
//! The session performs no I/O. The caller opens a transport connection, asks the session
//! to encode the next request into a [`FrameBuffer`], sends it, and hands back the single
//! reply frame. The session owns:
//!
//! - the grant's write `seq` counter (starts at 1, never reset by reconnecting);
//! - at most one pending write per grant, and the "result unknown" block that follows a
//!   write whose reply never arrived or could not be verified;
//! - the `write-recovery-2` budget for that write: a window of [`RECOVERY_WINDOW_MS`] from
//!   the first possible send on the caller's [`RecoveryClock`], at most
//!   [`MAX_RECOVERY_QUERIES`] query attempts, and one identical resend after `notSeen`;
//! - per-connection request `id`s (start at 1, strictly increasing, reset per connection);
//! - one outstanding request per connection, correlated by connection generation and `id`;
//! - the most recent verified slot snapshot.
//!
//! Sessions share nothing: two sessions on the same slot keep separate counters and caches
//! and only observe the same host `rev`.
//!
//! `GetKey` (`get-key.md`) is a separate single read. It uses no `seq` and changes neither
//! the write state nor the snapshot. [`TargetSession::get_key`] starts a view, and
//! [`TargetSession::receive_key`] hands over the key only if that view was not cancelled,
//! the session is open and the view's deadline has not passed. The session never keeps the
//! key and never asks again.
//!
//! Not here yet: transport.

use core::num::NonZeroU32;
use core::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use keyscout_types::{
    AcquireMode, CredentialRev, ErrorCode, Id16, LeaseTtl, PageLimit, RequestId, Rev, Seq,
    SettingLabel, SettingRev, SettingsCursor, Target,
};
use zeroize::Zeroize;

use crate::frame::FrameBuffer;
use crate::request::{ApiKeyRef, EncodeError, Request, SettingChange, encode_request};
use crate::response::{
    ModelsPage, Outcome, Pending, Response, ResponseDecoder, SettingView, SettingsPage,
    SlotSnapshot, WriteStatus,
};
use crate::retained::{KeyCopy, Retained};
use crate::reveal::RevealBuffer;

/// How long a pending write may be recovered, from its first possible send.
pub const RECOVERY_WINDOW_MS: u64 = 10_000;
/// Query attempts per recovery window.
pub const MAX_RECOVERY_QUERIES: u8 = 3;
/// Longest time a key view may wait for its reply. The host's approval never lives longer.
pub const MAX_KEY_VIEW_MS: u32 = 30_000;

/// The caller's monotonic clock for the recovery window and key views.
///
/// It must keep counting while the machine sleeps; `std::time::Instant` does not promise that
/// on every platform. Return `None` when the reading cannot be trusted. A `None`, or a
/// reading below an earlier one, closes automatic recovery of the pending write, and a key
/// view neither starts nor delivers on it.
pub trait RecoveryClock: Send + Sync {
    /// Milliseconds since an arbitrary fixed origin.
    fn now_ms(&self) -> Option<u64>;
}

/// One of the seven writes, before the session assigns its `seq`.
#[derive(Clone, Copy, Debug)]
pub enum WriteIntent<'a> {
    Acquire {
        if_rev: Rev,
        mode: AcquireMode,
        ttl: LeaseTtl,
        api_key: ApiKeyRef<'a>,
    },
    Rotate {
        if_rev: Rev,
        lease_id: Id16,
        api_key: ApiKeyRef<'a>,
    },
    Renew {
        if_rev: Rev,
        lease_id: Id16,
        ttl: LeaseTtl,
    },
    Release {
        if_rev: Rev,
        lease_id: Id16,
    },
    CreateSetting {
        if_rev: Rev,
        label: &'a SettingLabel,
    },
    CopySetting {
        if_rev: Rev,
        setting_id: Id16,
        if_setting_rev: SettingRev,
        label: &'a SettingLabel,
    },
    UpdateOwnSetting {
        if_rev: Rev,
        setting_id: Id16,
        if_setting_rev: SettingRev,
        change: SettingChange<'a>,
    },
}

impl<'a> WriteIntent<'a> {
    const fn at(self, seq: Seq) -> Request<'a> {
        match self {
            Self::Acquire {
                if_rev,
                mode,
                ttl,
                api_key,
            } => Request::Acquire {
                seq,
                if_rev,
                mode,
                ttl,
                api_key,
            },
            Self::Rotate {
                if_rev,
                lease_id,
                api_key,
            } => Request::Rotate {
                seq,
                if_rev,
                lease_id,
                api_key,
            },
            Self::Renew {
                if_rev,
                lease_id,
                ttl,
            } => Request::Renew {
                seq,
                if_rev,
                lease_id,
                ttl,
            },
            Self::Release { if_rev, lease_id } => Request::Release {
                seq,
                if_rev,
                lease_id,
            },
            Self::CreateSetting { if_rev, label } => Request::CreateSetting { seq, if_rev, label },
            Self::CopySetting {
                if_rev,
                setting_id,
                if_setting_rev,
                label,
            } => Request::CopySetting {
                seq,
                if_rev,
                setting_id,
                if_setting_rev,
                label,
            },
            Self::UpdateOwnSetting {
                if_rev,
                setting_id,
                if_setting_rev,
                change,
            } => Request::UpdateOwnSetting {
                seq,
                if_rev,
                setting_id,
                if_setting_rev,
                change,
            },
        }
    }
}

/// A non-secret read. `GetKey` is not offered here: it needs a per-view approval and a
/// cancellable delivery point, see [`TargetSession::get_key`].
#[derive(Clone, Copy, Debug)]
pub enum ReadIntent<'a> {
    GetSlot,
    ListSettings {
        cursor: Option<&'a SettingsCursor>,
        limit: PageLimit,
    },
    PreviewConfig {
        setting_id: Id16,
    },
    ListSettingModels {
        setting_id: Id16,
        cursor: Option<&'a SettingsCursor>,
        limit: PageLimit,
    },
}

impl<'a> ReadIntent<'a> {
    const fn request(self) -> Request<'a> {
        match self {
            Self::GetSlot => Request::GetSlot,
            Self::ListSettings { cursor, limit } => Request::ListSettings { cursor, limit },
            Self::PreviewConfig { setting_id } => Request::PreviewConfig { setting_id },
            Self::ListSettingModels {
                setting_id,
                cursor,
                limit,
            } => Request::ListSettingModels {
                setting_id,
                cursor,
                limit,
            },
        }
    }
}

/// Connection generations are unique within the process, so a handle from one session
/// never matches a connection of another.
static LAST_GENERATION: AtomicU64 = AtomicU64::new(0);

/// Takes the next generation; `None` once `u64::MAX` was handed out.
/// <summary>从 1 开始分配连接代次，耗尽后永久拒绝分配，避免旧句柄再次生效。</summary>
fn next_generation(last: &AtomicU64) -> Option<u64> {
    // 保存已发出的最大值，最后一次成功更新可以发出 u64::MAX，无需表示它的后继。
    let mut current = last.load(Ordering::Relaxed);
    loop {
        let next = current.checked_add(1)?;
        match last.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return Some(next),
            Err(seen) => current = seen,
        }
    }
}

/// A handle for one transport connection of one session. Replies are only accepted
/// through the handle of the connection that carried the request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Connection {
    generation: u64,
}

/// The trusted host's approval of one key read, received over the confirmed channel. It is
/// valid for at most [`MAX_KEY_VIEW_MS`] and for one read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyReadApproval {
    pub read_id: Id16,
    pub expected_credential_rev: CredentialRev,
}

/// One key view. Unique within the process, so a UI callback that still holds an old view
/// can neither cancel nor show a newer one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyView {
    generation: u64,
    id: RequestId,
}

/// How a key view ended. Only [`Self::Delivered`] leaves a key in the caller's buffer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyReply {
    /// The key is in the buffer, and the caller now has to wipe it. Compare `view` with the
    /// view currently on screen before showing it.
    Delivered {
        view: KeyView,
        credential_rev: CredentialRev,
    },
    /// The host refused; the connection stays bound. `BUSY` and `LIMIT_EXCEEDED` did not use
    /// up the approval, so the user may start another view with it while it lasts. After any
    /// other code ask for a new approval.
    Refused(ErrorCode),
    /// The view had been cancelled. The key was wiped and the approval is used up.
    Cancelled,
    /// The view's deadline passed, or the clock could not be trusted. The key was wiped and
    /// the approval is used up.
    Expired,
    /// The frame could not be verified as this view's reply. The connection is dropped. The
    /// approval may be used up, so ask for a new one.
    Invalid,
}

/// Where the grant's writes stand.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WriteState {
    /// No write pending; the next write uses `next`.
    Ready { next: Seq },
    /// A write was handed to the transport and its reply is outstanding.
    InFlight { seq: Seq },
    /// The write may have been accepted, but no verified reply arrived. New writes stay
    /// blocked until recovery settles it; see [`TargetSession::recovery`].
    Unknown { seq: Seq },
    /// The host accepted `seq` once but no longer keeps its result (`outcomeExpired`). Read
    /// the slot again before anything else.
    RefreshNeeded { seq: Seq },
    /// After `outcomeExpired` and a fresh snapshot: the user must confirm a new intent with
    /// [`TargetSession::confirm_new_intent`] before the next `seq` is used.
    ConfirmNeeded { seq: Seq },
    /// The host's sequence record disagrees with this session (`SEQ_GAP`, `SEQ_REUSE` or
    /// `OUTCOME_EXPIRED` for a fresh `seq`). New writes stay blocked; the trusted host must
    /// check the grant.
    Mismatch { seq: Seq, code: ErrorCode },
    /// `seq` `u64::MAX` was used; this grant can no longer write.
    Exhausted,
}

/// What recovery of an unknown write may still do.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryStatus {
    pub seq: Seq,
    /// The window has not closed. Once closed it stays closed for this write.
    /// <summary>最后一次已扣额的尝试仍可完成；额度用尽且尝试结束后立即关窗。</summary>
    pub window_open: bool,
    /// Query attempts left; each bind on a new connection uses one.
    pub queries_left: u8,
    /// The full original input is still kept for one identical resend.
    pub input_retained: bool,
    /// The current connection may carry [`TargetSession::resend`] now.
    pub resend_ready: bool,
}

/// What a verified reply meant for the session.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Reply {
    Bound,
    /// `BindTarget` was refused. The connection is gone; open a new one to retry.
    BindRefused(ErrorCode),
    /// A read was refused with a top-level error. The connection stays bound.
    Refused(ErrorCode),
    /// A fresh snapshot, also kept as [`TargetSession::snapshot`].
    Slot(Box<SlotSnapshot>),
    SettingsPage(SettingsPage),
    Setting(SettingView),
    ModelsPage(ModelsPage),
    /// The host decided the write, including an accepted `CONFLICT`, in its own reply, a
    /// `GetOperation` reply or the resend's reply. The `seq` is used and the cached
    /// snapshot is dropped: the current state needs a new read.
    Settled {
        seq: Seq,
        outcome: Outcome,
    },
    /// The write was not accepted. Unless [`WriteState::Mismatch`] followed, the `seq` is
    /// still free and the next write reuses it.
    WriteRefused {
        seq: Seq,
        code: ErrorCode,
    },
    /// `GetOperation`: the host had not accepted `seq` when it answered. The original may
    /// still be committed later. With `resend`, [`TargetSession::resend`] may send the
    /// retained input once, next on this connection.
    NotSeen {
        seq: Seq,
        resend: bool,
    },
    /// `GetOperation`: `seq` was accepted once and its result is gone. The `seq` is used;
    /// see [`WriteState::RefreshNeeded`].
    OutcomeExpired {
        seq: Seq,
    },
    /// `GetOperation` was refused. `FORBIDDEN` ends recovery: no query right is left.
    QueryRefused(ErrorCode),
    /// The resend was refused. That does not rule out the original: the write stays
    /// unknown and may be queried again within the budget.
    ResendRefused {
        seq: Seq,
        code: ErrorCode,
    },
    /// A reply to a query or resend came after the window closed. It decides nothing.
    WindowClosed,
    /// The frame could not be verified as the reply to the outstanding request. The
    /// connection is dropped; a write it carried is now [`WriteState::Unknown`].
    Invalid,
}

/// A call the session could not take. Nothing was sent and no state changed, except
/// where noted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionError {
    /// [`TargetSession::close`] was called.
    Closed,
    /// The handle is not the session's current connection.
    StaleConnection,
    /// A connection is already open; report it lost before opening another.
    ConnectionOpen,
    /// No more connection generations.
    ConnectionsExhausted,
    /// `BindTarget` must come first, and only once per connection.
    NotBound,
    AlreadyBound,
    /// The connection already carries an outstanding request.
    RequestOutstanding,
    /// The connection used request `id` `u64::MAX`; open a new one.
    IdsExhausted,
    /// No new write can start; see the state.
    WriteBlocked(WriteState),
    /// No write is unknown.
    NothingToRecover,
    /// The window closed, or no query attempt or query right is left. If the window was
    /// still marked open, it is closed now and the retained input is wiped.
    RecoveryClosed,
    /// Queries go on a connection bound as a recovery attempt, once per connection.
    NotRecoveryConnection,
    /// A resend needs a valid `notSeen` as the last reply on this connection and the
    /// retained input.
    ResendNotAllowed,
    /// The clock gave no trusted reading, so the view could have no deadline.
    ClockUnavailable,
    /// The connection waits for a key reply: hand the frame to
    /// [`TargetSession::receive_key`].
    KeyReplyExpected,
    /// The connection waits for another kind of reply: hand the frame, which was left as it
    /// is, to [`TargetSession::receive`].
    NoKeyView,
    /// The frame did not fit. The buffer is empty and nothing counts as sent.
    Encode(EncodeError),
}

impl core::fmt::Display for SessionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Closed => "the session is closed",
            Self::StaleConnection => "the connection handle is not the current connection",
            Self::ConnectionOpen => "a connection is already open",
            Self::ConnectionsExhausted => "no connection generations left",
            Self::NotBound => "the connection is not bound yet",
            Self::AlreadyBound => "the connection is already bound",
            Self::RequestOutstanding => "a request is already outstanding on this connection",
            Self::IdsExhausted => "request ids on this connection are used up",
            Self::WriteBlocked(_) => "no new write can start in the current write state",
            Self::NothingToRecover => "no write is unknown",
            Self::RecoveryClosed => "recovery of the unknown write is closed",
            Self::NotRecoveryConnection => "this connection cannot carry a recovery query",
            Self::ResendNotAllowed => "the write may not be resent now",
            Self::ClockUnavailable => "the clock gave no trusted reading",
            Self::KeyReplyExpected => "the connection waits for a key reply",
            Self::NoKeyView => "the connection does not wait for a key reply",
            Self::Encode(_) => "the request does not fit in a frame",
        })
    }
}

impl std::error::Error for SessionError {}

#[derive(Clone, Copy, Debug)]
enum Sent {
    Bind,
    Read,
    Write(Seq),
    Query(Seq),
    Resend(Seq),
    Key { deadline: u64, cancelled: bool },
}

/// Wipes a key reply's frame, and the caller's buffer unless the key was delivered. Runs on
/// every way out of [`TargetSession::receive_key`], including a panicking clock.
struct KeyGuard<'a> {
    frame: &'a mut [u8],
    reveal: &'a mut RevealBuffer,
    delivered: bool,
}

impl Drop for KeyGuard<'_> {
    fn drop(&mut self) {
        self.frame.zeroize();
        if !self.delivered {
            self.reveal.clear();
        }
    }
}

#[derive(Debug)]
struct Link {
    generation: u64,
    bound: bool,
    /// Bound while a write was unknown: this connection is one query attempt.
    attempt: bool,
    queried: bool,
    last_id: u64,
    outstanding: Option<(Pending, Sent)>,
}

#[derive(Clone, Copy, Debug)]
enum Ledger {
    Idle,
    InFlight(Seq),
    Unknown(Seq),
    Refresh(Seq),
    Confirm(Seq),
    Mismatch(Seq, ErrorCode),
}

/// Recovery state of the pending write, set when it is first encoded.
#[derive(Debug, Default)]
struct Recovery {
    /// End of the window on the caller's clock; `None` once closed.
    deadline: Option<u64>,
    queries: u8,
    /// Expectation for `GetOperation` replies, built from the original request. No secret.
    query: Option<Pending>,
    input: Option<Retained>,
    /// Generation of the connection whose last reply was a `notSeen` allowing a resend.
    resend_on: Option<u64>,
}

/// One controller's session with one bound target and grant. See the module docs.
pub struct TargetSession {
    target: Target,
    clock: Arc<dyn RecoveryClock>,
    /// Highest clock reading seen; a lower one is not trusted.
    clock_floor: u64,
    decoder: ResponseDecoder,
    closed: bool,
    link: Option<Link>,
    /// Highest `seq` this session saw the host accept; `0` before the first.
    settled: u64,
    ledger: Ledger,
    recovery: Recovery,
    /// The API key of the retained input, if it has one.
    key: KeyCopy,
    snapshot: Option<Box<SlotSnapshot>>,
    /// Lowest `rev` a later snapshot may carry: the newest snapshot or credential receipt.
    rev_floor: u64,
}

impl core::fmt::Debug for TargetSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TargetSession")
            .field("target", &self.target)
            .field("closed", &self.closed)
            .field("write_state", &self.write_state())
            .finish_non_exhaustive()
    }
}

impl TargetSession {
    /// A session for an already authenticated `target` (including its `grantId`). A new
    /// grant always starts at `seq` 1. `clock` times the recovery window and key views.
    #[must_use]
    pub fn new(target: Target, clock: Arc<dyn RecoveryClock>) -> Self {
        Self {
            target,
            clock,
            clock_floor: 0,
            decoder: ResponseDecoder::new(),
            closed: false,
            link: None,
            settled: 0,
            ledger: Ledger::Idle,
            recovery: Recovery::default(),
            key: KeyCopy::new(),
            snapshot: None,
            rev_floor: 0,
        }
    }

    #[must_use]
    pub const fn target(&self) -> &Target {
        &self.target
    }

    #[must_use]
    pub const fn is_closed(&self) -> bool {
        self.closed
    }

    /// The most recent verified snapshot, dropped whenever this session's own write may
    /// have changed the slot. It is not the current host state.
    #[must_use]
    pub fn snapshot(&self) -> Option<&SlotSnapshot> {
        self.snapshot.as_deref()
    }

    #[must_use]
    pub fn write_state(&self) -> WriteState {
        match self.ledger {
            Ledger::InFlight(seq) => WriteState::InFlight { seq },
            Ledger::Unknown(seq) => WriteState::Unknown { seq },
            Ledger::Refresh(seq) => WriteState::RefreshNeeded { seq },
            Ledger::Confirm(seq) => WriteState::ConfirmNeeded { seq },
            Ledger::Mismatch(seq, code) => WriteState::Mismatch { seq, code },
            Ledger::Idle => match self.settled.checked_add(1).and_then(|n| Seq::new(n).ok()) {
                Some(next) => WriteState::Ready { next },
                None => WriteState::Exhausted,
            },
        }
    }

    /// Recovery of the unknown write, after checking the clock; `None` if no write is
    /// unknown. A closed window wipes the retained input here.
    /// <summary>等待原写应答时也可轮询清理到期输入，此时仍返回 `None`，不改变在途写状态。</summary>
    pub fn recovery(&mut self) -> Option<RecoveryStatus> {
        let window_open = self.window_open();
        let Ledger::Unknown(seq) = self.ledger else {
            return None;
        };
        let current = self.link.as_ref().map(|link| link.generation);
        Some(RecoveryStatus {
            seq,
            window_open,
            queries_left: MAX_RECOVERY_QUERIES - self.recovery.queries,
            input_retained: self.recovery.input.is_some(),
            resend_ready: self.recovery.input.is_some()
                && self.recovery.resend_on.is_some()
                && self.recovery.resend_on == current,
        })
    }

    /// Starts a new transport connection. Its first request must be [`Self::bind`].
    ///
    /// # Errors
    /// [`SessionError::Closed`], [`SessionError::ConnectionOpen`] or
    /// [`SessionError::ConnectionsExhausted`].
    pub fn connect(&mut self) -> Result<Connection, SessionError> {
        if self.closed {
            return Err(SessionError::Closed);
        }
        if self.link.is_some() {
            return Err(SessionError::ConnectionOpen);
        }
        let generation =
            next_generation(&LAST_GENERATION).ok_or(SessionError::ConnectionsExhausted)?;
        self.window_open();
        self.link = Some(Link {
            generation,
            bound: false,
            attempt: false,
            queried: false,
            last_id: 0,
            outstanding: None,
        });
        Ok(Connection { generation })
    }

    /// Encodes `BindTarget` as the connection's first request. While a write is unknown and
    /// its window is open with attempts left, this starts a query attempt and uses it up,
    /// whatever happens to the bind.
    ///
    /// # Errors
    /// See [`SessionError`].
    pub fn bind(
        &mut self,
        conn: Connection,
        out: &mut FrameBuffer,
    ) -> Result<RequestId, SessionError> {
        if self.ready_link(conn)?.bound {
            return Err(SessionError::AlreadyBound);
        }
        let attempt = matches!(self.ledger, Ledger::Unknown(_))
            && self.recovery.queries < MAX_RECOVERY_QUERIES
            && self.window_open();
        let id = self.send(conn, &Request::BindTarget, Sent::Bind, out)?;
        if attempt {
            self.recovery.queries += 1;
            if let Some(link) = self.link.as_mut() {
                link.attempt = true;
            }
        }
        Ok(id)
    }

    /// Encodes a non-secret read on a bound connection.
    ///
    /// # Errors
    /// See [`SessionError`].
    pub fn read(
        &mut self,
        conn: Connection,
        intent: ReadIntent<'_>,
        out: &mut FrameBuffer,
    ) -> Result<RequestId, SessionError> {
        if !self.ready_link(conn)?.bound {
            return Err(SessionError::NotBound);
        }
        // 普通读取不依赖恢复权限，但不能让过期的重试输入一直留在活跃连接中。
        self.window_open();
        self.send(conn, &intent.request(), Sent::Read, out)
    }

    /// Starts one key view: wipes `reveal`, then encodes `GetKey` for the host's one-time
    /// `approval` on a bound connection. The view waits at most `timeout_ms`, capped at
    /// [`MAX_KEY_VIEW_MS`]. Hand the reply to [`Self::receive_key`].
    ///
    /// There is no retry: after a lost connection, a timeout or a cancel, viewing again
    /// needs a new approval.
    ///
    /// # Errors
    /// [`SessionError::ClockUnavailable`] if no deadline can be set; otherwise see
    /// [`SessionError`]. `reveal` is wiped in every case.
    pub fn get_key(
        &mut self,
        conn: Connection,
        approval: KeyReadApproval,
        timeout_ms: NonZeroU32,
        reveal: &mut RevealBuffer,
        out: &mut FrameBuffer,
    ) -> Result<KeyView, SessionError> {
        reveal.clear();
        if !self.ready_link(conn)?.bound {
            return Err(SessionError::NotBound);
        }
        let now = self.read_clock();
        self.check_window_at(now);
        let deadline = now
            .and_then(|now| now.checked_add(u64::from(timeout_ms.get().min(MAX_KEY_VIEW_MS))))
            .ok_or(SessionError::ClockUnavailable)?;
        let request = Request::GetKey {
            read_id: approval.read_id,
            expected_credential_rev: approval.expected_credential_rev,
        };
        let sent = Sent::Key {
            deadline,
            cancelled: false,
        };
        let id = self.send(conn, &request, sent, out)?;
        Ok(KeyView {
            generation: conn.generation,
            id,
        })
    }

    /// Cancels a key view, for example because the user closed or switched the page. Returns
    /// `true` if the view was still waiting: its reply will only be wiped. Returns `false` if
    /// the view already ended; if it ended with a delivery, the caller must wipe its buffer.
    ///
    /// The connection stays usable once the late reply was handed to [`Self::receive_key`].
    pub fn cancel_key(&mut self, view: KeyView) -> bool {
        let Some(link) = self.link.as_mut() else {
            return false;
        };
        if link.generation != view.generation {
            return false;
        }
        match link.outstanding.as_mut() {
            Some((pending, Sent::Key { cancelled, .. })) if pending.id() == view.id => {
                !core::mem::replace(cancelled, true)
            }
            _ => false,
        }
    }

    /// Assigns the next `seq` to `intent` and encodes it on a bound connection. Once this
    /// returns `Ok`, the write counts as possibly sent: only a verified reply settles it.
    /// Its recovery window starts now, and the session keeps a copy of the input (the key
    /// in a wiped buffer) for one possible resend.
    ///
    /// # Errors
    /// [`SessionError::WriteBlocked`] while another write is pending or unknown, after
    /// `outcomeExpired` until a new intent is confirmed, after a mismatch, or when `seq` is
    /// used up; otherwise see [`SessionError`].
    pub fn write(
        &mut self,
        conn: Connection,
        intent: WriteIntent<'_>,
        out: &mut FrameBuffer,
    ) -> Result<Seq, SessionError> {
        if !self.ready_link(conn)?.bound {
            return Err(SessionError::NotBound);
        }
        let seq = match self.write_state() {
            WriteState::Ready { next } => next,
            blocked => return Err(SessionError::WriteBlocked(blocked)),
        };
        let request = intent.at(seq);
        // A plain write always has its query expectation.
        let query = RequestId::new(1)
            .ok()
            .and_then(|id| Pending::for_query(id, &request).ok());
        // 先读取外部时钟再编码并登记状态，避免时钟实现 panic 时遗留未清理的明文帧或半成品状态。
        let deadline = self
            .read_clock()
            .and_then(|now| now.checked_add(RECOVERY_WINDOW_MS));
        self.send(conn, &request, Sent::Write(seq), out)?;
        self.ledger = Ledger::InFlight(seq);
        self.recovery = Recovery {
            deadline,
            queries: 0,
            query,
            input: None,
            resend_on: None,
        };
        if deadline.is_some() {
            self.recovery.input = Some(Retained::keep(&intent, &mut self.key));
        }
        Ok(seq)
    }

    /// Encodes `GetOperation` for the unknown write on a connection bound as a recovery
    /// attempt (see [`Self::bind`]). One query per attempt.
    ///
    /// # Errors
    /// [`SessionError::NothingToRecover`], [`SessionError::NotRecoveryConnection`],
    /// [`SessionError::RecoveryClosed`]; otherwise see [`SessionError`].
    pub fn query(
        &mut self,
        conn: Connection,
        out: &mut FrameBuffer,
    ) -> Result<RequestId, SessionError> {
        let link = self.ready_link(conn)?;
        if !link.bound {
            return Err(SessionError::NotBound);
        }
        let usable = link.attempt && !link.queried;
        let Ledger::Unknown(seq) = self.ledger else {
            return Err(SessionError::NothingToRecover);
        };
        if !self.window_open() {
            return Err(SessionError::RecoveryClosed);
        }
        if !usable {
            return Err(SessionError::NotRecoveryConnection);
        }
        let id = self.send(conn, &Request::GetOperation { seq }, Sent::Query(seq), out)?;
        if let Some(link) = self.link.as_mut() {
            link.queried = true;
        }
        Ok(id)
    }

    /// Sends the retained input again, with the same `seq` and a new `id`, right after a
    /// `notSeen` on this connection. This happens at most once per write: the retained
    /// copy is wiped whether or not encoding succeeds.
    ///
    /// # Errors
    /// [`SessionError::NothingToRecover`], [`SessionError::ResendNotAllowed`],
    /// [`SessionError::RecoveryClosed`]; otherwise see [`SessionError`].
    pub fn resend(
        &mut self,
        conn: Connection,
        out: &mut FrameBuffer,
    ) -> Result<RequestId, SessionError> {
        self.ready_link(conn)?;
        let Ledger::Unknown(seq) = self.ledger else {
            return Err(SessionError::NothingToRecover);
        };
        if self.recovery.resend_on != Some(conn.generation) || self.recovery.input.is_none() {
            return Err(SessionError::ResendNotAllowed);
        }
        if !self.window_open() {
            return Err(SessionError::RecoveryClosed);
        }
        let Some(retained) = self.recovery.input.take() else {
            return Err(SessionError::ResendNotAllowed);
        };
        let request = retained.intent(&self.key).at(seq);
        let sent = transmit(
            &mut self.link,
            conn,
            &self.target,
            None,
            &request,
            Sent::Resend(seq),
            out,
        );
        self.drop_input();
        if sent.is_err() {
            self.after_attempt();
        }
        sent
    }

    /// The intent was cancelled or its input lost: wipe the retained input. The write stays
    /// unknown and can still be queried within the budget, but never resent.
    /// <summary>仅撤销尚未交出的重发机会，不中断等待中的查询或重发应答。</summary>
    pub fn abandon_input(&mut self) {
        let pending_resend = self.recovery.resend_on.is_some();
        self.drop_input();
        if pending_resend {
            self.after_attempt();
        }
    }

    /// After `outcomeExpired` and a fresh snapshot, the user confirmed a new intent: the
    /// next `seq` may be used. Returns whether an open session left [`WriteState::ConfirmNeeded`].
    /// <summary>关闭后保留最后一次确认状态，不再推进写入序号。</summary>
    pub fn confirm_new_intent(&mut self) -> bool {
        if !self.closed && matches!(self.ledger, Ledger::Confirm(_)) {
            self.ledger = Ledger::Idle;
            true
        } else {
            false
        }
    }

    /// Reads one complete reply frame (length prefix plus body) received on `conn`.
    ///
    /// # Errors
    /// [`SessionError::Closed`], [`SessionError::StaleConnection`] or
    /// [`SessionError::KeyReplyExpected`]: the frame is ignored and nothing changes.
    pub fn receive(&mut self, conn: Connection, frame: &[u8]) -> Result<Reply, SessionError> {
        if self.closed {
            return Err(SessionError::Closed);
        }
        let link = match self.link.as_mut() {
            Some(link) if link.generation == conn.generation => link,
            _ => return Err(SessionError::StaleConnection),
        };
        if matches!(link.outstanding, Some((_, Sent::Key { .. }))) {
            return Err(SessionError::KeyReplyExpected);
        }
        let last_id = link.last_id;
        let Some((pending, sent)) = link.outstanding.take() else {
            // Nothing was asked: the stream can no longer be trusted.
            self.drop_link(None);
            return Ok(Reply::Invalid);
        };
        let decoded = self.decoder.decode_non_key(frame, &pending);
        let late = matches!(sent, Sent::Query(_) | Sent::Resend(_))
            && decoded.is_ok()
            && !self.window_open();
        let reply = match (sent, decoded) {
            _ if late => {
                if matches!(sent, Sent::Resend(_)) {
                    self.snapshot = None;
                }
                Reply::WindowClosed
            }
            (Sent::Bind, Ok(Response::Bound)) => {
                if let Some(link) = self.link.as_mut() {
                    link.bound = true;
                }
                Reply::Bound
            }
            (Sent::Bind, Ok(Response::Error(code))) => {
                self.drop_link(None);
                Reply::BindRefused(code)
            }
            (Sent::Read, Ok(Response::Error(code))) => Reply::Refused(code),
            (Sent::Read, Ok(Response::Slot(slot))) => {
                if slot.rev < self.rev_floor {
                    // The shared `rev` never goes back within an epoch.
                    self.drop_link(None);
                    return Ok(Reply::Invalid);
                }
                self.rev_floor = slot.rev;
                // 回执独立持有解码结果。已有缓存时原位更新，避免轮询时为缓存重复分配。
                if let Some(cached) = self.snapshot.as_deref_mut() {
                    *cached = *slot;
                } else {
                    self.snapshot = Some(slot.clone());
                }
                if let Ledger::Refresh(seq) = self.ledger {
                    self.ledger = Ledger::Confirm(seq);
                }
                Reply::Slot(slot)
            }
            (Sent::Read, Ok(Response::SettingsPage(page))) => Reply::SettingsPage(page),
            (Sent::Read, Ok(Response::Setting(view))) => Reply::Setting(view),
            (Sent::Read, Ok(Response::ModelsPage(page))) => Reply::ModelsPage(page),
            (
                Sent::Write(seq) | Sent::Query(seq) | Sent::Resend(seq),
                Ok(Response::Write(WriteStatus::Complete(outcome))),
            ) => self.settle(seq, outcome),
            (Sent::Write(seq), Ok(Response::Error(code))) => {
                self.ledger = match code {
                    ErrorCode::SeqGap | ErrorCode::SeqReuse | ErrorCode::OutcomeExpired => {
                        Ledger::Mismatch(seq, code)
                    }
                    _ => Ledger::Idle,
                };
                self.end_recovery();
                Reply::WriteRefused { seq, code }
            }
            (Sent::Query(seq), Ok(Response::Write(WriteStatus::OutcomeExpired))) => {
                self.settled = seq.get();
                self.ledger = Ledger::Refresh(seq);
                self.snapshot = None;
                self.end_recovery();
                Reply::OutcomeExpired { seq }
            }
            (Sent::Query(seq), Ok(Response::Write(WriteStatus::NotSeen))) => {
                // 最后一个编号的应答会关闭连接，重发不能跨连接沿用本次查询结果。
                let resend = last_id != u64::MAX && self.recovery.input.is_some();
                if resend {
                    self.recovery.resend_on = Some(conn.generation);
                } else {
                    self.after_attempt();
                }
                Reply::NotSeen { seq, resend }
            }
            (Sent::Query(_), Ok(Response::Error(code))) => {
                if code == ErrorCode::Forbidden {
                    // No query right left.
                    self.recovery.queries = MAX_RECOVERY_QUERIES;
                }
                self.after_attempt();
                Reply::QueryRefused(code)
            }
            (Sent::Resend(seq), Ok(Response::Error(code))) => {
                self.after_attempt();
                Reply::ResendRefused { seq, code }
            }
            (sent, _) => {
                self.drop_link(Some(sent));
                return Ok(Reply::Invalid);
            }
        };
        if last_id == u64::MAX {
            // The host closes after answering the last representable id.
            self.drop_link(None);
        } else if matches!(sent, Sent::Bind | Sent::Read) && self.link.is_some() {
            // 绑定或读取期间也可能跨过截止点。关窗只影响恢复，已经核实的普通应答仍然交付。
            self.window_open();
        }
        Ok(reply)
    }

    /// Reads the complete reply frame to [`Self::get_key`] and decides the delivery. The key
    /// goes to `reveal` only if the reply is the verified answer to the view and the view is
    /// still wanted and in time; the clock is read after decoding. In every other case
    /// `reveal` is left wiped. `frame` is wiped too, except for [`SessionError::NoKeyView`].
    ///
    /// # Errors
    /// [`SessionError::Closed`] or [`SessionError::StaleConnection`]: a late frame, only
    /// wiped. [`SessionError::NoKeyView`]: the connection waits for another reply.
    pub fn receive_key(
        &mut self,
        conn: Connection,
        frame: &mut [u8],
        reveal: &mut RevealBuffer,
    ) -> Result<KeyReply, SessionError> {
        reveal.clear();
        let current = self
            .link
            .as_mut()
            .filter(|link| link.generation == conn.generation);
        let waiting = current.as_ref().and_then(|link| link.outstanding);
        if waiting.is_some_and(|(_, sent)| !matches!(sent, Sent::Key { .. })) {
            return Err(SessionError::NoKeyView);
        }
        let mut guard = KeyGuard {
            frame,
            reveal,
            delivered: false,
        };
        if self.closed {
            return Err(SessionError::Closed);
        }
        let Some(link) = current else {
            return Err(SessionError::StaleConnection);
        };
        let last_id = link.last_id;
        let Some((
            pending,
            Sent::Key {
                deadline,
                cancelled,
            },
        )) = link.outstanding.take()
        else {
            // Nothing was asked: the stream can no longer be trusted.
            self.drop_link(None);
            return Ok(KeyReply::Invalid);
        };
        let mut checked_clock = false;
        let reply = match self.decoder.decode(guard.frame, &pending, guard.reveal) {
            Ok(Response::Error(code)) => KeyReply::Refused(code),
            Ok(Response::KeyRead { .. }) if cancelled => KeyReply::Cancelled,
            Ok(Response::KeyRead { credential_rev }) => {
                let now = self.read_clock();
                self.check_window_at(now);
                checked_clock = true;
                if now.is_some_and(|now| now < deadline) {
                    guard.delivered = true;
                    KeyReply::Delivered {
                        view: KeyView {
                            generation: conn.generation,
                            id: pending.id(),
                        },
                        credential_rev,
                    }
                } else {
                    KeyReply::Expired
                }
            }
            _ => {
                self.drop_link(None);
                return Ok(KeyReply::Invalid);
            }
        };
        if last_id == u64::MAX {
            // The host closes after answering the last representable id.
            self.drop_link(None);
        } else if !checked_clock && self.link.is_some() {
            // 拒绝或已取消的查看应答期间也可能跨过恢复截止点。
            self.window_open();
        }
        Ok(reply)
    }

    /// The transport reported `conn` closed, timed out or failed. A write it carried is now
    /// [`WriteState::Unknown`], and a key view it carried is over. A handle that is no longer
    /// current is ignored.
    pub fn connection_lost(&mut self, conn: Connection) {
        if self
            .link
            .as_ref()
            .is_some_and(|link| link.generation == conn.generation)
        {
            let sent = self
                .link
                .as_mut()
                .and_then(|link| link.outstanding.take())
                .map(|(_, sent)| sent);
            self.drop_link(sent);
        }
    }

    /// Closes the session for new requests, ends a waiting key view and wipes the retained
    /// input. A key that was already delivered stays with the caller. A pending write stays
    /// unknown: closing does not show it was not committed, and nothing on the host
    /// is revoked.
    pub fn close(&mut self) {
        // 关闭不再调用外部时钟；断开连接仍须把在途写转为未知。
        self.close_window();
        if let Some(link) = self.link.as_ref() {
            self.connection_lost(Connection {
                generation: link.generation,
            });
        }
        self.closed = true;
    }

    fn ready_link(&self, conn: Connection) -> Result<&Link, SessionError> {
        if self.closed {
            return Err(SessionError::Closed);
        }
        let link = match self.link.as_ref() {
            Some(link) if link.generation == conn.generation => link,
            _ => return Err(SessionError::StaleConnection),
        };
        if link.outstanding.is_some() {
            return Err(SessionError::RequestOutstanding);
        }
        if link.last_id == u64::MAX {
            return Err(SessionError::IdsExhausted);
        }
        Ok(link)
    }

    /// Encodes `request` with the connection's next `id` and records it as outstanding.
    /// The caller has already checked [`Self::ready_link`].
    fn send(
        &mut self,
        conn: Connection,
        request: &Request<'_>,
        sent: Sent,
        out: &mut FrameBuffer,
    ) -> Result<RequestId, SessionError> {
        let query = match sent {
            Sent::Query(_) => Some(self.recovery.query.ok_or(SessionError::NothingToRecover)?),
            _ => None,
        };
        let id = transmit(
            &mut self.link,
            conn,
            &self.target,
            query,
            request,
            sent,
            out,
        )?;
        // Any other request on the connection ends the chance to resend after `notSeen`.
        // 仅在成功登记请求后撤销重发资格；若还有查询额度，仍保留下次查询需要的输入。
        if self.recovery.resend_on.take().is_some() {
            self.after_attempt();
        }
        Ok(id)
    }

    /// Takes a clock reading; `None` if it cannot be trusted.
    fn read_clock(&mut self) -> Option<u64> {
        let now = self.clock.now_ms()?;
        if now < self.clock_floor {
            return None;
        }
        self.clock_floor = now;
        Some(now)
    }

    /// Applies an already-sampled clock reading to the recovery window.
    fn check_window_at(&mut self, now: Option<u64>) {
        if self
            .recovery
            .deadline
            .is_some_and(|deadline| now.is_none_or(|now| now >= deadline))
        {
            self.close_window();
        }
    }

    /// Whether the recovery window is still open. Closing it wipes the retained input.
    fn window_open(&mut self) -> bool {
        // 未建立窗口或窗口已关闭时，不取时、不重复清理；只有新写才能建立下一窗口。
        if self.recovery.deadline.is_none() {
            return false;
        }
        let now = self.read_clock();
        self.check_window_at(now);
        self.recovery.deadline.is_some()
    }

    /// <summary>结束自动恢复并清除重试数据，保留查询计数和未知写状态，不再读取外部时钟。</summary>
    fn close_window(&mut self) {
        self.recovery.deadline = None;
        self.recovery.query = None;
        self.drop_input();
    }

    fn settle(&mut self, seq: Seq, outcome: Outcome) -> Reply {
        self.settled = seq.get();
        self.ledger = Ledger::Idle;
        self.snapshot = None;
        if let Outcome::Acquired { rev, .. } | Outcome::Revised { rev } = outcome {
            self.rev_floor = self.rev_floor.max(rev);
        }
        self.end_recovery();
        Reply::Settled { seq, outcome }
    }

    /// An attempt ended without a decision; with no attempt left, the input is useless.
    /// <summary>绑定时已扣额，只有当前尝试和对应的重发机会都结束才按额度关窗。</summary>
    fn after_attempt(&mut self) {
        if self.recovery.queries >= MAX_RECOVERY_QUERIES && self.recovery.resend_on.is_none() {
            self.close_window();
        }
    }

    fn drop_input(&mut self) {
        self.recovery.input = None;
        self.recovery.resend_on = None;
        self.key.clear();
    }

    fn end_recovery(&mut self) {
        self.drop_input();
        self.recovery = Recovery::default();
    }

    /// Forgets the current connection. If it carried a write or a resend, that write is
    /// unknown.
    fn drop_link(&mut self, sent: Option<Sent>) {
        self.link = None;
        self.recovery.resend_on = None;
        match sent {
            Some(Sent::Write(seq)) => {
                self.ledger = Ledger::Unknown(seq);
                self.snapshot = None;
            }
            Some(Sent::Resend(_)) => self.snapshot = None,
            _ => {}
        }
        if matches!(self.ledger, Ledger::Unknown(_)) && self.window_open() {
            self.after_attempt();
        }
    }
}

/// Encodes `request` on the current connection with its next `id`. `query` is the
/// `GetOperation` expectation; other requests build their own.
fn transmit(
    link: &mut Option<Link>,
    conn: Connection,
    target: &Target,
    query: Option<Pending>,
    request: &Request<'_>,
    sent: Sent,
    out: &mut FrameBuffer,
) -> Result<RequestId, SessionError> {
    let link = link
        .as_mut()
        .filter(|link| link.generation == conn.generation)
        .ok_or(SessionError::StaleConnection)?;
    let id = link
        .last_id
        .checked_add(1)
        .and_then(|n| RequestId::new(n).ok())
        .ok_or(SessionError::IdsExhausted)?;
    let pending = match query {
        Some(query) => query.with_id(id),
        // Only `GetOperation` lacks a plain `Pending`, and it always comes with `query`.
        None => Pending::new(id, target, request).map_err(|_| SessionError::NothingToRecover)?,
    };
    encode_request(id, target, request, out).map_err(SessionError::Encode)?;
    link.last_id = id.get();
    link.outstanding = Some((pending, sent));
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyscout_types::ProfileId;

    struct Fixed;

    impl RecoveryClock for Fixed {
        fn now_ms(&self) -> Option<u64> {
            Some(0)
        }
    }

    fn session() -> TargetSession {
        TargetSession::new(
            Target {
                instance_id: Id16::from_bytes([1; 16]),
                epoch: Id16::from_bytes([2; 16]),
                profile_id: ProfileId::new("prod.main").unwrap(),
                slot_id: Id16::from_bytes([3; 16]),
                grant_id: Id16::from_bytes([4; 16]),
            },
            Arc::new(Fixed),
        )
    }

    fn frame(body: &str) -> Vec<u8> {
        let mut f = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
        f.extend_from_slice(body.as_bytes());
        f
    }

    fn bound(s: &mut TargetSession, out: &mut FrameBuffer) -> Connection {
        let conn = s.connect().unwrap();
        s.bind(conn, out).unwrap();
        assert_eq!(
            s.receive(conn, &frame(r#"{"id":"1","result":{}}"#)),
            Ok(Reply::Bound)
        );
        conn
    }

    /// <summary>独立计数器允许核对最后一个连接代次，避免改动其他测试使用的进程计数器。</summary>
    #[test]
    fn last_connection_generation_is_issued_once_without_wraparound() {
        let fresh = AtomicU64::new(0);
        assert_eq!(next_generation(&fresh), Some(1));
        assert_eq!(next_generation(&fresh), Some(2));
        let counter = AtomicU64::new(u64::MAX - 1);
        assert_eq!(next_generation(&counter), Some(u64::MAX));
        assert_eq!(next_generation(&counter), None);
        assert_eq!(next_generation(&counter), None);
        assert_eq!(counter.load(Ordering::Relaxed), u64::MAX);
    }

    #[test]
    fn last_request_id_ends_the_connection() {
        let mut s = session();
        let mut out = FrameBuffer::new();
        let conn = bound(&mut s, &mut out);
        s.link.as_mut().unwrap().last_id = u64::MAX - 1;
        let id = s.read(conn, ReadIntent::GetSlot, &mut out).unwrap();
        assert_eq!(id.get(), u64::MAX);
        let refused = frame(r#"{"id":"18446744073709551615","error":{"code":"BUSY"}}"#);
        assert_eq!(
            s.receive(conn, &refused),
            Ok(Reply::Refused(ErrorCode::Busy))
        );
        assert_eq!(
            s.read(conn, ReadIntent::GetSlot, &mut out),
            Err(SessionError::StaleConnection)
        );
        assert!(s.connect().is_ok());
    }

    /// Starting a view is a checkpoint for the retained write input, like a plain read.
    #[test]
    fn starting_a_key_view_wipes_expired_write_input() {
        let mut s = session();
        let mut out = FrameBuffer::new();
        let mut reveal = RevealBuffer::new();
        let first = bound(&mut s, &mut out);
        let acquire = WriteIntent::Acquire {
            if_rev: Rev(7),
            mode: AcquireMode::Unleased,
            ttl: LeaseTtl::from_millis(60_000).unwrap(),
            api_key: ApiKeyRef::new(b"kf-unit-synthetic-key").unwrap(),
        };
        s.write(first, acquire, &mut out).unwrap();
        s.connection_lost(first);
        let conn = bound(&mut s, &mut out);
        assert!(!s.key.is_empty());
        s.recovery.deadline = Some(0);
        let approval = KeyReadApproval {
            read_id: Id16::from_bytes([5; 16]),
            expected_credential_rev: CredentialRev::new(7).unwrap(),
        };
        let timeout = NonZeroU32::new(5_000).unwrap();
        s.get_key(conn, approval, timeout, &mut reveal, &mut out)
            .unwrap();
        assert!(s.key.is_empty() && s.recovery.input.is_none());
    }

    /// The reply to the last id is still delivered, then the connection ends.
    #[test]
    fn last_request_id_may_carry_a_key_view() {
        let mut s = session();
        let mut out = FrameBuffer::new();
        let mut reveal = RevealBuffer::new();
        let conn = bound(&mut s, &mut out);
        s.link.as_mut().unwrap().last_id = u64::MAX - 1;
        let approval = KeyReadApproval {
            read_id: Id16::from_bytes([5; 16]),
            expected_credential_rev: CredentialRev::new(7).unwrap(),
        };
        let timeout = NonZeroU32::new(5_000).unwrap();
        s.get_key(conn, approval, timeout, &mut reveal, &mut out)
            .unwrap();
        let mut reply = frame(
            r#"{"id":"18446744073709551615","result":{"credentialRev":"7","apiKey":"kf-unit-synthetic-key"}}"#,
        );
        assert!(matches!(
            s.receive_key(conn, &mut reply, &mut reveal),
            Ok(KeyReply::Delivered { .. })
        ));
        assert!(!reveal.is_empty());
        assert!(s.link.is_none());
    }

    #[test]
    fn ids_exhausted_before_reply() {
        let mut s = session();
        let mut out = FrameBuffer::new();
        let conn = bound(&mut s, &mut out);
        s.link.as_mut().unwrap().last_id = u64::MAX;
        assert_eq!(
            s.read(conn, ReadIntent::GetSlot, &mut out),
            Err(SessionError::IdsExhausted)
        );
    }

    /// <summary>最后一个请求编号可用于查询，但同一连接已无法再分配重发编号。</summary>
    #[test]
    fn last_query_id_does_not_offer_an_impossible_resend() {
        let mut session = session();
        let mut out = FrameBuffer::new();
        let original = bound(&mut session, &mut out);
        let release = WriteIntent::Release {
            if_rev: Rev(7),
            lease_id: Id16::from_bytes([1; 16]),
        };
        let seq = session.write(original, release, &mut out).unwrap();
        session.connection_lost(original);
        let conn = bound(&mut session, &mut out);
        session.link.as_mut().unwrap().last_id = u64::MAX - 1;
        assert_eq!(session.query(conn, &mut out).unwrap().get(), u64::MAX);
        let reply =
            frame(r#"{"id":"18446744073709551615","result":{"status":"notSeen","seq":"1"}}"#);
        assert_eq!(
            session.receive(conn, &reply),
            Ok(Reply::NotSeen { seq, resend: false })
        );
        let status = session.recovery().unwrap();
        assert!(!status.resend_ready && status.input_retained);
        assert_eq!(status.queries_left, MAX_RECOVERY_QUERIES - 1);
        let next = bound(&mut session, &mut out);
        assert_eq!(session.query(next, &mut out).unwrap().get(), 2);
    }

    struct Unreadable;

    impl RecoveryClock for Unreadable {
        fn now_ms(&self) -> Option<u64> {
            None
        }
    }

    /// <summary>用完最后一次尝试后，轮询、重连和关闭都不再向外部时钟取时。</summary>
    #[test]
    fn spent_recovery_never_reads_the_clock_again() {
        struct UnexpectedClock;

        impl RecoveryClock for UnexpectedClock {
            /// <summary>已结束的恢复窗口不能再触发调用方代码。</summary>
            fn now_ms(&self) -> Option<u64> {
                panic!("恢复已结束，不能再取时")
            }
        }

        let mut session = session();
        let mut out = FrameBuffer::new();
        let original = bound(&mut session, &mut out);
        let release = WriteIntent::Release {
            if_rev: Rev(7),
            lease_id: Id16::from_bytes([1; 16]),
        };
        let seq = session.write(original, release, &mut out).unwrap();
        session.connection_lost(original);
        for _ in 0..MAX_RECOVERY_QUERIES {
            let conn = bound(&mut session, &mut out);
            session.connection_lost(conn);
        }
        session.clock = Arc::new(UnexpectedClock);
        assert!(!session.recovery().unwrap().window_open);
        let conn = bound(&mut session, &mut out);
        assert_eq!(
            session.query(conn, &mut out),
            Err(SessionError::RecoveryClosed)
        );
        session.close();
        assert_eq!(session.write_state(), WriteState::Unknown { seq });
    }

    /// Without a trusted reading no window opens, so the key is never copied at all.
    #[test]
    fn no_clock_no_retained_key() {
        let mut s = session();
        s.clock = Arc::new(Unreadable);
        let mut out = FrameBuffer::new();
        let conn = bound(&mut s, &mut out);
        let key = b"kf-unit-synthetic-key";
        let acquire = WriteIntent::Acquire {
            if_rev: Rev(7),
            mode: AcquireMode::Unleased,
            ttl: LeaseTtl::from_millis(60_000).unwrap(),
            api_key: ApiKeyRef::new(key).unwrap(),
        };
        s.write(conn, acquire, &mut out).unwrap();
        assert!(s.recovery.input.is_none() && s.recovery.deadline.is_none());
        assert!(s.key.is_empty());
    }

    /// <summary>在途关窗立即清除会话副本，但原连接的有效写入回执仍能结算。</summary>
    #[test]
    fn inflight_expiry_wipes_key_without_discarding_the_original_reply() {
        let mut session = session();
        let mut out = FrameBuffer::new();
        let conn = bound(&mut session, &mut out);
        let acquire = WriteIntent::Acquire {
            if_rev: Rev(7),
            mode: AcquireMode::Unleased,
            ttl: LeaseTtl::from_millis(60_000).unwrap(),
            api_key: ApiKeyRef::new(b"kf-unit-synthetic-key").unwrap(),
        };
        let seq = session.write(conn, acquire, &mut out).unwrap();
        assert!(!session.key.is_empty());
        session.recovery.deadline = Some(0);
        assert_eq!(session.recovery(), None);
        assert!(session.key.is_empty() && session.recovery.input.is_none());
        assert_eq!(session.write_state(), WriteState::InFlight { seq });
        let reply = frame(
            r#"{"id":"2","result":{"status":"complete","seq":"1","outcome":{"error":{"code":"CONFLICT"}}}}"#,
        );
        assert_eq!(
            session.receive(conn, &reply),
            Ok(Reply::Settled {
                seq,
                outcome: Outcome::Conflict
            })
        );
    }

    #[test]
    fn last_seq_exhausts_the_grant() {
        let mut s = session();
        let mut out = FrameBuffer::new();
        let conn = bound(&mut s, &mut out);
        s.settled = u64::MAX - 1;
        let release = WriteIntent::Release {
            if_rev: Rev(7),
            lease_id: Id16::from_bytes([1; 16]),
        };
        assert_eq!(s.write(conn, release, &mut out).map(Seq::get), Ok(u64::MAX));
        let settled = frame(
            r#"{"id":"2","result":{"status":"complete","seq":"18446744073709551615","outcome":{"error":{"code":"CONFLICT"}}}}"#,
        );
        assert!(matches!(
            s.receive(conn, &settled),
            Ok(Reply::Settled { .. })
        ));
        assert_eq!(s.write_state(), WriteState::Exhausted);
        assert_eq!(
            s.write(conn, release, &mut out),
            Err(SessionError::WriteBlocked(WriteState::Exhausted))
        );
    }

    #[test]
    fn receive_key_closes_recovery_window_on_clock_failure_and_expiry() {
        use std::sync::Mutex;

        struct StepClock(Mutex<Option<u64>>);
        impl RecoveryClock for StepClock {
            fn now_ms(&self) -> Option<u64> {
                *self.0.lock().unwrap()
            }
        }

        let clock = Arc::new(StepClock(Mutex::new(Some(10_000))));
        let mut s = session();
        s.clock = clock.clone();
        let mut out = FrameBuffer::new();
        let mut reveal = RevealBuffer::new();
        let c1 = bound(&mut s, &mut out);
        let acquire = WriteIntent::Acquire {
            if_rev: Rev(7),
            mode: AcquireMode::Unleased,
            ttl: LeaseTtl::from_millis(60_000).unwrap(),
            api_key: ApiKeyRef::new(b"kf-unit-synthetic-key").unwrap(),
        };
        s.write(c1, acquire, &mut out).unwrap();
        s.connection_lost(c1);
        assert!(s.recovery.deadline == Some(20_000) && !s.key.is_empty());

        // 子场景 A：receive_key 时钟不可用应立即关闭写恢复窗口并清理保留密钥。
        *clock.0.lock().unwrap() = Some(15_000);
        let c2 = bound(&mut s, &mut out);
        let approval = KeyReadApproval {
            read_id: Id16::from_bytes([6; 16]),
            expected_credential_rev: CredentialRev::new(7).unwrap(),
        };
        s.get_key(
            c2,
            approval,
            NonZeroU32::new(20_000).unwrap(),
            &mut reveal,
            &mut out,
        )
        .unwrap();
        *clock.0.lock().unwrap() = None;
        let mut reply =
            frame(r#"{"id":"2","result":{"credentialRev":"7","apiKey":"kf-unit-revealed-key"}}"#);
        assert_eq!(
            s.receive_key(c2, &mut reply, &mut reveal),
            Ok(KeyReply::Expired)
        );
        *clock.0.lock().unwrap() = Some(16_000);
        assert!(s.recovery.deadline.is_none() && s.key.is_empty());
        assert_eq!(
            s.recovery().map(|r| (r.window_open, r.input_retained)),
            Some((false, false))
        );

        // 子场景 B：写恢复窗口到期但查看视图仍在期限内，交付密钥时必须同时关窗并清密。
        let clock = Arc::new(StepClock(Mutex::new(Some(10_000))));
        let mut s = session();
        s.clock = clock.clone();
        let c1 = bound(&mut s, &mut out);
        s.write(c1, acquire, &mut out).unwrap();
        s.connection_lost(c1);
        *clock.0.lock().unwrap() = Some(15_000);
        let c2 = bound(&mut s, &mut out);
        s.get_key(
            c2,
            approval,
            NonZeroU32::new(20_000).unwrap(),
            &mut reveal,
            &mut out,
        )
        .unwrap();
        *clock.0.lock().unwrap() = Some(25_000);
        let mut reply =
            frame(r#"{"id":"2","result":{"credentialRev":"7","apiKey":"kf-unit-revealed-key"}}"#);
        assert!(matches!(
            s.receive_key(c2, &mut reply, &mut reveal),
            Ok(KeyReply::Delivered { .. })
        ));
        assert!(!reveal.is_empty());
        assert!(s.recovery.deadline.is_none() && s.key.is_empty());
    }

    #[test]
    fn duplicate_query_on_final_attempt_keeps_resend_window_open() {
        let mut s = session();
        let mut out = FrameBuffer::new();
        let c1 = bound(&mut s, &mut out);
        let release = WriteIntent::Release {
            if_rev: Rev(7),
            lease_id: Id16::from_bytes([1; 16]),
        };
        let seq = s.write(c1, release, &mut out).unwrap();
        s.connection_lost(c1);

        // 消耗前两次恢复尝试，进入第 3 次（最后一次）尝试。
        for _ in 0..2 {
            let c = bound(&mut s, &mut out);
            s.connection_lost(c);
        }
        let c_last = bound(&mut s, &mut out);
        s.query(c_last, &mut out).unwrap();
        let not_seen = frame(r#"{"id":"2","result":{"status":"notSeen","seq":"1"}}"#);
        assert_eq!(
            s.receive(c_last, &not_seen),
            Ok(Reply::NotSeen { seq, resend: true })
        );
        // 同一连接再次调用 query 应返回 NotRecoveryConnection，且不误报 RecoveryClosed 或破坏重发机会。
        assert_eq!(
            s.query(c_last, &mut out),
            Err(SessionError::NotRecoveryConnection)
        );
        assert!(
            s.recovery()
                .is_some_and(|r| r.window_open && r.resend_ready)
        );
        assert!(s.resend(c_last, &mut out).is_ok());
    }

    #[test]
    fn late_resend_reply_clears_cached_snapshot() {
        let mut s = session();
        let mut out = FrameBuffer::new();
        let c1 = bound(&mut s, &mut out);
        let release = WriteIntent::Release {
            if_rev: Rev(7),
            lease_id: Id16::from_bytes([1; 16]),
        };
        s.write(c1, release, &mut out).unwrap();
        s.connection_lost(c1);

        let c2 = bound(&mut s, &mut out);
        s.read(c2, ReadIntent::GetSlot, &mut out).unwrap();
        let slot_reply = frame(concat!(
            r#"{"id":"2","result":{"#,
            r#""instanceId":"AQEBAQEBAQEBAQEBAQEBAQ","epoch":"AgICAgICAgICAgICAgICAg","#,
            r#""profileId":"prod.main","slotId":"AwMDAwMDAwMDAwMDAwMDAw","#,
            r#""applicationId":"app","displayName":"","applicationVersion":null,"#,
            r#""keynexusSdkVersion":null,"slotLabel":null,"providerId":"openai","endpointId":"primary","#,
            r#""authMode":"api-key","state":"blocked","rev":"7","policyRev":"1","#,
            r#""credentialRev":null,"lastAdmittedCredentialRev":null,"#,
            r#""capabilities":["inspect","write"],"externalWritesAllowed":true,"lease":null}}"#
        ));
        assert!(matches!(s.receive(c2, &slot_reply), Ok(Reply::Slot(_))));
        assert!(s.snapshot().is_some());

        s.query(c2, &mut out).unwrap();
        let not_seen = frame(r#"{"id":"3","result":{"status":"notSeen","seq":"1"}}"#);
        assert!(matches!(
            s.receive(c2, &not_seen),
            Ok(Reply::NotSeen { resend: true, .. })
        ));
        s.resend(c2, &mut out).unwrap();
        // 模拟重发应答在窗口关闭后抵达。
        s.recovery.deadline = Some(0);
        let complete = frame(
            r#"{"id":"4","result":{"status":"complete","seq":"1","outcome":{"result":{"rev":"8"}}}}"#,
        );
        assert_eq!(s.receive(c2, &complete), Ok(Reply::WindowClosed));
        assert!(s.snapshot().is_none());
    }

    #[test]
    fn panicking_clock_in_write_leaves_buffer_empty_and_ledger_idle() {
        struct PanickingClock;
        impl RecoveryClock for PanickingClock {
            fn now_ms(&self) -> Option<u64> {
                panic!("clock boom")
            }
        }

        let mut s = session();
        s.clock = Arc::new(PanickingClock);
        let mut out = FrameBuffer::new();
        let conn = bound(&mut s, &mut out);
        out.clear();
        let acquire = WriteIntent::Acquire {
            if_rev: Rev(7),
            mode: AcquireMode::Unleased,
            ttl: LeaseTtl::from_millis(60_000).unwrap(),
            api_key: ApiKeyRef::new(b"kf-unit-synthetic-key").unwrap(),
        };
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = s.write(conn, acquire, &mut out);
        }));
        assert!(panicked.is_err());
        assert!(out.is_empty());
        assert_eq!(
            s.write_state(),
            WriteState::Ready {
                next: Seq::new(1).unwrap()
            }
        );
    }
}
