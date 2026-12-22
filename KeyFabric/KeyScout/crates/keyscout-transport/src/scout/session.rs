//! A `TargetSession` with its connection.

use core::num::NonZeroU32;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::{Duration, Instant};

use keyscout_core::{
    BindingConfirmation, Connection, FrameBuffer, GrantCapabilities, KeyReadApproval, KeyReply,
    MAX_KEY_VIEW_MS, Outcome, PairedGrant, ReadIntent, RecoveryClock, RecoveryStatus, Reply,
    RevealBuffer, SessionError, SlotSnapshot, TargetSession, WriteIntent, WriteState,
};
use keyscout_types::{CredentialRev, ErrorCode, Seq, Target};

use super::wait::{Held, Watched};
use super::{AnyStream, Connect, Gate, ScoutError};
use crate::exchange::{Deadline, FrameConnection, TimedStream};
use crate::identity::ClientIdentity;

/// How long a read or key view goes on after the runtime or its session was told to stop.
const ASK_AGAIN: Duration = Duration::from_millis(100);
/// A connection is replaced before the host's own limits (30 s idle, 60 s in all) end it: a
/// write that meets a closed connection would be left with an unknown result.
const MAX_IDLE: Duration = Duration::from_secs(20);
const MAX_AGE: Duration = Duration::from_secs(45);

/// What became of a write that was handed to the transport.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WriteReport {
    /// The host decided, which includes an accepted `CONFLICT`.
    Settled { seq: Seq, outcome: Outcome },
    /// Not accepted; `seq` stays free unless [`ScoutSession::write_state`] says otherwise.
    Refused { seq: Seq, code: ErrorCode },
    /// No verified reply. The host may have carried it out. New writes wait for
    /// [`ScoutSession::recover`].
    Unknown { seq: Seq },
}

/// What one recovery attempt found.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Recovered {
    Settled {
        seq: Seq,
        outcome: Outcome,
    },
    /// Accepted once, but the result is gone. Read the slot, then confirm a new intent.
    OutcomeExpired {
        seq: Seq,
    },
    /// Still undecided; see [`ScoutSession::recovery`] for what is left.
    Unknown {
        seq: Seq,
    },
}

const WAITING: u8 = 0;
const CANCELLED: u8 = 1;
const ENDED: u8 = 2;

/// Cancels one key view from another thread, for example when its page closes. Use a new one
/// for every view.
#[derive(Debug, Default)]
pub struct KeyCancel(AtomicU8);

impl KeyCancel {
    #[must_use]
    pub const fn new() -> Self {
        Self(AtomicU8::new(WAITING))
    }

    /// `true`: the view will not deliver. `false`: it had already ended; if it delivered, the
    /// caller wipes its buffer.
    pub fn cancel(&self) -> bool {
        self.leave_waiting_for(CANCELLED) || self.0.load(Ordering::SeqCst) == CANCELLED
    }

    /// Only one of `cancel` and the delivery gets here first.
    fn end(&self) -> bool {
        self.leave_waiting_for(ENDED)
    }

    fn leave_waiting_for(&self, next: u8) -> bool {
        self.0
            .compare_exchange(WAITING, next, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }
}

/// What a running call has to look at while it waits.
pub(super) struct Signals {
    gate: Arc<Gate>,
    closing: AtomicBool,
    /// The current exchange carries a write: let its reply come.
    writing: AtomicBool,
}

impl Signals {
    pub(super) fn new(gate: Arc<Gate>) -> Arc<Self> {
        Arc::new(Self {
            gate,
            closing: AtomicBool::new(false),
            writing: AtomicBool::new(false),
        })
    }

    fn ending(&self) -> bool {
        self.closing.load(Ordering::SeqCst) || self.gate.is_stopping()
    }
}

/// Reads in short steps and breaks the connection off once it is no longer wanted.
struct Guarded {
    stream: AnyStream,
    signals: Arc<Signals>,
}

impl Guarded {
    fn still_wanted(&self) -> io::Result<()> {
        if self.signals.ending() && !self.signals.writing.load(Ordering::SeqCst) {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        Ok(())
    }
}

impl TimedStream for Guarded {
    fn read_within(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        self.still_wanted()?;
        let wait = timeout.min(ASK_AGAIN);
        self.stream
            .read_within(buf, wait)
            .map_err(|error| match error.kind() {
                // Only this step is over. `exchange` goes on with what is left of its time.
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock if wait < timeout => {
                    io::ErrorKind::Interrupted.into()
                }
                _ => error,
            })
    }
    /// Not in steps: after a timeout nobody knows how much has left, so it ends the exchange
    /// and with it the connection.
    fn write_within(&mut self, buf: &[u8], timeout: Duration) -> io::Result<usize> {
        self.still_wanted()?;
        self.stream.write_within(buf, timeout)
    }
    fn flush_within(&mut self, timeout: Duration) -> io::Result<()> {
        self.stream.flush_within(timeout)
    }
}

struct Link {
    conn: Connection,
    stream: FrameConnection<Guarded>,
    opened: Instant,
    used: Instant,
}

impl Link {
    fn is_fresh(&self) -> bool {
        self.used.elapsed() < MAX_IDLE && self.opened.elapsed() < MAX_AGE
    }
}

struct State {
    session: TargetSession,
    grant: PairedGrant,
    identity: ClientIdentity,
    out: FrameBuffer,
    link: Option<Link>,
}

impl State {
    /// Drops the connection. A write still on it becomes unknown.
    fn hang_up(&mut self) {
        if let Some(link) = self.link.take() {
            self.session.connection_lost(link.conn);
        }
    }

    fn close(&mut self) {
        // Wipes the retained input first; dropping a stream may panic.
        self.session.close();
        self.out.clear();
        self.link = None;
    }

    fn link(&mut self) -> Result<&mut Link, ScoutError> {
        self.link
            .as_mut()
            .ok_or(ScoutError::Session(SessionError::NotBound))
    }
}

pub(super) struct Shared {
    target: Target,
    capabilities: GrantCapabilities,
    binding: Option<BindingConfirmation>,
    signals: Arc<Signals>,
    connect: Arc<Connect>,
    timeout: Duration,
    state: Watched<State>,
}

impl Shared {
    pub(super) fn new(
        grant: PairedGrant,
        identity: ClientIdentity,
        clock: Arc<dyn RecoveryClock>,
        connect: Arc<Connect>,
        timeout: Duration,
        signals: Arc<Signals>,
    ) -> Self {
        let progress = Arc::clone(&signals.gate.progress);
        Self {
            target: grant.target,
            capabilities: grant.capabilities,
            binding: grant.binding.clone(),
            signals,
            connect,
            timeout,
            state: Watched::new(
                State {
                    session: TargetSession::new(grant.target, clock),
                    grant,
                    identity,
                    out: FrameBuffer::new(),
                    link: None,
                },
                &progress,
            ),
        }
    }

    pub(super) fn gate(&self) -> &Gate {
        &self.signals.gate
    }

    /// Makes the open connection look this old.
    #[cfg(test)]
    pub(super) fn age(&self, idle: Duration, age: Duration) {
        let mut state = self.state.lock();
        let link = state.link.as_mut().expect("connected");
        let now = Instant::now();
        link.used = now.checked_sub(idle).expect("uptime");
        link.opened = now.checked_sub(age).expect("uptime");
    }

    #[cfg(test)]
    pub(super) fn is_connected(&self) -> bool {
        self.state.lock().link.is_some()
    }

    #[cfg(test)]
    pub(super) fn is_closed(&self) -> bool {
        self.state.lock().session.is_closed()
    }

    /// Has the state during `wait`, like a call that only looks at the session.
    #[cfg(test)]
    pub(super) fn hold(&self, wait: &mut dyn FnMut()) {
        let _ = self.with_state(|_| {
            wait();
            Ok(())
        });
    }

    fn try_state(&self) -> Result<Held<'_, State>, ScoutError> {
        let (mut state, panicked) = self.state.try_lock().ok_or(ScoutError::Busy)?;
        if panicked {
            // Perhaps between a request and its reply.
            state.out.clear();
            state.hang_up();
        }
        Ok(state)
    }

    /// Takes the state for `f`. Whoever takes it also closes the session afterwards if that
    /// was asked for meanwhile: `close` and `stop` do not wait for the state.
    fn with_state<T>(
        &self,
        f: impl FnOnce(&mut State) -> Result<T, ScoutError>,
    ) -> Result<T, ScoutError> {
        let mut state = self.try_state()?;
        let result = f(&mut state);
        state.out.clear();
        drop(state);
        if self.signals.ending() {
            self.finish();
        }
        result
    }

    /// A call that the runtime counts and may refuse.
    fn call<T>(
        &self,
        f: impl FnOnce(&mut State) -> Result<T, ScoutError>,
    ) -> Result<T, ScoutError> {
        let _running = self.signals.gate.enter()?;
        self.with_state(|state| {
            if self.signals.closing.load(Ordering::SeqCst) {
                return Err(ScoutError::Closed);
            }
            f(state)
        })
    }

    /// Closes the session and returns `true`, unless someone has the state, who then closes it
    /// afterwards.
    pub(super) fn finish(&self) -> bool {
        // 即使上一次调用异常退出，也先关恢复窗口。普通断线流程可能再次调用外部时钟。
        let Some((mut state, _)) = self.state.try_lock() else {
            return false;
        };
        state.close();
        true
    }

    pub(super) fn tidy(&self) {
        let _ = self.with_state(|state| {
            state.session.recovery();
            if state.link.as_ref().is_some_and(|link| !link.is_fresh()) {
                state.hang_up();
            }
            Ok(())
        });
    }

    /// Sends what is in `out` and reads its reply. Any failure ends the connection.
    fn exchange(&self, state: &mut State, writing: bool) -> Result<Reply, ScoutError> {
        self.exchange_until(state, writing, &Deadline::after(self.timeout))
    }

    /// <summary>写入和绑定共用应答处理，调用方决定截止时间。</summary>
    fn exchange_until(
        &self,
        state: &mut State,
        writing: bool,
        deadline: &Deadline,
    ) -> Result<Reply, ScoutError> {
        state.link()?;
        let State {
            session, out, link, ..
        } = &mut *state;
        let Some(link) = link else {
            return Err(ScoutError::Session(SessionError::NotBound));
        };
        self.signals.writing.store(writing, Ordering::SeqCst);
        let reply = match link.stream.exchange_until(out.as_bytes(), deadline) {
            Ok(frame) => session
                .receive(link.conn, &frame)
                .map_err(ScoutError::Session),
            Err(error) => Err(ScoutError::Exchange(error)),
        };
        link.used = Instant::now();
        if matches!(reply, Err(_) | Ok(Reply::Invalid | Reply::BindRefused(_))) {
            state.hang_up();
        }
        reply
    }

    /// Leaves a bound connection in `state` and returns its handle.
    fn connect(&self, state: &mut State) -> Result<Connection, ScoutError> {
        self.connect_with_limit(state, None)
    }

    /// <summary>普通操作各阶段单独限时，取钥从调用开始共用一个截止时间。</summary>
    fn connect_with_limit(
        &self,
        state: &mut State,
        limit: Option<&Deadline>,
    ) -> Result<Connection, ScoutError> {
        if let Some(link) = state.link.as_ref().filter(|link| link.is_fresh()) {
            return Ok(link.conn);
        }
        state.hang_up();
        let timeout = match limit {
            Some(deadline) => deadline.remaining().map_err(ScoutError::Exchange)?,
            None => self.timeout,
        };
        let stream = (self.connect)(&state.grant, &state.identity, timeout)?;
        if let Some(deadline) = limit {
            deadline.remaining().map_err(ScoutError::Exchange)?;
        }
        let conn = state.session.connect()?;
        let now = Instant::now();
        state.link = Some(Link {
            conn,
            stream: FrameConnection::new(Guarded {
                stream,
                signals: Arc::clone(&self.signals),
            }),
            opened: now,
            used: now,
        });
        let binding;
        let deadline = match limit {
            Some(deadline) => deadline,
            None => {
                binding = Deadline::after(self.timeout);
                &binding
            }
        };
        let error = match state.session.bind(conn, &mut state.out) {
            Ok(_) => match self.exchange_until(state, false, deadline) {
                Ok(Reply::Bound) => return Ok(conn),
                Ok(Reply::BindRefused(code)) => ScoutError::Refused(code),
                Ok(_) => ScoutError::Unverified,
                Err(error) => error,
            },
            Err(error) => ScoutError::Session(error),
        };
        state.hang_up();
        Err(error)
    }

    fn read(&self, intent: ReadIntent<'_>) -> Result<Reply, ScoutError> {
        self.call(|state| {
            let conn = self.connect(state)?;
            state.session.read(conn, intent, &mut state.out)?;
            match self.exchange(state, false)? {
                Reply::Refused(code) => Err(ScoutError::Refused(code)),
                Reply::Invalid => Err(ScoutError::Unverified),
                reply => Ok(reply),
            }
        })
    }

    pub(super) fn write(&self, intent: WriteIntent<'_>) -> Result<WriteReport, ScoutError> {
        self.call(|state| {
            // 未知写期间每次重新绑定都会扣一次查询额度。拒绝新写必须早于任何连接动作。
            let current = state.session.write_state();
            if !matches!(current, WriteState::Ready { .. }) {
                return Err(SessionError::WriteBlocked(current).into());
            }
            let conn = self.connect(state)?;
            // From here on the write counts as possibly sent.
            let seq = state.session.write(conn, intent, &mut state.out)?;
            Ok(match self.exchange(state, true) {
                Ok(Reply::Settled { seq, outcome }) => WriteReport::Settled { seq, outcome },
                Ok(Reply::WriteRefused { seq, code }) => WriteReport::Refused { seq, code },
                _ => WriteReport::Unknown { seq },
            })
        })
    }

    fn recover(&self, still_wanted: bool) -> Result<Recovered, ScoutError> {
        self.call(|state| {
            let status = state
                .session
                .recovery()
                .ok_or(ScoutError::Session(SessionError::NothingToRecover))?;
            if !still_wanted {
                state.session.abandon_input();
            }
            // 断线后普通读取可能已在新连接上扣过一次额度。最后一次绑定仍有其唯一查询权。
            if !status.window_open {
                return Err(SessionError::RecoveryClosed.into());
            }
            let conn = match state.link.as_ref().filter(|link| link.is_fresh()) {
                Some(link) => link.conn,
                None if status.queries_left == 0 => {
                    state.hang_up();
                    return Err(SessionError::RecoveryClosed.into());
                }
                None => self.connect(state)?,
            };
            state.session.query(conn, &mut state.out)?;
            let mut reply = self.exchange(state, false);
            let resend = matches!(reply, Ok(Reply::NotSeen { resend: true, .. }));
            if resend && !self.signals.ending() {
                state.session.resend(conn, &mut state.out)?;
                reply = self.exchange(state, true);
            }
            Ok(match reply {
                Ok(Reply::Settled { seq, outcome }) => Recovered::Settled { seq, outcome },
                Ok(Reply::OutcomeExpired { seq }) => Recovered::OutcomeExpired { seq },
                _ => {
                    state.hang_up();
                    Recovered::Unknown { seq: status.seq }
                }
            })
        })
    }

    fn get_key(
        &self,
        approval: KeyReadApproval,
        timeout: NonZeroU32,
        cancel: &KeyCancel,
        reveal: &mut RevealBuffer,
    ) -> Result<CredentialRev, ScoutError> {
        let wait = Duration::from_millis(timeout.get().min(MAX_KEY_VIEW_MS).into());
        let deadline = Deadline::after(wait.min(self.timeout));
        reveal.clear();
        let result = self.call(|state| {
            if cancel.0.load(Ordering::SeqCst) != WAITING {
                return Err(ScoutError::ViewCancelled);
            }
            let conn = self.connect_with_limit(state, Some(&deadline))?;
            deadline.remaining().map_err(ScoutError::Exchange)?;
            if self.signals.ending() || cancel.0.load(Ordering::SeqCst) != WAITING {
                return Err(ScoutError::ViewCancelled);
            }
            let view = state
                .session
                .get_key(conn, approval, timeout, reveal, &mut state.out)?;
            self.signals.writing.store(false, Ordering::SeqCst);
            let State {
                session, out, link, ..
            } = &mut *state;
            let Some(link) = link else {
                return Err(ScoutError::Session(SessionError::NotBound));
            };
            let reply = match link.stream.exchange_until(out.as_bytes(), &deadline) {
                Ok(mut frame) => {
                    // The delivery point. A stop or cancel that comes later is too late.
                    if self.signals.ending() || !cancel.end() {
                        session.cancel_key(view);
                    }
                    session
                        .receive_key(conn, &mut frame, reveal)
                        .map_err(ScoutError::Session)
                }
                Err(error) => Err(ScoutError::Exchange(error)),
            };
            link.used = Instant::now();
            if matches!(reply, Err(_) | Ok(KeyReply::Invalid)) {
                state.hang_up();
            }
            match reply? {
                KeyReply::Delivered { credential_rev, .. } => Ok(credential_rev),
                KeyReply::Refused(code) => Err(ScoutError::Refused(code)),
                KeyReply::Cancelled => Err(ScoutError::ViewCancelled),
                KeyReply::Expired => Err(ScoutError::ViewExpired),
                KeyReply::Invalid => Err(ScoutError::Unverified),
            }
        });
        cancel.end();
        result
    }
}

/// One paired grant: connects when needed, and runs one call at a time. A second call during
/// the first returns [`ScoutError::Busy`]. Dropping it closes it.
///
/// An error from [`Self::write`] means that nothing was sent; what was sent always ends in a
/// [`WriteReport`].
pub struct ScoutSession {
    shared: Arc<Shared>,
}

impl ScoutSession {
    pub(super) const fn new(shared: Arc<Shared>) -> Self {
        Self { shared }
    }

    pub(super) fn shared(&self) -> &Shared {
        &self.shared
    }

    #[must_use]
    pub fn target(&self) -> &Target {
        &self.shared.target
    }

    /// What the approval granted. The host checks every request again.
    #[must_use]
    pub fn capabilities(&self) -> GrantCapabilities {
        self.shared.capabilities
    }

    /// Where the host uses the key, as confirmed at the pairing.
    #[must_use]
    pub fn binding(&self) -> Option<&BindingConfirmation> {
        self.shared.binding.as_ref()
    }

    /// Reads the slot.
    ///
    /// # Errors
    /// See [`ScoutError`].
    pub fn get_slot(&self) -> Result<Box<SlotSnapshot>, ScoutError> {
        match self.shared.read(ReadIntent::GetSlot)? {
            Reply::Slot(slot) => Ok(slot),
            _ => Err(ScoutError::Unverified),
        }
    }

    /// Any non-secret read; the reply is of the kind that belongs to `intent`.
    ///
    /// # Errors
    /// See [`ScoutError`].
    pub fn read(&self, intent: ReadIntent<'_>) -> Result<Reply, ScoutError> {
        self.shared.read(intent)
    }

    /// Sends one write. It is never sent again by itself.
    ///
    /// # Errors
    /// Nothing was sent; see [`ScoutError`].
    pub fn write(&self, intent: WriteIntent<'_>) -> Result<WriteReport, ScoutError> {
        self.shared.write(intent)
    }

    /// Makes one attempt to find out what became of the unknown write on a connection
    /// bound after the loss. A read may already have opened it and spent the attempt.
    /// If the host has not seen it and `still_wanted`, the original input is sent once more.
    /// With `still_wanted` false that input is wiped for good.
    ///
    /// # Errors
    /// [`SessionError::NothingToRecover`] or [`SessionError::RecoveryClosed`] if there is nothing
    /// to do; any other error means that the host could not be asked, which may still use up an
    /// attempt.
    pub fn recover(&self, still_wanted: bool) -> Result<Recovered, ScoutError> {
        self.shared.recover(still_wanted)
    }

    /// Reads the key for the host's one-time `approval` into `reveal`. It waits for at most
    /// `timeout_ms`, and no longer than one exchange may take. `reveal` is wiped first, and is
    /// empty after any error. There is no retry.
    ///
    /// # Errors
    /// See [`ScoutError`].
    pub fn get_key_into(
        &self,
        approval: KeyReadApproval,
        timeout_ms: NonZeroU32,
        cancel: &KeyCancel,
        reveal: &mut RevealBuffer,
    ) -> Result<CredentialRev, ScoutError> {
        self.shared.get_key(approval, timeout_ms, cancel, reveal)
    }

    /// # Errors
    /// [`ScoutError::Busy`] during a call. This also works after a stop.
    pub fn write_state(&self) -> Result<WriteState, ScoutError> {
        self.shared
            .with_state(|state| Ok(state.session.write_state()))
    }

    /// What recovery may still do; `None` if no write is unknown.
    ///
    /// # Errors
    /// [`ScoutError::Busy`] during a call.
    pub fn recovery(&self) -> Result<Option<RecoveryStatus>, ScoutError> {
        self.shared.with_state(|state| Ok(state.session.recovery()))
    }

    /// The latest snapshot, which is not the host's current state.
    ///
    /// # Errors
    /// [`ScoutError::Busy`] during a call.
    pub fn snapshot(&self) -> Result<Option<SlotSnapshot>, ScoutError> {
        self.shared
            .with_state(|state| Ok(state.session.snapshot().cloned()))
    }

    /// See [`TargetSession::confirm_new_intent`].
    ///
    /// # Errors
    /// [`ScoutError::Busy`] during a call.
    pub fn confirm_new_intent(&self) -> Result<bool, ScoutError> {
        self.shared
            .with_state(|state| Ok(state.session.confirm_new_intent()))
    }

    /// Closes the session without waiting. A running read or key view ends soon, a write that
    /// was sent still gets its reply. The grant and its lease stay as they are on the host.
    pub fn close(&self) {
        self.shared.signals.closing.store(true, Ordering::SeqCst);
        self.shared.finish();
    }
}

impl Drop for ScoutSession {
    fn drop(&mut self) {
        self.shared.signals.closing.store(true, Ordering::SeqCst);
        // At most `tidy` or `stop` has the state now, and only for a moment.
        self.shared.state.lock().close();
    }
}

impl core::fmt::Debug for ScoutSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ScoutSession")
            .field("target", &self.shared.target)
            .finish_non_exhaustive()
    }
}
