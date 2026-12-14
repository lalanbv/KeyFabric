//! `TargetSession`: one controller's view of one bound grant (`04-protocol.md` §2, §5;
//! `KeyScout/Docs/rust-sdk.md`).
//!
//! The session performs no I/O. The caller opens a transport connection, asks the session
//! to encode the next request into a [`FrameBuffer`], sends it, and hands back the single
//! reply frame. The session owns:
//!
//! - the grant's write `seq` counter (starts at 1, never reset by reconnecting);
//! - at most one pending write per grant, and the "result unknown" block that follows a
//!   write whose reply never arrived or could not be verified;
//! - per-connection request `id`s (start at 1, strictly increasing, reset per connection);
//! - one outstanding request per connection, correlated by connection generation and `id`;
//! - the most recent verified slot snapshot.
//!
//! Sessions share nothing: two sessions on the same slot keep separate counters and caches
//! and only observe the same host `rev`.
//!
//! Not here yet: `GetOperation` recovery with the `write-recovery-2` budget, pairing,
//! `GetKey` delivery, and transport. Until recovery lands, an unknown write keeps new writes
//! blocked for the life of the session.

use core::sync::atomic::{AtomicU64, Ordering};

use keyscout_types::{
    AcquireMode, ErrorCode, Id16, LeaseTtl, PageLimit, RequestId, Rev, Seq, SettingLabel,
    SettingRev, SettingsCursor, Target,
};

use crate::frame::FrameBuffer;
use crate::request::{ApiKeyRef, EncodeError, Request, SettingChange, encode_request};
use crate::response::{
    ModelsPage, Outcome, Pending, Response, ResponseDecoder, SettingView, SettingsPage,
    SlotSnapshot, WriteStatus,
};
use crate::reveal::RevealBuffer;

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
/// cancellable delivery point, which come with the `GetKey` slice.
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

/// Where the grant's writes stand.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WriteState {
    /// No write pending; the next write uses `next`.
    Ready { next: Seq },
    /// A write was handed to the transport and its reply is outstanding.
    InFlight { seq: Seq },
    /// The write may have been accepted, but no verified reply arrived. New writes stay
    /// blocked; closing or reconnecting does not settle it.
    Unknown { seq: Seq },
    /// The host's sequence record disagrees with this session (`SEQ_GAP`, `SEQ_REUSE` or
    /// `OUTCOME_EXPIRED` for a fresh `seq`). New writes stay blocked; the trusted host must
    /// check the grant.
    Mismatch { seq: Seq, code: ErrorCode },
    /// `seq` `u64::MAX` was settled; this grant can no longer write.
    Exhausted,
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
    /// The host decided the write, including an accepted `CONFLICT`. The `seq` is used and
    /// the cached snapshot is dropped: the current state needs a new read.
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
}

#[derive(Debug)]
struct Link {
    generation: u64,
    bound: bool,
    last_id: u64,
    outstanding: Option<(Pending, Sent)>,
}

#[derive(Clone, Copy, Debug)]
enum Ledger {
    Idle,
    InFlight(Seq),
    Unknown(Seq),
    Mismatch(Seq, ErrorCode),
}

/// One controller's session with one bound target and grant. See the module docs.
#[derive(Debug)]
pub struct TargetSession {
    target: Target,
    decoder: ResponseDecoder,
    /// Only passed to the decoder, which never writes it: this session sends no `GetKey`.
    no_reveal: RevealBuffer,
    closed: bool,
    link: Option<Link>,
    /// Highest `seq` this session saw the host decide; `0` before the first.
    settled: u64,
    ledger: Ledger,
    snapshot: Option<Box<SlotSnapshot>>,
    /// Lowest `rev` a later snapshot may carry: the newest snapshot or credential receipt.
    rev_floor: u64,
}

impl TargetSession {
    /// A session for an already authenticated `target` (including its `grantId`). A new
    /// grant always starts at `seq` 1.
    #[must_use]
    pub fn new(target: Target) -> Self {
        Self {
            target,
            decoder: ResponseDecoder::new(),
            no_reveal: RevealBuffer::new(),
            closed: false,
            link: None,
            settled: 0,
            ledger: Ledger::Idle,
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
            Ledger::Mismatch(seq, code) => WriteState::Mismatch { seq, code },
            Ledger::Idle => match self.settled.checked_add(1).and_then(|n| Seq::new(n).ok()) {
                Some(next) => WriteState::Ready { next },
                None => WriteState::Exhausted,
            },
        }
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
        self.link = Some(Link {
            generation,
            bound: false,
            last_id: 0,
            outstanding: None,
        });
        Ok(Connection { generation })
    }

    /// Encodes `BindTarget` as the connection's first request.
    ///
    /// # Errors
    /// See [`SessionError`].
    pub fn bind(
        &mut self,
        conn: Connection,
        out: &mut FrameBuffer,
    ) -> Result<RequestId, SessionError> {
        let link = self.ready_link(conn)?;
        if link.bound {
            return Err(SessionError::AlreadyBound);
        }
        self.send(conn, &Request::BindTarget, Sent::Bind, out)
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
        self.send(conn, &intent.request(), Sent::Read, out)
    }

    /// Assigns the next `seq` to `intent` and encodes it on a bound connection. Once this
    /// returns `Ok`, the write counts as possibly sent: only a verified reply settles it.
    ///
    /// # Errors
    /// [`SessionError::WriteBlocked`] while another write is pending or unknown, after a
    /// mismatch, or when `seq` is used up; otherwise see [`SessionError`].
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
        self.send(conn, &intent.at(seq), Sent::Write(seq), out)?;
        self.ledger = Ledger::InFlight(seq);
        Ok(seq)
    }

    /// Reads one complete reply frame (length prefix plus body) received on `conn`.
    ///
    /// # Errors
    /// [`SessionError::Closed`] or [`SessionError::StaleConnection`]: the frame is ignored
    /// and nothing changes.
    pub fn receive(&mut self, conn: Connection, frame: &[u8]) -> Result<Reply, SessionError> {
        if self.closed {
            return Err(SessionError::Closed);
        }
        let link = match self.link.as_mut() {
            Some(link) if link.generation == conn.generation => link,
            _ => return Err(SessionError::StaleConnection),
        };
        let last_id = link.last_id;
        let Some((pending, sent)) = link.outstanding.take() else {
            // Nothing was asked: the stream can no longer be trusted.
            self.drop_link(None);
            return Ok(Reply::Invalid);
        };
        let decoded = self.decoder.decode(frame, &pending, &mut self.no_reveal);
        let reply = match (sent, decoded) {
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
                Reply::Slot(slot)
            }
            (Sent::Read, Ok(Response::SettingsPage(page))) => Reply::SettingsPage(page),
            (Sent::Read, Ok(Response::Setting(view))) => Reply::Setting(view),
            (Sent::Read, Ok(Response::ModelsPage(page))) => Reply::ModelsPage(page),
            (Sent::Write(seq), Ok(Response::Write(WriteStatus::Complete(outcome)))) => {
                self.settled = seq.get();
                self.ledger = Ledger::Idle;
                self.snapshot = None;
                if let Outcome::Acquired { rev, .. } | Outcome::Revised { rev } = outcome {
                    self.rev_floor = self.rev_floor.max(rev);
                }
                Reply::Settled { seq, outcome }
            }
            (Sent::Write(seq), Ok(Response::Error(code))) => {
                self.ledger = match code {
                    ErrorCode::SeqGap | ErrorCode::SeqReuse | ErrorCode::OutcomeExpired => {
                        Ledger::Mismatch(seq, code)
                    }
                    _ => Ledger::Idle,
                };
                Reply::WriteRefused { seq, code }
            }
            (sent, _) => {
                self.drop_link(Some(sent));
                return Ok(Reply::Invalid);
            }
        };
        if last_id == u64::MAX {
            // The host closes after answering the last representable id.
            self.drop_link(None);
        }
        Ok(reply)
    }

    /// The transport reported `conn` closed, timed out or failed. A write it carried is now
    /// [`WriteState::Unknown`]. A handle that is no longer current is ignored.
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

    /// Closes the session for new requests. A pending write stays unknown: closing does
    /// not show it was not committed, and nothing on the host is revoked.
    pub fn close(&mut self) {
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
        let link = self
            .link
            .as_mut()
            .filter(|link| link.generation == conn.generation)
            .ok_or(SessionError::StaleConnection)?;
        let id = link
            .last_id
            .checked_add(1)
            .and_then(|n| RequestId::new(n).ok())
            .ok_or(SessionError::IdsExhausted)?;
        // Only `GetOperation` lacks a plain `Pending`, and no intent builds it.
        let pending =
            Pending::new(id, &self.target, request).expect("intents never build GetOperation");
        encode_request(id, &self.target, request, out).map_err(SessionError::Encode)?;
        link.last_id = id.get();
        link.outstanding = Some((pending, sent));
        Ok(id)
    }

    /// Forgets the current connection. If it carried a write, that write is unknown.
    fn drop_link(&mut self, sent: Option<Sent>) {
        self.link = None;
        if let Some(Sent::Write(seq)) = sent {
            self.ledger = Ledger::Unknown(seq);
            self.snapshot = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyscout_types::ProfileId;

    fn session() -> TargetSession {
        TargetSession::new(Target {
            instance_id: Id16::from_bytes([1; 16]),
            epoch: Id16::from_bytes([2; 16]),
            profile_id: ProfileId::new("prod.main").unwrap(),
            slot_id: Id16::from_bytes([3; 16]),
            grant_id: Id16::from_bytes([4; 16]),
        })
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
}
