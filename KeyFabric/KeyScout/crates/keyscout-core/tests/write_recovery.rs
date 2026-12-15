//! `TargetSession` recovery of an unknown write, derived from `write-recovery.md`
//! (`write-recovery-2`) and `04-protocol.md` §5: the window, the query budget, the single
//! identical resend and the decision table. Replies are written by hand; IDs and keys are
//! synthetic.

#[path = "support/session.rs"]
mod support;

use std::sync::Arc;

use keyscout_core::{
    ApiKeyRef, Connection, FrameBuffer, MAX_RECOVERY_QUERIES, Outcome, RECOVERY_REVISION,
    RECOVERY_WINDOW_MS, ReadIntent, RecoveryStatus, Reply, SessionError, TargetSession,
    WriteIntent, WriteState,
};
use keyscout_types::{AcquireMode, ErrorCode, Id16, LeaseTtl, Rev, SettingLabel};
use support::*;

const START: u64 = 50_000;

/// A session at `START` whose `Release` at `seq` 1 was sent and then lost.
fn lost_release() -> (TargetSession, Arc<TestClock>, FrameBuffer) {
    let clock = TestClock::at(START);
    let mut s = TargetSession::new(target(4), clock.clone());
    let mut out = FrameBuffer::new();
    let conn = open(&mut s, &mut out);
    assert_eq!(s.write(conn, release(7), &mut out), Ok(seq(1)));
    s.connection_lost(conn);
    assert_eq!(s.write_state(), WriteState::Unknown { seq: seq(1) });
    (s, clock, out)
}

/// Binds a new connection, which starts a query attempt.
fn attempt(s: &mut TargetSession, out: &mut FrameBuffer) -> Connection {
    open(s, out)
}

fn status(s: &mut TargetSession) -> RecoveryStatus {
    s.recovery().expect("a write is unknown")
}

#[test]
fn constants_follow_the_contract() {
    assert_eq!(RECOVERY_REVISION, "write-recovery-2");
    assert_eq!(RECOVERY_WINDOW_MS, 10_000);
    assert_eq!(MAX_RECOVERY_QUERIES, 3);
}

/// Decision table, row 1: a `complete` from the query settles the original `seq`, an
/// accepted business `CONFLICT` included, and the next write may follow.
#[test]
fn complete_from_a_query_settles_the_original() {
    for (reply, outcome) in [
        (revised(2, 1, 8), Outcome::Revised { rev: 8 }),
        (conflict(2, 1), Outcome::Conflict),
    ] {
        let (mut s, _clock, mut out) = lost_release();
        assert_eq!(
            status(&mut s),
            RecoveryStatus {
                seq: seq(1),
                window_open: true,
                queries_left: 3,
                input_retained: true,
                resend_ready: false,
            }
        );
        let conn = attempt(&mut s, &mut out);
        assert_eq!(status(&mut s).queries_left, 2, "the bind used one attempt");
        assert_eq!(s.query(conn, &mut out).map(|id| id.get()), Ok(2));
        assert_eq!(
            sent(&out),
            ("2".into(), Some("1".into()), "GetOperation".into())
        );
        assert_eq!(
            s.receive(conn, &reply),
            Ok(Reply::Settled {
                seq: seq(1),
                outcome
            })
        );
        assert_eq!(s.write_state(), WriteState::Ready { next: seq(2) });
        assert_eq!(s.recovery(), None);
        assert_eq!(s.write(conn, release(8), &mut out), Ok(seq(2)));
    }
}

/// Decision table, rows 3 and 1: after `notSeen` the retained input goes again once, with
/// the original `seq` and parameters and a new request `id`.
#[test]
fn not_seen_allows_one_identical_resend_on_the_same_connection() {
    let clock = TestClock::at(START);
    let mut s = TargetSession::new(target(4), clock.clone());
    let mut out = FrameBuffer::new();
    let conn = open(&mut s, &mut out);
    let key = b"kf-recovery-synthetic-key".to_vec();
    let acquire = WriteIntent::Acquire {
        if_rev: Rev(7),
        mode: AcquireMode::Unleased,
        ttl: LeaseTtl::from_millis(60_000).unwrap(),
        api_key: ApiKeyRef::new(&key).unwrap(),
    };
    s.write(conn, acquire, &mut out).unwrap();
    let original = body_without_id(&out);
    s.connection_lost(conn);
    drop(key); // the caller's copy is gone; the session kept its own

    let conn = attempt(&mut s, &mut out);
    s.query(conn, &mut out).unwrap();
    assert_eq!(
        s.receive(conn, &not_seen(2, 1)),
        Ok(Reply::NotSeen {
            seq: seq(1),
            resend: true
        })
    );
    assert!(status(&mut s).resend_ready);
    assert_eq!(s.resend(conn, &mut out).map(|id| id.get()), Ok(3));
    // `assert!`, not `assert_eq!`: a failure must not print the frames.
    assert!(body_without_id(&out) == original, "same seq and parameters");
    assert_eq!(sent(&out).0, "3");
    assert!(
        !status(&mut s).input_retained,
        "handed over with the resend"
    );
    assert_eq!(
        s.resend(conn, &mut out),
        Err(SessionError::RequestOutstanding)
    );
    let acquired = frame(&format!(
        r#"{{"id":"3","result":{{"status":"complete","seq":"1","outcome":{{"result":{{"rev":"9","leaseId":"{A}"}}}}}}}}"#
    ));
    assert!(matches!(
        s.receive(conn, &acquired),
        Ok(Reply::Settled {
            outcome: Outcome::Acquired { rev: 9, .. },
            ..
        })
    ));
    assert_eq!(s.write_state(), WriteState::Ready { next: seq(2) });
}

/// Decision table, row 4: a refused resend does not rule out the original. The write stays
/// unknown, cannot be resent again, and can still be queried within the budget.
#[test]
fn refused_resend_leaves_the_write_unknown_and_queryable() {
    for code in [
        ErrorCode::Busy,
        ErrorCode::SeqReuse,
        ErrorCode::OutcomeExpired,
        ErrorCode::Unavailable,
    ] {
        let (mut s, _clock, mut out) = lost_release();
        let conn = attempt(&mut s, &mut out);
        s.query(conn, &mut out).unwrap();
        s.receive(conn, &not_seen(2, 1)).unwrap();
        s.resend(conn, &mut out).unwrap();
        assert_eq!(
            s.receive(conn, &error(3, code)),
            Ok(Reply::ResendRefused { seq: seq(1), code })
        );
        assert_eq!(s.write_state(), WriteState::Unknown { seq: seq(1) });
        assert_eq!(
            s.resend(conn, &mut out),
            Err(SessionError::ResendNotAllowed)
        );

        s.connection_lost(conn);
        let conn = attempt(&mut s, &mut out);
        s.query(conn, &mut out).unwrap();
        assert!(matches!(
            s.receive(conn, &revised(2, 1, 8)),
            Ok(Reply::Settled { .. })
        ));
    }
}

/// A resend must follow the `notSeen` directly on the same connection. After a disconnect
/// the session needs a new bind and query first.
#[test]
fn resend_needs_not_seen_as_the_last_reply_on_this_connection() {
    let (mut s, _clock, mut out) = lost_release();
    let conn = attempt(&mut s, &mut out);
    assert_eq!(
        s.resend(conn, &mut out),
        Err(SessionError::ResendNotAllowed)
    );
    s.query(conn, &mut out).unwrap();
    s.receive(conn, &not_seen(2, 1)).unwrap();
    s.read(conn, ReadIntent::GetSlot, &mut out).unwrap();
    s.receive(conn, &slot_reply(3, 7)).unwrap();
    assert_eq!(
        s.resend(conn, &mut out),
        Err(SessionError::ResendNotAllowed)
    );
    assert!(status(&mut s).input_retained, "only the chance is gone");

    s.connection_lost(conn);
    let conn = attempt(&mut s, &mut out);
    s.query(conn, &mut out).unwrap();
    s.receive(conn, &not_seen(2, 1)).unwrap();
    s.connection_lost(conn);
    let conn = attempt(&mut s, &mut out);
    assert_eq!(
        s.resend(conn, &mut out),
        Err(SessionError::ResendNotAllowed)
    );
    s.query(conn, &mut out).unwrap();
    s.receive(conn, &not_seen(2, 1)).unwrap();
    assert_eq!(s.resend(conn, &mut out).map(|id| id.get()), Ok(3));
}

/// One query per attempt, and only on a connection bound as one.
#[test]
fn one_query_per_attempt_connection() {
    let (mut s, _clock, mut out) = lost_release();
    let conn = attempt(&mut s, &mut out);
    s.query(conn, &mut out).unwrap();
    assert_eq!(
        s.receive(conn, &error(2, ErrorCode::Busy)),
        Ok(Reply::QueryRefused(ErrorCode::Busy))
    );
    assert_eq!(
        s.query(conn, &mut out),
        Err(SessionError::NotRecoveryConnection)
    );
    assert_eq!(status(&mut s).queries_left, 2);
}

/// Budget: at most three attempts per window. A refused bind, a lost connection and a
/// refused query each use one; after the last, the input is wiped and writes stay blocked.
#[test]
fn three_attempts_per_window_whatever_happens_to_them() {
    let (mut s, _clock, mut out) = lost_release();

    let conn = s.connect().unwrap();
    s.bind(conn, &mut out).unwrap();
    assert_eq!(
        s.receive(conn, &error(1, ErrorCode::Busy)),
        Ok(Reply::BindRefused(ErrorCode::Busy))
    );
    assert_eq!(status(&mut s).queries_left, 2);

    let conn = attempt(&mut s, &mut out);
    s.connection_lost(conn);
    assert_eq!(status(&mut s).queries_left, 1);
    assert!(status(&mut s).input_retained);

    let conn = attempt(&mut s, &mut out);
    s.query(conn, &mut out).unwrap();
    assert_eq!(
        s.receive(conn, &error(2, ErrorCode::Busy)),
        Ok(Reply::QueryRefused(ErrorCode::Busy))
    );
    let spent = status(&mut s);
    assert_eq!((spent.queries_left, spent.input_retained), (0, false));
    assert!(!spent.window_open);

    s.connection_lost(conn);
    let conn = open(&mut s, &mut out);
    assert_eq!(s.query(conn, &mut out), Err(SessionError::RecoveryClosed));
    assert_eq!(status(&mut s).queries_left, 0, "reconnecting adds nothing");
    assert_eq!(
        s.write(conn, release(7), &mut out),
        Err(SessionError::WriteBlocked(WriteState::Unknown {
            seq: seq(1)
        }))
    );
}

/// The third attempt's `notSeen` still allows the resend; losing that connection first
/// ends recovery.
#[test]
fn the_last_attempt_keeps_its_resend_until_the_connection_goes() {
    let (mut s, _clock, mut out) = lost_release();
    for _ in 0..2 {
        let conn = attempt(&mut s, &mut out);
        s.connection_lost(conn);
    }
    let conn = attempt(&mut s, &mut out);
    s.query(conn, &mut out).unwrap();
    s.receive(conn, &not_seen(2, 1)).unwrap();
    assert!(status(&mut s).resend_ready);
    s.connection_lost(conn);
    let spent = status(&mut s);
    assert_eq!((spent.queries_left, spent.input_retained), (0, false));
    assert!(!spent.window_open);
}

/// <summary>用完前两次尝试，最后一次绑定扣额但仍应能完成查询。</summary>
fn last_attempt(session: &mut TargetSession, out: &mut FrameBuffer) -> Connection {
    for _ in 1..MAX_RECOVERY_QUERIES {
        let conn = attempt(session, out);
        session.connection_lost(conn);
    }
    let conn = attempt(session, out);
    let active = status(session);
    assert_eq!(active.queries_left, 0);
    assert!(active.window_open);
    conn
}

/// <summary>放弃输入不取消已经扣额的查询；最后的重发机会消失后才结束窗口。</summary>
#[test]
fn final_not_seen_closes_when_resend_is_abandoned() {
    for cancel_before_reply in [true, false] {
        let (mut session, _clock, mut out) = lost_release();
        let conn = last_attempt(&mut session, &mut out);
        session.query(conn, &mut out).unwrap();
        if cancel_before_reply {
            session.abandon_input();
            assert!(status(&mut session).window_open);
        }
        assert_eq!(
            session.receive(conn, &not_seen(2, 1)),
            Ok(Reply::NotSeen {
                seq: seq(1),
                resend: !cancel_before_reply,
            })
        );
        if !cancel_before_reply {
            assert!(status(&mut session).resend_ready);
            session.abandon_input();
        }
        let ended = status(&mut session);
        assert!(!ended.window_open && !ended.input_retained && !ended.resend_ready);
        assert_eq!(session.write_state(), WriteState::Unknown { seq: seq(1) });
    }
}

/// <summary>最后一次重发交出输入后仍能结算；只有拒绝才在保持未知的同时结束恢复。</summary>
#[test]
fn final_resend_keeps_the_window_until_its_reply() {
    for accepted in [true, false] {
        let (mut session, _clock, mut out) = lost_release();
        let conn = last_attempt(&mut session, &mut out);
        session.query(conn, &mut out).unwrap();
        session.receive(conn, &not_seen(2, 1)).unwrap();
        session.resend(conn, &mut out).unwrap();
        session.abandon_input();
        assert!(status(&mut session).window_open);
        if accepted {
            assert!(matches!(
                session.receive(conn, &revised(3, 1, 8)),
                Ok(Reply::Settled { .. })
            ));
            assert_eq!(session.write_state(), WriteState::Ready { next: seq(2) });
        } else {
            assert!(matches!(
                session.receive(conn, &error(3, ErrorCode::Busy)),
                Ok(Reply::ResendRefused { .. })
            ));
            assert!(!status(&mut session).window_open);
            assert_eq!(session.write_state(), WriteState::Unknown { seq: seq(1) });
        }
    }
}

/// <summary>最后一次查询前仍可读；收到未见回执后插入读请求才会耗尽最后的重发机会。</summary>
#[test]
fn read_after_last_not_seen_releases_input_at_handoff() {
    let (mut session, _clock, mut out) = lost_release();
    let conn = last_attempt(&mut session, &mut out);
    session.read(conn, ReadIntent::GetSlot, &mut out).unwrap();
    session.receive(conn, &slot_reply(2, 7)).unwrap();
    assert!(status(&mut session).input_retained);
    session.query(conn, &mut out).unwrap();
    session.receive(conn, &not_seen(3, 1)).unwrap();
    assert!(status(&mut session).resend_ready);
    session.read(conn, ReadIntent::GetSlot, &mut out).unwrap();
    let spent = status(&mut session);
    assert_eq!(spent.queries_left, 0);
    assert!(!spent.window_open && !spent.resend_ready && !spent.input_retained);
    session.receive(conn, &slot_reply(4, 7)).unwrap();
    assert_eq!(session.write_state(), WriteState::Unknown { seq: seq(1) });
    assert_eq!(
        session.query(conn, &mut out),
        Err(SessionError::RecoveryClosed)
    );
}

/// <summary>关闭不能替用户确认新意图，重复关闭后也保留最后一次已核实的状态。</summary>
#[test]
fn closed_session_cannot_confirm_a_new_intent() {
    let (mut session, _clock, mut out) = lost_release();
    let conn = attempt(&mut session, &mut out);
    session.query(conn, &mut out).unwrap();
    session.receive(conn, &outcome_expired(2, 1)).unwrap();
    session.read(conn, ReadIntent::GetSlot, &mut out).unwrap();
    session.receive(conn, &slot_reply(3, 9)).unwrap();
    let waiting = WriteState::ConfirmNeeded { seq: seq(1) };
    assert_eq!(session.write_state(), waiting);
    session.close();
    session.close();
    assert!(!session.confirm_new_intent());
    assert_eq!(session.write_state(), waiting);
    assert_eq!(session.connect(), Err(SessionError::Closed));
}

/// The window runs from the write's first possible send, on the caller's clock. A late
/// reply decides nothing, and binding after the window does not start an attempt.
#[test]
fn the_window_closes_ten_seconds_after_the_first_possible_send() {
    let (mut s, clock, mut out) = lost_release();
    clock.set(START + RECOVERY_WINDOW_MS - 1);
    let conn = attempt(&mut s, &mut out);
    s.query(conn, &mut out).unwrap();
    clock.set(START + RECOVERY_WINDOW_MS);
    assert_eq!(s.receive(conn, &revised(2, 1, 8)), Ok(Reply::WindowClosed));
    assert_eq!(s.write_state(), WriteState::Unknown { seq: seq(1) });
    let closed = status(&mut s);
    assert!(!closed.window_open && !closed.input_retained);

    s.connection_lost(conn);
    let conn = open(&mut s, &mut out);
    assert_eq!(
        status(&mut s).queries_left,
        2,
        "no attempt after the window"
    );
    assert_eq!(s.query(conn, &mut out), Err(SessionError::RecoveryClosed));

    // Before the deadline, a query cannot start once the clock passes it either.
    let (mut s, clock, mut out) = lost_release();
    let conn = attempt(&mut s, &mut out);
    clock.advance(RECOVERY_WINDOW_MS);
    assert_eq!(s.query(conn, &mut out), Err(SessionError::RecoveryClosed));
}

/// A clock that cannot be read, or goes back, closes automatic recovery.
#[test]
fn an_untrusted_clock_closes_recovery() {
    // Unreadable when the write is sent: nothing is retained and no attempt starts.
    let clock = TestClock::at(START);
    let mut s = TargetSession::new(target(4), clock.clone());
    let mut out = FrameBuffer::new();
    let conn = open(&mut s, &mut out);
    clock.fail();
    s.write(conn, release(7), &mut out).unwrap();
    s.connection_lost(conn);
    clock.set(START);
    let closed = status(&mut s);
    assert!(!closed.window_open && !closed.input_retained);
    let conn = open(&mut s, &mut out);
    assert_eq!(s.query(conn, &mut out), Err(SessionError::RecoveryClosed));

    // Going back during the window.
    let (mut s, clock, mut out) = lost_release();
    clock.set(START - 1);
    let conn = open(&mut s, &mut out);
    assert_eq!(s.query(conn, &mut out), Err(SessionError::RecoveryClosed));
    assert!(!status(&mut s).input_retained);

    // Unreadable when the reply comes back.
    let (mut s, clock, mut out) = lost_release();
    let conn = attempt(&mut s, &mut out);
    s.query(conn, &mut out).unwrap();
    clock.fail();
    assert_eq!(s.receive(conn, &not_seen(2, 1)), Ok(Reply::WindowClosed));
}

/// <summary>轮询在途写入也要关窗；丢失应答后不能因时钟恢复而重新取得查询或重发资格。</summary>
#[test]
fn polling_an_inflight_write_observes_clock_failure() {
    let clock = TestClock::at(START);
    let mut session = TargetSession::new(target(4), clock.clone());
    let mut out = FrameBuffer::new();
    let conn = open(&mut session, &mut out);
    session.write(conn, release(7), &mut out).unwrap();
    clock.fail();
    assert_eq!(session.recovery(), None);
    assert_eq!(session.write_state(), WriteState::InFlight { seq: seq(1) });
    clock.set(START + 1);
    session.connection_lost(conn);
    let closed = status(&mut session);
    assert!(!closed.window_open && !closed.input_retained);
    let next = open(&mut session, &mut out);
    assert_eq!(
        session.query(next, &mut out),
        Err(SessionError::RecoveryClosed)
    );
    assert_eq!(status(&mut session).queries_left, MAX_RECOVERY_QUERIES);
}

/// <summary>断线和无效应答在截止点结束恢复；后续读数回退到窗口内也不能复活原输入。</summary>
#[test]
fn losing_the_original_at_the_deadline_closes_recovery() {
    for invalid_reply in [false, true] {
        let clock = TestClock::at(START);
        let mut session = TargetSession::new(target(4), clock.clone());
        let mut out = FrameBuffer::new();
        let conn = open(&mut session, &mut out);
        session.write(conn, release(7), &mut out).unwrap();
        clock.advance(RECOVERY_WINDOW_MS);
        if invalid_reply {
            assert_eq!(session.receive(conn, &revised(3, 1, 8)), Ok(Reply::Invalid));
        } else {
            session.connection_lost(conn);
        }
        clock.set(START + 1);
        let closed = status(&mut session);
        assert!(!closed.window_open && !closed.input_retained);
        assert_eq!(session.write_state(), WriteState::Unknown { seq: seq(1) });
    }
}

/// <summary>重连、绑定及普通读取均不能跳过失效时钟，也不因关窗而中断普通读取。</summary>
#[test]
fn binding_and_reading_observe_clock_failure_without_blocking_reads() {
    for failed_step in ["connect", "bind", "bind_reply", "read", "read_reply"] {
        let (mut session, clock, mut out) = lost_release();
        let enter = |step: &str| {
            if step == failed_step {
                clock.fail();
            } else {
                clock.set(START);
            }
        };
        enter("connect");
        let conn = session.connect().unwrap();
        enter("bind");
        session.bind(conn, &mut out).unwrap();
        enter("bind_reply");
        assert_eq!(session.receive(conn, &bound(1)), Ok(Reply::Bound));
        enter("read");
        session.read(conn, ReadIntent::GetSlot, &mut out).unwrap();
        enter("read_reply");
        assert!(matches!(
            session.receive(conn, &slot_reply(2, 7)),
            Ok(Reply::Slot(_))
        ));
        clock.set(START + 1);
        let closed = status(&mut session);
        assert!(
            !closed.window_open && !closed.input_retained,
            "{failed_step}"
        );
        let attempts = u8::from(!matches!(failed_step, "connect" | "bind"));
        assert_eq!(closed.queries_left, MAX_RECOVERY_QUERIES - attempts);
        assert_eq!(
            session.query(conn, &mut out),
            Err(SessionError::RecoveryClosed)
        );
    }
}

/// Decision table, row 2: `outcomeExpired` uses the `seq`, then needs a fresh read and a
/// confirmed new intent before the next `seq`.
#[test]
fn outcome_expired_needs_a_fresh_read_and_a_confirmed_intent() {
    let (mut s, _clock, mut out) = lost_release();
    let conn = attempt(&mut s, &mut out);
    s.query(conn, &mut out).unwrap();
    assert_eq!(
        s.receive(conn, &outcome_expired(2, 1)),
        Ok(Reply::OutcomeExpired { seq: seq(1) })
    );
    let refresh = WriteState::RefreshNeeded { seq: seq(1) };
    assert_eq!(s.write_state(), refresh);
    assert_eq!(s.recovery(), None);
    assert!(!s.confirm_new_intent(), "a read comes first");
    assert_eq!(
        s.write(conn, release(7), &mut out),
        Err(SessionError::WriteBlocked(refresh))
    );

    s.read(conn, ReadIntent::GetSlot, &mut out).unwrap();
    assert!(matches!(
        s.receive(conn, &slot_reply(3, 9)),
        Ok(Reply::Slot(_))
    ));
    let confirm = WriteState::ConfirmNeeded { seq: seq(1) };
    assert_eq!(s.write_state(), confirm);
    assert_eq!(
        s.write(conn, release(9), &mut out),
        Err(SessionError::WriteBlocked(confirm))
    );
    assert!(s.confirm_new_intent());
    assert_eq!(s.write(conn, release(9), &mut out), Ok(seq(2)));
}

/// `FORBIDDEN` on the query means no query right is left: recovery ends, writes stay
/// blocked for the trusted host to sort out.
#[test]
fn forbidden_query_ends_recovery() {
    let (mut s, _clock, mut out) = lost_release();
    let conn = attempt(&mut s, &mut out);
    s.query(conn, &mut out).unwrap();
    assert_eq!(
        s.receive(conn, &error(2, ErrorCode::Forbidden)),
        Ok(Reply::QueryRefused(ErrorCode::Forbidden))
    );
    let ended = status(&mut s);
    assert_eq!((ended.queries_left, ended.input_retained), (0, false));
    assert!(!ended.window_open);
    s.connection_lost(conn);
    let conn = open(&mut s, &mut out);
    assert_eq!(s.query(conn, &mut out), Err(SessionError::RecoveryClosed));
    assert_eq!(s.write_state(), WriteState::Unknown { seq: seq(1) });
}

/// Cancelling the intent drops the resend, not the query.
#[test]
fn abandoned_input_can_still_be_queried_but_not_resent() {
    let (mut s, _clock, mut out) = lost_release();
    s.abandon_input();
    assert!(!status(&mut s).input_retained);
    let conn = attempt(&mut s, &mut out);
    s.query(conn, &mut out).unwrap();
    assert_eq!(
        s.receive(conn, &not_seen(2, 1)),
        Ok(Reply::NotSeen {
            seq: seq(1),
            resend: false
        })
    );
    assert_eq!(
        s.resend(conn, &mut out),
        Err(SessionError::ResendNotAllowed)
    );
    s.connection_lost(conn);
    let conn = attempt(&mut s, &mut out);
    s.query(conn, &mut out).unwrap();
    assert!(matches!(
        s.receive(conn, &revised(2, 1, 8)),
        Ok(Reply::Settled { .. })
    ));
}

/// Only the current query's reply counts: it must match the connection, the `id`, the
/// `seq` and the original method's result shape.
#[test]
fn query_replies_are_correlated_with_the_original_write() {
    let created = |id: u64, seq: u64| {
        frame(&format!(
            r#"{{"id":"{id}","result":{{"status":"complete","seq":"{seq}","outcome":{{"result":{{"settingId":"{C}","settingRev":"0"}}}}}}}}"#
        ))
    };
    for bad in [
        revised(3, 1, 8), // wrong id
        revised(2, 2, 8), // wrong seq
        created(2, 1),    // another method's result shape
        not_seen(2, 2),   // wrong seq
        error(2, ErrorCode::CursorStale),
    ] {
        let (mut s, _clock, mut out) = lost_release();
        let conn = attempt(&mut s, &mut out);
        s.query(conn, &mut out).unwrap();
        assert_eq!(s.receive(conn, &bad), Ok(Reply::Invalid));
        assert_eq!(s.write_state(), WriteState::Unknown { seq: seq(1) });
        assert_eq!(s.query(conn, &mut out), Err(SessionError::StaleConnection));
        assert_eq!(status(&mut s).queries_left, 2);
    }

    // A reply on an earlier connection is ignored.
    let (mut s, _clock, mut out) = lost_release();
    let old = attempt(&mut s, &mut out);
    s.query(old, &mut out).unwrap();
    s.connection_lost(old);
    let conn = attempt(&mut s, &mut out);
    assert_eq!(
        s.receive(old, &revised(2, 1, 8)),
        Err(SessionError::StaleConnection)
    );
    s.query(conn, &mut out).unwrap();
    assert!(matches!(
        s.receive(conn, &revised(2, 1, 8)),
        Ok(Reply::Settled { .. })
    ));
}

/// Settings and credential writes share one pending record: an unknown setting write holds
/// the next credential write until it is settled.
#[test]
fn unknown_setting_write_holds_the_next_credential_write() {
    let clock = TestClock::at(START);
    let mut s = TargetSession::new(target(4), clock);
    let mut out = FrameBuffer::new();
    let conn = open(&mut s, &mut out);
    let label = SettingLabel::new("Draft").unwrap();
    s.write(
        conn,
        WriteIntent::CreateSetting {
            if_rev: Rev(7),
            label: &label,
        },
        &mut out,
    )
    .unwrap();
    s.connection_lost(conn);

    let conn = attempt(&mut s, &mut out);
    let key = ApiKeyRef::new(b"kf-recovery-synthetic-key").unwrap();
    let acquire = WriteIntent::Acquire {
        if_rev: Rev(7),
        mode: AcquireMode::Unleased,
        ttl: LeaseTtl::from_millis(60_000).unwrap(),
        api_key: key,
    };
    assert_eq!(
        s.write(conn, acquire, &mut out),
        Err(SessionError::WriteBlocked(WriteState::Unknown {
            seq: seq(1)
        }))
    );
    s.query(conn, &mut out).unwrap();
    let created = frame(&format!(
        r#"{{"id":"2","result":{{"status":"complete","seq":"1","outcome":{{"result":{{"settingId":"{C}","settingRev":"0"}}}}}}}}"#
    ));
    assert_eq!(
        s.receive(conn, &created),
        Ok(Reply::Settled {
            seq: seq(1),
            outcome: Outcome::SettingCreated {
                setting_id: Id16::from_bytes([3; 16])
            }
        })
    );
    assert_eq!(s.write(conn, acquire, &mut out), Ok(seq(2)));
}

/// Closing the session wipes the retained input and ends recovery; the write stays
/// unknown.
#[test]
fn close_ends_recovery_and_keeps_the_write_unknown() {
    let (mut s, _clock, mut out) = lost_release();
    let conn = attempt(&mut s, &mut out);
    s.query(conn, &mut out).unwrap();
    s.close();
    assert_eq!(s.write_state(), WriteState::Unknown { seq: seq(1) });
    let closed = status(&mut s);
    assert!(!closed.window_open && !closed.input_retained);
    assert_eq!(
        s.receive(conn, &revised(2, 1, 8)),
        Err(SessionError::Closed)
    );
}

/// Settling a write the normal way, or a refusal, ends its recovery: nothing is retained.
#[test]
fn a_decided_write_retains_nothing() {
    let clock = TestClock::at(START);
    let mut s = TargetSession::new(target(4), clock);
    let mut out = FrameBuffer::new();
    let conn = open(&mut s, &mut out);
    s.write(conn, release(7), &mut out).unwrap();
    s.receive(conn, &error(2, ErrorCode::Busy)).unwrap();
    assert_eq!(s.recovery(), None);
    s.write(conn, release(7), &mut out).unwrap();
    s.receive(conn, &revised(3, 1, 8)).unwrap();
    assert_eq!(s.recovery(), None);
    // A later unknown write starts a fresh budget.
    s.write(conn, release(8), &mut out).unwrap();
    s.connection_lost(conn);
    assert_eq!(status(&mut s).queries_left, 3);
}
