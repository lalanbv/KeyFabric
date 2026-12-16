//! `TargetSession` key views, derived from `Contracts/0/get-key.md` ("批准消费、发送与交付"
//! steps 2 and 5, error order) and `04-protocol.md` §4. Replies are written by hand; IDs and
//! keys are synthetic. Assertions never print a frame or a key.

#[path = "support/session.rs"]
mod support;

use core::num::NonZeroU32;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use keyscout_core::{
    Connection, FrameBuffer, KeyReadApproval, KeyReply, KeyView, MAX_KEY_BYTES, MAX_KEY_VIEW_MS,
    ReadIntent, RecoveryClock, Reply, RevealBuffer, SessionError, TargetSession, WriteState,
};
use keyscout_types::{CredentialRev, ErrorCode, Id16};
use support::*;

const KEY: &str = "kf-view-synthetic-key";
const START_MS: u64 = 1_000;

fn rev(n: u64) -> CredentialRev {
    CredentialRev::new(n).unwrap()
}

fn approval() -> KeyReadApproval {
    KeyReadApproval {
        read_id: Id16::from_bytes([1; 16]),
        expected_credential_rev: rev(9),
    }
}

fn ms(n: u32) -> NonZeroU32 {
    NonZeroU32::new(n).unwrap()
}

fn key_reply(id: u64, rev: u64, key: &str) -> Vec<u8> {
    frame(&format!(
        r#"{{"id":"{id}","result":{{"credentialRev":"{rev}","apiKey":"{key}"}}}}"#
    ))
}

/// One bound session with its buffers.
struct View {
    session: TargetSession,
    clock: Arc<TestClock>,
    out: FrameBuffer,
    reveal: RevealBuffer,
    conn: Connection,
}

impl View {
    fn new() -> Self {
        Self::for_grant(4)
    }

    fn for_grant(grant: u8) -> Self {
        let clock = TestClock::at(START_MS);
        let mut session = TargetSession::new(target(grant), clock.clone());
        let mut out = FrameBuffer::new();
        let conn = open(&mut session, &mut out);
        Self {
            session,
            clock,
            out,
            reveal: RevealBuffer::new(),
            conn,
        }
    }

    fn try_start(&mut self, timeout: u32) -> Result<KeyView, SessionError> {
        self.session.get_key(
            self.conn,
            approval(),
            ms(timeout),
            &mut self.reveal,
            &mut self.out,
        )
    }

    fn start(&mut self) -> KeyView {
        self.try_start(5_000).unwrap()
    }

    /// Hands `reply` over and checks what holds for every outcome: the frame is wiped, and
    /// the buffer holds the key exactly when it was delivered.
    fn finish(&mut self, mut reply: Vec<u8>) -> Result<KeyReply, SessionError> {
        let got = self
            .session
            .receive_key(self.conn, &mut reply, &mut self.reveal);
        assert!(reply.iter().all(|&b| b == 0), "frame not wiped");
        let delivered = matches!(got, Ok(KeyReply::Delivered { .. }));
        assert_eq!(
            !self.reveal.is_empty(),
            delivered,
            "buffer and reply differ"
        );
        got
    }

    /// Leaves a key from an earlier view in the caller's buffer.
    fn with_old_key() -> Self {
        let mut v = Self::new();
        v.start();
        assert!(matches!(
            v.finish(key_reply(2, 9, KEY)),
            Ok(KeyReply::Delivered { .. })
        ));
        v
    }
}

#[test]
fn verified_reply_is_delivered_once_and_touches_nothing_else() {
    let mut v = View::new();
    v.session
        .read(v.conn, ReadIntent::GetSlot, &mut v.out)
        .unwrap();
    v.session.receive(v.conn, &slot_reply(2, 8)).unwrap();

    let view = v.start();
    assert_eq!(sent(&v.out), ("3".into(), None, "GetKey".into()));
    let body = std::str::from_utf8(&v.out.as_bytes()[4..]).unwrap();
    assert!(body.contains(&format!(r#""readId":"{A}""#)));
    assert!(body.contains(r#""expectedCredentialRev":"9""#));

    assert_eq!(
        v.finish(key_reply(3, 9, KEY)),
        Ok(KeyReply::Delivered {
            view,
            credential_rev: rev(9)
        })
    );
    assert!(v.reveal.as_bytes() == KEY.as_bytes());
    assert_eq!(v.session.write_state(), WriteState::Ready { next: seq(1) });
    assert_eq!(v.session.snapshot().map(|s| s.rev), Some(8));
    assert!(!v.session.cancel_key(view), "already delivered");

    // A second copy answers nothing.
    assert_eq!(v.finish(key_reply(3, 9, KEY)), Ok(KeyReply::Invalid));
    assert_eq!(v.try_start(1), Err(SessionError::StaleConnection));
}

#[test]
fn longest_key_fits_even_fully_escaped() {
    let mut v = View::new();
    v.start();
    let escaped = r#"\""#.repeat(MAX_KEY_BYTES);
    assert!(matches!(
        v.finish(key_reply(2, 9, &escaped)),
        Ok(KeyReply::Delivered { .. })
    ));
    assert!(v.reveal.as_bytes().len() == MAX_KEY_BYTES);
    assert!(v.reveal.as_bytes().iter().all(|&b| b == b'"'));
}

#[test]
fn starting_wipes_the_old_key_even_when_refused() {
    let mut v = View::with_old_key();
    v.clock.fail();
    assert_eq!(v.try_start(5_000), Err(SessionError::ClockUnavailable));
    assert!(v.reveal.is_empty());
    v.clock.set(START_MS);
    // Nothing was sent: the next request still gets the next id.
    v.start();
    assert_eq!(sent(&v.out).0, "3");

    let mut v = View::with_old_key();
    v.session
        .read(v.conn, ReadIntent::GetSlot, &mut v.out)
        .unwrap();
    assert_eq!(v.try_start(5_000), Err(SessionError::RequestOutstanding));
    assert!(v.reveal.is_empty());
    assert_eq!(sent(&v.out).2, "GetSlot");

    let mut v = View::with_old_key();
    v.session.connection_lost(v.conn);
    v.conn = v.session.connect().unwrap();
    assert_eq!(v.try_start(5_000), Err(SessionError::NotBound));
    assert!(v.reveal.is_empty());

    let mut v = View::with_old_key();
    v.session.close();
    assert_eq!(v.try_start(5_000), Err(SessionError::Closed));
    assert!(v.reveal.is_empty());
}

#[test]
fn deadline_is_checked_at_delivery() {
    for (timeout, at, delivered) in [
        (5_000, START_MS + 4_999, true),
        (5_000, START_MS + 5_000, false),
        (u32::MAX, START_MS + u64::from(MAX_KEY_VIEW_MS) - 1, true),
        (u32::MAX, START_MS + u64::from(MAX_KEY_VIEW_MS), false),
        // Cannot be read, or went back.
        (5_000, u64::MAX, false),
        (5_000, START_MS - 1, false),
    ] {
        let mut v = View::new();
        v.try_start(timeout).unwrap();
        v.clock.set(at);
        let got = v.finish(key_reply(2, 9, KEY)).unwrap();
        if delivered {
            assert!(matches!(got, KeyReply::Delivered { .. }), "{timeout} {at}");
        } else {
            assert_eq!(got, KeyReply::Expired, "{timeout} {at}");
            // The connection answered correctly and stays usable.
            v.clock.set(START_MS + 60_000);
            assert!(v.try_start(1).is_ok());
        }
    }
}

#[test]
fn no_deadline_without_room_on_the_clock() {
    let mut v = View::new();
    v.clock.set(u64::MAX - 1);
    assert_eq!(v.try_start(5_000), Err(SessionError::ClockUnavailable));
}

#[test]
fn cancelled_view_only_wipes_the_late_reply() {
    let mut v = View::new();
    let first = v.start();
    assert!(v.session.cancel_key(first));
    assert!(!v.session.cancel_key(first), "only once");
    assert_eq!(v.try_start(5_000), Err(SessionError::RequestOutstanding));
    assert_eq!(v.finish(key_reply(2, 9, KEY)), Ok(KeyReply::Cancelled));

    // The old handle cannot cancel the next view on the same connection.
    let second = v.start();
    assert_ne!(first, second);
    assert!(!v.session.cancel_key(first));
    assert_eq!(
        v.finish(key_reply(3, 9, KEY)),
        Ok(KeyReply::Delivered {
            view: second,
            credential_rev: rev(9)
        })
    );

    // Nor one with the same request id on a later connection.
    v.session.connection_lost(v.conn);
    v.conn = open(&mut v.session, &mut v.out);
    let third = v.start();
    assert_eq!(sent(&v.out).0, "2");
    assert!(!v.session.cancel_key(first));
    assert!(v.session.cancel_key(third));
}

#[test]
fn cancel_does_not_touch_other_requests() {
    let mut v = View::new();
    let view = v.start();
    v.finish(key_reply(2, 9, KEY)).unwrap();
    v.session
        .read(v.conn, ReadIntent::GetSlot, &mut v.out)
        .unwrap();
    assert!(!v.session.cancel_key(view));
    assert!(matches!(
        v.session.receive(v.conn, &slot_reply(3, 8)),
        Ok(Reply::Slot(_))
    ));
}

#[test]
fn losing_the_connection_or_closing_ends_the_view() {
    let mut v = View::new();
    let view = v.start();
    v.session.connection_lost(v.conn);
    assert!(!v.session.cancel_key(view));
    assert_eq!(
        v.finish(key_reply(2, 9, KEY)),
        Err(SessionError::StaleConnection)
    );
    // A new connection does not repeat the read, and the old one still delivers nothing.
    let old = v.conn;
    v.conn = open(&mut v.session, &mut v.out);
    assert_eq!(sent(&v.out).2, "BindTarget");
    v.start();
    let new = std::mem::replace(&mut v.conn, old);
    assert_eq!(
        v.finish(key_reply(2, 9, KEY)),
        Err(SessionError::StaleConnection)
    );
    v.conn = new;
    assert!(v.finish(key_reply(2, 9, KEY)).is_ok());

    let mut v = View::new();
    let view = v.start();
    v.session.close();
    assert!(!v.session.cancel_key(view));
    assert_eq!(v.finish(key_reply(2, 9, KEY)), Err(SessionError::Closed));
}

#[test]
fn unverified_replies_are_wiped_and_drop_the_connection() {
    let mut truncated = key_reply(2, 9, KEY);
    truncated.pop();
    let mut oversized = key_reply(2, 9, KEY);
    oversized[..4].copy_from_slice(&16_385u32.to_be_bytes());
    for (name, reply) in [
        ("other id", key_reply(3, 9, KEY)),
        ("other version", key_reply(2, 10, KEY)),
        ("empty key", key_reply(2, 9, "")),
        ("space in key", key_reply(2, 9, "kf-synthetic key")),
        (
            "key too long",
            key_reply(2, 9, &"k".repeat(MAX_KEY_BYTES + 1)),
        ),
        ("truncated", truncated),
        ("oversized", oversized),
        ("empty", Vec::new()),
        ("other method", slot_reply(2, 8)),
        ("not allowed code", error(2, ErrorCode::SeqGap)),
    ] {
        let mut v = View::new();
        let view = v.start();
        assert_eq!(v.finish(reply), Ok(KeyReply::Invalid), "{name}");
        assert!(!v.session.cancel_key(view), "{name}");
        assert_eq!(v.try_start(1), Err(SessionError::StaleConnection), "{name}");
        assert!(v.session.connect().is_ok(), "{name}");
    }
}

#[test]
fn refusals_keep_the_connection_bound() {
    for code in [
        ErrorCode::BadRequest,
        ErrorCode::Forbidden,
        ErrorCode::Busy,
        ErrorCode::LimitExceeded,
        ErrorCode::Unavailable,
    ] {
        let mut v = View::new();
        v.start();
        assert_eq!(v.finish(error(2, code)), Ok(KeyReply::Refused(code)));
        // The caller decides whether to use the same approval again (BUSY, LIMIT_EXCEEDED).
        let again = v.start();
        assert!(v.session.cancel_key(again));
        // A refusal carries no key, so a cancelled view still learns it.
        assert_eq!(v.finish(error(3, code)), Ok(KeyReply::Refused(code)));
    }
}

#[test]
fn each_reply_goes_to_its_own_entry_point() {
    let mut v = View::new();
    let view = v.start();
    let reply = key_reply(2, 9, KEY);
    assert_eq!(
        v.session.receive(v.conn, &reply),
        Err(SessionError::KeyReplyExpected)
    );
    assert_eq!(
        v.finish(reply),
        Ok(KeyReply::Delivered {
            view,
            credential_rev: rev(9)
        }),
        "the mix-up cost nothing"
    );

    v.session
        .read(v.conn, ReadIntent::GetSlot, &mut v.out)
        .unwrap();
    let mut reply = slot_reply(3, 8);
    assert_eq!(
        v.session.receive_key(v.conn, &mut reply, &mut v.reveal),
        Err(SessionError::NoKeyView)
    );
    assert!(v.reveal.is_empty());
    assert!(matches!(
        v.session.receive(v.conn, &reply),
        Ok(Reply::Slot(_))
    ));
}

#[test]
fn views_neither_settle_nor_need_the_pending_write() {
    let mut v = View::new();
    v.session.write(v.conn, release(7), &mut v.out).unwrap();
    v.session.connection_lost(v.conn);
    let unknown = WriteState::Unknown { seq: seq(1) };
    v.conn = open(&mut v.session, &mut v.out);
    v.session.query(v.conn, &mut v.out).unwrap();
    assert_eq!(
        v.session.receive(v.conn, &not_seen(2, 1)),
        Ok(Reply::NotSeen {
            seq: seq(1),
            resend: true
        })
    );
    v.start();
    assert!(matches!(
        v.finish(key_reply(3, 9, KEY)),
        Ok(KeyReply::Delivered { .. })
    ));
    assert_eq!(v.session.write_state(), unknown);
    // Like any request in between, the view ended the chance to resend.
    assert_eq!(
        v.session.resend(v.conn, &mut v.out),
        Err(SessionError::ResendNotAllowed)
    );
    assert_eq!(v.session.recovery().map(|r| r.queries_left), Some(2));
}

#[test]
fn two_sessions_in_both_reply_orders() {
    for first_wins in [true, false] {
        let mut one = View::for_grant(4);
        let mut two = View::for_grant(5);
        let view_one = one.start();
        let view_two = two.start();
        assert_ne!(view_one, view_two, "same id on both connections");
        assert!(!two.session.cancel_key(view_one));

        // `one`'s frame on `one`'s connection means nothing to `two`.
        let mut stray = key_reply(2, 9, "kf-view-synthetic-one");
        assert_eq!(
            two.session
                .receive_key(one.conn, &mut stray, &mut two.reveal),
            Err(SessionError::StaleConnection)
        );
        assert!(stray.iter().all(|&b| b == 0) && two.reveal.is_empty());

        assert!(one.session.cancel_key(view_one));
        let mut order = [(&mut one, false), (&mut two, true)];
        if !first_wins {
            order.reverse();
        }
        for (v, wanted) in order {
            let got = v.finish(key_reply(2, 9, KEY)).unwrap();
            assert_eq!(matches!(got, KeyReply::Delivered { .. }), wanted);
        }
        assert!(one.reveal.is_empty());
    }
}

/// Caller code runs at the delivery point. If it panics, no key may stay behind.
#[test]
fn panicking_clock_leaves_no_key_behind() {
    struct Fragile(AtomicBool);
    impl RecoveryClock for Fragile {
        fn now_ms(&self) -> Option<u64> {
            assert!(!self.0.load(Ordering::SeqCst), "synthetic clock failure");
            Some(START_MS)
        }
    }
    let clock = Arc::new(Fragile(AtomicBool::new(false)));
    let mut session = TargetSession::new(target(4), clock.clone());
    let mut out = FrameBuffer::new();
    let mut reveal = RevealBuffer::new();
    let conn = open(&mut session, &mut out);
    session
        .get_key(conn, approval(), ms(5_000), &mut reveal, &mut out)
        .unwrap();
    clock.0.store(true, Ordering::SeqCst);
    let mut reply = key_reply(2, 9, KEY);
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        session.receive_key(conn, &mut reply, &mut reveal)
    }));
    assert!(outcome.is_err());
    assert!(reply.iter().all(|&b| b == 0) && reveal.is_empty());
}
