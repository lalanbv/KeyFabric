//! `TargetSession` rules, derived from `04-protocol.md` §2 and §5, `write-recovery.md` and
//! `KeyScout/Docs/rust-sdk.md`. Replies are written by hand; IDs and keys are synthetic.

use keyscout_core::{
    ApiKeyRef, Connection, FrameBuffer, Outcome, ReadIntent, Reply, SessionError, TargetSession,
    WriteIntent, WriteState,
};
use keyscout_types::{
    AcquireMode, ErrorCode, Id16, LeaseTtl, PageLimit, ProfileId, Rev, Seq, SettingLabel, Target,
};

const A: &str = "AQEBAQEBAQEBAQEBAQEBAQ"; // [1; 16]
const B: &str = "AgICAgICAgICAgICAgICAg"; // [2; 16]
const C: &str = "AwMDAwMDAwMDAwMDAwMDAw"; // [3; 16]

fn target(grant: u8) -> Target {
    Target {
        instance_id: Id16::from_bytes([1; 16]),
        epoch: Id16::from_bytes([2; 16]),
        profile_id: ProfileId::new("prod.main").unwrap(),
        slot_id: Id16::from_bytes([3; 16]),
        grant_id: Id16::from_bytes([grant; 16]),
    }
}

fn frame(body: &str) -> Vec<u8> {
    let mut f = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
    f.extend_from_slice(body.as_bytes());
    f
}

fn seq(n: u64) -> Seq {
    Seq::new(n).unwrap()
}

/// The sent request's `id`, `seq` (if any) and `method`, read back from the frame.
fn sent(out: &FrameBuffer) -> (String, Option<String>, String) {
    let body = std::str::from_utf8(&out.as_bytes()[4..]).unwrap();
    let field = |name: &str| {
        let start = body.find(&format!("\"{name}\":\""))? + name.len() + 4;
        let len = body[start..].find('"')?;
        Some(body[start..start + len].to_owned())
    };
    (field("id").unwrap(), field("seq"), field("method").unwrap())
}

fn release(if_rev: u64) -> WriteIntent<'static> {
    WriteIntent::Release {
        if_rev: Rev(if_rev),
        lease_id: Id16::from_bytes([1; 16]),
    }
}

fn slot_reply(id: u64, rev: u64) -> Vec<u8> {
    frame(&format!(
        concat!(
            r#"{{"id":"{id}","result":{{"instanceId":"{A}","epoch":"{B}","profileId":"prod.main","#,
            r#""slotId":"{C}","applicationId":"app","displayName":"","applicationVersion":null,"#,
            r#""keynexusSdkVersion":null,"slotLabel":null,"providerId":"openai","endpointId":"primary","#,
            r#""authMode":"api-key","state":"leased","rev":"{rev}","policyRev":"7","credentialRev":"6","#,
            r#""lastAdmittedCredentialRev":"5","capabilities":["inspect","write"],"#,
            r#""externalWritesAllowed":true,"lease":{{"relation":"other","remainingMs":1000}}}}}}"#
        ),
        id = id,
        A = A,
        B = B,
        C = C,
        rev = rev,
    ))
}

fn revised(id: u64, seq: u64, rev: u64) -> Vec<u8> {
    frame(&format!(
        r#"{{"id":"{id}","result":{{"status":"complete","seq":"{seq}","outcome":{{"result":{{"rev":"{rev}"}}}}}}}}"#
    ))
}

fn conflict(id: u64, seq: u64) -> Vec<u8> {
    frame(&format!(
        r#"{{"id":"{id}","result":{{"status":"complete","seq":"{seq}","outcome":{{"error":{{"code":"CONFLICT"}}}}}}}}"#
    ))
}

fn error(id: u64, code: ErrorCode) -> Vec<u8> {
    frame(&format!(
        r#"{{"id":"{id}","error":{{"code":"{}"}}}}"#,
        code.wire_name()
    ))
}

fn bound(id: u64) -> Vec<u8> {
    frame(&format!(r#"{{"id":"{id}","result":{{}}}}"#))
}

/// Opens and binds a connection.
fn open(session: &mut TargetSession, out: &mut FrameBuffer) -> Connection {
    let conn = session.connect().unwrap();
    session.bind(conn, out).unwrap();
    assert_eq!(session.receive(conn, &bound(1)), Ok(Reply::Bound));
    conn
}

#[test]
fn bind_first_one_request_at_a_time() {
    let mut s = TargetSession::new(target(4));
    let mut out = FrameBuffer::new();
    let conn = s.connect().unwrap();
    assert_eq!(s.connect(), Err(SessionError::ConnectionOpen));
    assert_eq!(
        s.read(conn, ReadIntent::GetSlot, &mut out),
        Err(SessionError::NotBound)
    );
    assert_eq!(
        s.write(conn, release(7), &mut out),
        Err(SessionError::NotBound)
    );
    assert!(out.is_empty());

    assert_eq!(s.bind(conn, &mut out).map(|id| id.get()), Ok(1));
    assert_eq!(sent(&out), ("1".into(), None, "BindTarget".into()));
    assert_eq!(
        s.bind(conn, &mut out),
        Err(SessionError::RequestOutstanding)
    );
    assert_eq!(s.receive(conn, &bound(1)), Ok(Reply::Bound));
    assert_eq!(s.bind(conn, &mut out), Err(SessionError::AlreadyBound));

    assert_eq!(
        s.read(conn, ReadIntent::GetSlot, &mut out)
            .map(|id| id.get()),
        Ok(2)
    );
    assert_eq!(sent(&out), ("2".into(), None, "GetSlot".into()));
    assert_eq!(
        s.write(conn, release(7), &mut out),
        Err(SessionError::RequestOutstanding)
    );
    // The refused call left the read's frame alone.
    assert_eq!(sent(&out).2, "GetSlot");
}

#[test]
fn refused_bind_drops_the_connection() {
    let mut s = TargetSession::new(target(4));
    let mut out = FrameBuffer::new();
    let conn = s.connect().unwrap();
    s.bind(conn, &mut out).unwrap();
    assert_eq!(
        s.receive(conn, &error(1, ErrorCode::Forbidden)),
        Ok(Reply::BindRefused(ErrorCode::Forbidden))
    );
    assert_eq!(s.bind(conn, &mut out), Err(SessionError::StaleConnection));
    let again = s.connect().unwrap();
    assert_ne!(again, conn);
    assert_eq!(s.bind(again, &mut out).map(|id| id.get()), Ok(1));
}

#[test]
fn seq_advances_only_on_a_decided_write() {
    let mut s = TargetSession::new(target(4));
    let mut out = FrameBuffer::new();
    let conn = open(&mut s, &mut out);
    assert_eq!(s.write_state(), WriteState::Ready { next: seq(1) });

    // Accepted: seq 1 is used.
    assert_eq!(s.write(conn, release(7), &mut out), Ok(seq(1)));
    assert_eq!(sent(&out), ("2".into(), Some("1".into()), "Release".into()));
    assert_eq!(s.write_state(), WriteState::InFlight { seq: seq(1) });
    assert_eq!(
        s.receive(conn, &revised(2, 1, 8)),
        Ok(Reply::Settled {
            seq: seq(1),
            outcome: Outcome::Revised { rev: 8 }
        })
    );

    // Not accepted (BUSY): seq 2 stays free and the next write reuses it.
    assert_eq!(s.write(conn, release(8), &mut out), Ok(seq(2)));
    assert_eq!(
        s.receive(conn, &error(3, ErrorCode::Busy)),
        Ok(Reply::WriteRefused {
            seq: seq(2),
            code: ErrorCode::Busy
        })
    );
    assert_eq!(s.write_state(), WriteState::Ready { next: seq(2) });

    // Accepted CAS conflict: seq 2 is used.
    assert_eq!(s.write(conn, release(8), &mut out), Ok(seq(2)));
    assert_eq!(sent(&out).1.as_deref(), Some("2"));
    assert_eq!(
        s.receive(conn, &conflict(4, 2)),
        Ok(Reply::Settled {
            seq: seq(2),
            outcome: Outcome::Conflict
        })
    );
    assert_eq!(s.write_state(), WriteState::Ready { next: seq(3) });
}

#[test]
fn credential_and_setting_writes_share_one_seq() {
    let mut s = TargetSession::new(target(4));
    let mut out = FrameBuffer::new();
    let conn = open(&mut s, &mut out);
    let label = SettingLabel::new("Draft").unwrap();
    let create = WriteIntent::CreateSetting {
        if_rev: Rev(7),
        label: &label,
    };
    assert_eq!(s.write(conn, create, &mut out), Ok(seq(1)));
    assert_eq!(sent(&out).2, "CreateSetting");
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
    let key = ApiKeyRef::new(b"kf-session-synthetic").unwrap();
    let acquire = WriteIntent::Acquire {
        if_rev: Rev(7),
        mode: AcquireMode::Unleased,
        ttl: LeaseTtl::from_millis(60_000).unwrap(),
        api_key: key,
    };
    assert_eq!(s.write(conn, acquire, &mut out), Ok(seq(2)));
    assert_eq!(sent(&out).2, "Acquire");
}

#[test]
fn ledger_mismatch_blocks_writes() {
    for code in [
        ErrorCode::SeqGap,
        ErrorCode::SeqReuse,
        ErrorCode::OutcomeExpired,
    ] {
        let mut s = TargetSession::new(target(4));
        let mut out = FrameBuffer::new();
        let conn = open(&mut s, &mut out);
        s.write(conn, release(7), &mut out).unwrap();
        assert_eq!(
            s.receive(conn, &error(2, code)),
            Ok(Reply::WriteRefused { seq: seq(1), code })
        );
        let blocked = WriteState::Mismatch { seq: seq(1), code };
        assert_eq!(s.write_state(), blocked);
        assert_eq!(
            s.write(conn, release(7), &mut out),
            Err(SessionError::WriteBlocked(blocked))
        );
        // Reads still work on the same connection.
        assert!(s.read(conn, ReadIntent::GetSlot, &mut out).is_ok());
    }
}

#[test]
fn lost_write_is_unknown_and_survives_reconnect() {
    let mut s = TargetSession::new(target(4));
    let mut out = FrameBuffer::new();
    let first = open(&mut s, &mut out);
    s.read(first, ReadIntent::GetSlot, &mut out).unwrap();
    assert!(matches!(
        s.receive(first, &slot_reply(2, 9)),
        Ok(Reply::Slot(_))
    ));
    assert_eq!(s.snapshot().map(|v| v.rev), Some(9));

    s.write(first, release(9), &mut out).unwrap();
    s.connection_lost(first);
    let unknown = WriteState::Unknown { seq: seq(1) };
    assert_eq!(s.write_state(), unknown);
    assert!(
        s.snapshot().is_none(),
        "the write may have changed the slot"
    );

    // A late reply on the old connection changes nothing.
    assert_eq!(
        s.receive(first, &revised(3, 1, 10)),
        Err(SessionError::StaleConnection)
    );
    assert_eq!(s.write_state(), unknown);

    // Reconnecting resets request ids but not the seq or the block.
    let second = s.connect().unwrap();
    assert_eq!(s.bind(second, &mut out).map(|id| id.get()), Ok(1));
    assert_eq!(s.receive(second, &bound(1)), Ok(Reply::Bound));
    assert_eq!(
        s.write(second, release(9), &mut out),
        Err(SessionError::WriteBlocked(unknown))
    );
    assert_eq!(
        s.read(second, ReadIntent::GetSlot, &mut out)
            .map(|id| id.get()),
        Ok(2)
    );
    assert!(matches!(
        s.receive(second, &slot_reply(2, 10)),
        Ok(Reply::Slot(_))
    ));
    assert_eq!(
        s.write_state(),
        unknown,
        "a new snapshot does not settle it"
    );
    s.connection_lost(first); // stale handle: ignored
    assert!(s.read(second, ReadIntent::GetSlot, &mut out).is_ok());
}

#[test]
fn unverifiable_reply_makes_the_write_unknown() {
    let bad = [
        revised(3, 1, 8),                   // wrong id
        revised(2, 2, 8),                   // wrong seq
        frame(r#"{"id":"2","result":{}}"#), // wrong shape
        frame(r#"{"id":"2","#),             // truncated
        error(2, ErrorCode::CursorStale),   // not allowed for a write
    ];
    for reply in bad {
        let mut s = TargetSession::new(target(4));
        let mut out = FrameBuffer::new();
        let conn = open(&mut s, &mut out);
        s.write(conn, release(7), &mut out).unwrap();
        assert_eq!(s.receive(conn, &reply), Ok(Reply::Invalid));
        assert_eq!(s.write_state(), WriteState::Unknown { seq: seq(1) });
        assert_eq!(
            s.read(conn, ReadIntent::GetSlot, &mut out),
            Err(SessionError::StaleConnection)
        );
    }
}

#[test]
fn unverifiable_read_reply_drops_only_the_connection() {
    let mut s = TargetSession::new(target(4));
    let mut out = FrameBuffer::new();
    let conn = open(&mut s, &mut out);
    s.read(conn, ReadIntent::GetSlot, &mut out).unwrap();
    assert_eq!(s.receive(conn, &revised(2, 1, 8)), Ok(Reply::Invalid));
    assert_eq!(s.write_state(), WriteState::Ready { next: seq(1) });
    assert!(s.snapshot().is_none());
    assert!(s.connect().is_ok());
}

#[test]
fn unsolicited_frame_drops_the_connection() {
    let mut s = TargetSession::new(target(4));
    let mut out = FrameBuffer::new();
    let conn = open(&mut s, &mut out);
    assert_eq!(s.receive(conn, &bound(2)), Ok(Reply::Invalid));
    assert_eq!(
        s.read(conn, ReadIntent::GetSlot, &mut out),
        Err(SessionError::StaleConnection)
    );
}

#[test]
fn refused_read_keeps_the_connection() {
    let mut s = TargetSession::new(target(4));
    let mut out = FrameBuffer::new();
    let conn = open(&mut s, &mut out);
    let list = ReadIntent::ListSettings {
        cursor: None,
        limit: PageLimit::new(4).unwrap(),
    };
    s.read(conn, list, &mut out).unwrap();
    assert_eq!(
        s.receive(conn, &error(2, ErrorCode::Forbidden)),
        Ok(Reply::Refused(ErrorCode::Forbidden))
    );
    assert_eq!(
        s.read(conn, ReadIntent::GetSlot, &mut out)
            .map(|id| id.get()),
        Ok(3)
    );
}

/// <summary>连续读取复用会话缓存，已交付的应答仍保留读取时的独立快照。</summary>
#[test]
fn snapshot_refresh_reuses_cache_and_preserves_previous_reply() {
    let mut s = TargetSession::new(target(4));
    let mut out = FrameBuffer::new();
    let conn = open(&mut s, &mut out);
    s.read(conn, ReadIntent::GetSlot, &mut out).unwrap();
    let first = s.receive(conn, &slot_reply(2, 9)).unwrap();
    let cache = s.snapshot().unwrap() as *const _;

    s.read(conn, ReadIntent::GetSlot, &mut out).unwrap();
    let second = s.receive(conn, &slot_reply(3, 10)).unwrap();
    assert!(matches!(first, Reply::Slot(slot) if slot.rev == 9));
    assert!(matches!(second, Reply::Slot(slot) if slot.rev == 10));
    let updated = s.snapshot().unwrap();
    assert_eq!(updated.rev, 10);
    assert_eq!(updated as *const _, cache);
}

#[test]
fn snapshot_rev_never_goes_back() {
    let mut s = TargetSession::new(target(4));
    let mut out = FrameBuffer::new();
    let conn = open(&mut s, &mut out);
    s.read(conn, ReadIntent::GetSlot, &mut out).unwrap();
    assert!(matches!(
        s.receive(conn, &slot_reply(2, 9)),
        Ok(Reply::Slot(_))
    ));
    s.read(conn, ReadIntent::GetSlot, &mut out).unwrap();
    assert!(matches!(
        s.receive(conn, &slot_reply(3, 9)),
        Ok(Reply::Slot(_))
    ));
    s.read(conn, ReadIntent::GetSlot, &mut out).unwrap();
    assert_eq!(s.receive(conn, &slot_reply(4, 8)), Ok(Reply::Invalid));
    assert_eq!(s.snapshot().map(|v| v.rev), Some(9));

    // A credential receipt also raises the floor and drops the cached snapshot.
    let conn = open(&mut s, &mut out);
    s.write(conn, release(9), &mut out).unwrap();
    assert!(matches!(
        s.receive(conn, &revised(2, 1, 12)),
        Ok(Reply::Settled { .. })
    ));
    assert!(s.snapshot().is_none());
    s.read(conn, ReadIntent::GetSlot, &mut out).unwrap();
    assert_eq!(s.receive(conn, &slot_reply(3, 11)), Ok(Reply::Invalid));
    let conn = open(&mut s, &mut out);
    s.read(conn, ReadIntent::GetSlot, &mut out).unwrap();
    assert!(matches!(
        s.receive(conn, &slot_reply(2, 12)),
        Ok(Reply::Slot(_))
    ));
}

#[test]
fn close_keeps_the_unknown_write_and_ignores_late_replies() {
    let mut s = TargetSession::new(target(4));
    let mut out = FrameBuffer::new();
    let conn = open(&mut s, &mut out);
    s.write(conn, release(7), &mut out).unwrap();
    s.close();
    assert!(s.is_closed());
    assert_eq!(s.write_state(), WriteState::Unknown { seq: seq(1) });
    assert_eq!(
        s.receive(conn, &revised(2, 1, 8)),
        Err(SessionError::Closed)
    );
    assert_eq!(s.connect(), Err(SessionError::Closed));
    assert_eq!(s.write_state(), WriteState::Unknown { seq: seq(1) });
}

/// Two sessions on the same slot with different grants: counters, blocks and caches are
/// separate, whichever order their replies arrive in.
#[test]
fn sessions_share_nothing_in_either_order() {
    for first_answers_first in [true, false] {
        let mut one = TargetSession::new(target(4));
        let mut two = TargetSession::new(target(5));
        let (mut out_one, mut out_two) = (FrameBuffer::new(), FrameBuffer::new());
        let c1 = open(&mut one, &mut out_one);
        let c2 = open(&mut two, &mut out_two);

        one.write(c1, release(7), &mut out_one).unwrap();
        two.write(c2, release(7), &mut out_two).unwrap();
        assert!(sent(&out_one).1 == Some("1".into()) && sent(&out_two).1 == Some("1".into()));
        // Each frame names its own grant.
        assert!(
            std::str::from_utf8(out_one.as_bytes())
                .unwrap()
                .contains("BAQEBAQEBAQEBAQEBAQEBA")
        );
        assert!(
            std::str::from_utf8(out_two.as_bytes())
                .unwrap()
                .contains("BQUFBQUFBQUFBQUFBQUFBQ")
        );

        // A reply only counts on its own session's connection.
        assert_eq!(
            one.receive(c2, &revised(2, 1, 8)),
            Err(SessionError::StaleConnection)
        );

        let settle_one = |s: &mut TargetSession| s.receive(c1, &revised(2, 1, 8));
        let conflict_two = |s: &mut TargetSession| s.receive(c2, &conflict(2, 1));
        if first_answers_first {
            assert!(matches!(settle_one(&mut one), Ok(Reply::Settled { .. })));
            assert!(matches!(conflict_two(&mut two), Ok(Reply::Settled { .. })));
        } else {
            assert!(matches!(conflict_two(&mut two), Ok(Reply::Settled { .. })));
            assert!(matches!(settle_one(&mut one), Ok(Reply::Settled { .. })));
        }
        assert_eq!(one.write_state(), WriteState::Ready { next: seq(2) });
        assert_eq!(two.write_state(), WriteState::Ready { next: seq(2) });

        // One session losing a write does not block the other.
        one.write(c1, release(8), &mut out_one).unwrap();
        one.connection_lost(c1);
        assert_eq!(one.write_state(), WriteState::Unknown { seq: seq(2) });
        assert_eq!(two.write(c2, release(8), &mut out_two), Ok(seq(2)));

        // Snapshots are cached per session.
        let c1 = open(&mut one, &mut out_one);
        one.read(c1, ReadIntent::GetSlot, &mut out_one).unwrap();
        assert!(matches!(
            one.receive(c1, &slot_reply(2, 9)),
            Ok(Reply::Slot(_))
        ));
        assert!(one.snapshot().is_some());
        assert!(two.snapshot().is_none());
    }
}
