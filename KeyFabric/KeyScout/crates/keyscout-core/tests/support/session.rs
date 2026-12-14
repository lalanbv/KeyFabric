//! Shared helpers for the `TargetSession` tests: hand-written reply frames, synthetic
//! targets and a settable recovery clock.

#![allow(dead_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use keyscout_core::{Connection, FrameBuffer, RecoveryClock, Reply, TargetSession, WriteIntent};
use keyscout_types::{ErrorCode, Id16, ProfileId, Rev, Seq, Target};

pub const A: &str = "AQEBAQEBAQEBAQEBAQEBAQ"; // [1; 16]
pub const B: &str = "AgICAgICAgICAgICAgICAg"; // [2; 16]
pub const C: &str = "AwMDAwMDAwMDAwMDAwMDAw"; // [3; 16]

/// A clock the test moves by hand. `u64::MAX` stands for "cannot be read".
pub struct TestClock(AtomicU64);

impl TestClock {
    pub fn at(ms: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(ms)))
    }

    pub fn set(&self, ms: u64) {
        self.0.store(ms, Ordering::SeqCst);
    }

    pub fn advance(&self, ms: u64) {
        self.0.fetch_add(ms, Ordering::SeqCst);
    }

    pub fn fail(&self) {
        self.set(u64::MAX);
    }
}

impl RecoveryClock for TestClock {
    fn now_ms(&self) -> Option<u64> {
        let now = self.0.load(Ordering::SeqCst);
        (now != u64::MAX).then_some(now)
    }
}

/// A clock that stays at 1 s.
pub fn clock() -> Arc<dyn RecoveryClock> {
    TestClock::at(1_000)
}

pub fn target(grant: u8) -> Target {
    Target {
        instance_id: Id16::from_bytes([1; 16]),
        epoch: Id16::from_bytes([2; 16]),
        profile_id: ProfileId::new("prod.main").unwrap(),
        slot_id: Id16::from_bytes([3; 16]),
        grant_id: Id16::from_bytes([grant; 16]),
    }
}

pub fn frame(body: &str) -> Vec<u8> {
    let mut f = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
    f.extend_from_slice(body.as_bytes());
    f
}

pub fn seq(n: u64) -> Seq {
    Seq::new(n).unwrap()
}

/// The sent request's `id`, `seq` (if any) and `method`, read back from the frame.
pub fn sent(out: &FrameBuffer) -> (String, Option<String>, String) {
    let body = std::str::from_utf8(&out.as_bytes()[4..]).unwrap();
    let field = |name: &str| {
        let start = body.find(&format!("\"{name}\":\""))? + name.len() + 4;
        let len = body[start..].find('"')?;
        Some(body[start..start + len].to_owned())
    };
    (field("id").unwrap(), field("seq"), field("method").unwrap())
}

/// The sent body with its `"id":"…",` member removed, to compare a resend with the
/// original. Test-only: the frames hold synthetic keys.
pub fn body_without_id(out: &FrameBuffer) -> String {
    let body = std::str::from_utf8(&out.as_bytes()[4..]).unwrap();
    let start = body.find("\"id\":\"").unwrap();
    let end = start + 6 + body[start + 6..].find('"').unwrap() + 1;
    let end = if body[end..].starts_with(',') {
        end + 1
    } else {
        end
    };
    format!("{}{}", &body[..start], &body[end..])
}

pub fn release(if_rev: u64) -> WriteIntent<'static> {
    WriteIntent::Release {
        if_rev: Rev(if_rev),
        lease_id: Id16::from_bytes([1; 16]),
    }
}

pub fn slot_reply(id: u64, rev: u64) -> Vec<u8> {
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

pub fn revised(id: u64, seq: u64, rev: u64) -> Vec<u8> {
    frame(&format!(
        r#"{{"id":"{id}","result":{{"status":"complete","seq":"{seq}","outcome":{{"result":{{"rev":"{rev}"}}}}}}}}"#
    ))
}

pub fn conflict(id: u64, seq: u64) -> Vec<u8> {
    frame(&format!(
        r#"{{"id":"{id}","result":{{"status":"complete","seq":"{seq}","outcome":{{"error":{{"code":"CONFLICT"}}}}}}}}"#
    ))
}

pub fn not_seen(id: u64, seq: u64) -> Vec<u8> {
    frame(&format!(
        r#"{{"id":"{id}","result":{{"status":"notSeen","seq":"{seq}"}}}}"#
    ))
}

pub fn outcome_expired(id: u64, seq: u64) -> Vec<u8> {
    frame(&format!(
        r#"{{"id":"{id}","result":{{"status":"outcomeExpired","seq":"{seq}"}}}}"#
    ))
}

pub fn error(id: u64, code: ErrorCode) -> Vec<u8> {
    frame(&format!(
        r#"{{"id":"{id}","error":{{"code":"{}"}}}}"#,
        code.wire_name()
    ))
}

pub fn bound(id: u64) -> Vec<u8> {
    frame(&format!(r#"{{"id":"{id}","result":{{}}}}"#))
}

/// Opens and binds a connection.
pub fn open(session: &mut TargetSession, out: &mut FrameBuffer) -> Connection {
    let conn = session.connect().unwrap();
    session.bind(conn, out).unwrap();
    assert_eq!(session.receive(conn, &bound(1)), Ok(Reply::Bound));
    conn
}
