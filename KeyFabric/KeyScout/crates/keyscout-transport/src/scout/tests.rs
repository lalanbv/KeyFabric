//! The runtime against a scripted host that answers frame by frame. Synthetic values only.

use core::num::NonZeroU32;
use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU64, AtomicUsize};
use std::sync::mpsc;
use std::time::Instant;

use keyscout_core::{KeyReadApproval, Outcome, RevealBuffer, WriteState};
use keyscout_types::{CredentialRev, ProfileId, Rev};

use super::*;

#[path = "../../../keyscout-core/tests/support/session.rs"]
mod support;
use support::{bound, conflict, error, frame, not_seen, outcome_expired, release, revised, seq};

const LONG: Duration = Duration::from_secs(10);
const SOON: Duration = Duration::from_secs(2);
const A_MOMENT: Duration = Duration::from_millis(1);

/// Set by hand, counted, and able to fail or panic.
#[derive(Default)]
struct Clock {
    now: AtomicU64,
    reads: AtomicUsize,
    fails: AtomicBool,
    panics: AtomicBool,
    /// Runs once, during the given reading.
    hook: Mutex<Option<(usize, Hook)>>,
}

impl Clock {
    fn set(&self, ms: u64) {
        self.now.store(ms, Ordering::SeqCst);
    }
}

impl RecoveryClock for Clock {
    fn now_ms(&self) -> Option<u64> {
        let reading = self.reads.fetch_add(1, Ordering::SeqCst) + 1;
        let hook = lock(&self.hook).take_if(|(at, _)| *at == reading);
        if let Some((_, hook)) = hook {
            hook();
        }
        assert!(!self.panics.swap(false, Ordering::SeqCst), "clock");
        (!self.fails.load(Ordering::SeqCst)).then(|| self.now.load(Ordering::SeqCst))
    }
}

struct Request {
    method: String,
    id: u64,
    seq: u64,
    /// The slot's first byte.
    slot: u8,
    /// Counts the connections of this slot, from 1.
    connection: usize,
}

type Hook = Box<dyn FnOnce() + Send>;

enum Act {
    Reply(Vec<u8>),
    /// Runs the hook just before the last bytes are handed over.
    ReplyAfter(Hook, Vec<u8>),
    /// Waits for the flag, then replies.
    Hold(Arc<AtomicBool>, Vec<u8>),
    Silent,
    Lost,
}

type Script = dyn FnMut(&Request) -> Act + Send;

/// Happens once, to the next write or flush.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Fault {
    /// Times out after an unknown part has left.
    Write,
    /// Times out after everything was written.
    Flush,
    /// Takes this long, if it is given the time.
    Slow(Duration),
}

struct FakeStream {
    script: Arc<Mutex<Box<Script>>>,
    slot: u8,
    connection: usize,
    request: Vec<u8>,
    act: Option<Act>,
    fault: Arc<Mutex<Option<Fault>>>,
    offered: Offered,
}

/// Every slice handed to a stream, with its connection, whether or not the call succeeded.
type Offered = Arc<Mutex<Vec<(usize, Vec<u8>)>>>;

fn member(body: &str, name: &str) -> Option<String> {
    let start = body.find(&format!("\"{name}\":\""))? + name.len() + 4;
    let len = body[start..].find('"')?;
    Some(body[start..start + len].to_owned())
}

impl TimedStream for FakeStream {
    fn read_within(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        let bytes = match self.act.take() {
            Some(Act::Reply(bytes)) => bytes,
            Some(Act::ReplyAfter(hook, bytes)) => {
                if bytes.len() <= buf.len() {
                    hook();
                    bytes
                } else {
                    let rest = bytes[buf.len()..].to_vec();
                    buf.copy_from_slice(&bytes[..buf.len()]);
                    self.act = Some(Act::ReplyAfter(hook, rest));
                    return Ok(buf.len());
                }
            }
            Some(Act::Hold(flag, bytes)) => {
                if flag.load(Ordering::SeqCst) {
                    bytes
                } else {
                    std::thread::sleep(timeout.min(Duration::from_millis(5)));
                    self.act = Some(Act::Hold(flag, bytes));
                    return Err(io::ErrorKind::Interrupted.into());
                }
            }
            Some(Act::Silent) | None => {
                std::thread::sleep(timeout);
                self.act = Some(Act::Silent);
                return Err(io::ErrorKind::TimedOut.into());
            }
            Some(Act::Lost) => return Err(io::ErrorKind::ConnectionReset.into()),
        };
        let len = bytes.len().min(buf.len());
        buf[..len].copy_from_slice(&bytes[..len]);
        if len < bytes.len() {
            self.act = Some(Act::Reply(bytes[len..].to_vec()));
        }
        Ok(len)
    }

    fn write_within(&mut self, buf: &[u8], timeout: Duration) -> io::Result<usize> {
        lock(&self.offered).push((self.connection, buf.to_vec()));
        let fault = lock(&self.fault).take_if(|fault| *fault != Fault::Flush);
        match fault {
            Some(Fault::Slow(needed)) => {
                std::thread::sleep(needed.min(timeout));
                if needed > timeout {
                    return Err(io::ErrorKind::TimedOut.into());
                }
            }
            Some(_) => return Err(io::ErrorKind::TimedOut.into()),
            None => {}
        }
        self.request.extend_from_slice(buf);
        let whole = self
            .request
            .first_chunk::<4>()
            .is_some_and(|prefix| self.request.len() == 4 + u32::from_be_bytes(*prefix) as usize);
        if whole {
            let body = String::from_utf8(self.request.split_off(4)).unwrap();
            self.request.clear();
            let request = Request {
                method: member(&body, "method").unwrap(),
                id: member(&body, "id").unwrap().parse().unwrap(),
                seq: member(&body, "seq").map_or(0, |seq| seq.parse().unwrap()),
                slot: self.slot,
                connection: self.connection,
            };
            self.act = Some(match &*request.method {
                "BindTarget" => Act::Reply(bound(request.id)),
                _ => lock(&self.script)(&request),
            });
        }
        Ok(buf.len())
    }

    fn flush_within(&mut self, _: Duration) -> io::Result<()> {
        match lock(&self.fault).take_if(|fault| *fault == Fault::Flush) {
            Some(_) => Err(io::ErrorKind::TimedOut.into()),
            None => Ok(()),
        }
    }
}

struct Bench {
    fault: Arc<Mutex<Option<Fault>>>,
    clock: Arc<Clock>,
    scout: Scout,
    connections: Arc<Mutex<HashMap<u8, usize>>>,
    offered: Offered,
}

/// `unreachable` slots cannot be connected to.
fn bench_with(
    limits: ScoutLimits,
    unreachable: &'static [u8],
    script: impl FnMut(&Request) -> Act + Send + 'static,
) -> Bench {
    let clock = Arc::new(Clock::default());
    clock.set(1_000);
    let script: Arc<Mutex<Box<Script>>> = Arc::new(Mutex::new(Box::new(script)));
    let connections = Arc::new(Mutex::new(HashMap::new()));
    let counted = Arc::clone(&connections);
    let fault = Arc::new(Mutex::new(None));
    let next_fault = Arc::clone(&fault);
    let offered = Offered::default();
    let record = Arc::clone(&offered);
    let scout = ScoutBuilder::new(clock.clone())
        .runtime_limits(limits)
        .build_with(Arc::new(move |grant: &PairedGrant, _: &_, _| {
            let slot = grant.target.slot_id.as_bytes()[0];
            if unreachable.contains(&slot) {
                return Err(OpenError::Local(LocalError::NotFound));
            }
            let mut connections = lock(&counted);
            let connection = connections.entry(slot).or_insert(0);
            *connection += 1;
            Ok(Box::new(FakeStream {
                script: Arc::clone(&script),
                slot,
                connection: *connection,
                request: Vec::new(),
                act: None,
                fault: Arc::clone(&next_fault),
                offered: Arc::clone(&record),
            }) as AnyStream)
        }))
        .unwrap();
    Bench {
        fault,
        clock,
        scout,
        connections,
        offered,
    }
}

fn bench(script: impl FnMut(&Request) -> Act + Send + 'static) -> Bench {
    let limits = ScoutLimits {
        exchange_timeout: LONG,
        ..ScoutLimits::default()
    };
    bench_with(limits, &[], script)
}

fn trusted(slot: u8) -> TrustedTarget {
    TrustedTarget {
        runtime: keyscout_core::RuntimeId {
            instance_id: Id16::from_bytes([1; 16]),
            epoch: Id16::from_bytes([2; 16]),
        },
        profile_id: ProfileId::new("prod.main").unwrap(),
        slot_id: Id16::from_bytes([slot; 16]),
    }
}

fn wire(id: Id16) -> String {
    String::from_utf8(id.to_wire().to_vec()).unwrap()
}

fn approval(offer: &[u8], slot: u8, grant: u8) -> Vec<u8> {
    let offer = member(std::str::from_utf8(offer).unwrap(), "offerId").unwrap();
    format!(
        concat!(
            r#"{{"version":0,"offerId":"{}","instanceId":"{}","epoch":"{}","#,
            r#""profileId":"prod.main","slotId":"{}","grantId":"{}","capabilities":["inspect"],"#,
            r#""grantTtlMs":600000,"serverCaDer":"MIIB","serverLeafSha256":"{}"}}"#
        ),
        offer,
        support::A,
        support::B,
        wire(Id16::from_bytes([slot; 16])),
        wire(Id16::from_bytes([grant; 16])),
        "ab".repeat(32),
    )
    .into_bytes()
}

impl Bench {
    fn pair(&self, slot: u8) -> ScoutSession {
        self.pair_as(slot, slot)
    }

    fn pair_as(&self, slot: u8, grant: u8) -> ScoutSession {
        let pairing = self.scout.begin_pairing(trusted(slot)).unwrap();
        let offer = pairing.public_offer().unwrap();
        pairing
            .complete(&approval(&offer, slot, grant), None)
            .unwrap()
    }

    fn connections(&self, slot: u8) -> usize {
        lock(&self.connections).get(&slot).copied().unwrap_or(0)
    }

    fn waiting_offers(&self) -> usize {
        self.scout.inner.offers.lock().waiting.len()
    }
}

fn settled(report: Result<WriteReport, ScoutError>) -> Outcome {
    match report {
        Ok(WriteReport::Settled { outcome, .. }) => outcome,
        other => panic!("{other:?}"),
    }
}

#[test]
fn limits_have_bounds() {
    let good = ScoutLimits::default();
    let zero = Duration::ZERO;
    let tick = Duration::from_millis(1);
    for bad in [
        ScoutLimits {
            pending_offers: 0,
            ..good
        },
        ScoutLimits {
            pending_offers: MAX_PENDING_OFFERS + 1,
            ..good
        },
        ScoutLimits {
            sessions: 0,
            ..good
        },
        ScoutLimits {
            sessions: MAX_SESSIONS + 1,
            ..good
        },
        ScoutLimits {
            offer_ttl: zero,
            ..good
        },
        ScoutLimits {
            offer_ttl: MAX_OFFER_TTL + tick,
            ..good
        },
        ScoutLimits {
            exchange_timeout: zero,
            ..good
        },
        ScoutLimits {
            exchange_timeout: MAX_EXCHANGE_TIMEOUT + tick,
            ..good
        },
    ] {
        let built = ScoutBuilder::new(Arc::new(Clock::default()))
            .runtime_limits(bad)
            .build();
        assert_eq!(built.err(), Some(ScoutError::InvalidLimits), "{bad:?}");
    }
    assert!(
        ScoutBuilder::new(Arc::new(Clock::default()))
            .build()
            .is_ok()
    );
}

#[test]
fn an_offer_waits_until_it_is_used_or_given_up() {
    let limits = ScoutLimits {
        pending_offers: 2,
        sessions: 1,
        ..ScoutLimits::default()
    };
    let bench = bench_with(limits, &[], |_| Act::Silent);
    let first = bench.scout.begin_pairing(trusted(3)).unwrap();
    let begin = |slot| bench.scout.begin_pairing(trusted(slot));
    assert_eq!(begin(3).err(), Some(ScoutError::OfferPending));
    let second = begin(4).unwrap();
    assert_eq!(begin(5).err(), Some(ScoutError::TooManyOffers));

    let (offer, other) = (
        first.public_offer().unwrap(),
        second.public_offer().unwrap(),
    );
    assert_ne!(offer, other);
    // Wrong material, or the other offer's approval, uses nothing up.
    assert_eq!(
        first.complete(b"{}", None).err(),
        Some(ScoutError::Pairing(PairingError::BadRequest))
    );
    assert_eq!(
        first.complete(&approval(&other, 4, 4), None).err(),
        Some(ScoutError::Pairing(PairingError::Forbidden))
    );
    assert_eq!(first.public_offer().as_ref(), Ok(&offer));

    let session = first.complete(&approval(&offer, 3, 3), None).unwrap();
    assert_eq!(session.target().slot_id, Id16::from_bytes([3; 16]));
    assert_eq!(
        first.complete(&approval(&offer, 3, 3), None).err(),
        Some(ScoutError::OfferGone)
    );
    assert_eq!(first.public_offer().err(), Some(ScoutError::OfferGone));

    // No room for a session keeps the offer; a dropped session makes room.
    let full = second.complete(&approval(&other, 4, 4), None);
    assert_eq!(full.err(), Some(ScoutError::TooManySessions));
    drop(session);
    second.complete(&approval(&other, 4, 4), None).unwrap();

    let given_up = begin(5).unwrap();
    assert_eq!(bench.waiting_offers(), 1);
    drop(given_up);
    assert_eq!(bench.waiting_offers(), 0);
    begin(5).unwrap();
}

#[test]
fn offers_for_new_slots_wait_side_by_side() {
    let limits = ScoutLimits {
        pending_offers: 3,
        ..ScoutLimits::default()
    };
    let bench = bench_with(limits, &[], |_| Act::Silent);
    let runtime = trusted(3).runtime;
    let begin = || bench.scout.begin_pairing_new_slot(runtime);
    let (first, second, known) = (
        begin().unwrap(),
        begin().unwrap(),
        bench.scout.begin_pairing(trusted(3)).unwrap(),
    );
    assert_eq!(begin().err(), Some(ScoutError::TooManyOffers));
    let [offer, other, third] = [&first, &second, &known].map(|p| p.public_offer().unwrap());
    assert!(offer != other && other != third && offer != third);

    // Each kind has its own way in, and no failed attempt uses anything up.
    let forbidden = Some(ScoutError::Pairing(PairingError::Forbidden));
    let paper = approval(&offer, 4, 4);
    assert_eq!(first.complete(&paper, None).err(), forbidden);
    let known_paper = approval(&third, 3, 3);
    let wrong_way = known.complete_new_slot(trusted(3), &known_paper, None);
    assert_eq!(wrong_way.err(), forbidden);
    // Another slot than the user was told, another epoch, the approval of the other offer.
    let mut elsewhere = trusted(4);
    elsewhere.runtime.epoch = Id16::from_bytes([9; 16]);
    for (target, paper) in [
        (trusted(5), &paper),
        (elsewhere, &paper),
        (trusted(4), &approval(&other, 4, 4)),
    ] {
        assert_eq!(
            first.complete_new_slot(target, paper, None).err(),
            forbidden
        );
    }
    let unreadable = first.complete_new_slot(trusted(4), &paper, Some(b"{}"));
    assert_eq!(
        unreadable.err(),
        Some(ScoutError::Pairing(PairingError::BadRequest))
    );
    assert_eq!(bench.waiting_offers(), 3);

    let session = first.complete_new_slot(trusted(4), &paper, None).unwrap();
    assert_eq!(session.target().slot_id, Id16::from_bytes([4; 16]));
    let again = first.complete_new_slot(trusted(4), &paper, None);
    assert_eq!(again.err(), Some(ScoutError::OfferGone));
    known.complete(&known_paper, None).unwrap();

    // They expire, are given up and end with the stop like the others.
    bench.clock.set(1_000 + 600_000);
    assert_eq!(second.public_offer().err(), Some(ScoutError::OfferGone));
    drop(begin().unwrap());
    assert_eq!(bench.waiting_offers(), 0);
    let last = begin().unwrap();
    bench.scout.stop(LONG).unwrap();
    assert_eq!(last.public_offer().err(), Some(ScoutError::OfferGone));
    assert_eq!(begin().err(), Some(ScoutError::Stopping));
}

#[test]
fn an_offer_expires_on_time_and_with_the_clock() {
    let ttl = 600_000;
    let bench = bench(|_| Act::Silent);
    let begin = || bench.scout.begin_pairing(trusted(3)).unwrap();

    let pairing = begin();
    let offer = pairing.public_offer().unwrap();
    bench.clock.set(1_000 + ttl - 1);
    assert_eq!(pairing.public_offer().as_ref(), Ok(&offer));
    bench.clock.set(1_000 + ttl);
    assert_eq!(
        pairing.complete(&approval(&offer, 3, 3), None).err(),
        Some(ScoutError::OfferGone)
    );
    // The place is free again, and the late handle does not touch the new offer.
    let next = begin();
    drop(pairing);
    assert!(next.public_offer().is_ok());

    // `tidy` drops it without anyone asking for it.
    bench.clock.set(1_000 + 2 * ttl);
    bench.scout.tidy();
    assert_eq!(bench.waiting_offers(), 0);

    // A clock that fails or runs backwards cannot keep an offer alive.
    let pairing = begin();
    bench.clock.fails.store(true, Ordering::SeqCst);
    assert_eq!(pairing.public_offer().err(), Some(ScoutError::OfferGone));
    assert_eq!(
        bench.scout.begin_pairing(trusted(3)).err(),
        Some(ScoutError::ClockUnavailable)
    );
    bench.clock.fails.store(false, Ordering::SeqCst);
    let pairing = begin();
    bench.clock.set(1_000);
    assert_eq!(pairing.public_offer().err(), Some(ScoutError::OfferGone));
}

#[test]
fn a_session_keeps_one_connection_and_replaces_an_old_one() {
    let bench = bench(|request| Act::Reply(revised(request.id, request.seq, 8)));
    let session = bench.pair(3);
    assert_eq!(bench.connections(3), 0, "pairing opens nothing");
    for n in 1..=3 {
        assert!(matches!(
            session.write(release(7)),
            Ok(WriteReport::Settled { seq: s, outcome: Outcome::Revised { rev: 8 } }) if s == seq(n)
        ));
    }
    assert_eq!(bench.connections(3), 1);
    let second = Duration::from_secs(1);
    for (idle, age, connections) in [(19, 44, 1), (20, 20, 2), (1, 45, 3)] {
        session.shared().age(idle * second, age * second);
        settled(session.write(release(7)));
        assert_eq!(bench.connections(3), connections, "{idle} s idle, {age} s");
    }
    session.shared().age(20 * second, 20 * second);
    bench.scout.tidy();
    assert!(!session.shared().is_connected());
}

#[test]
fn a_refusal_or_bad_reply_is_told_apart_from_an_unknown_write() {
    let mut turn = 0;
    let bench = bench(move |request| {
        turn += 1;
        Act::Reply(match turn {
            1 => error(request.id, ErrorCode::Busy),
            2 => conflict(request.id, request.seq),
            3 => error(request.id, ErrorCode::Forbidden),
            4 => frame("{}"),
            _ => revised(request.id + 1, request.seq, 8),
        })
    });
    let session = bench.pair(3);
    assert_eq!(
        session.write(release(7)),
        Ok(WriteReport::Refused {
            seq: seq(1),
            code: ErrorCode::Busy
        })
    );
    assert_eq!(settled(session.write(release(7))), Outcome::Conflict);
    assert_eq!(
        session.get_slot().err(),
        Some(ScoutError::Refused(ErrorCode::Forbidden))
    );
    assert_eq!(bench.connections(3), 1, "a refusal keeps the connection");
    assert_eq!(session.get_slot().err(), Some(ScoutError::Unverified));
    assert_eq!(
        session.write(release(7)),
        Ok(WriteReport::Unknown { seq: seq(2) })
    );
    assert_eq!(bench.connections(3), 2);
}

#[test]
fn an_unknown_write_is_asked_about_and_sent_again_only_if_wanted() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&log);
    let bench = bench(move |request| {
        lock(&seen).push((request.connection, request.method.clone(), request.seq));
        match (request.slot, &*request.method, request.connection) {
            (_, "Release", 1) => Act::Lost,
            (5, "GetOperation", 2) => Act::Lost,
            (5, "GetOperation", _) => Act::Reply(outcome_expired(request.id, request.seq)),
            (_, "GetOperation", _) => Act::Reply(not_seen(request.id, request.seq)),
            (_, "Release", _) => Act::Reply(revised(request.id, request.seq, 8)),
            _ => Act::Silent,
        }
    });
    let told = || std::mem::take(&mut *lock(&log));
    let entry = |connection, method: &str| (connection, method.to_owned(), 1);

    let wanted = bench.pair(3);
    let unknown = Ok(WriteReport::Unknown { seq: seq(1) });
    assert_eq!(wanted.write(release(7)), unknown);
    assert!(matches!(
        wanted.write(release(7)),
        Err(ScoutError::Session(SessionError::WriteBlocked(_)))
    ));
    assert_eq!(bench.connections(3), 1, "拒绝新写不重连");
    assert_eq!(wanted.recovery().unwrap().unwrap().queries_left, 3);
    told();
    assert!(matches!(
        wanted.recover(true),
        Ok(Recovered::Settled { seq: s, .. }) if s == seq(1)
    ));
    let last = bench.connections(3);
    assert_eq!(
        told(),
        [entry(last, "GetOperation"), entry(last, "Release")]
    );
    assert!(matches!(
        wanted.recover(true),
        Err(ScoutError::Session(SessionError::NothingToRecover))
    ));

    // Not wanted any more: only asked, three times at most.
    let unwanted = bench.pair(4);
    assert_eq!(unwanted.write(release(7)), unknown);
    told();
    for _ in 0..3 {
        assert_eq!(
            unwanted.recover(false),
            Ok(Recovered::Unknown { seq: seq(1) })
        );
    }
    assert!(told().iter().all(|(_, method, _)| method == "GetOperation"));
    assert_eq!(
        unwanted.recover(true),
        Err(ScoutError::Session(SessionError::RecoveryClosed))
    );

    // The question may get lost too. An expired result needs a fresh read first.
    let expired = bench.pair(5);
    assert_eq!(expired.write(release(7)), unknown);
    assert_eq!(
        expired.recover(true),
        Ok(Recovered::Unknown { seq: seq(1) })
    );
    assert_eq!(
        expired.recover(true),
        Ok(Recovered::OutcomeExpired { seq: seq(1) })
    );
    assert_eq!(expired.confirm_new_intent(), Ok(false));
    assert_eq!(
        expired.write_state(),
        Ok(WriteState::RefreshNeeded { seq: seq(1) })
    );
}

#[test]
fn tidy_looks_after_the_recovery_window_of_an_idle_session() {
    let bench = bench(|_| Act::Lost);
    let session = bench.pair(3);
    session.write(release(7)).unwrap();
    let reads = || bench.clock.reads.load(Ordering::SeqCst);
    let before = reads();
    bench.clock.set(11_000);
    bench.scout.tidy();
    // One reading for the offers, one for the session.
    assert_eq!(reads(), before + 2);
    let status = session.recovery().unwrap().unwrap();
    assert!(!status.window_open && !status.input_retained);
}

#[test]
fn one_call_at_a_time_and_sessions_do_not_wait_for_each_other() {
    let release_it = Arc::new(AtomicBool::new(false));
    let (flag, (started, start)) = (Arc::clone(&release_it), mpsc::channel());
    let bench = bench(move |request| {
        let reply = revised(request.id, request.seq, 8);
        if request.slot == 3 {
            started.send(()).unwrap();
            Act::Hold(Arc::clone(&flag), reply)
        } else {
            Act::Reply(reply)
        }
    });
    let (held, free) = (bench.pair(3), bench.pair(4));
    std::thread::scope(|scope| {
        let call = scope.spawn(|| held.write(release(7)));
        start.recv_timeout(LONG).unwrap();
        assert_eq!(held.write(release(7)).err(), Some(ScoutError::Busy));
        assert_eq!(held.write_state().err(), Some(ScoutError::Busy));
        settled(free.write(release(7)));
        release_it.store(true, Ordering::SeqCst);
        settled(call.join().unwrap());
    });
}

#[test]
fn stop_ends_reads_at_once_and_refuses_what_comes_later() {
    let (started, start) = mpsc::channel();
    let bench = bench(move |_| {
        started.send(()).unwrap();
        Act::Silent
    });
    let (reading, idle) = (bench.pair(3), bench.pair(4));
    let pairing = bench.scout.begin_pairing(trusted(5)).unwrap();
    let offer = pairing.public_offer().unwrap();
    std::thread::scope(|scope| {
        let call = scope.spawn(|| reading.get_slot());
        start.recv_timeout(LONG).unwrap();
        let begun = Instant::now();
        bench.scout.stop(LONG).unwrap();
        assert!(begun.elapsed() < SOON);
        assert_eq!(
            call.join().unwrap().err(),
            Some(ScoutError::Exchange(ExchangeError::Lost))
        );
    });
    assert!(bench.scout.is_stopping());
    assert_eq!(bench.waiting_offers(), 0);
    let stopping = Some(ScoutError::Stopping);
    assert_eq!(
        bench.scout.begin_pairing(trusted(6)).err(),
        Some(ScoutError::Stopping)
    );
    assert_eq!(
        pairing.complete(&approval(&offer, 5, 5), None).err(),
        stopping
    );
    assert_eq!(bench.scout.discover().err(), stopping);
    assert_eq!(idle.get_slot().err(), stopping);
    assert_eq!(idle.write(release(7)).err(), stopping);
    for session in [&reading, &idle] {
        assert!(session.shared().is_closed());
    }
    assert_eq!(bench.scout.clone().stop(Duration::ZERO), Ok(()), "again");
}

#[test]
fn stop_waits_for_the_reply_of_a_write_that_was_sent() {
    let reply_now = Arc::new(AtomicBool::new(false));
    let (flag, (started, start)) = (Arc::clone(&reply_now), mpsc::channel());
    let bench = bench(move |request| match request.slot {
        3 => {
            started.send(()).unwrap();
            Act::Hold(Arc::clone(&flag), revised(request.id, request.seq, 8))
        }
        _ => Act::Lost,
    });
    let (writing, unknown) = (bench.pair(3), bench.pair(4));
    unknown.write(release(7)).unwrap();
    std::thread::scope(|scope| {
        let call = scope.spawn(|| writing.write(release(7)));
        start.recv_timeout(LONG).unwrap();
        assert_eq!(
            bench.scout.stop(Duration::from_millis(250)),
            Err(ScoutError::StopTimedOut)
        );
        assert!(!unknown.shared().is_closed(), "not before all have ended");
        reply_now.store(true, Ordering::SeqCst);
        assert_eq!(settled(call.join().unwrap()), Outcome::Revised { rev: 8 });
    });
    assert!(writing.shared().is_closed(), "closed on its way out");
    bench.scout.stop(LONG).unwrap();
    // The stop settles nothing, and wipes the input that could have been sent again.
    assert_eq!(
        unknown.write_state(),
        Ok(WriteState::Unknown { seq: seq(1) })
    );
    let status = unknown.recovery().unwrap().unwrap();
    assert!(!status.window_open && !status.input_retained);
    assert_eq!(unknown.recover(true).err(), Some(ScoutError::Stopping));
}

/// All parts of a stop share one time limit, counted from its start. Here clearing the offers
/// takes most of it, and then a running call, or a look at a session, does not end in the rest.
#[test]
fn stop_gives_no_part_its_own_time() {
    for looking in [false, true] {
        let go_on = Arc::new(AtomicBool::new(false));
        let (entered, enter) = mpsc::channel();
        let (flag, started) = (Arc::clone(&go_on), entered.clone());
        let bench = bench(move |request| {
            if looking {
                return Act::Lost;
            }
            started.send(()).unwrap();
            Act::Hold(Arc::clone(&flag), revised(request.id, request.seq, 8))
        });
        let session = bench.pair(3);
        if looking {
            session.write(release(7)).unwrap();
            let flag = Arc::clone(&go_on);
            let at = bench.clock.reads.load(Ordering::SeqCst) + 1;
            *lock(&bench.clock.hook) = Some((
                at,
                Box::new(move || {
                    entered.send(()).unwrap();
                    while !flag.load(Ordering::SeqCst) {
                        std::thread::sleep(A_MOMENT);
                    }
                }),
            ));
        }
        std::thread::scope(|scope| {
            scope.spawn(|| {
                if looking {
                    session.recovery().unwrap();
                } else {
                    session.write(release(7)).unwrap();
                }
            });
            enter.recv_timeout(LONG).unwrap();
            let offers = bench.scout.inner.offers.lock();
            let limit = Duration::from_secs(1);
            let (stopped, stop) = mpsc::channel();
            let scout = bench.scout.clone();
            scope.spawn(move || stopped.send(scout.stop(limit)));
            while !bench.scout.is_stopping() {
                std::thread::yield_now();
            }
            std::thread::sleep(limit * 4 / 5);
            drop(offers);
            let result = stop.recv_timeout(limit * 7 / 10);
            go_on.store(true, Ordering::SeqCst);
            assert_eq!(result, Ok(Err(ScoutError::StopTimedOut)), "{looking}");
        });
        assert_eq!(bench.scout.stop(Duration::ZERO), Ok(()), "nothing is left");
        assert!(session.shared().is_closed());
    }
}

/// A time limit on a clock set by hand, in microseconds. `park` gets what is left.
fn limit_by_hand(
    limit: u64,
    now: &Arc<AtomicU64>,
    park: impl Fn(Duration) + Send + Sync + 'static,
) -> StopLimit {
    let now = Arc::clone(now);
    StopLimit::scripted(
        move || {
            let left = limit.checked_sub(now.load(Ordering::SeqCst))?;
            (left > 0).then(|| Duration::from_micros(left))
        },
        park,
        false,
    )
}

#[test]
fn waiting_ends_at_the_deadline() {
    let (now, progress) = (Arc::new(AtomicU64::new(0)), Arc::<Progress>::default());
    let no_time = limit_by_hand(0, &now, |_| panic!("there is nothing to wait for"));
    assert!(no_time.wait_for(&progress, || true));
    assert!(!no_time.wait_for(&progress, || false));
    // Something had to be waited for, so being done at once no longer makes up for the time.
    assert!(!no_time.wait_for(&progress, || true));
    assert!(Watched::new((), &progress).lock_within(&no_time).is_none());

    // It may be woken for nothing, and goes on with what is left.
    let (clock, pauses) = (Arc::clone(&now), Arc::new(Mutex::new(Vec::new())));
    let seen = Arc::clone(&pauses);
    let limit = limit_by_hand(900, &now, move |left| {
        lock(&seen).push(left.as_micros());
        clock.fetch_add(300, Ordering::SeqCst);
    });
    assert!(limit.wait_for(&progress, || now.load(Ordering::SeqCst) == 600));
    assert_eq!(*lock(&pauses), [900, 600]);

    // Not in time: still not done, or done only at the deadline or while asking.
    for done_at in [u64::MAX, 900] {
        now.store(0, Ordering::SeqCst);
        limit.waited.store(false, Ordering::SeqCst);
        assert!(!limit.wait_for(&progress, || now.load(Ordering::SeqCst) >= done_at));
        assert_eq!(now.load(Ordering::SeqCst), 900);
    }
    now.store(0, Ordering::SeqCst);
    assert!(!limit.wait_for(&progress, || now.swap(900, Ordering::SeqCst) == 900));
}

/// Nobody can hold up a wait by keeping the list of waiting threads.
#[test]
fn waiting_needs_no_lock() {
    let progress = Progress::default();
    let threads = progress.hold();
    let limit = StopLimit::after(Duration::from_millis(20));
    std::thread::scope(|scope| {
        let waiting = scope.spawn(|| limit.wait_for(&progress, || false));
        assert!(ends(&waiting), "still waiting for the list");
        assert!(!waiting.join().unwrap());
    });
    drop(threads);
}

/// A stop with no work left does not wait on the list while releasing its state guards.
#[test]
fn stopping_idle_scout_does_not_wait_for_notification_list() {
    let bench = bench(|_| Act::Lost);
    let threads = bench.scout.inner.gate.progress.hold();
    let (started, start) = mpsc::channel();
    let (stopped, stop) = mpsc::channel();
    std::thread::scope(|scope| {
        let scout = &bench.scout;
        scope.spawn(move || {
            started.send(()).unwrap();
            stopped.send(scout.stop(Duration::ZERO)).unwrap();
        });
        let start_result = start.recv_timeout(LONG);
        let before_release = stop.recv_timeout(SOON);
        drop(threads);
        start_result.unwrap();
        if before_release == Err(mpsc::RecvTimeoutError::Timeout) {
            assert_eq!(stop.recv_timeout(LONG), Ok(Ok(())), "stop after release");
        }
        assert_eq!(
            before_release,
            Ok(Ok(())),
            "stop while notification lock is held"
        );
    });
}

/// The time left is shorter than any useful polling step, and is not slept through: what ends
/// meanwhile wakes the stop. The thing that is waited for ends while `stop` is parked, at 100 of
/// 900 microseconds on a clock set by hand, or at 901, or not at all.
#[test]
fn a_stop_is_woken_by_what_it_waits_for() {
    fn check(name: &str, hold: impl Fn(&Scout, &ScoutSession, &mut dyn FnMut()) + Sync) {
        for ends_at in [Some(100), Some(901), None] {
            let bench = bench(|request| Act::Reply(error(request.id, ErrorCode::Busy)));
            let session = bench.pair(3);
            session.get_slot().unwrap_err();

            let now = Arc::new(AtomicU64::new(0));
            let ((parked, park), clock) = (mpsc::channel(), Arc::clone(&now));
            let sent = AtomicBool::new(false);
            let limit = limit_by_hand(900, &now, move |left| {
                let passed = Duration::from_micros(clock.load(Ordering::SeqCst));
                assert_eq!(left, Duration::from_micros(900) - passed);
                if ends_at.is_some() {
                    // A thread may also wake up for nothing. Signal the holder only once.
                    if !sent.swap(true, Ordering::SeqCst) {
                        // 清掉登记本身产生的唤醒令牌，之后才允许持有者释放。
                        std::thread::park_timeout(Duration::ZERO);
                        parked.send(()).unwrap();
                    }
                    let begun = Instant::now();
                    std::thread::park_timeout(LONG);
                    assert!(begun.elapsed() < LONG, "没有收到释放通知");
                } else {
                    // Nothing woke it, so it has slept for all that was left.
                    clock.store(900, Ordering::SeqCst);
                }
            });
            let (held, holding) = mpsc::channel();
            let (leave, left) = mpsc::channel::<()>();
            std::thread::scope(|scope| {
                let (hold, scout, session) = (&hold, &bench.scout, &session);
                let now = &now;
                scope.spawn(move || {
                    hold(scout, session, &mut || {
                        held.send(()).unwrap();
                        if let Some(at) = ends_at {
                            park.recv_timeout(LONG).unwrap();
                            // 先推进时钟再归还资源，覆盖截止后 1 微秒才归还的真实交错。
                            now.store(at, Ordering::SeqCst);
                        } else {
                            left.recv_timeout(LONG).unwrap();
                        }
                    });
                });
                holding.recv_timeout(LONG).unwrap();
                // A new thread, so that no earlier wake-up is left to stand in for the one in question.
                let stopping = scope.spawn(|| scout.stop_within(&limit));
                let stopped = stopping.join().unwrap();
                if ends_at == Some(100) {
                    assert_eq!(stopped, Ok(()), "{name}");
                    assert!(session.shared().is_closed(), "{name}");
                } else {
                    assert_eq!(stopped, Err(ScoutError::StopTimedOut), "{name}");
                    if ends_at.is_none() {
                        // Still busy, so asking again gives the same answer.
                        assert_eq!(scout.stop(Duration::ZERO), stopped, "{name}");
                        leave.send(()).unwrap();
                    }
                }
            });
            assert_eq!(bench.scout.stop(Duration::ZERO), Ok(()), "{name}: again");
            assert!(session.shared().is_closed() && !session.shared().is_connected());
        }
    }
    check("call", |scout, _, wait| {
        let _running = scout.inner.gate.enter().unwrap();
        wait();
    });
    check("offers", |scout, _, wait| {
        let _offers = scout.inner.offers.lock();
        wait();
    });
    check("sessions", |scout, _, wait| {
        let _sessions = scout.inner.sessions.lock();
        wait();
    });
    check("session", |_, session, wait| session.shared().hold(wait));
}

/// Whether the thread ends by itself, within a time that only bounds a failing test.
fn ends<T>(thread: &std::thread::ScopedJoinHandle<'_, T>) -> bool {
    let begun = Instant::now();
    while !thread.is_finished() && begun.elapsed() < LONG {
        std::thread::sleep(A_MOMENT);
    }
    thread.is_finished()
}

/// The last call ends while `stop` waits for it, once before and once after the deadline.
#[test]
fn a_call_that_ends_after_the_deadline_is_not_a_stop_in_time() {
    for in_time in [true, false] {
        let bench = bench(|request| Act::Reply(error(request.id, ErrorCode::Busy)));
        let session = bench.pair(3);
        session.get_slot().unwrap_err();
        assert!(session.shared().is_connected());

        let gate = &bench.scout.inner.gate;
        let running = gate.enter().unwrap();
        let limit = StopLimit::after(if in_time { LONG } else { SOON });
        std::thread::scope(|scope| {
            let stopping = scope.spawn(|| bench.scout.stop_within(&limit));
            while !limit.waited.load(Ordering::SeqCst) {
                assert!(!stopping.is_finished(), "the call is still running");
                std::thread::yield_now();
            }
            assert!(limit.is_kept(), "this machine is too slow to tell");
            if in_time {
                drop(running);
                assert_eq!(stopping.join().unwrap(), Ok(()));
            } else {
                assert!(ends(&stopping), "still waiting for the call");
                drop(running);
                assert_eq!(stopping.join().unwrap(), Err(ScoutError::StopTimedOut));
            }
        });
        assert_eq!(session.shared().is_closed(), in_time);
        assert_eq!(bench.scout.stop(Duration::ZERO), Ok(()), "nothing is left");
        assert!(session.shared().is_closed() && !session.shared().is_connected());
    }
}

/// Somebody else has one of the shared locks when `stop` needs it: to copy an offer, or to list
/// the sessions. That wait is part of the limit as well.
#[test]
fn waiting_for_a_lock_counts_too() {
    fn check<T>(name: &str, in_time: bool, shared: impl Fn(&Inner) -> &Watched<T>) {
        let bench = bench(|request| Act::Reply(error(request.id, ErrorCode::Busy)));
        let session = bench.pair(3);
        session.get_slot().unwrap_err();
        let waiting = bench.scout.begin_pairing(trusted(4)).unwrap();
        let inner = &bench.scout.inner;

        let limit = StopLimit::after(if in_time { LONG } else { SOON });
        std::thread::scope(|scope| {
            let held = shared(inner).lock();
            let stopping = scope.spawn(|| bench.scout.stop_within(&limit));
            while !limit.waited.load(Ordering::SeqCst) {
                assert!(limit.remaining().is_some(), "{name}: not seen");
                std::thread::yield_now();
            }
            assert!(bench.scout.is_stopping(), "{name}: at once");
            if in_time {
                drop(held);
                assert_eq!(stopping.join().unwrap(), Ok(()), "{name}");
            } else {
                // Not even then does `stop` need the lock back.
                assert!(ends(&stopping), "{name}: still waiting for the lock");
                drop(held);
                let result = stopping.join().unwrap();
                assert_eq!(result, Err(ScoutError::StopTimedOut), "{name}");
            }
        });
        assert_eq!(session.shared().is_closed(), in_time, "{name}");
        assert_eq!(session.get_slot().err(), Some(ScoutError::Stopping));
        assert_eq!(bench.scout.stop(Duration::ZERO), Ok(()), "{name}: again");
        assert!(session.shared().is_closed() && !session.shared().is_connected());
        assert_eq!(waiting.public_offer().err(), Some(ScoutError::OfferGone));
    }
    for in_time in [true, false] {
        check("offers", in_time, |inner| &inner.offers);
        check("sessions", in_time, |inner| &inner.sessions);
    }
}

/// <summary>满载时清除失效项、重新填满并重复停止，不漏掉末项或替补会话。</summary>
#[test]
fn full_session_snapshot_survives_retirement_and_repeated_stop() {
    let bench = bench(|_| panic!("no network calls during cleanup"));
    let mut sessions: Vec<_> = (1..=MAX_SESSIONS)
        .map(|slot| bench.pair(u8::try_from(slot).unwrap()))
        .collect();
    bench.scout.tidy();
    assert_eq!(bench.scout.inner.sessions.lock().len(), MAX_SESSIONS);
    drop(sessions.remove(0));
    bench.scout.tidy();
    assert_eq!(bench.scout.inner.sessions.lock().len(), MAX_SESSIONS - 1);
    sessions.push(bench.pair(1));
    assert!(sessions.iter().all(|s| !s.shared().is_closed()));
    assert_eq!(bench.scout.stop(Duration::ZERO), Ok(()));
    assert!(sessions.iter().all(|s| s.shared().is_closed()));
    assert_eq!(bench.scout.stop(Duration::ZERO), Ok(()));
}

/// The time runs out while `stop` goes through the list, in which no session is left. Here it is
/// up as soon as the list has been cleaned, so no real time is involved.
#[test]
fn an_empty_list_has_to_be_done_in_time_too() {
    // Whether something had to be waited for, whether the time runs out, and the result.
    for (waited, runs_out, result) in [
        (true, true, Err(ScoutError::StopTimedOut)),
        (true, false, Ok(())),
        (false, true, Ok(())),
    ] {
        let bench = bench(|request| Act::Reply(error(request.id, ErrorCode::Busy)));
        drop(bench.pair(3));
        let inner = Arc::clone(&bench.scout.inner);
        assert_eq!(inner.sessions.lock().len(), 1, "listed until it is cleaned");

        let listed = Arc::clone(&inner);
        let limit = StopLimit::scripted(
            move || {
                // While `stop` has the list, it has not been cleaned yet.
                let list = listed.sessions.try_lock();
                let cleaned = list.is_some_and(|(list, _)| list.is_empty());
                (!(cleaned && runs_out)).then_some(LONG)
            },
            |_| panic!("there is nothing to wait for"),
            waited,
        );
        let stopped = bench.scout.stop_within(&limit);
        assert_eq!(stopped, result, "{waited} {runs_out}");
        assert!(inner.sessions.lock().is_empty());
        assert_eq!(bench.scout.stop(Duration::ZERO), Ok(()), "nothing is left");
    }
}

/// `tidy` and the status calls are not counted as running, but they hold a session too.
#[test]
fn stop_succeeds_only_once_every_session_is_closed() {
    type Look = fn(&Scout, &ScoutSession);
    // The session's clock is read while it is held: the second reading of `tidy`, the first of
    // `recovery`.
    let looks: [(&str, usize, Look); 2] = [
        ("tidy", 2, |scout, _| scout.tidy()),
        ("recovery", 1, |_, session| {
            session.recovery().unwrap();
        }),
    ];
    for (name, reading, look) in looks {
        for in_time in [false, true] {
            let bench = bench(|request| match &*request.method {
                "Release" => Act::Lost,
                _ => Act::Reply(error(request.id, ErrorCode::Busy)),
            });
            let (held, other) = (bench.pair(3), bench.pair(4));
            // An unknown write with its input, and then a connection that is still open.
            held.write(release(7)).unwrap();
            held.get_slot().unwrap_err();
            assert!(held.shared().is_connected());

            let (entered, enter) = mpsc::channel();
            let (leave, left) = mpsc::channel();
            let at = bench.clock.reads.load(Ordering::SeqCst) + reading;
            *lock(&bench.clock.hook) = Some((
                at,
                Box::new(move || {
                    entered.send(()).unwrap();
                    left.recv_timeout(LONG).unwrap();
                }),
            ));
            std::thread::scope(|scope| {
                let looking = scope.spawn(|| look(&bench.scout, &held));
                enter.recv_timeout(LONG).unwrap();
                let begun = Instant::now();
                if in_time {
                    // It ends while `stop` is waiting.
                    let stopping = scope.spawn(|| {
                        let stopped = bench.scout.stop(LONG);
                        (
                            stopped,
                            held.shared().is_closed(),
                            other.shared().is_closed(),
                        )
                    });
                    std::thread::sleep(Duration::from_millis(50));
                    assert!(!stopping.is_finished(), "{name}: stopped too early");
                    leave.send(()).unwrap();
                    assert_eq!(stopping.join().unwrap(), (Ok(()), true, true), "{name}");
                } else {
                    let limit = Duration::from_millis(100);
                    assert_eq!(
                        bench.scout.stop(limit),
                        Err(ScoutError::StopTimedOut),
                        "{name}"
                    );
                    assert!(begun.elapsed() >= limit && begun.elapsed() < SOON);
                    leave.send(()).unwrap();
                    assert_eq!(bench.scout.stop(LONG), Ok(()), "{name}: again");
                    assert!(held.shared().is_closed() && other.shared().is_closed());
                }
                assert!(!held.shared().is_connected(), "{name}");
                looking.join().unwrap();
            });
            let status = held.recovery().unwrap().unwrap();
            assert!(!status.window_open && !status.input_retained, "{name}");
        }
    }
}

#[test]
fn closing_one_session_leaves_the_others_alone() {
    let (started, start) = mpsc::channel();
    let bench = bench(move |request| match request.slot {
        3 => {
            started.send(()).unwrap();
            Act::Silent
        }
        _ => Act::Reply(revised(request.id, request.seq, 8)),
    });
    let (closed, open) = (bench.pair(3), bench.pair(4));
    std::thread::scope(|scope| {
        let call = scope.spawn(|| closed.get_slot());
        start.recv_timeout(LONG).unwrap();
        let begun = Instant::now();
        closed.close();
        assert!(call.join().unwrap().is_err());
        assert!(begun.elapsed() < SOON);
    });
    assert!(closed.shared().is_closed());
    assert_eq!(closed.get_slot().err(), Some(ScoutError::Closed));
    settled(open.write(release(7)));
    bench.scout.stop(LONG).unwrap();
}

const KEY: &str = "kf-runtime-synthetic-key";

fn key_reply(id: u64) -> Vec<u8> {
    frame(&format!(
        r#"{{"id":"{id}","result":{{"credentialRev":"9","apiKey":"{KEY}"}}}}"#
    ))
}

fn view(session: &ScoutSession, cancel: &KeyCancel, reveal: &mut RevealBuffer) -> Viewed {
    let approval = KeyReadApproval {
        read_id: Id16::from_bytes([1; 16]),
        expected_credential_rev: CredentialRev::new(9).unwrap(),
    };
    session.get_key_into(approval, NonZeroU32::new(30_000).unwrap(), cancel, reveal)
}

type Viewed = Result<CredentialRev, ScoutError>;

#[test]
fn a_key_is_delivered_once_unless_the_view_ended_first() {
    // What happens just before the last byte of the reply is read.
    let last_moment: Arc<Mutex<Option<Hook>>> = Arc::default();
    let hook = Arc::clone(&last_moment);
    let requests = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&requests);
    let bench = bench(move |request| {
        count.fetch_add(1, Ordering::SeqCst);
        let hook = lock(&hook).take().unwrap_or_else(|| Box::new(|| ()));
        Act::ReplyAfter(hook, key_reply(request.id))
    });
    let session = bench.pair(3);
    let mut reveal = RevealBuffer::new();
    let cancel = KeyCancel::new();
    assert_eq!(view(&session, &cancel, &mut reveal).unwrap().get(), 9);
    assert!(reveal.as_bytes() == KEY.as_bytes());
    assert!(!cancel.cancel(), "too late");

    // A used token starts nothing, and even that wipes the old key.
    let used = view(&session, &cancel, &mut reveal);
    assert_eq!(used.err(), Some(ScoutError::ViewCancelled));
    assert!(reveal.is_empty());
    assert_eq!(requests.load(Ordering::SeqCst), 1);

    let cancel = Arc::new(KeyCancel::new());
    let closing = Arc::clone(&cancel);
    *lock(&last_moment) = Some(Box::new(move || assert!(closing.cancel())));
    let cancelled = view(&session, &cancel, &mut reveal);
    assert_eq!(cancelled.err(), Some(ScoutError::ViewCancelled));
    assert!(reveal.is_empty());
    assert!(cancel.cancel(), "still cancelled");
    assert!(view(&session, &KeyCancel::new(), &mut reveal).is_ok());
    assert_eq!(bench.connections(3), 1, "a late reply keeps the connection");

    // The same moment, but the whole runtime stops.
    let scout = bench.scout.clone();
    *lock(&last_moment) = Some(Box::new(move || {
        assert_eq!(scout.stop(Duration::ZERO), Err(ScoutError::StopTimedOut));
    }));
    let stopped = view(&session, &KeyCancel::new(), &mut reveal);
    assert_eq!(stopped.err(), Some(ScoutError::ViewCancelled));
    assert!(reveal.is_empty());
    bench.scout.stop(LONG).unwrap();
}

#[test]
fn a_panicking_clock_blocks_neither_the_session_nor_the_stop() {
    let bench = bench(|request| match &*request.method {
        "GetKey" => Act::Reply(key_reply(request.id)),
        _ => Act::Reply(revised(request.id, request.seq, 8)),
    });
    let session = bench.pair(3);
    settled(session.write(release(7)));
    let mut reveal = RevealBuffer::new();
    bench.clock.panics.store(true, Ordering::SeqCst);
    let caught = catch_unwind(AssertUnwindSafe(|| {
        view(&session, &KeyCancel::new(), &mut reveal)
    }));
    assert!(caught.is_err() && reveal.is_empty());
    settled(session.write(release(7)));
    assert_eq!(bench.connections(3), 2, "the interrupted one is not reused");
    bench.scout.stop(LONG).unwrap();
}

#[test]
fn a_batch_reports_every_item_for_itself() {
    let running = Arc::new(AtomicUsize::new(0));
    let most = Arc::new(AtomicUsize::new(0));
    let (now, peak) = (Arc::clone(&running), Arc::clone(&most));
    let limits = ScoutLimits {
        exchange_timeout: LONG,
        ..ScoutLimits::default()
    };
    let bench = bench_with(limits, &[7], move |request| {
        peak.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
        let reply = match request.slot {
            4 => conflict(request.id, request.seq),
            5 => error(request.id, ErrorCode::Busy),
            6 => return Act::Lost,
            _ => revised(request.id, request.seq, 8),
        };
        let now = Arc::clone(&now);
        Act::ReplyAfter(
            Box::new(move || {
                std::thread::sleep(Duration::from_millis(20));
                now.fetch_sub(1, Ordering::SeqCst);
            }),
            reply,
        )
    });
    let sessions: Vec<_> = (3..=9).map(|slot| bench.pair(slot)).collect();
    let items: Vec<_> = sessions
        .iter()
        .zip(40..)
        .map(|(session, rev)| BatchItem {
            session,
            intent: release(rev),
        })
        .collect();
    let results = bench
        .scout
        .run_batch(&items, 2, &BatchCancel::new())
        .unwrap();
    let seq = seq(1);
    let outcome = Outcome::Revised { rev: 8 };
    let done = BatchOutcome::Settled { seq, outcome };
    let expected = [
        done,
        BatchOutcome::Settled {
            seq,
            outcome: Outcome::Conflict,
        },
        BatchOutcome::Refused {
            seq,
            code: ErrorCode::Busy,
        },
        BatchOutcome::Unknown { seq },
        BatchOutcome::NotAttempted(Some(ScoutError::Open(OpenError::Local(
            LocalError::NotFound,
        )))),
        done,
        done,
    ];
    for ((result, expected), (session, rev)) in
        results.iter().zip(expected).zip(sessions.iter().zip(40..))
    {
        assert_eq!(result.target, *session.target());
        assert_eq!((result.if_rev, result.outcome), (Rev(rev), expected));
    }
    assert_eq!(results.len(), expected.len());
    // The lost item never counts down; it still leaves at most one other running.
    assert!(most.load(Ordering::SeqCst) <= 3);
    // What did not start used no `seq`.
    assert_eq!(
        sessions[4].write_state(),
        Ok(WriteState::Ready { next: seq })
    );
}

#[test]
fn a_batch_takes_each_slot_once_and_only_its_own_sessions() {
    let reply = |request: &Request| Act::Reply(revised(request.id, request.seq, 8));
    let (ours, theirs) = (bench(reply), bench(reply));
    let first = ours.pair_as(3, 3);
    // Another grant on the same slot.
    let twin = ours.pair_as(3, 9);
    let foreign = theirs.pair(4);
    let item = |session| BatchItem {
        session,
        intent: release(7),
    };
    let many: Vec<_> = (10..10 + u8::try_from(MAX_BATCH_ITEMS).unwrap())
        .map(|slot| ours.pair(slot))
        .collect();
    let most: Vec<_> = many.iter().map(item).collect();
    let mut too_many = most.clone();
    too_many.push(item(&first));
    let run = |items: &[BatchItem<'_>], width| {
        ours.scout
            .run_batch(items, width, &BatchCancel::new())
            .map(|results| results.len())
    };
    for (items, width) in [
        (&[][..], 1),
        (&[item(&first), item(&twin)][..], 1),
        (&[item(&first), item(&foreign)][..], 1),
        (&[item(&first)][..], 0),
        (&[item(&first)][..], MAX_BATCH_WIDTH + 1),
        (&too_many[..], 1),
    ] {
        assert_eq!(run(items, width), Err(ScoutError::InvalidBatch));
    }
    // A list that is too long is refused before its items are looked at.
    let endless = vec![item(&first); 100_000];
    let compared = batch::COMPARED.get();
    assert_eq!(run(&endless, 1), Err(ScoutError::InvalidBatch));
    assert_eq!(run(&too_many, 1), Err(ScoutError::InvalidBatch));
    assert_eq!(
        run(&most, MAX_BATCH_WIDTH + 1),
        Err(ScoutError::InvalidBatch)
    );
    assert_eq!(batch::COMPARED.get(), compared);
    for session in many.iter().chain([&first, &twin]) {
        let slot = session.target().slot_id.as_bytes()[0];
        assert_eq!(ours.connections(slot), 0, "nothing was sent");
        assert_eq!(
            session.write_state(),
            Ok(WriteState::Ready { next: seq(1) })
        );
    }
    assert_eq!(run(&most, MAX_BATCH_WIDTH), Ok(MAX_BATCH_ITEMS));
}

#[test]
fn cancelling_or_stopping_a_batch_only_keeps_items_from_starting() {
    for stop in [false, true] {
        let cancel = Arc::new(BatchCancel::new());
        let runtime: Arc<Mutex<Option<Scout>>> = Arc::default();
        let (cancelled, stopped) = (Arc::clone(&cancel), Arc::clone(&runtime));
        // The first write reaches the host, and then the user gives up.
        let bench = bench(move |request| {
            match stop {
                true => {
                    let scout = lock(&stopped).clone().unwrap();
                    // 单项写与整个批次分别登记。回收工作线程前批次登记不能消失。
                    assert_eq!(scout.inner.gate.running.load(Ordering::SeqCst), 2);
                    assert!(scout.stop(Duration::ZERO).is_err());
                }
                false => cancelled.cancel(),
            }
            Act::Reply(revised(request.id, request.seq, 8))
        });
        *lock(&runtime) = Some(bench.scout.clone());
        let sessions = [bench.pair(3), bench.pair(4), bench.pair(5)];
        let items = sessions.each_ref().map(|session| BatchItem {
            session,
            intent: release(7),
        });
        let results = bench.scout.run_batch(&items, 1, &cancel).unwrap();
        assert!(matches!(results[0].outcome, BatchOutcome::Settled { .. }));
        let reason = stop.then_some(ScoutError::Stopping);
        for result in &results[1..] {
            assert_eq!(result.outcome, BatchOutcome::NotAttempted(reason));
        }
        assert_eq!((bench.connections(4), bench.connections(5)), (0, 0));
        assert_eq!(bench.scout.inner.gate.running.load(Ordering::SeqCst), 0);
        if stop {
            bench.scout.stop(Duration::ZERO).unwrap();
            let skipped = bench.scout.run_batch(&items, 1, &cancel).unwrap();
            assert!(
                skipped
                    .iter()
                    .all(|r| r.outcome == BatchOutcome::NotAttempted(reason))
            );
        }
        *lock(&runtime) = None;
    }
}

/// A write or flush that timed out may have left in part: it ends the connection, and only
/// recovery may send the input again.
#[test]
fn what_could_not_be_sent_is_not_sent_again_by_itself() {
    for fault in [Fault::Write, Fault::Flush] {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        let bench = bench(move |request| {
            lock(&log).push((request.method.clone(), request.connection));
            Act::Reply(match &*request.method {
                "Release" => revised(request.id, request.seq, 8),
                "GetOperation" => not_seen(request.id, request.seq),
                _ => error(request.id, ErrorCode::Busy),
            })
        });
        let session = bench.pair(3);
        let busy = Some(ScoutError::Refused(ErrorCode::Busy));
        assert_eq!(session.get_slot().err(), busy);
        lock(&seen).clear();

        *lock(&bench.fault) = Some(fault);
        assert_eq!(
            session.write(release(7)),
            Ok(WriteReport::Unknown { seq: seq(1) }),
            "{fault:?}"
        );
        assert!(!session.shared().is_connected(), "{fault:?}");
        let release_on = |connection| ("Release".to_owned(), connection);
        // After a failed flush the host has it, but no reply is waited for.
        let sent = match fault {
            Fault::Flush => vec![release_on(1)],
            _ => vec![],
        };
        assert_eq!(*lock(&seen), sent, "{fault:?}");

        // New writes stay blocked, and reads do not bring the old one back.
        assert!(matches!(
            session.write(release(7)),
            Err(ScoutError::Session(_))
        ));
        assert_eq!(session.get_slot().err(), busy);
        assert!(lock(&seen).iter().filter(|s| s.0 == "Release").eq(&sent));
        assert_eq!(
            session.write_state(),
            Ok(WriteState::Unknown { seq: seq(1) })
        );

        // Recovery asks first and then sends the original once.
        lock(&seen).clear();
        assert_eq!(
            session.recover(true),
            Ok(Recovered::Settled {
                seq: seq(1),
                outcome: Outcome::Revised { rev: 8 }
            })
        );
        // GetSlot 已经在第二条连接上绑定并扣额，直接使用该次尝试。
        let asked = ("GetOperation".to_owned(), 2);
        assert_eq!(*lock(&seen), [asked, release_on(2)], "{fault:?}");
    }
}

/// Seen from the sending side alone: however the reply gets lost, the stream was given the
/// write once and nothing after it, not even a part or a try that failed. Neither the calls
/// that follow nor the end of the session offer it again.
#[test]
fn a_write_without_a_reply_was_offered_to_the_stream_once() {
    type Answer = fn(&Request) -> Act;
    let limits = ScoutLimits {
        exchange_timeout: Duration::from_millis(200),
        ..ScoutLimits::default()
    };
    let answers: [(&str, Option<Fault>, Answer); 7] = [
        ("lost", None, |_| Act::Lost),
        ("silent", None, |_| Act::Silent),
        ("cut short", None, |r| {
            Act::Reply(revised(r.id, r.seq, 8)[..9].to_vec())
        }),
        ("bad prefix", None, |_| Act::Reply(vec![0; 4])),
        ("another id", None, |r| {
            Act::Reply(revised(r.id + 1, r.seq, 8))
        }),
        ("write timed out", Some(Fault::Write), |_| Act::Silent),
        ("flush timed out", Some(Fault::Flush), |_| Act::Silent),
    ];
    for (name, fault, answer) in answers {
        let bench = bench_with(limits, &[], move |request| match &*request.method {
            "Release" => answer(request),
            _ => Act::Reply(error(request.id, ErrorCode::Busy)),
        });
        let session = bench.pair(3);
        let busy = Some(ScoutError::Refused(ErrorCode::Busy));
        assert_eq!(session.get_slot().err(), busy, "{name}");
        lock(&bench.offered).clear();

        *lock(&bench.fault) = fault;
        let unknown = Ok(WriteReport::Unknown { seq: seq(1) });
        assert_eq!(session.write(release(7)), unknown, "{name}");
        // One whole frame in a single call, on the connection that was there.
        let offered = std::mem::take(&mut *lock(&bench.offered));
        let [(1, bytes)] = &offered[..] else {
            panic!("{name}: {} calls", offered.len());
        };
        let body = std::str::from_utf8(&bytes[4..]).unwrap();
        assert_eq!(*bytes, frame(body), "{name}");
        assert_eq!(member(body, "method").as_deref(), Some("Release"));
        assert_eq!(member(body, "seq").as_deref(), Some("1"));

        // Nothing of this connects or sends.
        bench.scout.tidy();
        assert!(session.write(release(7)).is_err(), "{name}");
        assert!(lock(&bench.offered).is_empty(), "{name}");
        assert_eq!(bench.connections(3), 1, "{name}");

        // A read connects again and brings only itself.
        assert_eq!(session.get_slot().err(), busy, "{name}");
        let methods: Vec<_> = std::mem::take(&mut *lock(&bench.offered))
            .into_iter()
            .map(|(at, bytes)| {
                let body = std::str::from_utf8(&bytes[4..]).unwrap();
                (at, member(body, "method").unwrap())
            })
            .collect();
        let read = ["BindTarget", "GetSlot"].map(|method| (2, method.to_owned()));
        assert_eq!(methods, read, "{name}");

        bench.scout.stop(LONG).unwrap();
        drop(session);
        assert!(lock(&bench.offered).is_empty(), "{name}");
        assert_eq!(bench.connections(3), 2, "{name}");
    }
}

/// A read or key view that could not be sent ends too, without a second try.
#[test]
fn a_read_that_could_not_be_sent_is_reported() {
    for fault in [Fault::Write, Fault::Flush] {
        let bench = bench(|request| Act::Reply(error(request.id, ErrorCode::Busy)));
        let session = bench.pair(3);
        session.get_slot().unwrap_err();
        *lock(&bench.fault) = Some(fault);
        let timed_out = Some(ScoutError::Exchange(ExchangeError::TimedOut));
        assert_eq!(session.get_slot().err(), timed_out, "{fault:?}");
        assert!(!session.shared().is_connected());
        session.get_slot().unwrap_err();
        *lock(&bench.fault) = Some(fault);
        let mut reveal = RevealBuffer::new();
        let viewed = view(&session, &KeyCancel::new(), &mut reveal);
        assert_eq!(viewed.err(), timed_out, "{fault:?}");
        assert!(!session.shared().is_connected() && reveal.as_bytes().is_empty());
    }
}

/// A host that is slow to take a request is given the whole exchange time.
#[test]
fn a_slow_write_is_not_cut_into_steps() {
    let bench = bench(|request| match request.method.as_str() {
        "GetSlot" => Act::Reply(error(request.id, ErrorCode::Busy)),
        "Release" => Act::Reply(revised(request.id, request.seq, 8)),
        method => panic!("unexpected {method}"),
    });
    let session = bench.pair(3);
    // 先绑定，让一次性慢写故障确实命中 Release。
    assert_eq!(
        session.get_slot().err(),
        Some(ScoutError::Refused(ErrorCode::Busy))
    );
    *lock(&bench.fault) = Some(Fault::Slow(Duration::from_millis(250)));
    assert_eq!(
        settled(session.write(release(7))),
        Outcome::Revised { rev: 8 }
    );
    assert_eq!(bench.connections(3), 1);
}

/// <summary>停止在等待提议锁时超时，旧提议也不能重新交付。</summary>
#[test]
fn stopping_hides_offers_even_before_the_list_is_cleared() {
    let bench = bench(|_| Act::Lost);
    let pairing = bench.scout.begin_pairing(trusted(3)).unwrap();
    let held = bench.scout.inner.offers.lock();
    assert_eq!(
        bench.scout.stop(Duration::ZERO),
        Err(ScoutError::StopTimedOut)
    );
    drop(held);
    assert_eq!(pairing.public_offer(), Err(ScoutError::OfferGone));
    bench.scout.stop(Duration::ZERO).unwrap();
    assert_eq!(bench.waiting_offers(), 0);
}

/// <summary>导入校验跨过最后一毫秒时，不能发布会话。</summary>
#[test]
fn pairing_rechecks_the_deadline_before_consuming_the_offer() {
    let bench = bench(|_| Act::Lost);
    let pairing = bench.scout.begin_pairing(trusted(3)).unwrap();
    let material = approval(&pairing.public_offer().unwrap(), 3, 3);
    let clock = Arc::clone(&bench.clock);
    clock.set(600_999);
    let last = clock.reads.load(Ordering::SeqCst) + 2;
    *lock(&bench.clock.hook) = Some((last, Box::new(move || clock.set(601_000))));
    assert_eq!(
        pairing.complete(&material, None).err(),
        Some(ScoutError::OfferGone)
    );
    assert!(bench.scout.inner.sessions.lock().is_empty());
    assert_eq!(bench.waiting_offers(), 0);
}

/// <summary>普通读取占用最后一次绑定额度，仍可查询，但不能开启第四次尝试。</summary>
#[test]
fn last_paid_binding_can_still_query_without_reconnecting() {
    let bench = bench(|request| match request.method.as_str() {
        "Release" => Act::Lost,
        "GetOperation" if request.connection < 4 => Act::Lost,
        "GetOperation" => Act::Reply(outcome_expired(request.id, request.seq)),
        "GetSlot" => Act::Reply(error(request.id, ErrorCode::Busy)),
        method => panic!("unexpected {method}"),
    });
    let session = bench.pair(3);
    assert_eq!(
        session.write(release(7)),
        Ok(WriteReport::Unknown { seq: seq(1) })
    );
    for _ in 0..2 {
        assert_eq!(
            session.recover(true),
            Ok(Recovered::Unknown { seq: seq(1) })
        );
    }
    assert_eq!(
        session.get_slot().err(),
        Some(ScoutError::Refused(ErrorCode::Busy))
    );
    assert_eq!(session.recovery().unwrap().unwrap().queries_left, 0);
    assert_eq!(
        session.recover(false),
        Ok(Recovered::OutcomeExpired { seq: seq(1) })
    );
    assert_eq!(bench.connections(3), 4);
    assert!(session.recovery().unwrap().is_none());
}

/// <summary>异常持锁退出后，关闭应先清除输入，不再依赖失效的时钟。</summary>
#[test]
fn stop_after_a_clock_panic_does_not_sample_again() {
    let bench = bench(|request| match request.method.as_str() {
        "Release" => Act::Lost,
        _ => Act::Reply(error(request.id, ErrorCode::Busy)),
    });
    let session = bench.pair(3);
    session.write(release(7)).unwrap();
    session.get_slot().unwrap_err();
    bench.clock.panics.store(true, Ordering::SeqCst);
    assert!(catch_unwind(AssertUnwindSafe(|| session.recovery())).is_err());
    let before = bench.clock.reads.load(Ordering::SeqCst);
    bench.clock.panics.store(true, Ordering::SeqCst);
    bench.scout.stop(Duration::ZERO).unwrap();
    assert_eq!(bench.clock.reads.load(Ordering::SeqCst), before);
    assert!(session.shared().is_closed() && !session.shared().is_connected());
    assert!(!session.recovery().unwrap().unwrap().input_retained);
}

/// <summary>首次绑定也受查看时限约束，耗尽预算后不能再发送取钥请求。</summary>
#[test]
fn key_view_deadline_includes_the_initial_bind() {
    let bench = bench(|_| panic!("不应发出取钥请求"));
    let session = bench.pair(3);
    *lock(&bench.fault) = Some(Fault::Slow(Duration::from_millis(100)));
    let mut reveal = RevealBuffer::new();
    let approval = KeyReadApproval {
        read_id: Id16::from_bytes([2; 16]),
        expected_credential_rev: CredentialRev::new(9).unwrap(),
    };
    assert_eq!(
        session.get_key_into(
            approval,
            NonZeroU32::new(10).unwrap(),
            &KeyCancel::new(),
            &mut reveal
        ),
        Err(ScoutError::Exchange(ExchangeError::TimedOut))
    );
    assert!(reveal.is_empty() && !session.shared().is_connected());
}
