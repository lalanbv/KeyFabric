#![forbid(unsafe_code)]

use std::num::NonZeroU64;

const RECOVERY_MS: u64 = 10_000;
const MAX_QUERIES: u8 = 3;
const RETENTION_MS: u64 = 60_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Scope {
    target: u8,
    epoch: u8,
    grant: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    Original,
    Query,
    Replay,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Request {
    scope: Scope,
    connection: u64,
    seq: NonZeroU64,
    kind: Kind,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Intent {
    if_rev: u64,
    tag: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Outcome {
    Applied,
    Conflict,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Error {
    Busy,
    Forbidden,
    Paused,
    SeqGap,
    SeqReuse,
    OutcomeExpired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Reply {
    Complete(Outcome),
    NotSeen,
    OutcomeExpired,
    TopError(Error),
    Lost,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Turn {
    Idle,
    Awaiting(Request),
    ReplayAllowed(Request),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Pending {
    seq: NonZeroU64,
    deadline: u64,
    input: Option<Intent>,
    queries: u8,
    turn: Turn,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Gate {
    Unknown(Pending),
    Refresh(Option<NonZeroU64>),
    Confirm(Option<NonZeroU64>),
    Ready(Option<NonZeroU64>),
}

#[derive(Clone, Copy)]
enum Fence {
    Revoked(Scope),
    Sealed(u8),
}

struct Recovery {
    scope: Scope,
    last_connection: u64,
    now: u64,
    gate: Gate,
}

impl Recovery {
    fn from_unknown(original: Request, input: Intent, started: u64, now: u64) -> Self {
        assert_eq!(original.kind, Kind::Original);
        assert!(now >= started);
        let deadline = started.checked_add(RECOVERY_MS).unwrap_or(started);
        Self {
            scope: original.scope,
            last_connection: original.connection,
            now,
            gate: Gate::Unknown(Pending {
                seq: original.seq,
                deadline,
                input: (now < deadline).then_some(input),
                queries: 0,
                turn: Turn::Idle,
            }),
        }
    }

    fn advance_to(&mut self, now: u64) {
        assert!(now >= self.now);
        self.now = now;
        if let Gate::Unknown(pending) = &mut self.gate {
            if now >= pending.deadline {
                pending.input = None;
                pending.turn = Turn::Idle;
            }
        }
    }

    fn query(&mut self, scope: Scope, connection: u64) -> Option<Request> {
        let Gate::Unknown(pending) = &mut self.gate else {
            return None;
        };
        if scope != self.scope
            || connection <= self.last_connection
            || self.now >= pending.deadline
            || pending.queries == MAX_QUERIES
            || matches!(pending.turn, Turn::Awaiting(_))
        {
            return None;
        }
        let request = Request {
            scope,
            connection,
            seq: pending.seq,
            kind: Kind::Query,
        };
        self.last_connection = connection;
        pending.queries += 1;
        pending.turn = Turn::Awaiting(request);
        Some(request)
    }

    fn abandon_input(&mut self) {
        if let Gate::Unknown(pending) = &mut self.gate {
            pending.input = None;
            if matches!(pending.turn, Turn::ReplayAllowed(_)) {
                pending.turn = Turn::Idle;
            }
        }
    }

    fn disconnect(&mut self, connection: u64) {
        if let Gate::Unknown(pending) = &mut self.gate {
            if matches!(pending.turn, Turn::Awaiting(request) | Turn::ReplayAllowed(request)
                if request.connection == connection)
            {
                pending.turn = Turn::Idle;
                if pending.queries == MAX_QUERIES {
                    pending.input = None;
                }
            }
        }
    }

    fn replay(&mut self) -> Option<(Request, Intent)> {
        let Gate::Unknown(pending) = &mut self.gate else {
            return None;
        };
        let Turn::ReplayAllowed(request) = pending.turn else {
            return None;
        };
        let input = pending.input.take()?;
        pending.turn = Turn::Awaiting(request);
        Some((request, input))
    }

    fn observe(&mut self, request: Request, reply: Reply) -> bool {
        let Gate::Unknown(pending) = &mut self.gate else {
            return false;
        };
        if pending.turn != Turn::Awaiting(request) {
            return false;
        }
        pending.turn = Turn::Idle;
        let next = |seq: NonZeroU64| seq.checked_add(1);
        match (request.kind, reply) {
            (_, Reply::Complete(_)) => self.gate = Gate::Ready(next(pending.seq)),
            (Kind::Query, Reply::OutcomeExpired) => {
                self.gate = Gate::Refresh(next(pending.seq));
            }
            (Kind::Query, Reply::NotSeen) if pending.input.is_some() => {
                pending.turn = Turn::ReplayAllowed(Request {
                    kind: Kind::Replay,
                    ..request
                });
            }
            (Kind::Query, Reply::TopError(Error::Forbidden)) => {
                pending.input = None;
                pending.queries = MAX_QUERIES;
            }
            _ if pending.queries == MAX_QUERIES => pending.input = None,
            _ => {}
        }
        true
    }

    fn repair(&mut self, fence: Fence, approved: Scope) -> bool {
        let old_closed = match fence {
            Fence::Revoked(scope) => scope == self.scope,
            Fence::Sealed(epoch) => epoch == self.scope.epoch && approved.epoch != epoch,
        };
        if !matches!(self.gate, Gate::Unknown(_))
            || !old_closed
            || approved.target != self.scope.target
            || approved == self.scope
        {
            return false;
        }
        self.scope = approved;
        self.gate = Gate::Refresh(NonZeroU64::new(1));
        true
    }

    fn refresh(&mut self, scope: Scope) {
        if let Gate::Refresh(next) = self.gate {
            if scope == self.scope {
                self.gate = Gate::Confirm(next);
            }
        }
    }

    fn confirm_new_intent(&mut self) {
        if let Gate::Confirm(next) = self.gate {
            self.gate = Gate::Ready(next);
        }
    }

    fn next_seq(&self) -> Option<u64> {
        match self.gate {
            Gate::Ready(next) => next.map(NonZeroU64::get),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
struct Record {
    seq: NonZeroU64,
    input: Intent,
    outcome: Outcome,
    expires: u64,
}

struct Ledger {
    scope: Scope,
    grant_expires: u64,
    retention_ms: u64,
    revoked: bool,
    any_write_permission: bool,
    original_permission: bool,
    writes_enabled: bool,
    high_water: u64,
    rev: u64,
    results: [Option<Record>; 8],
}

impl Ledger {
    fn new(scope: Scope) -> Self {
        Self {
            scope,
            grant_expires: 120_000,
            retention_ms: RETENTION_MS,
            revoked: false,
            any_write_permission: true,
            original_permission: true,
            writes_enabled: true,
            high_water: 0,
            rev: 0,
            results: [None; 8],
        }
    }

    fn live(&self, request: Request, now: u64) -> bool {
        request.scope == self.scope && !self.revoked && now < self.grant_expires
    }

    fn retained(&self, seq: NonZeroU64, now: u64) -> Option<Record> {
        self.results
            .iter()
            .flatten()
            .find(|record| record.seq == seq && now < record.expires)
            .copied()
    }

    fn query(&self, request: Request, now: u64) -> Reply {
        assert_eq!(request.kind, Kind::Query);
        if !self.live(request, now) {
            return Reply::TopError(Error::Forbidden);
        }
        if let Some(record) = self.retained(request.seq, now) {
            return if self.original_permission {
                Reply::Complete(record.outcome)
            } else {
                Reply::TopError(Error::Forbidden)
            };
        }
        if !self.any_write_permission {
            return Reply::TopError(Error::Forbidden);
        }
        let seq = request.seq.get();
        if seq <= self.high_water {
            Reply::OutcomeExpired
        } else if self.high_water.checked_add(1) == Some(seq) {
            Reply::NotSeen
        } else {
            Reply::TopError(Error::SeqGap)
        }
    }

    fn submit(&mut self, request: Request, input: Intent, now: u64) -> Reply {
        assert_ne!(request.kind, Kind::Query);
        if !self.live(request, now) || !self.original_permission {
            return Reply::TopError(Error::Forbidden);
        }
        let seq = request.seq.get();
        if seq <= self.high_water {
            return match self.retained(request.seq, now) {
                Some(record) if record.input == input => Reply::Complete(record.outcome),
                Some(_) => Reply::TopError(Error::SeqReuse),
                None => Reply::TopError(Error::OutcomeExpired),
            };
        }
        if !self.writes_enabled {
            return Reply::TopError(Error::Paused);
        }
        if self.high_water.checked_add(1) != Some(seq) {
            return Reply::TopError(Error::SeqGap);
        }
        let Some(slot) = self
            .results
            .iter_mut()
            .find(|slot| slot.is_none_or(|record| now >= record.expires))
        else {
            return Reply::TopError(Error::Busy);
        };
        let outcome = if self.rev == input.if_rev {
            self.rev += 1;
            Outcome::Applied
        } else {
            Outcome::Conflict
        };
        self.high_water = seq;
        *slot = Some(Record {
            seq: request.seq,
            input,
            outcome,
            expires: now
                .saturating_add(self.retention_ms)
                .min(self.grant_expires),
        });
        Reply::Complete(outcome)
    }

    fn revoke(&mut self) -> Fence {
        self.revoked = true;
        self.results.fill(None);
        Fence::Revoked(self.scope)
    }
}

const SCOPE: Scope = Scope {
    target: 1,
    epoch: 1,
    grant: 1,
};
const OTHER: Scope = Scope { grant: 2, ..SCOPE };
const REOPENED: Scope = Scope { epoch: 2, ..SCOPE };
const INPUT: Intent = Intent { if_rev: 0, tag: 1 };

fn original(seq: u64) -> Request {
    Request {
        scope: SCOPE,
        connection: 1,
        seq: NonZeroU64::new(seq).unwrap(),
        kind: Kind::Original,
    }
}

fn recover(seq: u64) -> Recovery {
    Recovery::from_unknown(original(seq), INPUT, 0, 1)
}

#[test]
fn original_and_replay_have_one_effect_in_either_arrival_order() {
    for original_first in [true, false] {
        let mut server = Ledger::new(SCOPE);
        let mut client = recover(1);
        let query = client.query(SCOPE, 2).unwrap();
        assert_eq!(server.query(query, 1), Reply::NotSeen);
        assert!(client.observe(query, Reply::NotSeen));
        assert_eq!(client.next_seq(), None);
        let (replay, input) = client.replay().unwrap();
        assert_eq!((replay.seq, input), (original(1).seq, INPUT));
        assert_eq!(client.replay(), None);

        let order = if original_first {
            [original(1), replay]
        } else {
            [replay, original(1)]
        };
        for request in order {
            let reply = server.submit(request, input, 2);
            assert_eq!(reply, Reply::Complete(Outcome::Applied));
            assert_eq!(client.observe(request, reply), request == replay);
            assert_eq!((server.high_water, server.rev), (1, 1));
        }
        assert_eq!(client.next_seq(), Some(2));
        assert_eq!(
            server.submit(replay, Intent { tag: 2, ..input }, 2),
            Reply::TopError(Error::SeqReuse)
        );
    }
}

#[test]
fn a_replay_top_level_error_cannot_resolve_the_original() {
    for error in [Error::Busy, Error::Forbidden, Error::OutcomeExpired] {
        let mut server = Ledger::new(SCOPE);
        let mut client = recover(1);
        let query = client.query(SCOPE, 2).unwrap();
        assert!(client.observe(query, server.query(query, 1)));
        let (replay, _) = client.replay().unwrap();
        assert!(client.observe(replay, Reply::TopError(error)));
        assert_eq!(client.next_seq(), None);
        assert_eq!(client.replay(), None);
        assert_eq!(
            server.submit(original(1), INPUT, 2),
            Reply::Complete(Outcome::Applied)
        );
        let query = client.query(SCOPE, 3).unwrap();
        assert!(client.observe(query, server.query(query, 2)));
        assert_eq!(client.next_seq(), Some(2));
    }
}

#[test]
fn query_replies_are_bound_to_the_current_target_connection_and_sequence() {
    let mut client = recover(1);
    assert_eq!(client.query(OTHER, 2), None);
    assert_eq!(client.query(REOPENED, 2), None);
    assert_eq!(client.query(Scope { target: 2, ..SCOPE }, 2), None);
    let stale = client.query(SCOPE, 2).unwrap();
    client.disconnect(2);
    assert_eq!(client.query(SCOPE, 2), None);
    let current = client.query(SCOPE, 3).unwrap();
    for request in [
        original(1),
        stale,
        Request {
            seq: original(2).seq,
            ..current
        },
        Request {
            scope: OTHER,
            ..current
        },
        Request {
            scope: REOPENED,
            ..current
        },
    ] {
        assert!(!client.observe(request, Reply::Complete(Outcome::Applied)));
        assert_eq!(client.next_seq(), None);
    }
    assert!(client.observe(current, Reply::TopError(Error::Forbidden)));
    assert_eq!(client.query(SCOPE, 4), None);
    assert_eq!(client.replay(), None);
    assert_eq!(client.next_seq(), None);
}

#[test]
fn recovery_budget_cannot_be_reset_by_traffic_or_reconnect() {
    let mut client = recover(1);
    for connection in 2..=4 {
        let query = client.query(SCOPE, connection).unwrap();
        let reply = if connection == 4 {
            Reply::NotSeen
        } else {
            Reply::Lost
        };
        assert!(client.observe(query, reply));
    }
    assert_eq!(client.query(SCOPE, 5), None);
    let (replay, _) = client.replay().unwrap();
    assert!(client.observe(replay, Reply::Lost));
    assert_eq!(client.replay(), None);
    assert_eq!(client.query(SCOPE, 6), None);
    assert_eq!(client.next_seq(), None);

    let mut client = recover(1);
    client.advance_to(RECOVERY_MS - 1);
    let query = client.query(SCOPE, 2).unwrap();
    assert!(client.observe(query, Reply::NotSeen));
    client.advance_to(RECOVERY_MS);
    assert_eq!(client.replay(), None);
    assert_eq!(client.query(SCOPE, 3), None);
    assert_eq!(client.next_seq(), None);

    let mut client = recover(1);
    let query = client.query(SCOPE, 2).unwrap();
    client.advance_to(RECOVERY_MS);
    assert!(!client.observe(query, Reply::Complete(Outcome::Applied)));
    assert_eq!(client.next_seq(), None);

    let start = u64::MAX - 1;
    let mut client = Recovery::from_unknown(original(1), INPUT, start, start);
    assert_eq!(client.query(SCOPE, 2), None);
}

#[test]
fn disconnect_after_not_seen_requires_a_new_query_before_replay() {
    let mut client = recover(1);
    let query = client.query(SCOPE, 2).unwrap();
    assert!(client.observe(query, Reply::NotSeen));
    client.disconnect(2);
    assert_eq!(client.replay(), None);
    let rebound = client.query(SCOPE, 3).unwrap();
    assert!(client.observe(rebound, Reply::NotSeen));
    assert_eq!(client.replay().unwrap().0.connection, 3);
}

#[test]
fn abandoned_input_stays_blocked_until_fenced_repair_and_new_confirmation() {
    for old_write_first in [true, false] {
        let mut server = Ledger::new(SCOPE);
        let mut client = recover(1);
        let query = client.query(SCOPE, 2).unwrap();
        assert!(client.observe(query, server.query(query, 1)));
        client.abandon_input();
        assert_eq!(client.replay(), None);
        assert_eq!(client.next_seq(), None);
        assert!(!client.repair(Fence::Revoked(OTHER), OTHER));
        assert!(!client.repair(Fence::Sealed(REOPENED.epoch), OTHER));
        if old_write_first {
            assert_eq!(
                server.submit(original(1), INPUT, 2),
                Reply::Complete(Outcome::Applied)
            );
        }
        let fence = server.revoke();
        assert_eq!(
            server.submit(original(1), INPUT, 3),
            Reply::TopError(Error::Forbidden)
        );
        assert_eq!(server.query(query, 3), Reply::TopError(Error::Forbidden));
        assert_eq!(server.rev, u64::from(old_write_first));
        assert!(!client.repair(fence, SCOPE));
        assert!(!client.repair(fence, Scope { target: 2, ..OTHER }));
        assert!(client.repair(fence, OTHER));
        assert!(!client.observe(query, Reply::Complete(Outcome::Applied)));
        client.refresh(SCOPE);
        client.confirm_new_intent();
        assert_eq!(client.next_seq(), None);
        client.refresh(OTHER);
        assert_eq!(client.next_seq(), None);
        client.confirm_new_intent();
        assert_eq!(client.next_seq(), Some(1));
    }

    let mut client = recover(1);
    assert!(!client.repair(Fence::Sealed(SCOPE.epoch), OTHER));
    assert!(client.repair(Fence::Sealed(SCOPE.epoch), REOPENED));
    assert_eq!(client.next_seq(), None);
}

#[test]
fn retained_outcomes_require_current_permissions_and_ignore_the_pause() {
    let mut server = Ledger::new(SCOPE);
    let old = original(1);
    let query = Request {
        kind: Kind::Query,
        ..old
    };
    assert_eq!(
        server.submit(old, INPUT, 0),
        Reply::Complete(Outcome::Applied)
    );
    server.writes_enabled = false;
    assert_eq!(server.query(query, 1), Reply::Complete(Outcome::Applied));
    assert_eq!(
        server.submit(old, INPUT, 1),
        Reply::Complete(Outcome::Applied)
    );
    assert_eq!(
        server.submit(original(2), INPUT, 1),
        Reply::TopError(Error::Paused)
    );
    server.original_permission = false;
    assert_eq!(server.query(query, 1), Reply::TopError(Error::Forbidden));
    assert_eq!(
        server.submit(old, INPUT, 1),
        Reply::TopError(Error::Forbidden)
    );
    assert_eq!(server.query(query, RETENTION_MS), Reply::OutcomeExpired);
    assert_eq!(
        server.query(
            Request {
                seq: original(3).seq,
                ..query
            },
            RETENTION_MS
        ),
        Reply::TopError(Error::SeqGap)
    );
    server.any_write_permission = false;
    assert_eq!(
        server.query(query, RETENTION_MS),
        Reply::TopError(Error::Forbidden)
    );

    let mut server = Ledger::new(SCOPE);
    server.grant_expires = 2;
    assert_eq!(
        server.submit(old, INPUT, 0),
        Reply::Complete(Outcome::Applied)
    );
    assert_eq!(server.query(query, 1), Reply::Complete(Outcome::Applied));
    assert_eq!(server.query(query, 2), Reply::TopError(Error::Forbidden));
}

#[test]
fn expired_outcome_requires_refresh_and_confirmation_and_never_wraps() {
    let mut server = Ledger::new(SCOPE);
    server.retention_ms = 2_000;
    assert_eq!(
        server.submit(original(1), INPUT, 0),
        Reply::Complete(Outcome::Applied)
    );
    let mut client = recover(1);
    let query = client.query(SCOPE, 2).unwrap();
    client.advance_to(2_000);
    assert_eq!(
        server.query(query, 1_999),
        Reply::Complete(Outcome::Applied)
    );
    assert_eq!(server.query(query, 2_000), Reply::OutcomeExpired);
    assert_eq!(
        server.submit(original(1), INPUT, 2_000),
        Reply::TopError(Error::OutcomeExpired)
    );
    assert!(client.observe(query, server.query(query, 2_000)));
    client.confirm_new_intent();
    assert_eq!(client.next_seq(), None);
    client.refresh(SCOPE);
    assert_eq!(client.next_seq(), None);
    client.confirm_new_intent();
    assert_eq!(client.next_seq(), Some(2));

    let final_seq = u64::MAX;
    let mut server = Ledger::new(SCOPE);
    server.high_water = final_seq - 1;
    let mut client = recover(final_seq);
    let query = client.query(SCOPE, 2).unwrap();
    assert_eq!(server.query(query, 1), Reply::NotSeen);
    assert_eq!(
        server.submit(original(final_seq), INPUT, 2),
        Reply::Complete(Outcome::Applied)
    );
    assert_eq!(server.high_water, final_seq);
    assert!(client.observe(query, server.query(query, 2)));
    assert_eq!(client.gate, Gate::Ready(None));
    assert_eq!(client.next_seq(), None);
}

#[test]
fn full_result_pool_does_not_consume_a_sequence_but_business_conflict_does() {
    let mut server = Ledger::new(SCOPE);
    for seq in 1..=8 {
        let input = Intent {
            if_rev: seq - 1,
            ..INPUT
        };
        assert_eq!(
            server.submit(original(seq), input, 0),
            Reply::Complete(Outcome::Applied)
        );
    }
    assert_eq!(
        server.submit(original(9), INPUT, RETENTION_MS - 1),
        Reply::TopError(Error::Busy)
    );
    assert_eq!((server.high_water, server.rev), (8, 8));
    let mut client = Recovery::from_unknown(original(9), INPUT, RETENTION_MS - 1, RETENTION_MS);
    let query = client.query(SCOPE, 2).unwrap();
    assert!(client.observe(query, server.query(query, RETENTION_MS)));
    let (replay, input) = client.replay().unwrap();
    let reply = server.submit(replay, input, RETENTION_MS);
    assert_eq!(reply, Reply::Complete(Outcome::Conflict));
    assert_eq!((server.high_water, server.rev), (9, 8));
    assert!(client.observe(replay, reply));
    assert_eq!(client.next_seq(), Some(10));
}
