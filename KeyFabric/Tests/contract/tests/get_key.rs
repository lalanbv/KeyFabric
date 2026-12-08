#![forbid(unsafe_code)]

// Offline decisions for the GetKey contract. Time, identity, capacity and framing
// are supplied by the test, so each case has a fixed order and no platform I/O.
const MAX_KEY_BYTES: usize = 4096;
const APPROVAL_WINDOW_MS: u64 = 30_000;
const KEY: &[u8; 13] = b"synthetic-key";

#[derive(Clone, Copy, Eq, PartialEq)]
struct Scope {
    target: [u8; 4],
    grant: u8,
    certificate: u8,
}

#[derive(Clone, Copy)]
struct Approval {
    scope: Scope,
    read_id: u8,
    policy_rev: u64,
    credential_rev: u64,
    deadline: u64,
}

#[derive(Clone, Copy)]
struct Request {
    scope: Scope,
    read_id: u8,
    credential_rev: u64,
    connection: u8,
}

struct PreparedRead {
    approval: Approval,
    connection: u8,
    bytes: [u8; KEY.len()],
    available: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Rejection {
    Forbidden,
    Busy,
}

struct Host {
    scope: Scope,
    connection: u8,
    public: bool,
    get_key_enabled: bool,
    get_key_capability: bool,
    organization_allows: bool,
    policy_rev: u64,
    credential_rev: Option<u64>,
    grant_deadline: Option<u64>,
    lease_deadline: Option<u64>,
    approval: Option<Approval>,
    response_available: bool,
    audit_available: bool,
    audit_entries: usize,
    closed_connection: Option<u8>,
}

impl Host {
    fn new() -> Self {
        Self {
            scope: Scope {
                target: [1, 2, 3, 4],
                grant: 5,
                certificate: 6,
            },
            connection: 7,
            public: true,
            get_key_enabled: true,
            get_key_capability: true,
            organization_allows: true,
            policy_rev: 8,
            credential_rev: Some(9),
            grant_deadline: Some(60_000),
            lease_deadline: None,
            approval: None,
            response_available: true,
            audit_available: true,
            audit_entries: 0,
            closed_connection: None,
        }
    }

    fn approve(&mut self, now: u64) -> Request {
        let grant_deadline = self.grant_deadline.unwrap();
        let deadline = (now + APPROVAL_WINDOW_MS)
            .min(grant_deadline)
            .min(self.lease_deadline.unwrap_or(grant_deadline));
        let approval = Approval {
            scope: self.scope,
            read_id: 10,
            policy_rev: self.policy_rev,
            credential_rev: self.credential_rev.unwrap(),
            deadline,
        };
        self.approval = Some(approval);
        Request {
            scope: approval.scope,
            read_id: approval.read_id,
            credential_rev: approval.credential_rev,
            connection: self.connection,
        }
    }

    fn allowed(&self, approval: Approval, now: u64) -> bool {
        self.public
            && self.get_key_enabled
            && self.get_key_capability
            && self.organization_allows
            && approval.scope == self.scope
            && approval.policy_rev == self.policy_rev
            && Some(approval.credential_rev) == self.credential_rev
            && now < approval.deadline
            && self.grant_deadline.is_some_and(|deadline| now < deadline)
            && self.lease_deadline.is_none_or(|deadline| now < deadline)
    }

    fn commit(&mut self, request: Request, now: u64) -> Result<PreparedRead, Rejection> {
        let approval = self.approval.ok_or(Rejection::Forbidden)?;
        if request.scope != approval.scope
            || request.read_id != approval.read_id
            || request.credential_rev != approval.credential_rev
            || request.connection != self.connection
            || !self.allowed(approval, now)
        {
            return Err(Rejection::Forbidden);
        }
        if !self.response_available || !self.audit_available {
            return Err(Rejection::Busy);
        }

        self.approval = None;
        self.audit_entries += 1;
        Ok(PreparedRead {
            approval,
            connection: request.connection,
            bytes: *KEY,
            available: true,
        })
    }

    fn handoff(&mut self, prepared: &mut PreparedRead, now: u64) -> Option<[u8; KEY.len()]> {
        if !std::mem::take(&mut prepared.available) {
            return None;
        }
        if prepared.connection != self.connection || !self.allowed(prepared.approval, now) {
            prepared.bytes.fill(0);
            self.closed_connection = Some(prepared.connection);
            return None;
        }

        Some(std::mem::take(&mut prepared.bytes))
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct ReadContext {
    session: u8,
    connection: u8,
    request_id: u64,
    credential_rev: u64,
}

const VIEW: ReadContext = ReadContext {
    session: 1,
    connection: 7,
    request_id: 2,
    credential_rev: 9,
};

struct Scout {
    output: Vec<u8>,
    frames: usize,
    session_open: bool,
    pending: Option<(ReadContext, u64)>,
}

impl Scout {
    fn new(output_len: usize) -> Self {
        Self {
            output: vec![0xff; output_len],
            frames: 0,
            session_open: true,
            pending: None,
        }
    }

    fn begin(&mut self, context: ReadContext, deadline: u64) -> bool {
        self.output.fill(0);
        if !self.session_open || self.output.len() < MAX_KEY_BYTES {
            return false;
        }
        self.frames += 1;
        self.pending = Some((context, deadline));
        true
    }

    fn cancel_view(&mut self) {
        self.pending = None;
    }

    fn close_session(&mut self) {
        self.session_open = false;
        self.cancel_view();
    }

    fn receive(
        &mut self,
        context: ReadContext,
        now: u64,
        complete: bool,
        response: &mut [u8],
    ) -> Option<usize> {
        let pending = self.pending.take();
        let complete_key = complete && (1..=MAX_KEY_BYTES).contains(&response.len());
        let length = pending
            .filter(|&(expected, deadline)| complete_key && expected == context && now < deadline)
            .map(|_| {
                self.output[..response.len()].copy_from_slice(response);
                response.len()
            });
        response.fill(0);
        length
    }
}

#[test]
fn short_output_is_cleared_without_a_request_or_key_length() {
    let mut scout = Scout::new(MAX_KEY_BYTES - 1);
    assert!(!scout.begin(VIEW, 100));
    assert_eq!(scout.frames, 0);
    assert!(scout.pending.is_none());
    assert!(scout.output.iter().all(|&byte| byte == 0));
}

#[test]
fn unauthorized_or_expired_read_is_forbidden_even_when_audit_is_full() {
    let mut host = Host::new();
    let request = host.approve(0);
    host.audit_available = false;

    host.public = false;
    assert_eq!(host.commit(request, 0).err(), Some(Rejection::Forbidden));
    host.public = true;
    host.get_key_enabled = false;
    assert_eq!(host.commit(request, 0).err(), Some(Rejection::Forbidden));
    host.get_key_enabled = true;
    host.get_key_capability = false;
    assert_eq!(host.commit(request, 0).err(), Some(Rejection::Forbidden));
    host.get_key_capability = true;

    for scope in [
        Scope {
            target: [1, 2, 3, 5],
            ..request.scope
        },
        Scope {
            grant: 99,
            ..request.scope
        },
        Scope {
            certificate: 99,
            ..request.scope
        },
    ] {
        let mismatched = Request { scope, ..request };
        assert_eq!(host.commit(mismatched, 0).err(), Some(Rejection::Forbidden));
    }
    for mismatched in [
        Request {
            read_id: 99,
            ..request
        },
        Request {
            credential_rev: 99,
            ..request
        },
        Request {
            connection: 99,
            ..request
        },
    ] {
        assert_eq!(host.commit(mismatched, 0).err(), Some(Rejection::Forbidden));
    }
    assert_eq!(
        host.commit(request, APPROVAL_WINDOW_MS).err(),
        Some(Rejection::Forbidden)
    );
    assert_eq!(host.audit_entries, 0);
}

#[test]
fn capacity_failure_leaves_approval_available_for_one_commit() {
    let mut host = Host::new();
    let request = host.approve(0);
    host.response_available = false;
    assert_eq!(host.commit(request, 1).err(), Some(Rejection::Busy));
    host.response_available = true;
    host.audit_available = false;
    assert_eq!(host.commit(request, 2).err(), Some(Rejection::Busy));
    assert_eq!(host.audit_entries, 0);
    assert!(host.approval.is_some());

    host.audit_available = true;
    let mut prepared = host.commit(request, 3).unwrap();
    assert!(host.approval.is_none());
    assert_eq!(host.commit(request, 3).err(), Some(Rejection::Forbidden));
    assert_eq!(host.handoff(&mut prepared, 4), Some(*KEY));
    assert_eq!(prepared.bytes, [0; KEY.len()]);
    assert_eq!(host.handoff(&mut prepared, 5), None);
    assert_eq!(host.audit_entries, 1);
}

#[test]
fn original_deadline_bounds_commit_and_handoff_after_renewal() {
    for (grant, lease, deadline) in [
        (60_000, None, 30_010),
        (20_000, None, 20_000),
        (60_000, Some(15_000), 15_000),
    ] {
        let mut host = Host::new();
        host.grant_deadline = Some(grant);
        host.lease_deadline = lease;
        let request = host.approve(10);
        assert_eq!(host.approval.unwrap().deadline, deadline);
        let mut prepared = host.commit(request, deadline - 1).unwrap();
        host.grant_deadline = Some(90_000);
        host.lease_deadline = lease.map(|_| 90_000);

        assert_eq!(host.handoff(&mut prepared, deadline), None);
        assert_eq!(prepared.bytes, [0; KEY.len()]);
        assert_eq!(host.closed_connection, Some(request.connection));
        assert_eq!(
            host.commit(request, deadline).err(),
            Some(Rejection::Forbidden)
        );
        assert_eq!(host.audit_entries, 1);
    }
}

#[test]
fn invalidation_before_handoff_cleans_up_without_restoring_approval() {
    let invalidate: [fn(&mut Host); 6] = [
        |host| host.public = false,
        |host| host.policy_rev += 1,
        |host| host.credential_rev = Some(10),
        |host| host.grant_deadline = None,
        |host| host.connection += 1,
        |host| host.organization_allows = false,
    ];
    for invalidate in invalidate {
        let mut host = Host::new();
        let request = host.approve(0);
        let mut prepared = host.commit(request, 1).unwrap();
        invalidate(&mut host);

        assert_eq!(host.handoff(&mut prepared, 2), None);
        assert_eq!(prepared.bytes, [0; KEY.len()]);
        assert_eq!(host.closed_connection, Some(request.connection));
        assert!(host.approval.is_none());
        assert_eq!(host.audit_entries, 1);
    }
}

#[test]
fn unrelated_late_or_incomplete_responses_clear_without_delivery_or_retry() {
    let invalid_responses = [
        (
            ReadContext {
                session: 99,
                ..VIEW
            },
            1,
            true,
        ),
        (
            ReadContext {
                connection: 99,
                ..VIEW
            },
            1,
            true,
        ),
        (
            ReadContext {
                request_id: 99,
                ..VIEW
            },
            1,
            true,
        ),
        (
            ReadContext {
                credential_rev: 99,
                ..VIEW
            },
            1,
            true,
        ),
        (VIEW, 100, true),
        (VIEW, 1, false),
    ];
    for (context, now, complete) in invalid_responses {
        let mut scout = Scout::new(MAX_KEY_BYTES);
        assert!(scout.begin(VIEW, 100));
        let mut response = *KEY;
        assert_eq!(scout.receive(context, now, complete, &mut response), None);
        assert_eq!(response, [0; KEY.len()]);
        assert!(scout.output.iter().all(|&byte| byte == 0));
        assert_eq!(scout.frames, 1);
    }
}

#[test]
fn cancelling_the_view_or_closing_the_session_disables_delivery() {
    let abort: [fn(&mut Scout); 2] = [Scout::cancel_view, Scout::close_session];
    for abort in abort {
        let mut scout = Scout::new(MAX_KEY_BYTES);
        assert!(scout.begin(VIEW, 100));
        abort(&mut scout);
        let mut response = *KEY;
        assert_eq!(scout.receive(VIEW, 1, true, &mut response), None);
        assert_eq!(response, [0; KEY.len()]);
        assert!(scout.output.iter().all(|&byte| byte == 0));
        assert_eq!(scout.frames, 1);
    }
}

#[test]
fn complete_correlated_response_delivers_once() {
    let mut scout = Scout::new(MAX_KEY_BYTES);
    assert!(scout.begin(VIEW, 100));
    let mut response = *KEY;
    assert_eq!(
        scout.receive(VIEW, 99, true, &mut response),
        Some(KEY.len())
    );
    assert_eq!(&scout.output[..KEY.len()], KEY);
    assert!(scout.output[KEY.len()..].iter().all(|&byte| byte == 0));
    assert_eq!(response, [0; KEY.len()]);

    let mut duplicate = [b'x'; KEY.len()];
    assert_eq!(scout.receive(VIEW, 99, true, &mut duplicate), None);
    assert_eq!(duplicate, [0; KEY.len()]);
    assert_eq!(&scout.output[..KEY.len()], KEY);
    assert_eq!(scout.frames, 1);
}
