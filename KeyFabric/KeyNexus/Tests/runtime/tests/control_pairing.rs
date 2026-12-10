#![forbid(unsafe_code)]

// Deterministic host decisions using synthetic identities and exact times.
// Listener verification, certificate verification, and local user confirmation
// are supplied by the fixture. No transport or secret buffers are used.
const CONFIRMATION_MS: u64 = 60_000;
const MAX_GRANT_TTL_MS: u64 = 3_600_000;
const MAX_USED_IDENTITIES: usize = 2_048;
const MAX_SLOT_GRANTS: usize = 8;
const MAX_GRANTS: usize = 128;
const MAX_PREBIND: usize = 4;
const MAX_BOUND: usize = 12;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Runtime {
    instance: u8,
    epoch: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Target {
    runtime: Runtime,
    profile: u8,
    slot: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Offer {
    runtime: Runtime,
    id: u16,
    client_leaf: u16,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Capabilities {
    inspect: bool,
    get_key: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Confirmation {
    ticket: u16,
    offer: Offer,
    target: Target,
    rev: u64,
    deadline: u64,
    grant_ttl_ms: u64,
    capabilities: Capabilities,
    binding_confirmed: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Grant {
    id: u16,
    target: Target,
    offer: Offer,
    expires: u64,
    capabilities: Capabilities,
}

#[derive(Clone, Copy)]
struct VerifiedPeer {
    runtime: Runtime,
    leaf: u16,
}

#[derive(Clone, Copy)]
struct BoundConnection {
    connection: u16,
    target: Target,
    grant_id: u16,
    peer: VerifiedPeer,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Method {
    BindTarget,
    Inspect,
    GetKey,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Rejection {
    // No wire response is sent.
    Closed,
    Forbidden,
    Busy,
    LimitExceeded,
    Unavailable,
}

struct Control {
    target: Target,
    open: bool,
    listener_ready: bool,
    public: bool,
    discover: bool,
    pair: bool,
    allowed: Capabilities,
    rev: u64,
    confirmation: Option<Confirmation>,
    used_offers: Vec<Offer>,
    max_used: usize,
    grants: Vec<Grant>,
    pending_connections: Vec<u16>,
    bound_connections: Vec<BoundConnection>,
}

impl Control {
    fn new(target: Target) -> Self {
        Self {
            target,
            open: true,
            listener_ready: false,
            public: true,
            discover: true,
            pair: true,
            allowed: Capabilities {
                inspect: true,
                get_key: true,
            },
            rev: 0,
            confirmation: None,
            used_offers: Vec::new(),
            max_used: MAX_USED_IDENTITIES,
            grants: Vec::new(),
            pending_connections: Vec::new(),
            bound_connections: Vec::new(),
        }
    }

    fn ready_listener(&mut self, prepared: Runtime) -> Result<(), Rejection> {
        if !self.open || prepared != self.target.runtime {
            return Err(Rejection::Unavailable);
        }
        self.listener_ready = true;
        Ok(())
    }

    fn candidate(&self, prepared: Runtime) -> Option<Runtime> {
        (self.open
            && self.listener_ready
            && self.public
            && self.discover
            && prepared == self.target.runtime)
            .then_some(prepared)
    }

    fn stop(&mut self) {
        self.open = false;
        self.listener_ready = false;
        self.confirmation = None;
    }

    fn clear_stale_confirmation(&mut self, now: u64) {
        if self.confirmation.is_some_and(|pending| {
            now >= pending.deadline
                || pending.rev != self.rev
                || pending.target != self.target
                || pending.offer.runtime != self.target.runtime
        }) {
            self.confirmation = None;
        }
    }

    fn import_offer(
        &mut self,
        ticket: u16,
        offer: Offer,
        now: u64,
    ) -> Result<Confirmation, Rejection> {
        if !self.open || !self.listener_ready {
            return Err(Rejection::Unavailable);
        }
        self.clear_stale_confirmation(now);
        if offer.runtime != self.target.runtime {
            return Err(Rejection::Forbidden);
        }
        if self.confirmation.is_some() {
            return Err(Rejection::Busy);
        }
        let confirmation = Confirmation {
            ticket,
            offer,
            target: self.target,
            rev: self.rev,
            deadline: now
                .checked_add(CONFIRMATION_MS)
                .ok_or(Rejection::Unavailable)?,
            grant_ttl_ms: MAX_GRANT_TTL_MS,
            capabilities: Capabilities {
                inspect: true,
                get_key: false,
            },
            binding_confirmed: false,
        };
        self.confirmation = Some(confirmation);
        Ok(confirmation)
    }

    fn cancel_confirmation(&mut self, expected: Confirmation) {
        if self.confirmation == Some(expected) {
            self.confirmation = None;
        }
    }

    fn approve(
        &mut self,
        confirmation: Confirmation,
        grant_id: u16,
        now: u64,
        material_reserved: bool,
    ) -> Result<Grant, Rejection> {
        if !self.open || !self.listener_ready {
            return Err(Rejection::Unavailable);
        }
        self.clear_stale_confirmation(now);
        if self.confirmation != Some(confirmation) {
            return Err(Rejection::Forbidden);
        }
        if !self.pair
            || !self.capabilities_allowed(confirmation.capabilities)
            || (confirmation.capabilities.get_key && !confirmation.binding_confirmed)
            || self.used_offers.iter().any(|used| {
                used.id == confirmation.offer.id
                    || used.client_leaf == confirmation.offer.client_leaf
            })
        {
            self.confirmation = None;
            return Err(Rejection::Forbidden);
        }
        self.check_approval_capacity(now)?;
        if !material_reserved {
            return Err(Rejection::Busy);
        }
        let expires = now
            .checked_add(confirmation.grant_ttl_ms)
            .ok_or(Rejection::Unavailable)?;
        let grant = Grant {
            id: grant_id,
            target: confirmation.target,
            offer: confirmation.offer,
            expires,
            capabilities: confirmation.capabilities,
        };
        self.used_offers.push(grant.offer);
        self.grants.push(grant);
        self.confirmation = None;
        self.rev += 1;
        Ok(grant)
    }

    fn check_approval_capacity(&self, now: u64) -> Result<(), Rejection> {
        let live = self.grants.iter().filter(|grant| now < grant.expires);
        if self.used_offers.len() >= self.max_used
            || live.clone().count() >= MAX_GRANTS
            || live.filter(|grant| grant.target == self.target).count() >= MAX_SLOT_GRANTS
        {
            return Err(Rejection::LimitExceeded);
        }
        Ok(())
    }

    fn capabilities_allowed(&self, capabilities: Capabilities) -> bool {
        (!capabilities.inspect || self.allowed.inspect)
            && (!capabilities.get_key || (self.public && self.allowed.get_key))
    }

    fn redeliver(&self, original: Grant, trusted: bool, now: u64) -> Option<Grant> {
        (trusted
            && self.open
            && self.listener_ready
            && original.target == self.target
            && now < original.expires
            && self.capabilities_allowed(original.capabilities)
            && self.grants.contains(&original))
        .then_some(original)
    }

    fn revoke(&mut self, id: u16) {
        if let Some(index) = self
            .grants
            .iter()
            .position(|grant| grant.id == id && grant.target == self.target)
        {
            self.grants.swap_remove(index);
            self.confirmation = None;
            self.rev += 1;
        }
    }

    fn accept(&mut self, connection: u16) -> Result<(), Rejection> {
        if !self.open || !self.listener_ready {
            return Err(Rejection::Unavailable);
        }
        if self.pending_connections.len() == MAX_PREBIND {
            return Err(Rejection::Closed);
        }
        self.pending_connections.push(connection);
        Ok(())
    }

    fn first_request(
        &mut self,
        connection: u16,
        peer: Option<VerifiedPeer>,
        method: Method,
        target: Target,
        grant_id: u16,
        now: u64,
    ) -> Result<(), Rejection> {
        let pending = self
            .pending_connections
            .iter()
            .position(|value| *value == connection)
            .ok_or(Rejection::Closed)?;
        self.pending_connections.swap_remove(pending);
        let peer = peer.ok_or(Rejection::Closed)?;
        if method != Method::BindTarget {
            return Err(Rejection::Closed);
        }
        self.authorized_grant(peer, target, grant_id, now)?;
        if self.bound_connections.len() == MAX_BOUND
            || self
                .bound_connections
                .iter()
                .any(|bound| bound.grant_id == grant_id)
        {
            return Err(Rejection::Busy);
        }
        self.bound_connections.push(BoundConnection {
            connection,
            target,
            grant_id,
            peer,
        });
        Ok(())
    }

    fn authorized_grant(
        &self,
        peer: VerifiedPeer,
        target: Target,
        grant_id: u16,
        now: u64,
    ) -> Result<&Grant, Rejection> {
        if !self.open || !self.listener_ready {
            return Err(Rejection::Unavailable);
        }
        self.grants
            .iter()
            .find(|grant| {
                grant.id == grant_id
                    && grant.target == target
                    && target.runtime == self.target.runtime
                    && peer.runtime == target.runtime
                    && grant.offer.client_leaf == peer.leaf
                    && now < grant.expires
            })
            .ok_or(Rejection::Forbidden)
    }

    // This is the method capability gate. A GetKey request still needs its
    // separate one-time read approval and delivery checks.
    fn method_allowed(
        &self,
        connection: u16,
        target: Target,
        grant_id: u16,
        method: Method,
        now: u64,
    ) -> Result<(), Rejection> {
        let bound = self
            .bound_connections
            .iter()
            .find(|bound| {
                bound.connection == connection
                    && bound.target == target
                    && bound.grant_id == grant_id
            })
            .ok_or(Rejection::Forbidden)?;
        let grant = self.authorized_grant(bound.peer, target, grant_id, now)?;
        let allowed = match method {
            Method::BindTarget => false,
            Method::Inspect => self.allowed.inspect && grant.capabilities.inspect,
            Method::GetKey => self.public && self.allowed.get_key && grant.capabilities.get_key,
        };
        allowed.then_some(()).ok_or(Rejection::Forbidden)
    }
}

const TARGET: Target = Target {
    runtime: Runtime {
        instance: 1,
        epoch: 2,
    },
    profile: 3,
    slot: 4,
};
const OFFER: Offer = Offer {
    runtime: TARGET.runtime,
    id: 5,
    client_leaf: 6,
};

fn ready() -> Control {
    let mut control = Control::new(TARGET);
    control.ready_listener(TARGET.runtime).unwrap();
    control
}

fn verified_peer(offer: Offer) -> Option<VerifiedPeer> {
    Some(VerifiedPeer {
        runtime: offer.runtime,
        leaf: offer.client_leaf,
    })
}

#[test]
fn publication_requires_listener_public_discovery_and_the_exact_open_runtime() {
    let mut host = Control::new(TARGET);
    assert_eq!(host.candidate(TARGET.runtime), None);
    host.ready_listener(TARGET.runtime).unwrap();
    let external_candidate = host.candidate(TARGET.runtime).unwrap();
    host.discover = false;
    assert_eq!(host.candidate(TARGET.runtime), None);
    host.discover = true;
    host.public = false;
    assert_eq!(host.candidate(TARGET.runtime), None);

    // Discovery has no effect on the first authenticated binding decision.
    host.accept(1).unwrap();
    assert_eq!(
        host.first_request(1, verified_peer(OFFER), Method::BindTarget, TARGET, 1, 0),
        Err(Rejection::Forbidden)
    );
    host.stop();
    assert_eq!(
        host.ready_listener(external_candidate),
        Err(Rejection::Unavailable)
    );
    assert_eq!(host.accept(1), Err(Rejection::Unavailable));

    let replacement = Target {
        runtime: Runtime {
            instance: 7,
            epoch: 8,
        },
        ..TARGET
    };
    let mut reopened = Control::new(replacement);
    assert_eq!(
        reopened.ready_listener(external_candidate),
        Err(Rejection::Unavailable)
    );
    reopened.ready_listener(replacement.runtime).unwrap();
    assert_eq!(reopened.candidate(external_candidate), None);
    assert_eq!(
        reopened.candidate(replacement.runtime),
        Some(replacement.runtime)
    );
}

#[test]
fn importing_an_offer_needs_the_current_runtime_and_preserves_live_confirmation() {
    let mut host = ready();
    for runtime in [
        Runtime {
            instance: 9,
            ..TARGET.runtime
        },
        Runtime {
            epoch: 9,
            ..TARGET.runtime
        },
    ] {
        let wrong_runtime = Offer { runtime, ..OFFER };
        assert_eq!(
            host.import_offer(1, wrong_runtime, 0),
            Err(Rejection::Forbidden)
        );
        assert!(host.confirmation.is_none());
    }
    let original = host.import_offer(1, OFFER, 0).unwrap();
    let next_offer = Offer {
        id: 7,
        client_leaf: 8,
        ..OFFER
    };
    assert_eq!(host.import_offer(2, next_offer, 1), Err(Rejection::Busy));
    assert_eq!(host.confirmation, Some(original));

    host.cancel_confirmation(original);
    let next = host.import_offer(2, next_offer, 2).unwrap();
    assert_eq!(
        host.import_offer(3, OFFER, next.deadline - 1),
        Err(Rejection::Busy)
    );
    let fresh = host.import_offer(3, OFFER, next.deadline).unwrap();
    host.cancel_confirmation(next);
    assert_eq!(
        host.approve(next, 1, next.deadline, true),
        Err(Rejection::Forbidden)
    );
    assert_eq!(host.confirmation, Some(fresh));
    assert!(host.grants.is_empty());
    assert!(host.used_offers.is_empty());
    assert_eq!(host.rev, 0);
    host.stop();
    assert!(host.confirmation.is_none());
    assert_eq!(
        host.import_offer(4, OFFER, next.deadline),
        Err(Rejection::Unavailable)
    );
}

#[test]
fn approval_rechecks_exact_confirmation_policy_revision_and_deadline() {
    let mut host = ready();
    let current = host.import_offer(1, OFFER, 10).unwrap();
    for invalid in [
        Confirmation {
            ticket: 2,
            ..current
        },
        Confirmation {
            offer: Offer {
                client_leaf: 7,
                ..OFFER
            },
            ..current
        },
        Confirmation {
            target: Target {
                profile: 7,
                ..TARGET
            },
            ..current
        },
        Confirmation { rev: 1, ..current },
    ] {
        assert_eq!(
            host.approve(invalid, 1, 10, true),
            Err(Rejection::Forbidden)
        );
        assert_eq!(host.confirmation, Some(current));
    }
    host.pair = false;
    assert_eq!(
        host.approve(current, 1, 10, true),
        Err(Rejection::Forbidden)
    );
    assert!(host.confirmation.is_none());

    host.pair = true;
    let restricted = host.import_offer(2, OFFER, 11).unwrap();
    host.allowed.inspect = false;
    assert_eq!(
        host.approve(restricted, 1, 11, true),
        Err(Rejection::Forbidden)
    );
    assert!(host.confirmation.is_none());

    host.allowed.inspect = true;
    let stale = host.import_offer(3, OFFER, 12).unwrap();
    host.rev += 1;
    assert_eq!(host.approve(stale, 1, 12, true), Err(Rejection::Forbidden));
    assert!(host.confirmation.is_none());
    assert!(host.grants.is_empty());
    assert!(host.used_offers.is_empty());

    let next = host.import_offer(4, OFFER, 20).unwrap();
    assert_eq!(host.approve(next, 1, 20, false), Err(Rejection::Busy));
    assert_eq!(host.confirmation, Some(next));
    assert!(host.used_offers.is_empty());
    let deadline = next.deadline;
    assert_eq!(
        host.approve(next, 1, deadline, true),
        Err(Rejection::Forbidden)
    );
    assert!(host.confirmation.is_none());
    assert!(host.used_offers.is_empty());
    assert_eq!(host.rev, 1);
    let fresh = host.import_offer(5, OFFER, deadline).unwrap();
    let grant = host.approve(fresh, 1, fresh.deadline - 1, true).unwrap();
    assert!(host.confirmation.is_none());
    assert_eq!(host.grants, [grant]);
    assert_eq!(host.used_offers, [OFFER]);
    assert_eq!(host.rev, 2);
}

#[test]
fn lost_reply_keeps_the_original_grant_and_used_material_survives_revocation() {
    let mut host = ready();
    let confirmation = host.import_offer(1, OFFER, 0).unwrap();
    let original = host.approve(confirmation, 1, 0, true).unwrap();
    assert_eq!(host.redeliver(original, false, 1), None);
    assert_eq!(host.redeliver(original, true, 1), Some(original));
    host.allowed.inspect = false;
    assert_eq!(host.redeliver(original, true, 1), None);
    host.allowed.inspect = true;
    host.pair = false;
    assert_eq!(host.redeliver(original, true, 1), Some(original));
    host.pair = true;
    assert_eq!(host.redeliver(original, true, original.expires), None);
    let other = Grant { id: 2, ..original };
    assert_eq!(host.redeliver(other, true, 1), None);
    assert_eq!(
        host.approve(confirmation, 2, 1, true),
        Err(Rejection::Forbidden)
    );
    assert_eq!(host.grants, [original]);
    assert_eq!(host.rev, 1);

    let unused = Offer {
        id: 8,
        client_leaf: 9,
        ..OFFER
    };
    let pending = host.import_offer(2, unused, 1).unwrap();
    host.revoke(9);
    assert_eq!(host.rev, 1);
    assert_eq!(host.confirmation, Some(pending));
    host.revoke(original.id);
    assert_eq!(host.rev, 2);
    assert!(host.confirmation.is_none());
    assert_eq!(host.approve(pending, 2, 1, true), Err(Rejection::Forbidden));
    host.revoke(original.id);
    assert_eq!(host.rev, 2);
    assert_eq!(host.redeliver(original, true, 1), None);
    let reused_offers = [
        Offer { id: 7, ..OFFER },
        Offer {
            client_leaf: 7,
            ..OFFER
        },
    ];
    for offer in reused_offers {
        let confirmation = host.import_offer(3, offer, 1).unwrap();
        assert_eq!(
            host.approve(confirmation, 2, 1, true),
            Err(Rejection::Forbidden)
        );
        assert!(host.confirmation.is_none());
    }
    assert!(host.grants.is_empty());
    assert_eq!(host.used_offers, [OFFER]);
}

#[test]
fn issued_material_limit_keeps_the_original_grant_and_leaves_new_approval_uncommitted() {
    let mut host = ready();
    host.max_used = 1;
    let confirmation = host.import_offer(1, OFFER, 0).unwrap();
    let original = host.approve(confirmation, 1, 0, true).unwrap();
    let other_offer = Offer {
        id: 7,
        client_leaf: 8,
        ..OFFER
    };
    let pending = host.import_offer(2, other_offer, 1).unwrap();
    assert_eq!(
        host.approve(pending, 2, 1, true),
        Err(Rejection::LimitExceeded)
    );
    assert_eq!(host.redeliver(original, true, 1), Some(original));
    assert_eq!(host.grants, [original]);
    assert_eq!(host.used_offers, [OFFER]);
    assert_eq!(host.confirmation, Some(pending));
    assert_eq!(host.rev, 1);
}

#[test]
fn first_binding_and_each_operation_use_the_exact_peer_target_and_grant() {
    let mut host = ready();
    let confirmation = host.import_offer(1, OFFER, 0).unwrap();
    let grant = host.approve(confirmation, 1, 0, true).unwrap();
    host.pair = false;
    let wrong_epoch = Runtime {
        epoch: 9,
        ..TARGET.runtime
    };
    let wrong_scope = Target {
        runtime: wrong_epoch,
        ..TARGET
    };
    host.accept(1).unwrap();
    assert_eq!(
        host.first_request(1, None, Method::BindTarget, TARGET, grant.id, 1),
        Err(Rejection::Closed)
    );
    assert!(host.pending_connections.is_empty());
    for (peer, target, grant_id) in [
        (
            verified_peer(Offer {
                runtime: wrong_epoch,
                ..OFFER
            }),
            TARGET,
            grant.id,
        ),
        (
            verified_peer(Offer {
                client_leaf: 7,
                ..OFFER
            }),
            TARGET,
            grant.id,
        ),
        (verified_peer(OFFER), wrong_scope, grant.id),
        (
            verified_peer(OFFER),
            Target {
                profile: 7,
                ..TARGET
            },
            grant.id,
        ),
        (verified_peer(OFFER), Target { slot: 7, ..TARGET }, grant.id),
        (verified_peer(OFFER), TARGET, 2),
    ] {
        host.accept(1).unwrap();
        assert_eq!(
            host.first_request(1, peer, Method::BindTarget, target, grant_id, 1),
            Err(Rejection::Forbidden)
        );
        assert!(host.pending_connections.is_empty());
        assert!(host.bound_connections.is_empty());
    }
    assert_eq!(
        host.method_allowed(1, TARGET, grant.id, Method::Inspect, 1),
        Err(Rejection::Forbidden)
    );
    host.accept(1).unwrap();
    host.first_request(
        1,
        verified_peer(OFFER),
        Method::BindTarget,
        TARGET,
        grant.id,
        1,
    )
    .unwrap();
    assert_eq!(
        host.method_allowed(1, TARGET, grant.id, Method::Inspect, 1),
        Ok(())
    );
    for (target, grant_id, method, now) in [
        (TARGET, grant.id, Method::GetKey, 1),
        (wrong_scope, grant.id, Method::Inspect, 1),
        (TARGET, 2, Method::Inspect, 1),
        (TARGET, grant.id, Method::Inspect, grant.expires),
    ] {
        assert_eq!(
            host.method_allowed(1, target, grant_id, method, now),
            Err(Rejection::Forbidden)
        );
    }
    host.allowed.inspect = false;
    assert_eq!(
        host.method_allowed(1, TARGET, grant.id, Method::Inspect, 1),
        Err(Rejection::Forbidden)
    );
    host.allowed.inspect = true;
    host.revoke(grant.id);
    assert_eq!(
        host.method_allowed(1, TARGET, grant.id, Method::Inspect, 1),
        Err(Rejection::Forbidden)
    );
}

#[test]
fn a_non_binding_first_request_closes_and_releases_the_prebind_slot() {
    let mut host = ready();
    let confirmation = host.import_offer(1, OFFER, 0).unwrap();
    let grant = host.approve(confirmation, 1, 0, true).unwrap();
    for connection in 1..=MAX_PREBIND as u16 {
        host.accept(connection).unwrap();
    }
    let peer = verified_peer(OFFER);
    assert_eq!(
        host.first_request(1, peer, Method::Inspect, TARGET, grant.id, 1),
        Err(Rejection::Closed)
    );
    assert_eq!(host.pending_connections.len(), MAX_PREBIND - 1);
    assert!(host.bound_connections.is_empty());
    assert_eq!(
        host.first_request(1, peer, Method::BindTarget, TARGET, grant.id, 1),
        Err(Rejection::Closed)
    );
    host.accept(5).unwrap();
    host.first_request(5, peer, Method::BindTarget, TARGET, grant.id, 1)
        .unwrap();
    assert_eq!(host.grants, [grant]);
    assert_eq!(host.rev, 1);
}

#[test]
fn prebind_and_bound_pools_are_separate_and_duplicate_connections_keep_the_original() {
    let mut host = ready();
    let grants: Vec<_> = (1..=(MAX_BOUND + 1) as u16)
        .map(|id| Grant {
            id,
            target: Target {
                slot: id as u8,
                ..TARGET
            },
            offer: Offer {
                id,
                client_leaf: id,
                ..OFFER
            },
            expires: 10,
            capabilities: Capabilities::default(),
        })
        .collect();
    host.grants = grants.clone();
    for connection in 1..=MAX_PREBIND as u16 {
        host.accept(connection).unwrap();
    }
    assert_eq!(host.accept(MAX_PREBIND as u16 + 1), Err(Rejection::Closed));
    assert_eq!(host.pending_connections.len(), MAX_PREBIND);
    for grant in &grants[..MAX_PREBIND] {
        host.first_request(
            grant.id,
            verified_peer(grant.offer),
            Method::BindTarget,
            grant.target,
            grant.id,
            1,
        )
        .unwrap();
    }
    assert!(host.pending_connections.is_empty());
    let first = grants[0];
    host.accept(90).unwrap();
    assert_eq!(
        host.first_request(
            90,
            verified_peer(first.offer),
            Method::BindTarget,
            first.target,
            first.id,
            1
        ),
        Err(Rejection::Busy)
    );
    assert!(
        host.bound_connections
            .iter()
            .any(|bound| bound.connection == 1)
    );
    assert!(host.pending_connections.is_empty());
    for grant in &grants[MAX_PREBIND..MAX_BOUND] {
        host.accept(grant.id).unwrap();
        host.first_request(
            grant.id,
            verified_peer(grant.offer),
            Method::BindTarget,
            grant.target,
            grant.id,
            1,
        )
        .unwrap();
    }
    let last = grants[MAX_BOUND];
    host.accept(last.id).unwrap();
    assert_eq!(
        host.first_request(
            last.id,
            verified_peer(last.offer),
            Method::BindTarget,
            last.target,
            last.id,
            1
        ),
        Err(Rejection::Busy)
    );
    assert!(host.pending_connections.is_empty());
    assert_eq!(host.bound_connections.len(), MAX_BOUND);
    assert_eq!(host.grants, grants);
}

#[test]
fn active_slot_limit_keeps_used_records_and_reports_no_partial_grant() {
    let mut host = ready();
    for id in 1..=MAX_SLOT_GRANTS as u16 {
        let offer = Offer {
            id,
            client_leaf: id,
            ..OFFER
        };
        let confirmation = host.import_offer(id, offer, 0).unwrap();
        host.approve(confirmation, id, 0, true).unwrap();
    }
    let ninth = MAX_SLOT_GRANTS as u16 + 1;
    let offer = Offer {
        id: ninth,
        client_leaf: ninth,
        ..OFFER
    };
    let confirmation = host.import_offer(ninth, offer, 1).unwrap();
    assert_eq!(
        host.approve(confirmation, ninth, 1, true),
        Err(Rejection::LimitExceeded)
    );
    assert_eq!(host.grants.len(), MAX_SLOT_GRANTS);
    assert_eq!(host.used_offers.len(), MAX_SLOT_GRANTS);
    assert_eq!(host.rev, MAX_SLOT_GRANTS as u64);
    host.revoke(1);
    let current = host.import_offer(ninth + 1, offer, 1).unwrap();
    assert_eq!(host.approve(current, ninth, 1, true).unwrap().offer, offer);
    assert_eq!(host.grants.len(), MAX_SLOT_GRANTS);
    assert_eq!(host.used_offers.len(), MAX_SLOT_GRANTS + 1);
}

#[test]
fn get_key_capability_is_separate_from_inspect_and_rechecks_visibility() {
    let mut host = ready();
    host.allowed.inspect = false;
    let pending = Confirmation {
        capabilities: Capabilities {
            inspect: false,
            get_key: true,
        },
        ..host.import_offer(1, OFFER, 0).unwrap()
    };
    host.confirmation = Some(pending);
    assert_eq!(host.approve(pending, 1, 0, true), Err(Rejection::Forbidden));
    assert!(host.confirmation.is_none());
    let confirmed = Confirmation {
        capabilities: pending.capabilities,
        binding_confirmed: true,
        ..host.import_offer(2, OFFER, 0).unwrap()
    };
    host.confirmation = Some(confirmed);
    let grant = host.approve(confirmed, 1, 0, true).unwrap();
    host.accept(1).unwrap();
    host.first_request(
        1,
        verified_peer(OFFER),
        Method::BindTarget,
        TARGET,
        grant.id,
        0,
    )
    .unwrap();
    assert_eq!(
        host.method_allowed(1, TARGET, grant.id, Method::GetKey, 1),
        Ok(())
    );
    assert_eq!(
        host.method_allowed(1, TARGET, grant.id, Method::Inspect, 1),
        Err(Rejection::Forbidden)
    );
    host.public = false;
    assert_eq!(host.redeliver(grant, true, 1), None);
    assert_eq!(
        host.method_allowed(1, TARGET, grant.id, Method::GetKey, 1),
        Err(Rejection::Forbidden)
    );
}
