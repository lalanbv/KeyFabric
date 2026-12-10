#![forbid(unsafe_code)]

use std::{cell::Cell, sync::Mutex};

// Synthetic RT-02 decision model. Connection facts come from a trusted test
// adapter, and the existing HTTPS fixture observes the real transport boundary.
const LEASE_DEADLINE: u64 = 100;
const ORIGINAL_KEY: [u8; 4] = *b"key1";
const ROTATED_KEY: [u8; 4] = *b"key2";
const EMPTY: [u8; 4] = [0; 4];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TlsBoundary {
    Direct,
    Tunnel(u8),
    Terminated(u8),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Attempt {
    id: u8,
    dial: u8,
    peer: [u8; 4],
    tls_name: &'static str,
    boundary: TlsBoundary,
}

const FIRST: Attempt = Attempt {
    id: 1,
    dial: 1,
    peer: [127, 0, 0, 1],
    tls_name: "localhost",
    boundary: TlsBoundary::Direct,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Operation {
    Infer,
    ListModels,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Selection {
    host_run: u64,
    control_epoch: u64,
    binding: u8,
    use_grant: u8,
    model: u8,
    operation: Operation,
    dispatch_rev: u64,
    credential_rev: u64,
}

const SELECTED: Selection = Selection {
    host_run: 1,
    control_epoch: 1,
    binding: 1,
    use_grant: 2,
    model: 3,
    operation: Operation::Infer,
    dispatch_rev: 4,
    credential_rev: 5,
};

#[derive(Clone, Copy)]
struct Sample {
    earliest: u64,
    latest: u64,
}

struct Clock(Cell<Sample>);

impl Clock {
    fn live() -> Self {
        Self(Cell::new(Sample {
            earliest: LEASE_DEADLINE - 2,
            latest: LEASE_DEADLINE - 1,
        }))
    }
}

struct Authority {
    selection: Selection,
    key: [u8; ORIGINAL_KEY.len()],
    use_allowed: bool,
}

struct Host(Mutex<Authority>);

#[derive(Debug, Eq, PartialEq)]
enum Rejection {
    UnverifiedConnection,
    StaleRuntime,
    UseRevoked,
    StaleSelection,
    LeaseExpired,
    Cancelled,
    AttemptFinished,
    UnknownTransportResult,
}

impl Host {
    fn new() -> Self {
        Self(Mutex::new(Authority {
            selection: SELECTED,
            key: ORIGINAL_KEY,
            use_allowed: true,
        }))
    }

    fn revoke_use(&self) {
        self.0.lock().unwrap().use_allowed = false;
    }

    fn rotate(&self) -> Selection {
        let mut authority = self.0.lock().unwrap();
        authority.selection.credential_rev += 1;
        authority.key = ROTATED_KEY;
        authority.selection
    }

    fn admit<'buffer>(
        &self,
        prepared: Prepared,
        actual: Attempt,
        clock: &Clock,
        output: &'buffer mut [u8; ORIGINAL_KEY.len()],
    ) -> Result<Admitted<'buffer>, Rejection> {
        output.fill(0);
        let authority = self.0.lock().unwrap();
        if prepared.verified != Some(actual) {
            return Err(Rejection::UnverifiedConnection);
        }
        if authority.selection.host_run != prepared.selection.host_run
            || authority.selection.control_epoch != prepared.selection.control_epoch
        {
            return Err(Rejection::StaleRuntime);
        }
        if !authority.use_allowed {
            return Err(Rejection::UseRevoked);
        }
        if authority.selection != prepared.selection {
            return Err(Rejection::StaleSelection);
        }
        let sample = clock.0.get();
        if sample.latest >= LEASE_DEADLINE {
            return Err(Rejection::LeaseExpired);
        }
        output.copy_from_slice(&authority.key);
        Ok(Admitted {
            attempt: Some(actual),
            bytes: output,
        })
    }
}

struct Prepared {
    selection: Selection,
    verified: Option<Attempt>,
}

impl Prepared {
    fn first() -> Self {
        Self {
            selection: SELECTED,
            verified: Some(FIRST),
        }
    }
}

struct Admitted<'buffer> {
    attempt: Option<Attempt>,
    bytes: &'buffer mut [u8; ORIGINAL_KEY.len()],
}

impl Admitted<'_> {
    fn handoff(&mut self, transport: &mut Transport, cancelled: bool) -> Result<(), Rejection> {
        let expected = self.attempt.take().ok_or(Rejection::AttemptFinished)?;
        let decision = if transport.attempt != expected {
            Err(Rejection::UnverifiedConnection)
        } else if cancelled {
            Err(Rejection::Cancelled)
        } else {
            transport.offer(self.bytes)
        };
        self.bytes.fill(0);
        decision
    }
}

impl Drop for Admitted<'_> {
    fn drop(&mut self) {
        self.bytes.fill(0);
    }
}

struct Transport {
    attempt: Attempt,
    fail_after_handoff: bool,
    observed: Vec<[u8; ORIGINAL_KEY.len()]>,
}

impl Transport {
    fn new(attempt: Attempt) -> Self {
        Self {
            attempt,
            fail_after_handoff: false,
            observed: Vec::new(),
        }
    }

    fn offer(&mut self, bytes: &[u8; ORIGINAL_KEY.len()]) -> Result<(), Rejection> {
        self.observed.push(*bytes);
        if self.fail_after_handoff {
            return Err(Rejection::UnknownTransportResult);
        }
        Ok(())
    }
}

#[test]
fn admission_requires_the_same_verified_attempt_and_connection_facts() {
    let host = Host::new();
    let clock = Clock::live();
    for actual in [
        Attempt { id: 2, ..FIRST },
        Attempt { dial: 2, ..FIRST },
        Attempt {
            peer: [127, 0, 0, 2],
            ..FIRST
        },
        Attempt {
            tls_name: "other.test",
            ..FIRST
        },
        Attempt {
            boundary: TlsBoundary::Tunnel(1),
            ..FIRST
        },
        Attempt {
            boundary: TlsBoundary::Terminated(1),
            ..FIRST
        },
    ] {
        let mut output = [0xff; ORIGINAL_KEY.len()];
        assert_eq!(
            host.admit(Prepared::first(), actual, &clock, &mut output)
                .err(),
            Some(Rejection::UnverifiedConnection)
        );
        assert_eq!(output, EMPTY);
    }
}

#[test]
fn admission_rejects_a_prepared_attempt_from_an_old_host_or_control_epoch() {
    let clock = Clock::live();
    let mut output = [0xff; ORIGINAL_KEY.len()];
    for current in [
        Selection {
            host_run: 2,
            ..SELECTED
        },
        Selection {
            control_epoch: 2,
            ..SELECTED
        },
    ] {
        let host = Host::new();
        let prepared = Prepared::first();
        host.0.lock().unwrap().selection = current;
        assert_eq!(
            host.admit(prepared, FIRST, &clock, &mut output).err(),
            Some(Rejection::StaleRuntime)
        );
        assert_eq!(output, EMPTY);
    }
}

#[test]
fn admission_rechecks_the_current_selection_and_the_final_latest_time() {
    let host = Host::new();
    let clock = Clock::live();
    let mut output = [0xff; ORIGINAL_KEY.len()];
    for selection in [
        Selection {
            binding: 9,
            ..SELECTED
        },
        Selection {
            use_grant: 9,
            ..SELECTED
        },
        Selection {
            model: 9,
            ..SELECTED
        },
        Selection {
            operation: Operation::ListModels,
            ..SELECTED
        },
        Selection {
            dispatch_rev: 9,
            ..SELECTED
        },
        Selection {
            credential_rev: 9,
            ..SELECTED
        },
    ] {
        let prepared = Prepared {
            selection,
            ..Prepared::first()
        };
        assert_eq!(
            host.admit(prepared, FIRST, &clock, &mut output).err(),
            Some(Rejection::StaleSelection)
        );
        assert_eq!(output, EMPTY);
    }

    let prepared = Prepared::first();
    let before = clock.0.get();
    assert!(before.latest < LEASE_DEADLINE);
    clock.0.set(Sample {
        latest: LEASE_DEADLINE,
        ..before
    });
    assert!(clock.0.get().earliest < LEASE_DEADLINE);
    assert_eq!(
        host.admit(prepared, FIRST, &clock, &mut output).err(),
        Some(Rejection::LeaseExpired)
    );
    assert_eq!(output, EMPTY);
}

#[test]
fn revocation_before_admission_or_observed_before_handoff_never_offers_bytes() {
    for revoked_before_admission in [true, false] {
        let host = Host::new();
        let clock = Clock::live();
        let mut output = [0xff; ORIGINAL_KEY.len()];
        let mut transport = Transport::new(FIRST);
        let prepared = Prepared::first();
        if revoked_before_admission {
            host.revoke_use();
            assert_eq!(
                host.admit(prepared, FIRST, &clock, &mut output).err(),
                Some(Rejection::UseRevoked)
            );
        } else {
            let mut admitted = host.admit(prepared, FIRST, &clock, &mut output).unwrap();
            host.revoke_use();
            assert_eq!(
                admitted.handoff(&mut transport, true),
                Err(Rejection::Cancelled)
            );
            assert_eq!(
                admitted.handoff(&mut transport, false),
                Err(Rejection::AttemptFinished)
            );
        }
        assert_eq!(output, EMPTY);
        assert!(transport.observed.is_empty());
    }
}

#[test]
fn a_redial_requires_new_verification_and_admission_for_the_current_key() {
    let host = Host::new();
    let clock = Clock::live();
    let mut output = EMPTY;
    let mut transport = Transport::new(Attempt {
        id: 2,
        dial: 2,
        ..FIRST
    });
    let redial = transport.attempt;
    {
        let mut admitted = host
            .admit(Prepared::first(), FIRST, &clock, &mut output)
            .unwrap();
        assert_eq!(
            admitted.handoff(&mut transport, false),
            Err(Rejection::UnverifiedConnection)
        );
        assert!(transport.observed.is_empty());
        assert_eq!(*admitted.bytes, EMPTY);
        let mut original_transport = Transport::new(FIRST);
        assert_eq!(
            admitted.handoff(&mut original_transport, false),
            Err(Rejection::AttemptFinished)
        );
        assert!(original_transport.observed.is_empty());
    }

    let selection = host.rotate();
    for verified in [None, Some(FIRST)] {
        let prepared = Prepared {
            selection,
            verified,
        };
        assert_eq!(
            host.admit(prepared, redial, &clock, &mut output).err(),
            Some(Rejection::UnverifiedConnection)
        );
        assert_eq!(output, EMPTY);
    }
    let prepared = Prepared {
        selection,
        verified: Some(redial),
    };
    let mut admitted = host.admit(prepared, redial, &clock, &mut output).unwrap();
    assert_eq!(admitted.handoff(&mut transport, false), Ok(()));
    host.revoke_use();
    assert_eq!(
        admitted.handoff(&mut transport, false),
        Err(Rejection::AttemptFinished)
    );
    assert_eq!(*admitted.bytes, EMPTY);
    assert_eq!(transport.observed, [ROTATED_KEY]);
}

#[test]
fn failed_transport_handoff_or_dropped_attempt_clears_the_only_local_copy() {
    let host = Host::new();
    let clock = Clock::live();
    let mut output = EMPTY;
    let mut transport = Transport::new(FIRST);
    transport.fail_after_handoff = true;
    {
        let mut admitted = host
            .admit(Prepared::first(), FIRST, &clock, &mut output)
            .unwrap();
        assert_eq!(
            admitted.handoff(&mut transport, false),
            Err(Rejection::UnknownTransportResult)
        );
        assert_eq!(
            admitted.handoff(&mut transport, false),
            Err(Rejection::AttemptFinished)
        );
        assert_eq!(*admitted.bytes, EMPTY);
    }
    assert_eq!(transport.observed, [ORIGINAL_KEY]);

    let another = Attempt { id: 2, ..FIRST };
    let prepared = Prepared {
        selection: SELECTED,
        verified: Some(another),
    };
    let abandoned = host.admit(prepared, another, &clock, &mut output).unwrap();
    drop(abandoned);
    assert_eq!(output, EMPTY);
}
