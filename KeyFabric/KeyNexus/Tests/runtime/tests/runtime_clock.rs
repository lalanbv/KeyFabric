#![forbid(unsafe_code)]

// RT-01 orders synthetic observations at the final decision. The fixture does
// not model platform clock behavior or the lock and permit implementation.
const NS_PER_MS: u64 = 1_000_000;
const MIN_LEASE_NS: u64 = 1_000 * NS_PER_MS;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Rejection {
    ClockUntrusted,
    TimeOverflow,
    GrantExpired,
    ProcessingExpired,
    LeaseConflict,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Sample {
    earliest: u64,
    latest: u64,
}

impl Sample {
    fn around(reading_ns: u64, early_ns: u64, late_ns: u64) -> Result<Self, Rejection> {
        Ok(Self {
            earliest: reading_ns
                .checked_sub(early_ns)
                .ok_or(Rejection::TimeOverflow)?,
            latest: reading_ns
                .checked_add(late_ns)
                .ok_or(Rejection::TimeOverflow)?,
        })
    }

    fn exact(now_ns: u64) -> Self {
        Self {
            earliest: now_ns,
            latest: now_ns,
        }
    }

    fn deadline_after(self, ttl_ms: u64) -> Result<u64, Rejection> {
        let duration = ttl_ms
            .checked_mul(NS_PER_MS)
            .ok_or(Rejection::TimeOverflow)?;
        self.earliest
            .checked_add(duration)
            .ok_or(Rejection::TimeOverflow)
    }

    fn remaining_ns(self, deadline: u64) -> Option<u64> {
        deadline
            .checked_sub(self.latest)
            .filter(|&remaining| remaining > 0)
    }
}

#[derive(Clone, Copy)]
enum Operation {
    Acquire(u64),
    Renew(u64),
    Admit,
}

#[derive(Debug, Eq, PartialEq)]
enum Decision {
    LeaseUntil(u64),
    Admitted,
}

struct FinalSample(Sample);

struct Fixture {
    reading: Sample,
    samples: usize,
    clock_trusted: bool,
    grant_deadline: u64,
    lease_deadline: Option<u64>,
    baseline_available: bool,
}

impl Fixture {
    fn new(grant_deadline: u64) -> Self {
        Self {
            reading: Sample::exact(0),
            samples: 0,
            clock_trusted: true,
            grant_deadline,
            lease_deadline: None,
            baseline_available: true,
        }
    }

    fn sample_at_decision(&mut self) -> Result<FinalSample, Rejection> {
        if !self.clock_trusted {
            return Err(Rejection::ClockUntrusted);
        }
        self.samples += 1;
        Ok(FinalSample(self.reading))
    }

    fn decide(
        &mut self,
        operation: Operation,
        processing_deadline: u64,
    ) -> Result<Decision, Rejection> {
        let time = self.sample_at_decision()?;
        self.commit(time, operation, processing_deadline)
    }

    fn commit(
        &mut self,
        FinalSample(sample): FinalSample,
        operation: Operation,
        processing_deadline: u64,
    ) -> Result<Decision, Rejection> {
        // Fault injection can mark the epoch untrusted after the final read.
        if !self.clock_trusted {
            return Err(Rejection::ClockUntrusted);
        }
        if sample.remaining_ns(self.grant_deadline).is_none() {
            return Err(Rejection::GrantExpired);
        }
        if sample.remaining_ns(processing_deadline).is_none() {
            return Err(Rejection::ProcessingExpired);
        }

        let deadline = match operation {
            Operation::Acquire(ttl_ms) => {
                let proposed = sample.deadline_after(ttl_ms)?.min(self.grant_deadline);
                let remaining = sample
                    .remaining_ns(proposed)
                    .ok_or(Rejection::LeaseConflict)?;
                if remaining < MIN_LEASE_NS {
                    return Err(Rejection::LeaseConflict);
                }
                proposed
            }
            Operation::Renew(ttl_ms) => {
                let current = self.live_lease(sample)?;
                let proposed = sample.deadline_after(ttl_ms)?;
                if proposed <= current || proposed > self.grant_deadline {
                    return Err(Rejection::LeaseConflict);
                }
                proposed
            }
            Operation::Admit => {
                self.live_lease(sample)?;
                return Ok(Decision::Admitted);
            }
        };
        self.lease_deadline = Some(deadline);
        Ok(Decision::LeaseUntil(deadline))
    }

    fn live_lease(&self, sample: Sample) -> Result<u64, Rejection> {
        self.lease_deadline
            .filter(|&deadline| sample.remaining_ns(deadline).is_some())
            .ok_or(Rejection::LeaseConflict)
    }

    fn mark_clock_untrusted(&mut self) {
        self.clock_trusted = false;
    }

    fn admit_local(&self) -> bool {
        self.baseline_available
    }

    fn block_local(&mut self) {
        self.baseline_available = false;
    }
}

#[test]
fn prepared_attempt_checks_grant_processing_and_lease_at_the_final_sample() {
    let cutoff = 4 * NS_PER_MS;
    // The request was prepared at a live point. Each case advances to the
    // sample taken after preparation and acquisition of the short permits.
    let mut fixture = Fixture::new(cutoff);
    fixture.lease_deadline = Some(cutoff);
    let prepared = Operation::Admit;
    fixture.reading = Sample::exact(cutoff - 1);
    assert_eq!(fixture.decide(prepared, cutoff), Ok(Decision::Admitted));
    assert_eq!(fixture.samples, 1);

    for now in [cutoff, cutoff + 1] {
        fixture.reading = Sample::exact(now);
        assert_eq!(
            fixture.decide(prepared, cutoff),
            Err(Rejection::GrantExpired)
        );
        fixture.grant_deadline = cutoff + 2;
        assert_eq!(
            fixture.decide(prepared, cutoff),
            Err(Rejection::ProcessingExpired)
        );
        assert_eq!(
            fixture.decide(prepared, cutoff + 2),
            Err(Rejection::LeaseConflict)
        );
        fixture.grant_deadline = cutoff;
    }
    assert_eq!(fixture.samples, 7);
}

#[test]
fn uncertainty_that_touches_a_deadline_rejects_even_when_earliest_is_live() {
    let cutoff = 4 * NS_PER_MS;
    let mut fixture = Fixture::new(cutoff + 2);
    fixture.lease_deadline = Some(cutoff);
    fixture.reading = Sample::around(cutoff - 2, 1, 1).unwrap();
    assert_eq!(
        fixture.decide(Operation::Admit, cutoff + 2),
        Ok(Decision::Admitted)
    );
    for uncertainty in [2, 3] {
        fixture.reading = Sample::around(cutoff - 2, 1, uncertainty).unwrap();
        assert_eq!(
            fixture.decide(Operation::Admit, cutoff + 2),
            Err(Rejection::LeaseConflict)
        );
    }
    fixture.reading = Sample::exact(cutoff - 1);
    assert_eq!(
        fixture.decide(Operation::Admit, cutoff + 2),
        Ok(Decision::Admitted)
    );

    let display_sample = Sample::around(cutoff - 2 * NS_PER_MS, 0, 1).unwrap();
    assert_eq!(
        display_sample.remaining_ns(cutoff).map(|ns| ns / NS_PER_MS),
        Some(1)
    );
}

#[test]
fn acquire_uses_earliest_for_ttl_and_latest_for_minimum_remaining_time() {
    let now = 3_000 * NS_PER_MS;
    let mut fixture = Fixture::new(now + 5 * MIN_LEASE_NS);
    fixture.reading = Sample::around(now, 1, 1).unwrap();
    assert_eq!(
        fixture.decide(Operation::Acquire(1_000), u64::MAX),
        Err(Rejection::LeaseConflict)
    );
    assert_eq!(fixture.lease_deadline, None);
    let earliest_plus_ttl = (3_000 + 1_001) * NS_PER_MS - 1;
    assert_eq!(
        fixture.decide(Operation::Acquire(1_001), u64::MAX),
        Ok(Decision::LeaseUntil(earliest_plus_ttl))
    );

    let mut clipped = Fixture::new(now + MIN_LEASE_NS);
    clipped.reading = fixture.reading;
    assert_eq!(
        clipped.decide(Operation::Acquire(2_000), u64::MAX),
        Err(Rejection::LeaseConflict)
    );
    clipped.grant_deadline += 1;
    assert_eq!(
        clipped.decide(Operation::Acquire(2_000), u64::MAX),
        Ok(Decision::LeaseUntil(now + MIN_LEASE_NS + 1))
    );
}

#[test]
fn renew_requires_a_live_lease_and_extends_only_up_to_the_grant_deadline() {
    let mut fixture = Fixture::new(5_000 * NS_PER_MS);
    let old_deadline = 4_000 * NS_PER_MS;
    fixture.lease_deadline = Some(old_deadline);
    fixture.reading = Sample::around(3_000 * NS_PER_MS + 1, 1, 1).unwrap();
    for ttl in [1_000, 2_001] {
        assert_eq!(
            fixture.decide(Operation::Renew(ttl), u64::MAX),
            Err(Rejection::LeaseConflict)
        );
        assert_eq!(fixture.lease_deadline, Some(old_deadline));
    }
    assert_eq!(
        fixture.decide(Operation::Renew(2_000), u64::MAX),
        Ok(Decision::LeaseUntil(5_000 * NS_PER_MS))
    );

    fixture.lease_deadline = Some(old_deadline);
    fixture.reading = Sample::exact(old_deadline);
    assert_eq!(
        fixture.decide(Operation::Renew(1_000), u64::MAX),
        Err(Rejection::LeaseConflict)
    );
    assert_eq!(fixture.lease_deadline, Some(old_deadline));
}

#[test]
fn out_of_range_time_math_rejects_without_recording_a_lease() {
    assert_eq!(Sample::around(0, 1, 0), Err(Rejection::TimeOverflow));
    assert_eq!(Sample::around(u64::MAX, 0, 1), Err(Rejection::TimeOverflow));
    assert_eq!(
        Sample::exact(0).deadline_after(u64::MAX),
        Err(Rejection::TimeOverflow)
    );

    let mut fixture = Fixture::new(u64::MAX);
    fixture.reading = Sample::exact(u64::MAX - 1);
    assert_eq!(
        fixture.decide(Operation::Acquire(1_000), u64::MAX),
        Err(Rejection::TimeOverflow)
    );
    assert_eq!(fixture.lease_deadline, None);
}

#[test]
fn clock_fault_before_commit_closes_control_even_with_a_valid_sample() {
    let mut fixture = Fixture::new(5 * MIN_LEASE_NS);
    let sample = fixture.sample_at_decision().unwrap();
    fixture.mark_clock_untrusted();
    assert_eq!(
        fixture.commit(sample, Operation::Acquire(1_000), u64::MAX),
        Err(Rejection::ClockUntrusted)
    );
    assert_eq!(fixture.lease_deadline, None);
    fixture.reading = Sample::exact(10);
    assert_eq!(
        fixture.decide(Operation::Acquire(1_000), u64::MAX),
        Err(Rejection::ClockUntrusted)
    );

    assert!(fixture.admit_local());
    fixture.block_local();
    assert!(!fixture.admit_local());
    assert_eq!(fixture.samples, 1);
}

#[test]
fn clock_fault_after_commit_blocks_new_decisions_without_undoing_the_old_one() {
    let mut fixture = Fixture::new(5 * MIN_LEASE_NS);
    let decision = fixture.decide(Operation::Acquire(1_000), u64::MAX);
    fixture.mark_clock_untrusted();
    assert_eq!(decision, Ok(Decision::LeaseUntil(MIN_LEASE_NS)));
    assert_eq!(
        fixture.decide(Operation::Admit, u64::MAX),
        Err(Rejection::ClockUntrusted)
    );
    assert!(fixture.admit_local());
    assert_eq!(fixture.samples, 1);
}
