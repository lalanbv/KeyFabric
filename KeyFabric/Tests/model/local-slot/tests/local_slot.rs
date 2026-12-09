#![forbid(unsafe_code)]

// Finite reference fixture for the local part of protocol §3 and G17.
// Each call models one slot-lock decision. In production the caller must
// already have checked policy, registration, selection, and the connection.
const KEY_CAPACITY: usize = 4096;
const KEY_A: &[u8] = b"test-a";
const KEY_B: &[u8] = b"test-b";
const DIRTY: u8 = 0x7f;

#[derive(Debug, Eq, PartialEq)]
enum Rejection {
    WrongSlot,
    Conflict,
    Unavailable,
    Closed,
    NoCurrentValue,
    InvalidLength,
    ShortBuffer,
}

struct KeyBuffer {
    bytes: [u8; KEY_CAPACITY],
    len: usize,
}

impl KeyBuffer {
    fn empty() -> Self {
        Self {
            bytes: [0; KEY_CAPACITY],
            len: 0,
        }
    }

    fn new(key: &[u8]) -> Result<Self, Rejection> {
        if key.is_empty() || key.len() > KEY_CAPACITY {
            return Err(Rejection::InvalidLength);
        }
        let mut buffer = Self::empty();
        buffer.bytes[..key.len()].copy_from_slice(key);
        buffer.len = key.len();
        Ok(buffer)
    }

    fn clear(&mut self) {
        self.bytes.fill(0);
        self.len = 0;
    }

    fn copy_to(&self, output: &mut [u8]) -> Result<usize, Rejection> {
        if self.len == 0 {
            return Err(Rejection::NoCurrentValue);
        }
        let destination = output.get_mut(..self.len).ok_or(Rejection::ShortBuffer)?;
        destination.copy_from_slice(&self.bytes[..self.len]);
        Ok(self.len)
    }
}

struct PreparedSet {
    slot: u8,
    if_rev: u64,
    key: KeyBuffer,
}

#[derive(Clone, Copy)]
struct PreparedAdmission {
    slot: u8,
    credential_rev: u64,
}

struct Slot {
    id: u8,
    rev: u64,
    key: KeyBuffer,
    credential_rev: Option<u64>,
    last_admitted_credential_rev: Option<u64>,
}

impl Slot {
    fn new(id: u8) -> Self {
        Self {
            id,
            rev: 0,
            key: KeyBuffer::empty(),
            credential_rev: None,
            last_admitted_credential_rev: None,
        }
    }

    fn prepare_set(&self, key: &[u8]) -> Result<PreparedSet, Rejection> {
        Ok(PreparedSet {
            slot: self.id,
            if_rev: self.rev,
            key: KeyBuffer::new(key)?,
        })
    }

    fn require_open(&self) -> Result<(), Rejection> {
        if self.rev == u64::MAX {
            return Err(Rejection::Closed);
        }
        Ok(())
    }

    fn require_target(&self, slot: u8) -> Result<(), Rejection> {
        if self.id != slot {
            return Err(Rejection::WrongSlot);
        }
        self.require_open()
    }

    fn clear_value(&mut self) {
        self.key.clear();
        self.credential_rev = None;
    }

    fn advance_rev(&mut self) -> Result<u64, Rejection> {
        self.require_open()?;
        self.rev += 1;
        if self.rev == u64::MAX {
            self.clear_value();
            return Err(Rejection::Unavailable);
        }
        Ok(self.rev)
    }

    fn set_local(&mut self, prepared: &mut PreparedSet) -> Result<u64, Rejection> {
        let decision = self.commit_prepared_set(prepared);
        prepared.key.clear();
        decision
    }

    fn commit_prepared_set(&mut self, prepared: &PreparedSet) -> Result<u64, Rejection> {
        self.require_target(prepared.slot)?;
        if prepared.if_rev != self.rev {
            return Err(Rejection::Conflict);
        }
        if prepared.key.len == 0 {
            return Err(Rejection::InvalidLength);
        }
        let rev = self.advance_rev()?;
        self.key.clear();
        self.key.bytes[..prepared.key.len].copy_from_slice(&prepared.key.bytes[..prepared.key.len]);
        self.key.len = prepared.key.len;
        self.credential_rev = Some(rev);
        Ok(rev)
    }

    fn clear_local(&mut self, if_rev: u64) -> Result<u64, Rejection> {
        self.require_open()?;
        if self.rev != if_rev {
            return Err(Rejection::Conflict);
        }
        self.block_and_disarm()
    }

    fn block_and_disarm(&mut self) -> Result<u64, Rejection> {
        let rev = self.advance_rev()?;
        self.clear_value();
        Ok(rev)
    }

    fn view_into(
        &self,
        expected_credential_rev: u64,
        output: &mut [u8],
    ) -> Result<usize, Rejection> {
        output.fill(0);
        self.require_open()?;
        let current = self.credential_rev.ok_or(Rejection::NoCurrentValue)?;
        if current != expected_credential_rev {
            return Err(Rejection::Conflict);
        }
        self.key.copy_to(output)
    }

    fn prepare_admission(&self) -> Result<PreparedAdmission, Rejection> {
        self.require_open()?;
        Ok(PreparedAdmission {
            slot: self.id,
            credential_rev: self.credential_rev.ok_or(Rejection::NoCurrentValue)?,
        })
    }

    fn admit_into(
        &mut self,
        prepared: PreparedAdmission,
        output: &mut [u8],
    ) -> Result<usize, Rejection> {
        output.fill(0);
        self.require_target(prepared.slot)?;
        if self.credential_rev != Some(prepared.credential_rev) {
            return Err(Rejection::Conflict);
        }
        let len = self.key.copy_to(output)?;
        self.last_admitted_credential_rev = self.credential_rev;
        Ok(len)
    }
}

fn set(slot: &mut Slot, key: &[u8]) -> u64 {
    let mut prepared = slot.prepare_set(key).unwrap();
    let rev = slot.set_local(&mut prepared).unwrap();
    assert_eq!(prepared.key.len, 0);
    assert_eq!(prepared.key.bytes, [0; KEY_CAPACITY]);
    rev
}

#[test]
fn clear_and_disarm_fence_prepared_writes_even_while_blocked() {
    for fence in [
        |slot: &mut Slot| slot.clear_local(0),
        Slot::block_and_disarm,
    ] {
        let mut slot = Slot::new(1);
        let mut before_fence = slot.prepare_set(KEY_A).unwrap();

        assert_eq!(fence(&mut slot), Ok(1));
        assert_eq!(slot.set_local(&mut before_fence), Err(Rejection::Conflict));
        assert_eq!(before_fence.key.bytes, [0; KEY_CAPACITY]);
        assert_eq!(slot.rev, 1);
        assert_eq!(slot.credential_rev, None);
        assert!(matches!(
            slot.prepare_admission(),
            Err(Rejection::NoCurrentValue)
        ));
    }
}

#[test]
fn set_before_clear_or_disarm_is_removed_and_late_admission_is_rejected() {
    for fence in [
        |slot: &mut Slot| slot.clear_local(1),
        Slot::block_and_disarm,
    ] {
        let mut slot = Slot::new(1);
        assert_eq!(set(&mut slot, KEY_A), 1);
        let prepared = slot.prepare_admission().unwrap();

        assert_eq!(fence(&mut slot), Ok(2));
        assert_eq!(slot.key.bytes, [0; KEY_CAPACITY]);
        assert_eq!(slot.credential_rev, None);
        let mut output = [DIRTY; 8];
        assert_eq!(
            slot.admit_into(prepared, &mut output),
            Err(Rejection::Conflict)
        );
        assert_eq!(output, [0; 8]);
        assert_eq!(slot.last_admitted_credential_rev, None);
    }
}

#[test]
fn stale_clear_is_a_compare_and_swap_failure() {
    let mut slot = Slot::new(1);
    let observed = set(&mut slot, KEY_A);
    assert_eq!(set(&mut slot, KEY_B), 2);

    assert_eq!(slot.clear_local(observed), Err(Rejection::Conflict));
    assert_eq!(slot.rev, 2);
    let mut output = [DIRTY; 8];
    assert_eq!(slot.view_into(2, &mut output), Ok(KEY_B.len()));
    assert_eq!(&output[..KEY_B.len()], KEY_B);
}

#[test]
fn slot_identity_fences_old_preparations_and_disarm_only_changes_its_slot() {
    let mut first = Slot::new(1);
    let mut second = Slot::new(2);
    set(&mut first, KEY_A);
    set(&mut second, KEY_B);
    let mut wrong_target = first.prepare_set(KEY_A).unwrap();
    let first_attempt = first.prepare_admission().unwrap();
    let second_attempt = second.prepare_admission().unwrap();

    assert_eq!(
        second.set_local(&mut wrong_target),
        Err(Rejection::WrongSlot)
    );
    assert_eq!(first.block_and_disarm(), Ok(2));
    assert_eq!(second.rev, 1);
    let mut output = [DIRTY; 8];
    assert_eq!(
        second.admit_into(first_attempt, &mut output),
        Err(Rejection::WrongSlot)
    );
    assert_eq!(output, [0; 8]);
    assert_eq!(
        second.admit_into(second_attempt, &mut output),
        Ok(KEY_B.len())
    );
    assert_eq!(&output[..KEY_B.len()], KEY_B);
}

#[test]
fn same_bytes_publish_a_new_credential_version_and_old_observation_stays_historical() {
    let mut slot = Slot::new(1);
    assert_eq!(set(&mut slot, KEY_A), 1);
    let old = slot.prepare_admission().unwrap();
    let mut output = [DIRTY; 8];
    assert_eq!(slot.admit_into(old, &mut output), Ok(KEY_A.len()));
    assert_eq!(slot.last_admitted_credential_rev, Some(1));
    assert_eq!(slot.rev, 1);

    assert_eq!(set(&mut slot, KEY_A), 2);
    assert_eq!(slot.credential_rev, Some(2));
    assert_eq!(slot.admit_into(old, &mut output), Err(Rejection::Conflict));
    assert_eq!(output, [0; 8]);
    assert_eq!(slot.last_admitted_credential_rev, Some(1));
    let current = slot.prepare_admission().unwrap();
    assert_eq!(slot.admit_into(current, &mut output), Ok(KEY_A.len()));
    assert_eq!(slot.last_admitted_credential_rev, Some(2));
    assert_eq!(slot.rev, 2);
}

#[test]
fn trusted_view_rejects_old_credential_revision_and_a_cleared_slot() {
    let mut slot = Slot::new(1);
    let old_rev = set(&mut slot, KEY_A);
    let old = slot.prepare_admission().unwrap();
    let mut output = [DIRTY; 8];
    assert_eq!(slot.admit_into(old, &mut output), Ok(KEY_A.len()));
    let new_rev = set(&mut slot, KEY_A);

    assert_eq!(
        slot.view_into(old_rev, &mut output),
        Err(Rejection::Conflict)
    );
    assert_eq!(output, [0; 8]);
    assert_eq!(slot.view_into(new_rev, &mut output), Ok(KEY_A.len()));
    assert_eq!(&output[..KEY_A.len()], KEY_A);
    assert_eq!(slot.last_admitted_credential_rev, Some(old_rev));

    assert_eq!(slot.clear_local(new_rev), Ok(3));
    assert_eq!(
        slot.view_into(new_rev, &mut output),
        Err(Rejection::NoCurrentValue)
    );
    assert_eq!(output, [0; 8]);
    assert_eq!(slot.last_admitted_credential_rev, Some(old_rev));
}

#[test]
fn short_output_is_cleared_and_only_full_admission_advances_observation() {
    let mut slot = Slot::new(1);
    assert_eq!(set(&mut slot, KEY_A), 1);
    let prepared = slot.prepare_admission().unwrap();
    let mut short = [DIRTY; KEY_A.len() - 1];

    assert_eq!(slot.view_into(1, &mut short), Err(Rejection::ShortBuffer));
    assert_eq!(short, [0; KEY_A.len() - 1]);
    short.fill(DIRTY);
    assert_eq!(
        slot.admit_into(prepared, &mut short),
        Err(Rejection::ShortBuffer)
    );
    assert_eq!(short, [0; KEY_A.len() - 1]);
    assert_eq!(slot.last_admitted_credential_rev, None);

    let mut output = [DIRTY; KEY_A.len() + 1];
    assert_eq!(slot.view_into(1, &mut output), Ok(KEY_A.len()));
    assert_eq!(slot.last_admitted_credential_rev, None);
    output.fill(DIRTY);
    let retry = slot.prepare_admission().unwrap();
    assert_eq!(slot.admit_into(retry, &mut output), Ok(KEY_A.len()));
    assert_eq!(&output[..KEY_A.len()], KEY_A);
    assert_eq!(output[KEY_A.len()], 0);
    assert_eq!(slot.last_admitted_credential_rev, Some(1));
    assert_eq!(slot.rev, 1);
}

#[test]
fn fixed_capacity_keeps_the_current_value_on_oversize_preparation() {
    let mut slot = Slot::new(1);
    let max_key = [b'A'; KEY_CAPACITY];
    assert_eq!(set(&mut slot, &max_key), 1);
    assert!(matches!(
        slot.prepare_set(&[b'B'; KEY_CAPACITY + 1]),
        Err(Rejection::InvalidLength)
    ));
    assert_eq!(slot.rev, 1);
    let mut output = [DIRTY; KEY_CAPACITY];
    assert_eq!(slot.view_into(1, &mut output), Ok(KEY_CAPACITY));
    assert_eq!(output, max_key);
}

#[test]
fn reserved_revision_closes_slot_and_refuses_late_input() {
    let mut slot = Slot::new(1);
    set(&mut slot, KEY_A);
    slot.rev = u64::MAX - 1;
    let mut prepared = slot.prepare_set(KEY_B).unwrap();

    assert_eq!(slot.set_local(&mut prepared), Err(Rejection::Unavailable));
    assert_eq!(slot.rev, u64::MAX);
    assert_eq!(slot.credential_rev, None);
    assert_eq!(slot.key.bytes, [0; KEY_CAPACITY]);
    assert_eq!(prepared.key.bytes, [0; KEY_CAPACITY]);
    assert_eq!(slot.set_local(&mut prepared), Err(Rejection::Closed));
    assert_eq!(slot.block_and_disarm(), Err(Rejection::Closed));
    let mut output = [DIRTY; 8];
    assert_eq!(slot.view_into(1, &mut output), Err(Rejection::Closed));
    assert_eq!(output, [0; 8]);
}
