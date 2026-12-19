//! G1、G17：从有限操作序列独立推导双槽状态，不把实际返回值当成下一步的预期。

use super::{DIRTY, KEY_A, KEY_B, make_slot, verified_for};
use crate::{AuthBuffer, BoundedPool, Registration, RuntimeGate, SecretInput, SlotCore};
use keynexus_types::{NexusError, SlotStateKind};

#[derive(Clone, Copy, Debug)]
enum Action {
    Prepare,
    Commit,
    Discard,
    WrongSlot,
    Clear,
    Disarm,
}

const ACTIONS: [Action; 6] = [
    Action::Prepare,
    Action::Commit,
    Action::Discard,
    Action::WrongSlot,
    Action::Clear,
    Action::Disarm,
];
const INPUTS: [&[u8]; 2] = [KEY_A, KEY_B];
const RADIX: usize = ACTIONS.len() * INPUTS.len();

#[derive(Clone, Copy, Debug)]
struct Step {
    slot: usize,
    action: Action,
}

/// <summary>每个十二进制位表示一个事件，最低位先执行；长度保留末尾的零事件。</summary>
fn decode(mut number: usize, length: usize) -> Vec<Step> {
    let mut steps = Vec::with_capacity(length);
    for _ in 0..length {
        let digit = number % RADIX;
        number /= RADIX;
        steps.push(Step {
            slot: digit % INPUTS.len(),
            action: ACTIONS[digit / INPUTS.len()],
        });
    }
    steps
}

#[derive(Clone, Copy, Default)]
struct Expected {
    rev: u64,
    current: Option<u64>,
    prepared_at: Option<u64>,
}

struct Decision {
    slots: [Expected; 2],
    result: Result<Option<u64>, NexusError>,
}

/// <summary>计数只取参考模型中尚未消费的准备，不读取实际池水位。</summary>
fn reservations(slots: &[Expected; 2]) -> usize {
    slots
        .iter()
        .filter(|slot| slot.prepared_at.is_some())
        .count()
}

/// <summary>先独立生成每步的预期。只排除调用方没有准备句柄却要求消费的序列。</summary>
fn predict(capacity: usize, steps: &[Step]) -> Option<Vec<Decision>> {
    let mut slots = [Expected::default(); 2];
    let mut decisions = Vec::with_capacity(steps.len());
    for step in steps {
        let reserved = reservations(&slots);
        let slot = &mut slots[step.slot];
        let result = match step.action {
            Action::Prepare if reserved == capacity || slot.prepared_at.is_some() => {
                Err(NexusError::CapacityExhausted)
            }
            Action::Prepare => {
                slot.prepared_at = Some(slot.rev);
                Ok(None)
            }
            Action::Commit => {
                if slot.prepared_at.take()? == slot.rev {
                    slot.rev += 1;
                    slot.current = Some(slot.rev);
                    Ok(Some(slot.rev))
                } else {
                    Err(NexusError::Conflict)
                }
            }
            Action::Discard => {
                slot.prepared_at.take()?;
                Ok(None)
            }
            Action::WrongSlot => {
                slot.prepared_at.take()?;
                Err(NexusError::WrongTarget)
            }
            Action::Clear | Action::Disarm => {
                slot.rev += 1;
                slot.current = None;
                Ok(Some(slot.rev))
            }
        };
        decisions.push(Decision { slots, result });
    }
    Some(decisions)
}

/// <summary>以合成输入核对当前槽，失败报告只包含事件序列，不输出缓冲内容。</summary>
fn check_slot(
    slot: &SlotCore,
    registration: &Registration,
    model: Expected,
    input: &[u8],
    trace: &str,
) {
    let snapshot = slot
        .snapshot()
        .unwrap_or_else(|error| panic!("{trace}: {error:?}"));
    assert_eq!(snapshot.rev, model.rev, "{trace}");
    assert_eq!(snapshot.credential_rev, model.current, "{trace}");
    let mut out = AuthBuffer::<64>::new();
    out.dirty_for_test(DIRTY);
    let admission = slot.admit_auth_into(registration, verified_for(slot), model.current, &mut out);
    if model.current.is_some() {
        assert_eq!(snapshot.state, SlotStateKind::Baseline, "{trace}");
        assert!(admission.is_ok() && out.as_bytes() == input, "{trace}");
    } else {
        assert_eq!(snapshot.state, SlotStateKind::Blocked, "{trace}");
        assert_eq!(admission, Err(NexusError::NoCurrentValue), "{trace}");
        assert!(out.is_empty(), "{trace}");
        assert!(
            out.backing_for_test().iter().all(|byte| *byte == 0),
            "{trace}"
        );
    }
}

/// <summary>每条轨迹重建两个真实槽；每步同时核对操作结果、两槽内容与共享池占用。</summary>
fn replay(capacity: usize, number: usize, steps: &[Step]) -> bool {
    let Some(decisions) = predict(capacity, steps) else {
        return false;
    };
    let gate = RuntimeGate::new(1);
    let registration = gate.register().unwrap();
    let pool = BoundedPool::new(capacity);
    let slots = [make_slot(1, 1, 10, &gate), make_slot(1, 2, 20, &gate)];
    let mut pending = [None, None];
    let mut revisions = [0; 2];
    let trace = format!("池={capacity} 长度={} 编号={number} {steps:?}", steps.len());
    for (step, expected) in steps.iter().zip(decisions) {
        let index = step.slot;
        let slot = &slots[index];
        let actual = match step.action {
            Action::Prepare => slot
                .prepare_local_set(
                    revisions[index],
                    SecretInput::from_bytes(INPUTS[index]).unwrap(),
                    &pool,
                )
                .map(|prepared| {
                    pending[index] = Some(prepared);
                    None
                }),
            Action::Commit | Action::WrongSlot => {
                let target = if matches!(step.action, Action::WrongSlot) {
                    1 - index
                } else {
                    index
                };
                slots[target]
                    .set_local(&registration, pending[index].take().unwrap())
                    .map(Some)
            }
            Action::Discard => {
                drop(pending[index].take().unwrap());
                Ok(None)
            }
            Action::Clear => slot.clear_local(&registration, revisions[index]).map(Some),
            Action::Disarm => slot.block_and_disarm().map(Some),
        };
        assert_eq!(actual, expected.result, "{trace}");
        assert_eq!(pool.in_use(), reservations(&expected.slots), "{trace}");
        for (index, slot) in slots.iter().enumerate() {
            let model = expected.slots[index];
            check_slot(slot, &registration, model, INPUTS[index], &trace);
            revisions[index] = model.rev;
        }
        assert_eq!(gate.active_permits(), 0, "{trace}");
    }
    drop(pending);
    // 池计数归零还不足以证明每槽的独占标志已经释放；分别重新准备并放弃一次。
    for (index, slot) in slots.iter().enumerate() {
        assert_eq!(pool.in_use(), 0, "{trace}");
        let input = SecretInput::from_bytes(INPUTS[index]).unwrap();
        let prepared = slot.prepare_local_set(revisions[index], input, &pool);
        assert!(prepared.is_ok(), "{trace}");
    }
    assert_eq!(pool.in_use(), 0, "{trace}");
    true
}

/// <summary>先短后长穷举，首个失败给出最短可达轨迹。固定每层轨迹数，防止生成器静默漏测。</summary>
#[test]
fn generated_two_slot_histories_match_local_properties() {
    let mut limit = 1;
    let counts = [[6, 6], [42, 42], [312, 318], [2364, 2526]];
    for (depth, counts) in counts.into_iter().enumerate() {
        limit *= RADIX;
        for (capacity, count) in [1, 2].into_iter().zip(counts) {
            let mut checked = 0;
            for number in 0..limit {
                let steps = decode(number, depth + 1);
                if replay(capacity, number, &steps) {
                    checked += 1;
                }
            }
            assert_eq!(checked, count, "池={capacity} 长度={}", depth + 1);
        }
    }
}
