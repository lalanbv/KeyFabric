use keynexus_core::{CommitPermit, Registration};
use keynexus_types::NexusError;

/// <summary>有序紧凑索引项：完整标识用于二分定位，槽号指向固定记录数组。</summary>
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct IndexEntry<K> {
    key: K,
    slot: usize,
}

/// <summary>在短许可外构造的发布候选；独占借用保证表不会在准备和发布之间改变。</summary>
pub(crate) struct PreparedSlot<'table, K, V, const N: usize> {
    table: &'table mut OrderedSlotTable<K, V, N>,
    key: K,
    value: Option<V>,
    placement: Result<(usize, usize), NexusError>,
}

impl<K: Copy, V, const N: usize> PreparedSlot<'_, K, V, N> {
    /// <summary>先取得宿主短许可，再报告容量或发布结果；候选失败时在许可外释放。</summary>
    pub(crate) fn commit(mut self, registration: &Registration) -> Result<(), NexusError> {
        let permit = registration.try_permit()?;
        self.publish(&permit)
    }

    /// <summary>发布已准备的候选；只移动紧凑索引并写入预留记录槽。</summary>
    pub(crate) fn publish(&mut self, _permit: &CommitPermit<'_>) -> Result<(), NexusError> {
        let (position, slot) = self.placement?;
        let value = self.value.take().ok_or(NexusError::Unavailable)?;
        let table = &mut self.table;
        table.index.copy_within(position..table.len, position + 1);
        table.index[position] = Some(IndexEntry {
            key: self.key,
            slot,
        });
        table.records[slot] = Some(value);
        table.len += 1;
        table.free_len -= 1;
        Ok(())
    }
}

/// <summary>固定容量、按完整标识排序的槽表；无扩容、无全量扫描，发布路径不分配。</summary>
/// <remarks>
/// 索引顺序与 `ConversationId` 的全字节字典序一致。登记先预订空槽与插入位置，再在短许可内
/// 最多移动 `N - 1` 个紧凑索引项并发布一条记录；查找按完整标识二分定位，不扫描记录数组。
/// 槽号只在表内使用，记录删除后旧标识不会命中复用槽，外部身份始终以完整标识为准。
/// </remarks>
pub(crate) struct OrderedSlotTable<K, V, const N: usize> {
    index: [Option<IndexEntry<K>>; N],
    records: Box<[Option<V>]>,
    free_slots: [usize; N],
    len: usize,
    free_len: usize,
}

impl<K: Copy + Ord, V, const N: usize> OrderedSlotTable<K, V, N> {
    /// <summary>构造时一次预留固定记录区，不在栈上构建大数组，也不逐项分配。</summary>
    pub(crate) fn new() -> Self {
        Self {
            index: std::array::from_fn(|_| None),
            records: (0..N).map(|_| None).collect(),
            free_slots: std::array::from_fn(|slot| slot),
            len: 0,
            free_len: N,
        }
    }

    /// <summary>按完整标识二分查找；成功返回当前位置，失败返回保持排序的插入位置。</summary>
    fn find_position(&self, key: &K) -> Option<Result<usize, usize>> {
        if self.len > N {
            return None;
        }
        let mut low = 0;
        let mut high = self.len;
        while low < high {
            let middle = low + (high - low) / 2;
            let entry = self.index[middle]?;
            match entry.key.cmp(key) {
                std::cmp::Ordering::Less => low = middle + 1,
                std::cmp::Ordering::Greater => high = middle,
                std::cmp::Ordering::Equal => return Some(Ok(middle)),
            }
        }
        Some(Err(low))
    }

    /// <summary>在短许可外准备空槽、插入位置和记录，不改变当前已发布状态。</summary>
    pub(crate) fn prepare_insert(&mut self, key: K, value: V) -> PreparedSlot<'_, K, V, N> {
        let placement = if self.len == N {
            Err(NexusError::CapacityExhausted)
        } else {
            match self.find_position(&key) {
                Some(Err(position)) if self.free_len > 0 => {
                    let slot = self.free_slots[self.free_len - 1];
                    if self.records[slot].is_none() {
                        Ok((position, slot))
                    } else {
                        Err(NexusError::Unavailable)
                    }
                }
                Some(Ok(_)) => Err(NexusError::Conflict),
                _ => Err(NexusError::Unavailable),
            }
        };
        PreparedSlot {
            table: self,
            key,
            value: Some(value),
            placement,
        }
    }

    /// <summary>按完整标识二分读取记录，不扫描固定槽数组。</summary>
    pub(crate) fn get(&self, key: &K) -> Option<&V> {
        let position = self.find_position(key)?.ok()?;
        let entry = self.index[position]?;
        self.records[entry.slot].as_ref()
    }

    /// <summary>按完整标识二分取得可变记录，供既有对话锁内状态转换使用。</summary>
    pub(crate) fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        let position = self.find_position(key)?.ok()?;
        let slot = self.index[position]?.slot;
        self.records[slot].as_mut()
    }

    /// <summary>按标识顺序遍历已发布记录；计数只访问有效索引，不扫描空槽。</summary>
    pub(crate) fn values(&self) -> impl Iterator<Item = &V> {
        self.index[..self.len]
            .iter()
            .flatten()
            .filter_map(|entry| self.records[entry.slot].as_ref())
    }

    /// <summary>按标识顺序逐项修改已发布记录，保留原有的停机遍历顺序。</summary>
    pub(crate) fn for_each_value_mut(&mut self, mut visit: impl FnMut(&mut V)) {
        for entry in self.index[..self.len].iter().flatten() {
            if let Some(record) = self.records[entry.slot].as_mut() {
                visit(record);
            }
        }
    }

    /// <summary>移除记录并回收其固定槽；旧标识立即不可见，后续登记可复用槽但不复用身份。</summary>
    pub(crate) fn remove(&mut self, key: &K) -> Option<V> {
        let position = self.find_position(key)?.ok()?;
        let entry = self.index[position]?;
        if self.free_len >= N {
            return None;
        }
        let record = self.records[entry.slot].take()?;
        self.index.copy_within(position + 1..self.len, position);
        self.index[self.len - 1] = None;
        self.len -= 1;
        self.free_slots[self.free_len] = entry.slot;
        self.free_len += 1;
        Some(record)
    }

    /// <summary>返回当前已发布记录数。</summary>
    pub(crate) fn len(&self) -> usize {
        self.len
    }
}

#[cfg(test)]
mod tests {
    use super::OrderedSlotTable;
    use keynexus_core::RuntimeGate;
    use keynexus_types::limits::MAX_CONVERSATIONS_PER_HOST;
    use keynexus_types::{ConversationId, NexusError};
    use std::cell::Cell;
    use std::collections::BTreeMap;

    /// <summary>用首尾字节打散标识顺序，也覆盖首字节相同但完整标识不同的记录。</summary>
    fn conversation_id(sequence: usize) -> ConversationId {
        let [upper, lower] = u16::try_from(sequence).unwrap().to_be_bytes();
        let mut bytes = [0xA5; 16];
        bytes[0] = lower % 7;
        bytes[14] = upper;
        bytes[15] = lower;
        ConversationId::from_bytes(bytes)
    }

    /// <summary>满额或停止拒绝时，候选在短许可外析构，原登记仍负责收尾。</summary>
    #[test]
    fn rejected_candidate_drops_after_permit_but_before_registration() {
        type DropObservation = Cell<Option<(usize, usize)>>;

        struct TrackedRecord<'scope> {
            gate: &'scope RuntimeGate,
            observation: &'scope DropObservation,
        }

        impl Drop for TrackedRecord<'_> {
            fn drop(&mut self) {
                self.observation.set(Some((
                    self.gate.active_permits(),
                    self.gate.active_registrations(),
                )));
            }
        }

        let gate = RuntimeGate::new(1);
        let registration = gate.register().unwrap();
        let published_drop = Cell::new(None);
        let capacity_drop = Cell::new(None);
        let stopping_drop = Cell::new(None);
        let record = |observation| TrackedRecord {
            gate: &gate,
            observation,
        };
        let retained = conversation_id(1);
        let at_capacity = conversation_id(2);
        let during_stop = conversation_id(3);
        let mut table = OrderedSlotTable::<_, _, 1>::new();

        table
            .prepare_insert(retained, record(&published_drop))
            .commit(&registration)
            .unwrap();
        assert_eq!(published_drop.get(), None);
        assert_eq!(
            table
                .prepare_insert(at_capacity, record(&capacity_drop))
                .commit(&registration),
            Err(NexusError::CapacityExhausted)
        );
        assert_eq!(capacity_drop.get(), Some((0, 1)));

        gate.request_stop();
        assert_eq!(
            table
                .prepare_insert(during_stop, record(&stopping_drop))
                .commit(&registration),
            Err(NexusError::RuntimeStopping)
        );
        assert_eq!(stopping_drop.get(), Some((0, 1)));
        assert_eq!(table.len(), 1);
        assert!(table.get(&at_capacity).is_none());
        assert!(table.get(&during_stop).is_none());
        assert_eq!(published_drop.get(), None);

        drop(table.remove(&retained).unwrap());
        assert_eq!(published_drop.get(), Some((0, 1)));
        assert_eq!(table.len(), 0);
        registration.finish();
    }

    /// <summary>逐步对照旧表，覆盖每个移除位置、放弃候选、重复键及固定槽多次复用。</summary>
    #[test]
    fn repeated_recycling_matches_ordered_map() {
        const CAPACITY: usize = MAX_CONVERSATIONS_PER_HOST;
        let gate = RuntimeGate::new(1);
        let registration = gate.register().unwrap();
        let mut table = OrderedSlotTable::<_, _, CAPACITY>::new();
        let mut expected = BTreeMap::new();
        for sequence in 0..CAPACITY {
            let id = conversation_id(sequence);
            let record = (id, sequence);
            table
                .prepare_insert(id, record)
                .commit(&registration)
                .unwrap();
            assert_eq!(expected.insert(id, record), None);
        }

        for step in 0..CAPACITY * 5 {
            let removed = *expected.keys().nth(step % CAPACITY).unwrap();
            assert_eq!(table.remove(&removed), expected.remove(&removed));
            assert_eq!(table.remove(&removed), None);

            let retained = *expected.first_key_value().unwrap().0;
            let updated = (retained, step);
            assert_eq!(
                table
                    .prepare_insert(retained, (retained, usize::MAX))
                    .commit(&registration),
                Err(NexusError::Conflict)
            );
            assert_eq!(table.get(&retained), expected.get(&retained));
            *table.get_mut(&retained).unwrap() = updated;
            *expected.get_mut(&retained).unwrap() = updated;

            let sequence = CAPACITY + step;
            let replacement = conversation_id(sequence);
            let record = (replacement, sequence);
            {
                let _abandoned = table.prepare_insert(replacement, record);
            }
            assert!(table.get(&replacement).is_none());
            assert_eq!(table.len(), expected.len());
            table
                .prepare_insert(replacement, record)
                .commit(&registration)
                .unwrap();
            assert_eq!(expected.insert(replacement, record), None);
            assert_eq!(table.get(&removed), None);
            assert_eq!(table.len(), expected.len());
            assert!(table.values().eq(expected.values()), "step={step}");
            for (id, record) in &expected {
                assert_eq!(table.get(id), Some(record), "step={step}");
            }
        }

        while let Some((id, record)) = expected.pop_last() {
            assert_eq!(table.remove(&id), Some(record));
            assert!(table.values().eq(expected.values()));
        }
        assert_eq!(table.len(), 0);
        let id = conversation_id(CAPACITY * 6);
        table
            .prepare_insert(id, (id, 0))
            .commit(&registration)
            .unwrap();
        assert_eq!(table.get(&id), Some(&(id, 0)));
        registration.finish();
    }
}
