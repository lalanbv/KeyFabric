use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;

use keynexus_core::RuntimeGate;
use keynexus_host::{LocalSettingSpec, ModelSpec, NexusBuilder, SelectionSpec};
use keynexus_types::limits::MAX_CONVERSATIONS_PER_HOST;
use keynexus_types::{
    AllowedOperations, ApplicationId, AuthMode, BindingId, CanonicalDestination, ConversationId,
    ConversationLeaf, ConversationTargetMode, DisplayLabel, EndpointId, NexusError, OperationKind,
    ProfileId, ProviderBinding, ProviderId, ProviderModelId, ShutdownDeadline, SlotAccessPolicy,
};

#[path = "../src/conversation_table.rs"]
#[allow(
    dead_code,
    reason = "The shared table retains methods used only by the host"
)]
mod conversation_table;

use conversation_table::OrderedSlotTable;

struct CountingAlloc;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct AllocCounts {
    alloc: u64,
    alloc_zeroed: u64,
    realloc: u64,
}

impl AllocCounts {
    const fn total(self) -> u64 {
        self.alloc + self.alloc_zeroed + self.realloc
    }
}

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static ALLOCS: Cell<u64> = const { Cell::new(0) };
    static ZEROED: Cell<u64> = const { Cell::new(0) };
    static REALLOCS: Cell<u64> = const { Cell::new(0) };
}

// SAFETY: Delegates directly to `System` and only observes allocations on opted-in threads.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        COUNTING.with(|active| {
            if active.get() {
                ALLOCS.with(|count| count.set(count.get() + 1));
            }
        });
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        COUNTING.with(|active| {
            if active.get() {
                ZEROED.with(|count| count.set(count.get() + 1));
            }
        });
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        COUNTING.with(|active| {
            if active.get() {
                REALLOCS.with(|count| count.set(count.get() + 1));
            }
        });
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

struct CountingGuard;

impl Drop for CountingGuard {
    fn drop(&mut self) {
        COUNTING.with(|active| active.set(false));
    }
}

fn count_window<R>(f: impl FnOnce() -> R) -> (R, AllocCounts) {
    ALLOCS.with(|count| count.set(0));
    ZEROED.with(|count| count.set(0));
    REALLOCS.with(|count| count.set(0));
    COUNTING.with(|active| active.set(true));
    let guard = CountingGuard;
    let result = f();
    drop(guard);
    let counts = AllocCounts {
        alloc: ALLOCS.with(Cell::get),
        alloc_zeroed: ZEROED.with(Cell::get),
        realloc: REALLOCS.with(Cell::get),
    };
    (result, counts)
}

fn add_counts(total: &mut AllocCounts, counts: AllocCounts) {
    total.alloc += counts.alloc;
    total.alloc_zeroed += counts.alloc_zeroed;
    total.realloc += counts.realloc;
}

fn key(value: u8) -> ConversationId {
    ConversationId::from_bytes([value; 16])
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Record {
    value: u8,
    payload: [u64; 8],
}

impl Record {
    const fn new(value: u8) -> Self {
        Self {
            value,
            payload: [value as u64; 8],
        }
    }
}

fn publish_under_permit(
    table: &mut OrderedSlotTable<ConversationId, Record, MAX_CONVERSATIONS_PER_HOST>,
    registration: &keynexus_core::Registration,
    identifier: ConversationId,
    record: Record,
) -> (Result<(), NexusError>, AllocCounts) {
    let prepared = table.prepare_insert(identifier, record);
    count_window(|| prepared.commit(registration))
}

/// <summary>正对照分别触发 GlobalAlloc 的 alloc、alloc_zeroed 与 realloc。</summary>
#[test]
fn allocation_probe_counts_each_operation() {
    let ((), counts) = count_window(|| {
        let layout = Layout::from_size_align(16, 8).unwrap();
        let grown_layout = Layout::from_size_align(32, 8).unwrap();
        // SAFETY: 所有指针均来自匹配的全局分配入口，且在测试结束前按正确布局释放。
        unsafe {
            let allocate = black_box(std::alloc::alloc as unsafe fn(Layout) -> *mut u8);
            let allocate_zeroed =
                black_box(std::alloc::alloc_zeroed as unsafe fn(Layout) -> *mut u8);
            let reallocate =
                black_box(std::alloc::realloc as unsafe fn(*mut u8, Layout, usize) -> *mut u8);
            let allocated = allocate(layout);
            assert!(!allocated.is_null());
            let zeroed = allocate_zeroed(layout);
            assert!(!zeroed.is_null());
            let grown = reallocate(allocated, layout, 32);
            assert!(!grown.is_null());
            std::alloc::dealloc(grown, grown_layout);
            std::alloc::dealloc(zeroed, layout);
        }
    });
    assert_eq!(
        counts,
        AllocCounts {
            alloc: 1,
            alloc_zeroed: 1,
            realloc: 1,
        }
    );
}

/// <summary>计量候选准备后的整个提交调用，含许可取得、发布、归还与失败候选析构。</summary>
/// <remarks>覆盖首次、增长边界、满表拒绝和回收后再建，不单独归因各子区间。</remarks>
#[test]
fn short_permit_publish_is_allocation_free_through_capacity_lifecycle() {
    let gate = RuntimeGate::new(4);
    let registration = gate.register().unwrap();
    let mut table = OrderedSlotTable::new();
    let mut total = AllocCounts::default();

    let (first_result, first_counts) =
        publish_under_permit(&mut table, &registration, key(63), Record::new(63));
    assert_eq!(first_result, Ok(()));
    assert_eq!(first_counts.total(), 0);
    add_counts(&mut total, first_counts);

    let mut growth_counts = None;
    for value in (0..63).rev() {
        let (result, counts) =
            publish_under_permit(&mut table, &registration, key(value), Record::new(value));
        assert_eq!(result, Ok(()));
        if value == 0 {
            growth_counts = Some(counts);
        }
        add_counts(&mut total, counts);
    }
    assert_eq!(growth_counts.unwrap().total(), 0);
    assert_eq!(table.len(), MAX_CONVERSATIONS_PER_HOST);

    let (full_result, full_counts) =
        publish_under_permit(&mut table, &registration, key(250), Record::new(250));
    assert_eq!(full_result, Err(NexusError::CapacityExhausted));
    assert_eq!(full_counts.total(), 0);
    add_counts(&mut total, full_counts);
    assert_eq!(table.len(), MAX_CONVERSATIONS_PER_HOST);
    assert!(table.get(&key(250)).is_none());

    let removed = table.remove(&key(17)).unwrap();
    assert_eq!(removed.value, 17);
    let (recycle_result, recycle_counts) =
        publish_under_permit(&mut table, &registration, key(251), Record::new(251));
    assert_eq!(recycle_result, Ok(()));
    assert_eq!(recycle_counts.total(), 0);
    add_counts(&mut total, recycle_counts);
    assert_eq!(table.len(), MAX_CONVERSATIONS_PER_HOST);
    assert!(table.get(&key(17)).is_none());
    assert_eq!(table.get(&key(251)).unwrap().value, 251);
    assert_eq!(total.total(), 0);
    registration.finish();
}

/// <summary>量测正式入口建立显式固定、跟随路由组和按工作区固定的对话，覆盖空表、满额拒绝和回收再建。</summary>
/// <remarks>只在已配置的宿主上计调用线程的分配，不计建宿主、选择、读取快照与关闭。短许可另用独立探针覆盖。</remarks>
#[test]
fn runtime_conversation_creation_paths_do_not_allocate() {
    let mut builder = NexusBuilder::new(ApplicationId::new("com.example.conversations").unwrap());
    let profile = builder
        .register_profile(
            ProfileId::new("workspace").unwrap(),
            DisplayLabel::new("Workspace").unwrap(),
        )
        .unwrap();
    let operation = OperationKind::OpenAiResponses;
    let operations = AllowedOperations::single(operation);
    let setting = builder
        .register_local_setting(
            &profile,
            LocalSettingSpec {
                label: DisplayLabel::new("Provider").unwrap(),
                slot_label: None,
                binding: ProviderBinding {
                    binding_id: BindingId::from_bytes([0x31; 16]),
                    provider_id: ProviderId::new("openai").unwrap(),
                    endpoint_id: EndpointId::new("primary").unwrap(),
                    destination: CanonicalDestination::parse_https("https://up.example.test/v1")
                        .unwrap(),
                    auth_mode: AuthMode::ApiKey,
                    allowed_operations: operations,
                },
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("example-model").unwrap(),
                    label: DisplayLabel::new("Model").unwrap(),
                    operations,
                    enabled: true,
                }],
            },
        )
        .unwrap();
    let runtime = builder.start_local().unwrap().runtime;
    let leaf = ConversationLeaf {
        setting_id: setting.setting_id,
        model_entry_id: setting.model_entry_ids[0],
        operation,
    };
    let fixed = ConversationTargetMode::FixedLeaf(leaf);
    let group = runtime.register_route_group(&profile, vec![leaf]).unwrap();
    let follow = ConversationTargetMode::FollowRouteGroup {
        group_id: group.group_id,
    };
    let selection = runtime
        .confirm_selection(
            0,
            SelectionSpec {
                profile_id: profile.clone(),
                setting_id: leaf.setting_id,
                model_entry_id: Some(leaf.model_entry_id),
                operation,
            },
        )
        .unwrap();
    let zero_counts = AllocCounts::default();

    for (label, mode, from_selection) in [
        ("fixed", fixed, false),
        ("follow", follow, false),
        ("workspace", fixed, true),
    ] {
        let create = || {
            count_window(|| {
                if from_selection {
                    runtime.create_conversation_from_selection(&selection)
                } else {
                    runtime.create_conversation(&profile, mode)
                }
            })
        };
        let mut ids = Vec::with_capacity(MAX_CONVERSATIONS_PER_HOST);
        for count in 0..MAX_CONVERSATIONS_PER_HOST {
            let (result, counts) = create();
            ids.push(result.unwrap());
            assert_eq!(counts, zero_counts, "{label}, count={count}");
        }
        let (rejected, counts) = create();
        assert_eq!(rejected, Err(NexusError::CapacityExhausted));
        assert_eq!(counts, zero_counts, "{label}, full");

        let closed = ids.swap_remove(MAX_CONVERSATIONS_PER_HOST / 2);
        runtime.close_conversation(closed).unwrap();
        let (replacement, counts) = create();
        let replacement = replacement.unwrap();
        assert_ne!(replacement, closed);
        assert_eq!(counts, zero_counts, "{label}, reuse");
        assert_eq!(
            runtime.conversation_state(closed),
            Err(NexusError::NotFound)
        );
        let state = runtime.conversation_state(replacement).unwrap();
        assert_eq!(state.profile_id, profile);
        assert_eq!(state.target_mode, mode);
        ids.push(replacement);
        for id in ids {
            runtime.close_conversation(id).unwrap();
        }
    }
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>满表拒绝后，在归还许可之后才允许释放未发布记录。</summary>
#[test]
fn rejected_record_drops_after_permit_is_returned() {
    struct DropCheck<'gate> {
        gate: &'gate RuntimeGate,
        dropped: &'gate Cell<bool>,
    }
    impl Drop for DropCheck<'_> {
        fn drop(&mut self) {
            assert_eq!(self.gate.active_permits(), 0);
            self.dropped.set(true);
        }
    }
    let gate = RuntimeGate::new(1);
    let registration = gate.register().unwrap();
    let dropped = Cell::new(false);
    let mut table = OrderedSlotTable::<ConversationId, DropCheck<'_>, 0>::new();
    let rejected = table.prepare_insert(
        key(1),
        DropCheck {
            gate: &gate,
            dropped: &dropped,
        },
    );
    assert!(!dropped.get());
    assert_eq!(
        rejected.commit(&registration),
        Err(NexusError::CapacityExhausted)
    );
    assert!(dropped.get());
    assert_eq!(table.len(), 0);
}
