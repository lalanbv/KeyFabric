//! 仅用于独立的核心准入回归和宿主分配示例。时延测试及库目标不链接此分配器。

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;

struct CountingAlloc;

#[derive(Clone, Copy, Default, Debug, Eq, PartialEq)]
pub(super) struct AllocCounts {
    pub(super) alloc: u64,
    pub(super) alloc_zeroed: u64,
    pub(super) realloc: u64,
}

impl AllocCounts {
    /// <summary>任一计数达到上限后仍必须判定有分配。</summary>
    pub(super) const fn total(self) -> u64 {
        self.alloc
            .saturating_add(self.alloc_zeroed)
            .saturating_add(self.realloc)
    }
}

impl std::ops::AddAssign for AllocCounts {
    /// <summary>按入口合并线程与窗口，禁止汇总溢出把非零读数变成零。</summary>
    fn add_assign(&mut self, other: Self) {
        self.alloc = self.alloc.saturating_add(other.alloc);
        self.alloc_zeroed = self.alloc_zeroed.saturating_add(other.alloc_zeroed);
        self.realloc = self.realloc.saturating_add(other.realloc);
    }
}

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static ALLOCS: Cell<u64> = const { Cell::new(0) };
    static ZEROED: Cell<u64> = const { Cell::new(0) };
    static REALLOCS: Cell<u64> = const { Cell::new(0) };
}

// SAFETY: Delegates directly to `std::alloc::System` while counting allocations on threads
// that explicitly opt into a measurement window. Only thread-local counters are incremented.
// 仅在调用线程显式开启的窗口中计数。线程局部值为常量初始化且无析构，
// 分配器回调不申请内存，计数饱和后也不会溢出展开。
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    /// <summary>普通分配，原样转交系统分配器。</summary>
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        COUNTING.with(|active| {
            if active.get() {
                ALLOCS.with(|c| c.set(c.get().saturating_add(1)));
            }
        });
        unsafe { System.alloc(layout) }
    }

    /// <summary>清零分配，原样转交系统分配器。</summary>
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        COUNTING.with(|active| {
            if active.get() {
                ZEROED.with(|c| c.set(c.get().saturating_add(1)));
            }
        });
        unsafe { System.alloc_zeroed(layout) }
    }

    /// <summary>重分配，原样转交系统分配器。</summary>
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        COUNTING.with(|active| {
            if active.get() {
                REALLOCS.with(|c| c.set(c.get().saturating_add(1)));
            }
        });
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    /// <summary>释放内存，不记作分配，原样转交系统分配器。</summary>
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

/// <summary>只负责当前调用线程的计数开关，异常展开时也恢复关闭。</summary>
struct CountingWindow;

impl Drop for CountingWindow {
    /// <summary>先关窗再读取计数，避免后续诊断或回收污染下一轮。</summary>
    fn drop(&mut self) {
        COUNTING.with(|active| active.set(false));
    }
}

/// <summary>禁止嵌套重置外层计数，每个窗口独占当前线程的三个计数器。</summary>
pub(super) fn count_window<R>(f: impl FnOnce() -> R) -> (R, AllocCounts) {
    assert!(!COUNTING.with(Cell::get), "禁止嵌套分配计数");
    ALLOCS.with(|c| c.set(0));
    ZEROED.with(|c| c.set(0));
    REALLOCS.with(|c| c.set(0));
    COUNTING.with(|active| active.set(true));
    let window = CountingWindow;
    let out = f();
    drop(window);
    let counts = AllocCounts {
        alloc: ALLOCS.with(Cell::get),
        alloc_zeroed: ZEROED.with(Cell::get),
        realloc: REALLOCS.with(Cell::get),
    };
    (out, counts)
}

/// <summary>在实际计数线程上分三次校准，防止一个入口多计掩盖另一个入口漏计。</summary>
pub(super) fn calibrate() {
    // 用非空容器走真实全局分配器。扩容前已经有存储，释放不增加读数。
    // 若编译器或标准库改变入口选择，停止采信该工具链上的零读数。
    let (mut bytes, allocated) = count_window(|| black_box(vec![1_u8; 64]));
    assert_eq!(
        allocated,
        AllocCounts {
            alloc: 1,
            ..AllocCounts::default()
        }
    );
    let (_, resized) = count_window(|| {
        bytes.reserve_exact(black_box(64));
        drop(black_box(bytes));
    });
    assert_eq!(
        resized,
        AllocCounts {
            realloc: 1,
            ..AllocCounts::default()
        }
    );
    let (_, cleared) = count_window(|| drop(black_box(vec![0_u8; 64])));
    assert_eq!(
        cleared,
        AllocCounts {
            alloc_zeroed: 1,
            ..AllocCounts::default()
        }
    );
}

/// <summary>异常和嵌套均不得遗留活动窗口，嵌套失败也不能把外层已记录的分配抹掉。</summary>
#[test]
fn counting_recovers_without_resetting_an_active_window() {
    use std::panic::catch_unwind;

    assert!(catch_unwind(|| count_window(|| panic!("中断计数"))).is_err());
    assert!(!COUNTING.with(Cell::get));
    let (_, counts) = count_window(|| {
        black_box(vec![1u8; 64]);
        assert!(ALLOCS.with(Cell::get) > 0);
        // 独立标记避免异常展开自身的分配恰好补上被错误重置的计数。
        ZEROED.with(|n| n.set(1_000_000));
        assert!(catch_unwind(|| count_window(|| {})).is_err());
        assert!(COUNTING.with(Cell::get));
        assert!(ZEROED.with(Cell::get) >= 1_000_000);
    });
    assert!(counts.total() > 0);
    assert!(!COUNTING.with(Cell::get));
    assert_eq!(count_window(|| ()).1.total(), 0);
}

/// <summary>校准三条入口，再确认空窗口和释放已有内存都不产生读数。</summary>
#[test]
fn measures_each_entry_separately() {
    calibrate();
    let bytes = black_box(vec![1_u8; 128]);
    assert_eq!(count_window(|| drop(bytes)).1, AllocCounts::default());
}

/// <summary>线程和场景汇总都要保留每个入口的非零证据，不触发分配器内部异常。</summary>
#[test]
fn combined_counts_cannot_wrap_to_zero() {
    let mut counts = AllocCounts {
        alloc: u64::MAX,
        alloc_zeroed: u64::MAX,
        realloc: u64::MAX,
    };
    let limit = counts;
    counts += AllocCounts {
        alloc: 1,
        alloc_zeroed: 1,
        realloc: 1,
    };
    assert_eq!(counts, limit);
    assert_eq!(counts.total(), u64::MAX);
}
