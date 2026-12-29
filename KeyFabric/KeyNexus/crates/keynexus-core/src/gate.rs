use std::cell::{Cell, RefCell};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64 as GateIdCounter, Ordering};
use std::time::Instant;

use keynexus_types::{NexusError, RuntimeLifecycleState, ShutdownDeadline};

use super::gate_sync::{AtomicU64, AtomicUsize, Condvar, Mutex};

const STOP_REQUESTED: u64 = 1;
const SEALED: u64 = 1 << 1;
const REG_SHIFT: u32 = 2;
const PERMIT_SHIFT: u32 = 33;
const COUNT_MASK: u64 = (1 << 31) - 1;
const REG_ONE: u64 = 1 << REG_SHIFT;
const PERMIT_ONE: u64 = 1 << PERMIT_SHIFT;

static NEXT_GATE_ID: GateIdCounter = GateIdCounter::new(1);

// 同时活动的不同门控不超过四个时，宿主和控制门控反复嵌套仍无需堆空间。此容量不限制回调深度。
const INLINE_CALLBACKS: usize = 4;

/// <summary>每个线程独立记录活动回调。前四个不同门控留在数组内，更多门控使用后备向量。</summary>
struct CallbackStack {
    inline: [Cell<u64>; INLINE_CALLBACKS],
    depth: Cell<usize>,
    overflow: RefCell<Vec<u64>>,
}

impl CallbackStack {
    /// <summary>内联期间同步复入沿用外层标记。后备层活动时仍逐层记录，不扫描后备向量去重。</summary>
    /// <remarks>总是返回原深度。只有新增登记成功才更新深度，复入不改变外层的等待判定。</remarks>
    #[inline]
    fn push(&self, gate_id: u64) -> usize {
        let depth = self.depth.get();
        if depth <= INLINE_CALLBACKS && self.contains_inline(depth, gate_id) {
            return depth;
        }
        if depth < INLINE_CALLBACKS {
            self.inline[depth].set(gate_id);
        } else {
            self.overflow.borrow_mut().push(gate_id);
        }
        self.depth.set(depth + 1);
        depth
    }

    /// <summary>按进入的逆序归还。正常返回与异常展开均由同一作用域守卫调用。</summary>
    #[inline]
    fn leave(&self, depth: usize, gate_id: u64) {
        // 守卫不交给调用者。所有内层已逆序退出，深度未变只可能是本层复用了外层标记。
        if self.depth.get() == depth {
            debug_assert!(self.contains_inline(depth, gate_id));
            return;
        }
        debug_assert_eq!(self.depth.get(), depth + 1);
        if depth >= INLINE_CALLBACKS {
            let last = self.overflow.borrow_mut().pop();
            debug_assert_eq!(last, Some(gate_id));
        } else {
            debug_assert_eq!(self.inline[depth].get(), gate_id);
        }
        self.depth.set(depth);
    }

    /// <summary>只查询仍在作用域内的编号。已退出层留下的旧值不参与判定。</summary>
    #[inline]
    fn contains(&self, gate_id: u64) -> bool {
        let depth = self.depth.get();
        // 深层优先查刚进入的回调，浅层完全不借用后备向量。
        if depth > INLINE_CALLBACKS && self.overflow.borrow().iter().rev().any(|&id| id == gate_id)
        {
            return true;
        }
        self.contains_inline(depth, gate_id)
    }

    /// <summary>仅查活动的内联项。后备层仍逐层登记，进入操作最多比较四个编号。</summary>
    #[inline]
    fn contains_inline(&self, depth: usize, gate_id: u64) -> bool {
        self.inline[..depth.min(INLINE_CALLBACKS)]
            .iter()
            .rev()
            .any(|entry| entry.get() == gate_id)
    }
}

thread_local! {
    static ACTIVE_CALLBACK_GATES: CallbackStack = const {
        CallbackStack {
            inline: [const { Cell::new(0) }; INLINE_CALLBACKS],
            depth: Cell::new(0),
            overflow: RefCell::new(Vec::new()),
        }
    };
}

fn reg_count(state: u64) -> u64 {
    (state >> REG_SHIFT) & COUNT_MASK
}

fn permit_count(state: u64) -> u64 {
    (state >> PERMIT_SHIFT) & COUNT_MASK
}

/// <summary>仅保存进入前的深度和门控编号，退出时恢复本线程的回调栈。</summary>
struct CallbackScopeGuard {
    depth: usize,
    gate_id: u64,
}

impl Drop for CallbackScopeGuard {
    /// <summary>只归还本次登记，不改变外层的等待判定。</summary>
    #[inline]
    fn drop(&mut self) {
        ACTIVE_CALLBACK_GATES.with(|stack| stack.leave(self.depth, self.gate_id));
    }
}

/// Atomic registration, short commit permit, and two-phase shutdown gate.
///
/// Mirrors the Loom-verified stop gate (`KeyFabric/Tests/model/loom/tests/stop_gate.rs`):
/// - `STOP_REQUESTED`, `SEALED`, active registrations, and active permits share one atomic state.
/// - `request_stop()` stops new registrations and new short permits in one atomic order.
/// - `SEALED` is only set after `STOP_REQUESTED` AND active permits == 0.
/// - `Stopped` (drained) is only reached after `SEALED` AND active registrations == 0.
/// - `wait_lock` + `Condvar` pairs predicate checks with notifications so concurrent waiters
///   never miss the final permit or final registration release.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RegistrationGroup {
    Local,
    ControlLinked,
}

pub struct RuntimeGate {
    gate_id: u64,
    max_registrations: u64,
    local_cap: usize,
    control_linked_cap: usize,
    local_regs: AtomicUsize,
    control_linked_regs: AtomicUsize,
    state: AtomicU64,
    wait_lock: Mutex<()>,
    changed: Condvar,
}

impl RuntimeGate {
    /// Creates an open serving gate bounded to `max_registrations` concurrent registrations.
    ///
    /// Panics if `max_registrations` is `0` or exceeds `COUNT_MASK`.
    #[must_use]
    pub fn new(max_registrations: usize) -> Arc<Self> {
        let max_u64 = u64::try_from(max_registrations).expect("max_registrations fits in u64");
        assert!(max_u64 > 0 && max_u64 <= COUNT_MASK);
        Self::with_limits(max_u64, max_registrations, max_registrations)
    }

    /// Creates an open serving gate with isolated local and control-linked registration
    /// groups (`Contracts/0/runtime-budgets.md`: 64 host-local + 64 control-linked = 128).
    ///
    /// Panics if either capacity is `0` or their sum exceeds `COUNT_MASK`.
    #[must_use]
    pub fn new_partitioned(local_cap: usize, control_linked_cap: usize) -> Arc<Self> {
        let total = local_cap
            .checked_add(control_linked_cap)
            .expect("partitioned registration capacity fits in usize");
        let max_u64 = u64::try_from(total).expect("total registrations fits in u64");
        assert!(local_cap > 0 && control_linked_cap > 0 && max_u64 <= COUNT_MASK);
        Self::with_limits(max_u64, local_cap, control_linked_cap)
    }

    /// <summary>两个入口共用相同的初始门控。发布前准备原生等待资源，不取得许可或改变门控状态。</summary>
    fn with_limits(
        max_registrations: u64,
        local_cap: usize,
        control_linked_cap: usize,
    ) -> Arc<Self> {
        let gate = Arc::new(Self {
            gate_id: NEXT_GATE_ID.fetch_add(1, Ordering::Relaxed),
            max_registrations,
            local_cap,
            control_linked_cap,
            local_regs: AtomicUsize::new(0),
            control_linked_regs: AtomicUsize::new(0),
            state: AtomicU64::new(0),
            wait_lock: Mutex::new(()),
            changed: Condvar::new(),
        });
        // macOS 首次锁定和通知会分配原生对象。此时门控尚未交出，不存在等待者。
        if cfg!(target_vendor = "apple") {
            gate.wake_waiters();
        }
        gate
    }

    /// Returns the configured maximum registration capacity.
    #[must_use]
    pub const fn max_registrations(&self) -> usize {
        self.max_registrations as usize
    }

    /// Returns the current lifecycle state of this gate (`Serving`, `Draining`, or `Stopped`).
    #[must_use]
    pub fn lifecycle_state(&self) -> RuntimeLifecycleState {
        let state = self.state.load(Ordering::Acquire);
        if state & STOP_REQUESTED == 0 {
            RuntimeLifecycleState::Serving
        } else if state & SEALED != 0 && reg_count(state) == 0 {
            RuntimeLifecycleState::Stopped
        } else {
            RuntimeLifecycleState::Draining
        }
    }

    /// Returns the current number of active registrations across all groups.
    #[must_use]
    pub fn active_registrations(&self) -> usize {
        reg_count(self.state.load(Ordering::Acquire)) as usize
    }

    /// Returns the current number of active host-local group registrations.
    #[must_use]
    pub fn active_local_registrations(&self) -> usize {
        self.local_regs.load(Ordering::Acquire)
    }

    /// Returns the current number of active control-linked group registrations.
    #[must_use]
    pub fn active_control_linked_registrations(&self) -> usize {
        self.control_linked_regs.load(Ordering::Acquire)
    }

    /// Returns the current number of active short commit permits.
    #[must_use]
    pub fn active_permits(&self) -> usize {
        permit_count(self.state.load(Ordering::Acquire)) as usize
    }

    /// Returns true once stop has been requested.
    #[must_use]
    pub fn is_stop_requested(&self) -> bool {
        self.state.load(Ordering::Acquire) & STOP_REQUESTED != 0
    }

    /// Returns true once the final commit fence is sealed.
    #[must_use]
    pub fn is_sealed(&self) -> bool {
        self.state.load(Ordering::Acquire) & SEALED != 0
    }

    /// Returns true once sealed and all tracked registrations have finished cleanup.
    #[must_use]
    pub fn is_drained(&self) -> bool {
        let state = self.state.load(Ordering::Acquire);
        state & SEALED != 0 && reg_count(state) == 0
    }

    /// Acquires a bounded in-flight registration in the host-local group before starting work.
    pub fn register(self: &Arc<Self>) -> Result<Registration, NexusError> {
        self.register_in_group(RegistrationGroup::Local)
    }

    /// Acquires a bounded in-flight registration in the isolated control-linked group
    /// (`Contracts/0/runtime-budgets.md`: control load cannot starve local host admission).
    pub fn register_control_linked(self: &Arc<Self>) -> Result<Registration, NexusError> {
        self.register_in_group(RegistrationGroup::ControlLinked)
    }

    fn register_in_group(
        self: &Arc<Self>,
        group: RegistrationGroup,
    ) -> Result<Registration, NexusError> {
        if self.state.load(Ordering::Acquire) & STOP_REQUESTED != 0 {
            return Err(NexusError::RuntimeStopping);
        }
        let (group_counter, group_cap) = match group {
            RegistrationGroup::Local => (&self.local_regs, self.local_cap),
            RegistrationGroup::ControlLinked => {
                (&self.control_linked_regs, self.control_linked_cap)
            }
        };
        let mut g = group_counter.load(Ordering::Acquire);
        loop {
            if g >= group_cap {
                return Err(NexusError::CapacityExhausted);
            }
            match group_counter.compare_exchange_weak(g, g + 1, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => break,
                Err(observed) => g = observed,
            }
        }

        let mut state = self.state.load(Ordering::Acquire);
        loop {
            if state & STOP_REQUESTED != 0 {
                group_counter.fetch_sub(1, Ordering::AcqRel);
                return Err(NexusError::RuntimeStopping);
            }
            if reg_count(state) >= self.max_registrations {
                group_counter.fetch_sub(1, Ordering::AcqRel);
                return Err(NexusError::CapacityExhausted);
            }
            match self.state.compare_exchange_weak(
                state,
                state + REG_ONE,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(Registration {
                        gate: Arc::clone(self),
                        group,
                        finished: false,
                    });
                }
                Err(observed) => state = observed,
            }
        }
    }

    /// Atomically stops new registrations and new short commit permits.
    ///
    /// If no permits are active, immediately advances to the sealed state and wakes waiters.
    pub fn request_stop(&self) {
        self.state.fetch_or(STOP_REQUESTED, Ordering::AcqRel);
        if self.try_seal() {
            self.wake_waiters();
        }
    }

    /// Attempts to seal the final commit fence if stop was requested and no permits remain.
    pub fn try_seal(&self) -> bool {
        let mut state = self.state.load(Ordering::Acquire);
        loop {
            let stopping = state & STOP_REQUESTED != 0;
            let no_permits = permit_count(state) == 0;
            if !(stopping && no_permits) {
                return false;
            }
            if state & SEALED != 0 {
                return true;
            }
            match self.state.compare_exchange_weak(
                state,
                state | SEALED,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(observed) => state = observed,
            }
        }
    }

    /// Requests stop and waits up to `deadline` for all short permits to finish (sealed).
    ///
    /// Does not require holding any business lock. Returns [`NexusError::CallbackReentrancy`]
    /// if called from inside a callback registered on this gate.
    pub fn wait_sealed(&self, deadline: ShutdownDeadline) -> Result<(), NexusError> {
        self.check_not_in_callback()?;
        self.request_stop();
        let until = Instant::now().checked_add(deadline.as_duration());
        let mut guard = self.wait_lock.lock().map_err(|_| NexusError::Unavailable)?;
        while !self.try_seal() {
            let remaining = match until {
                Some(end) => end.saturating_duration_since(Instant::now()),
                None => deadline.as_duration(),
            };
            if remaining.is_zero() {
                return Err(NexusError::ShutdownTimeout);
            }
            let (next_guard, timeout) = self
                .changed
                .wait_timeout(guard, remaining)
                .map_err(|_| NexusError::Unavailable)?;
            guard = next_guard;
            if timeout.timed_out() && !self.try_seal() {
                return Err(NexusError::ShutdownTimeout);
            }
        }
        self.changed.notify_all();
        Ok(())
    }

    /// Requests stop, seals the commit fence, and waits up to `deadline` for all
    /// tracked registrations to complete cleanup (`Stopped`).
    ///
    /// On timeout, the gate remains in `Draining` and may be awaited again.
    pub fn wait_drained(&self, deadline: ShutdownDeadline) -> Result<(), NexusError> {
        self.check_not_in_callback()?;
        self.request_stop();
        let until = Instant::now().checked_add(deadline.as_duration());
        let mut guard = self.wait_lock.lock().map_err(|_| NexusError::Unavailable)?;
        loop {
            let sealed = self.try_seal();
            if sealed && self.is_drained() {
                self.changed.notify_all();
                return Ok(());
            }
            let remaining = match until {
                Some(end) => end.saturating_duration_since(Instant::now()),
                None => deadline.as_duration(),
            };
            if remaining.is_zero() {
                return Err(NexusError::ShutdownTimeout);
            }
            let (next_guard, timeout) = self
                .changed
                .wait_timeout(guard, remaining)
                .map_err(|_| NexusError::Unavailable)?;
            guard = next_guard;
            if timeout.timed_out() && !(self.try_seal() && self.is_drained()) {
                return Err(NexusError::ShutdownTimeout);
            }
        }
    }

    /// Executes `f` within a callback scope tied to this gate so re-entrant drain
    /// calls fail fast with [`NexusError::CallbackReentrancy`] instead of deadlocking.
    pub fn enter_callback_scope<F, R>(&self, f: F) -> R
    where
        F: FnOnce() -> R,
    {
        // 调用用户代码前结束线程局部访问，允许同线程再次进入或查询。
        let depth = ACTIVE_CALLBACK_GATES.with(|stack| stack.push(self.gate_id));
        // f 在本线程同步执行，复入时外层守卫必然覆盖整个内层，包括异常展开。
        // 只复用自等检查的标记，不合并调用方持有的登记、短许可或实际回调。
        let _guard = CallbackScopeGuard {
            depth,
            gate_id: self.gate_id,
        };
        f()
    }

    /// Returns true if the current thread is executing inside a callback scope for this gate.
    #[must_use]
    #[inline]
    pub fn is_in_callback_scope(&self) -> bool {
        ACTIVE_CALLBACK_GATES.with(|stack| stack.contains(self.gate_id))
    }

    fn check_not_in_callback(&self) -> Result<(), NexusError> {
        if self.is_in_callback_scope() {
            Err(NexusError::CallbackReentrancy)
        } else {
            Ok(())
        }
    }

    fn wake_waiters(&self) {
        if let Ok(_guard) = self.wait_lock.lock() {
            self.changed.notify_all();
        }
    }
}

/// Owned in-flight task registration that prevents the runtime from reaching `Stopped`
/// until all associated cleanup finishes.
pub struct Registration {
    gate: Arc<RuntimeGate>,
    group: RegistrationGroup,
    finished: bool,
}

impl Registration {
    /// Non-blockingly acquires a short commit permit inside a business lock.
    ///
    /// Performs zero heap allocations and never blocks.
    pub fn try_permit(&self) -> Result<CommitPermit<'_>, NexusError> {
        let mut state = self.gate.state.load(Ordering::Acquire);
        loop {
            if state & STOP_REQUESTED != 0 {
                return Err(NexusError::RuntimeStopping);
            }
            if permit_count(state) >= COUNT_MASK {
                return Err(NexusError::CapacityExhausted);
            }
            match self.gate.state.compare_exchange_weak(
                state,
                state + PERMIT_ONE,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(CommitPermit {
                        gate: &self.gate,
                        released: false,
                    });
                }
                Err(observed) => state = observed,
            }
        }
    }

    /// Returns true if this registration belongs to `gate`.
    #[must_use]
    pub fn belongs_to(&self, gate: &Arc<RuntimeGate>) -> bool {
        Arc::ptr_eq(&self.gate, gate)
    }

    /// Explicitly finishes cleanup and releases this registration.
    pub fn finish(mut self) {
        self.release_inner();
    }

    fn release_inner(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        let group_counter = match self.group {
            RegistrationGroup::Local => &self.gate.local_regs,
            RegistrationGroup::ControlLinked => &self.gate.control_linked_regs,
        };
        let prev_group = group_counter.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(prev_group >= 1, "group registration count underflowed");
        let prev = self.gate.state.fetch_sub(REG_ONE, Ordering::AcqRel);
        debug_assert!(reg_count(prev) >= 1, "registration count underflowed");
        if prev & STOP_REQUESTED != 0 && reg_count(prev) == 1 {
            let _ = self.gate.try_seal();
            self.gate.wake_waiters();
        }
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.release_inner();
    }
}

/// Short-lived commit permit bounding a single authoritative in-memory decision.
///
/// Must never be held across I/O, lock waits, allocations, or user callbacks.
pub struct CommitPermit<'a> {
    gate: &'a RuntimeGate,
    released: bool,
}

impl<'a> CommitPermit<'a> {
    /// Releases this short permit before releasing the enclosing registration.
    pub fn release(self) {
        drop(self);
    }

    /// <summary>先归还本门许可并尝试封闭。仅最后一份旧许可需在所有相关许可归还后通知。</summary>
    fn retire(&mut self) -> Option<&'a RuntimeGate> {
        if self.released {
            return None;
        }
        self.released = true;
        let prev = self.gate.state.fetch_sub(PERMIT_ONE, Ordering::AcqRel);
        debug_assert!(permit_count(prev) >= 1, "permit count underflowed");
        if prev & STOP_REQUESTED != 0 && permit_count(prev) == 1 {
            let _ = self.gate.try_seal();
            return Some(self.gate);
        }
        None
    }
}

impl Drop for CommitPermit<'_> {
    /// <summary>单门许可仍在归还后立即通知，联合守卫已经归还的字段不再扣减。</summary>
    fn drop(&mut self) {
        if let Some(gate) = self.retire() {
            gate.wake_waiters();
        }
    }
}

/// <summary>同一笔有界内存提交所需的短许可。持有期间禁止等待、分配、I/O 或回调。</summary>
/// <remarks>两门的状态仍各自排序。归还时先完成两侧计数和封闭判定，再逐门通知等待者。</remarks>
#[must_use = "请持有守卫直到本次内存提交完成"]
pub struct JointPermit<'a> {
    host: CommitPermit<'a>,
    control: Option<CommitPermit<'a>>,
}

impl<'a> JointPermit<'a> {
    /// <summary>依次取得宿主和控制登记对应的短许可。任一门拒绝时原样返回错误，不保留部分许可。</summary>
    /// <remarks>提交完成或提早返回时销毁守卫，之后才能结束两份登记。需分开归还时使用
    /// [`acquire_dual_permits`]。</remarks>
    pub fn acquire(host: &'a Registration, control: &'a Registration) -> Result<Self, NexusError> {
        let (host, control) = acquire_dual_permits(host, control)?;
        let mut permits = Self::from_host(host);
        permits.control = Some(control);
        Ok(permits)
    }

    /// <summary>从宿主许可开始构造守卫。仅在槽操作不依赖控制期时允许单独使用。</summary>
    pub(crate) fn from_host(host: CommitPermit<'a>) -> Self {
        Self {
            host,
            control: None,
        }
    }
}

impl Drop for JointPermit<'_> {
    /// <summary>通知可能等待本门互斥量，不能把另一门的许可带入等待。</summary>
    fn drop(&mut self) {
        let control = self.control.as_mut().and_then(CommitPermit::retire);
        let host = self.host.retire();
        // 每次通知只取一把等待锁。封闭不等于排空，调用方仍持有原登记。
        if let Some(gate) = control {
            gate.wake_waiters();
        }
        if let Some(gate) = host {
            gate.wake_waiters();
        }
    }
}

/// Acquires short commit permits in the required `Host -> Control` order.
///
/// If the control permit cannot be obtained, the host permit is immediately
/// released so no partial commit or leaked permit can occur (`27-runtime-lifecycle-contract.md`).
pub fn acquire_dual_permits<'a>(
    host: &'a Registration,
    control: &'a Registration,
) -> Result<(CommitPermit<'a>, CommitPermit<'a>), NexusError> {
    let host_permit = host.try_permit()?;
    match control.try_permit() {
        Ok(control_permit) => Ok((host_permit, control_permit)),
        Err(err) => {
            host_permit.release();
            Err(err)
        }
    }
}
