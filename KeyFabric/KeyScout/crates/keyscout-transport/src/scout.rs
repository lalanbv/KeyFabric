//! One controller's runtime: the offers it is waiting on, its sessions, and a common stop.
//!
//! [`ScoutBuilder`] makes a [`Scout`]. [`Scout::begin_pairing`], or
//! [`Scout::begin_pairing_new_slot`] for a slot that is still to be made, keeps an offer and its private
//! identity in memory until the host's approval is imported, the offer expires or the user
//! gives up. The import yields a [`ScoutSession`], which connects, binds and exchanges frames
//! for one `TargetSession`. Sessions share nothing but the limits and the stop.
//!
//! Every call runs on the caller's thread; there is no background work. Call [`Scout::tidy`]
//! from time to time, so that expired offers and retained keys do not wait for the next call.

mod batch;
mod session;
#[cfg(test)]
mod tests;
mod wait;

use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use keyscout_core::{
    CertificatePin, NewSlotOffer, PairedGrant, PairingError, PendingOffer, RecoveryClock,
    RuntimeId, SessionError, TrustedTarget,
};
use keyscout_types::{ErrorCode, Id16};
use ring::rand::{SecureRandom, SystemRandom};

pub use batch::{
    BatchCancel, BatchItem, BatchOutcome, BatchResult, MAX_BATCH_ITEMS, MAX_BATCH_WIDTH,
};
pub use session::{KeyCancel, Recovered, ScoutSession, WriteReport};

use crate::exchange::{ExchangeError, TimedStream};
use crate::identity::ClientIdentity;
use crate::local::{self, Discovery, LocalError};
use crate::open::{self, OpenError};
use session::{Shared, Signals};
use wait::{Progress, StopLimit, Watched};

/// Most offers one runtime may wait on.
pub const MAX_PENDING_OFFERS: usize = 32;
/// Most sessions one runtime may hold; also the host's limit on grants per instance.
pub const MAX_SESSIONS: usize = 128;
/// Longest time an offer may wait for its approval: the longest life of a grant.
pub const MAX_OFFER_TTL: Duration = Duration::from_secs(3_600);
/// Longest wait for one connection or one reply: the recovery window of a write.
pub const MAX_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScoutLimits {
    pub pending_offers: usize,
    pub sessions: usize,
    /// Counted from [`Scout::begin_pairing`] on the runtime's clock.
    pub offer_ttl: Duration,
    /// Bounds opening a connection, and each request with its reply.
    pub exchange_timeout: Duration,
}

impl Default for ScoutLimits {
    fn default() -> Self {
        Self {
            pending_offers: MAX_PENDING_OFFERS,
            sessions: MAX_SESSIONS,
            offer_ttl: Duration::from_secs(600),
            exchange_timeout: Duration::from_secs(5),
        }
    }
}

impl ScoutLimits {
    fn valid(&self) -> bool {
        let least = Duration::from_millis(1);
        (1..=MAX_PENDING_OFFERS).contains(&self.pending_offers)
            && (1..=MAX_SESSIONS).contains(&self.sessions)
            && (least..=MAX_OFFER_TTL).contains(&self.offer_ttl)
            && (least..=MAX_EXCHANGE_TIMEOUT).contains(&self.exchange_timeout)
    }
}

/// Why a call did nothing more. Carries no material, key or endpoint name.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScoutError {
    /// A limit is zero or above its maximum.
    InvalidLimits,
    /// [`Scout::stop`] was called.
    Stopping,
    /// Cleanup did not finish in time. Already released resources stay released. Call [`Scout::stop`] again.
    StopTimedOut,
    /// [`ScoutSession::close`] was called.
    Closed,
    /// Another call on this session is running.
    Busy,
    TooManyOffers,
    TooManySessions,
    /// An offer to the same slot is still waiting. Drop its [`Pairing`] first.
    OfferPending,
    /// The offer was used, expired, or went with the stop. Begin a new pairing.
    OfferGone,
    /// The clock gave no trusted reading.
    ClockUnavailable,
    /// The system refused randomness for an identity or offer.
    Identity,
    /// A batch is empty or too large, has no or too many workers, names a slot twice, or
    /// contains a session of another runtime.
    InvalidBatch,
    Pairing(PairingError),
    Local(LocalError),
    Open(OpenError),
    Exchange(ExchangeError),
    Session(SessionError),
    /// The host refused the request with a top-level error.
    Refused(ErrorCode),
    /// The reply could not be verified. The connection was dropped.
    Unverified,
    /// The key view was cancelled, or the runtime or session stopped first.
    ViewCancelled,
    /// The key view's deadline passed, or the clock could not be trusted.
    ViewExpired,
}

impl core::fmt::Display for ScoutError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::InvalidLimits => "a runtime limit is out of range",
            Self::Stopping => "the runtime is stopping",
            Self::StopTimedOut => "calls were still running at the stop deadline",
            Self::Closed => "the session is closed",
            Self::Busy => "another call on this session is running",
            Self::TooManyOffers => "too many offers are waiting",
            Self::TooManySessions => "too many sessions",
            Self::OfferPending => "an offer to this slot is still waiting",
            Self::OfferGone => "the offer is no longer waiting",
            Self::ClockUnavailable => "the clock gave no trusted reading",
            Self::Identity => "could not create a pairing identity",
            Self::InvalidBatch => "the batch is out of range or names a slot twice",
            Self::Pairing(error) => return error.fmt(f),
            Self::Local(error) => return error.fmt(f),
            Self::Open(error) => return error.fmt(f),
            Self::Exchange(error) => return error.fmt(f),
            Self::Session(error) => return error.fmt(f),
            Self::Refused(_) => "the host refused the request",
            Self::Unverified => "the reply could not be verified",
            Self::ViewCancelled => "the key view was cancelled",
            Self::ViewExpired => "the key view expired",
        })
    }
}

impl std::error::Error for ScoutError {}

impl From<PairingError> for ScoutError {
    fn from(error: PairingError) -> Self {
        Self::Pairing(error)
    }
}

impl From<SessionError> for ScoutError {
    fn from(error: SessionError) -> Self {
        Self::Session(error)
    }
}

impl From<OpenError> for ScoutError {
    fn from(error: OpenError) -> Self {
        Self::Open(error)
    }
}

type AnyStream = Box<dyn TimedStream + Send>;
type Connect =
    dyn Fn(&PairedGrant, &ClientIdentity, Duration) -> Result<AnyStream, OpenError> + Send + Sync;

impl TimedStream for AnyStream {
    fn read_within(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        (**self).read_within(buf, timeout)
    }
    fn write_within(&mut self, buf: &[u8], timeout: Duration) -> io::Result<usize> {
        (**self).write_within(buf, timeout)
    }
    fn flush_within(&mut self, timeout: Duration) -> io::Result<()> {
        (**self).flush_within(timeout)
    }
}

/// A poisoned lock is taken anyway: what it guards is checked or dropped by whoever needs it.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Counts the running calls. After `stop` none can start.
#[derive(Default)]
struct Gate {
    running: AtomicUsize,
    stopping: AtomicBool,
    /// Told whenever something ends that a stop may be waiting for.
    progress: Arc<Progress>,
}

impl Gate {
    /// Counts first and looks afterwards, and `stop` does it the other way round: a call that
    /// still gets past it is seen by `wait`.
    fn enter(self: &Arc<Self>) -> Result<Running, ScoutError> {
        self.running.fetch_add(1, Ordering::SeqCst);
        let running = Running(Arc::clone(self));
        if self.is_stopping() {
            return Err(ScoutError::Stopping);
        }
        Ok(running)
    }

    fn stop(&self) {
        self.stopping.store(true, Ordering::SeqCst);
    }

    fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }

    /// Whether the last call ended in time.
    fn wait(&self, limit: &StopLimit) -> bool {
        limit.wait_for(&self.progress, || self.running.load(Ordering::SeqCst) == 0)
    }
}

struct Running(Arc<Gate>);

impl Drop for Running {
    fn drop(&mut self) {
        if self.0.running.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.progress.notify();
        }
    }
}

enum Waiting {
    Slot(PendingOffer),
    NewSlot(NewSlotOffer),
}

impl Waiting {
    fn is_for(&self, target: &TrustedTarget) -> bool {
        matches!(self, Self::Slot(offer) if offer.target() == target)
    }

    fn encode(&self) -> Vec<u8> {
        match self {
            Self::Slot(offer) => offer.encode(),
            Self::NewSlot(offer) => offer.encode(),
        }
    }

    /// `target` is given exactly when the offer was made without one.
    fn import(
        &self,
        target: Option<TrustedTarget>,
        approval: &[u8],
        binding: Option<&[u8]>,
    ) -> Result<PairedGrant, PairingError> {
        match (self, target) {
            (Self::Slot(offer), None) => offer.import(approval, binding),
            (Self::NewSlot(offer), Some(target)) => offer.at(target)?.import(approval, binding),
            _ => Err(PairingError::Forbidden),
        }
    }
}

struct Offer {
    id: u64,
    deadline: u64,
    offer: Waiting,
    identity: ClientIdentity,
}

#[derive(Default)]
struct Offers {
    last_id: u64,
    waiting: Vec<Offer>,
}

impl Offers {
    /// Drops what is due. Without a trusted reading everything is: an offer must not live
    /// longer because nobody can tell the time.
    fn sweep(&mut self, now: Option<u64>) {
        self.waiting
            .retain(|offer| now.is_some_and(|now| now < offer.deadline));
    }

    fn position(&self, id: u64) -> Result<usize, ScoutError> {
        self.waiting
            .iter()
            .position(|offer| offer.id == id)
            .ok_or(ScoutError::OfferGone)
    }
}

struct Inner {
    limits: ScoutLimits,
    gate: Arc<Gate>,
    clock: Arc<dyn RecoveryClock>,
    /// Highest reading seen; a lower one is not trusted.
    clock_floor: Mutex<u64>,
    connect: Arc<Connect>,
    offers: Watched<Offers>,
    sessions: Watched<Vec<Weak<Shared>>>,
}

impl Inner {
    fn now(&self) -> Option<u64> {
        let mut floor = lock(&self.clock_floor);
        let now = self.clock.now_ms().filter(|now| *now >= *floor)?;
        *floor = now;
        Some(now)
    }
}

/// <summary>一次扫描移除已失效的弱引用，保留存活会话供解锁后逐一处理。</summary>
fn live(sessions: &mut Vec<Weak<Shared>>) -> [Option<Arc<Shared>>; MAX_SESSIONS] {
    // 配对完成时已在同一把锁下限制会话总数。固定容量避免清理和停止时临时扩容。
    let mut snapshot = [const { None }; MAX_SESSIONS];
    let mut used = 0;
    sessions.retain(|weak| {
        let Some(session) = weak.upgrade() else {
            return false;
        };
        snapshot[used] = Some(session);
        used += 1;
        true
    });
    snapshot
}

/// Starts a [`Scout`].
pub struct ScoutBuilder {
    clock: Arc<dyn RecoveryClock>,
    limits: ScoutLimits,
}

impl ScoutBuilder {
    /// `clock` times offers, recovery windows and key views. See [`RecoveryClock`] for what it
    /// has to guarantee; it must not call back into the runtime.
    #[must_use]
    pub fn new(clock: Arc<dyn RecoveryClock>) -> Self {
        Self {
            clock,
            limits: ScoutLimits::default(),
        }
    }

    #[must_use]
    pub fn runtime_limits(mut self, limits: ScoutLimits) -> Self {
        self.limits = limits;
        self
    }

    /// # Errors
    /// [`ScoutError::InvalidLimits`].
    pub fn build(self) -> Result<Scout, ScoutError> {
        self.build_with(Arc::new(|grant, identity, timeout| {
            let stream = open::open_stream(grant, identity, timeout)?;
            Ok(Box::new(stream) as AnyStream)
        }))
    }

    fn build_with(self, connect: Arc<Connect>) -> Result<Scout, ScoutError> {
        if !self.limits.valid() {
            return Err(ScoutError::InvalidLimits);
        }
        let gate = Arc::<Gate>::default();
        Ok(Scout {
            inner: Arc::new(Inner {
                limits: self.limits,
                offers: Watched::new(Offers::default(), &gate.progress),
                sessions: Watched::new(Vec::new(), &gate.progress),
                gate,
                clock: self.clock,
                clock_floor: Mutex::new(0),
                connect,
            }),
        })
    }
}

/// A controller runtime. Clones are the same runtime.
#[derive(Clone)]
pub struct Scout {
    inner: Arc<Inner>,
}

impl Scout {
    /// [`discover`](crate::discover), unless the runtime is stopping.
    ///
    /// # Errors
    /// [`ScoutError::Stopping`] or [`ScoutError::Local`].
    pub fn discover(&self) -> Result<Discovery, ScoutError> {
        let _running = self.inner.gate.enter()?;
        local::discover().map_err(ScoutError::Local)
    }

    /// Makes an offer to `target` with a new identity and keeps both in memory only. One offer
    /// per slot may wait at a time.
    ///
    /// # Errors
    /// [`ScoutError::OfferPending`], [`ScoutError::TooManyOffers`],
    /// [`ScoutError::ClockUnavailable`], [`ScoutError::Identity`] or [`ScoutError::Stopping`].
    pub fn begin_pairing(&self, target: TrustedTarget) -> Result<Pairing, ScoutError> {
        self.begin(Some(target), |offer_id, pin| {
            Waiting::Slot(PendingOffer::new(target, offer_id, pin))
        })
    }

    /// Like [`begin_pairing`](Self::begin_pairing), for a slot that the host makes only when it
    /// approves. Several such offers may wait for one instance. Import the approval with
    /// [`Pairing::complete_new_slot`].
    ///
    /// # Errors
    /// As [`begin_pairing`](Self::begin_pairing), without [`ScoutError::OfferPending`].
    pub fn begin_pairing_new_slot(&self, runtime: RuntimeId) -> Result<Pairing, ScoutError> {
        self.begin(None, |offer_id, pin| {
            Waiting::NewSlot(NewSlotOffer::new(runtime, offer_id, pin))
        })
    }

    fn begin(
        &self,
        target: Option<TrustedTarget>,
        make: impl FnOnce(Id16, CertificatePin) -> Waiting,
    ) -> Result<Pairing, ScoutError> {
        let inner = &self.inner;
        let _running = inner.gate.enter()?;
        let mut offer_id = [0; 16];
        SystemRandom::new()
            .fill(&mut offer_id)
            .map_err(|_| ScoutError::Identity)?;
        let identity = ClientIdentity::generate().map_err(|_| ScoutError::Identity)?;
        let offer = make(Id16::from_bytes(offer_id), identity.pin().clone());
        let ttl = u64::try_from(inner.limits.offer_ttl.as_millis()).unwrap_or(u64::MAX);
        let mut offers = inner.offers.lock();
        // 提议锁内按顺序取样和清退，避免较早的失败读数清除后来发布的提议。
        let now = inner.now();
        // `stop` clears the offers once this can no longer pass.
        if inner.gate.is_stopping() {
            return Err(ScoutError::Stopping);
        }
        offers.sweep(now);
        let deadline = now
            .and_then(|now| now.checked_add(ttl))
            .ok_or(ScoutError::ClockUnavailable)?;
        if target.is_some_and(|target| offers.waiting.iter().any(|o| o.offer.is_for(&target))) {
            return Err(ScoutError::OfferPending);
        }
        if offers.waiting.len() >= inner.limits.pending_offers {
            return Err(ScoutError::TooManyOffers);
        }
        offers.last_id += 1;
        let id = offers.last_id;
        offers.waiting.push(Offer {
            id,
            deadline,
            offer,
            identity,
        });
        Ok(Pairing {
            inner: Arc::clone(inner),
            id,
        })
    }

    /// Drops expired offers and, in every session that is not in a call, the retained input of
    /// a write whose recovery window has closed, and connections the host is about to close.
    pub fn tidy(&self) {
        self.inner.offers.lock().sweep(self.inner.now());
        let sessions = live(&mut self.inner.sessions.lock());
        for session in sessions.into_iter().flatten() {
            session.tidy();
        }
    }

    /// Refuses new calls, drops all offers, ends reads and key views, and waits for running
    /// calls. A connection that is being opened, a request the host is slow to take, and a
    /// write that was sent still take up to [`ScoutLimits::exchange_timeout`]. Then every
    /// session is closed. `timeout` covers all of it, also the wait for another thread that is
    /// looking at the offers or a session, and counts from the start of this call; if nothing
    /// has to be waited for, zero is enough. Otherwise what ends only after `timeout`
    /// is reported as a timeout, and the next call finds it done. After `Ok` no connection is
    /// open and no input is retained.
    ///
    /// Nothing on any host is revoked or released, and an unknown write stays unknown.
    ///
    /// # Errors
    /// [`ScoutError::StopTimedOut`]. The runtime keeps stopping and this may be called again.
    pub fn stop(&self, timeout: Duration) -> Result<(), ScoutError> {
        self.stop_within(&StopLimit::after(timeout))
    }

    fn stop_within(&self, limit: &StopLimit) -> Result<(), ScoutError> {
        let inner = &self.inner;
        inner.gate.stop();
        inner
            .offers
            .lock_within(limit)
            .ok_or(ScoutError::StopTimedOut)?
            .waiting
            .clear();
        if !inner.gate.wait(limit) {
            return Err(ScoutError::StopTimedOut);
        }
        let sessions = inner
            .sessions
            .lock_within(limit)
            .map(|mut sessions| live(&mut sessions))
            .ok_or(ScoutError::StopTimedOut)?;
        // `tidy` and the calls that only look at a session are not counted, and one of them may
        // have a session now. A closed session stays closed, so each is waited for once.
        for session in sessions.into_iter().flatten() {
            if !limit.wait_for(&inner.gate.progress, || session.finish()) {
                return Err(ScoutError::StopTimedOut);
            }
        }
        // Going through the list took time as well, also when no session was left in it.
        if !limit.is_kept() {
            return Err(ScoutError::StopTimedOut);
        }
        Ok(())
    }

    #[must_use]
    pub fn is_stopping(&self) -> bool {
        self.inner.gate.is_stopping()
    }
}

impl core::fmt::Debug for Scout {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Scout(..)")
    }
}

/// An offer that waits for the host's approval. Dropping it gives the offer up.
pub struct Pairing {
    inner: Arc<Inner>,
    id: u64,
}

impl Pairing {
    /// The `PairingOffer` material for the trusted host. It holds nothing secret.
    ///
    /// # Errors
    /// [`ScoutError::OfferGone`].
    pub fn public_offer(&self) -> Result<Vec<u8>, ScoutError> {
        let inner = &self.inner;
        if inner.gate.is_stopping() {
            return Err(ScoutError::OfferGone);
        }
        let mut offers = inner.offers.lock();
        offers.sweep(inner.now());
        let at = offers.position(self.id)?;
        // 停止可能仍在等提议锁，即使本轮排空超时也不再交付提议。
        if inner.gate.is_stopping() {
            return Err(ScoutError::OfferGone);
        }
        Ok(offers.waiting[at].offer.encode())
    }

    /// Imports the approval, and the binding confirmation that came through the trusted host
    /// channel. Success uses the offer up; after an error in the material it keeps waiting, with
    /// its deadline unchanged. No connection is opened yet.
    ///
    /// # Errors
    /// [`ScoutError::Pairing`], [`ScoutError::OfferGone`], [`ScoutError::TooManySessions`] or
    /// [`ScoutError::Stopping`]. An offer for a new slot is refused as
    /// [`PairingError::Forbidden`].
    pub fn complete(
        &self,
        approval: &[u8],
        binding: Option<&[u8]>,
    ) -> Result<ScoutSession, ScoutError> {
        self.import(None, approval, binding)
    }

    /// Like [`complete`](Self::complete), for an offer from [`Scout::begin_pairing_new_slot`].
    /// `target` names the slot the host has made. It must have come through the trusted host
    /// channel next to the material, not out of the approval: the two are compared.
    ///
    /// # Errors
    /// As [`complete`](Self::complete). An offer that was made for a known slot is refused as
    /// [`PairingError::Forbidden`].
    pub fn complete_new_slot(
        &self,
        target: TrustedTarget,
        approval: &[u8],
        binding: Option<&[u8]>,
    ) -> Result<ScoutSession, ScoutError> {
        self.import(Some(target), approval, binding)
    }

    fn import(
        &self,
        target: Option<TrustedTarget>,
        approval: &[u8],
        binding: Option<&[u8]>,
    ) -> Result<ScoutSession, ScoutError> {
        let inner = &self.inner;
        let _running = inner.gate.enter()?;
        let mut offers = inner.offers.lock();
        offers.sweep(inner.now());
        let at = offers.position(self.id)?;
        let mut sessions = inner.sessions.lock();
        sessions.retain(|session| session.strong_count() > 0);
        if sessions.len() >= inner.limits.sessions {
            return Err(ScoutError::TooManySessions);
        }
        let grant = offers.waiting[at].offer.import(target, approval, binding)?;
        // 等待会话表和校验材料都可能跨过截止点。清退会移动元素，必须凭编号重新定位。
        offers.sweep(inner.now());
        if inner.gate.is_stopping() {
            return Err(ScoutError::Stopping);
        }
        let at = offers.position(self.id)?;
        let identity = offers.waiting.swap_remove(at).identity;
        let shared = Arc::new(Shared::new(
            grant,
            identity,
            Arc::clone(&inner.clock),
            Arc::clone(&inner.connect),
            inner.limits.exchange_timeout,
            Signals::new(Arc::clone(&inner.gate)),
        ));
        sessions.push(Arc::downgrade(&shared));
        Ok(ScoutSession::new(shared))
    }
}

impl Drop for Pairing {
    fn drop(&mut self) {
        self.inner
            .offers
            .lock()
            .waiting
            .retain(|offer| offer.id != self.id);
    }
}

impl core::fmt::Debug for Pairing {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Pairing(..)")
    }
}
