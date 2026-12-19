//! One controller's runtime: the offers it is waiting on, its sessions, and a common stop.
//!
//! [`ScoutBuilder`] makes a [`Scout`]. [`Scout::begin_pairing`] keeps an offer and its private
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

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError, Weak};
use std::time::Duration;

use keyscout_core::{
    PairedGrant, PairingError, PendingOffer, RecoveryClock, SessionError, TrustedTarget,
};
use keyscout_types::{ErrorCode, Id16};
use ring::rand::{SecureRandom, SystemRandom};

pub use batch::{
    BatchCancel, BatchItem, BatchOutcome, BatchResult, MAX_BATCH_ITEMS, MAX_BATCH_WIDTH,
};
pub use session::{KeyCancel, Recovered, ScoutSession, WriteReport};

use crate::exchange::{Deadline, ExchangeError, TimedStream};
use crate::identity::ClientIdentity;
use crate::local::{self, Discovery, LocalError};
use crate::open::{self, OpenError};
use session::{Shared, Signals};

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

/// Between two looks at a session that someone else has for a moment.
const LOOK_AGAIN: Duration = Duration::from_millis(1);

/// Why a call did nothing more. Carries no material, key or endpoint name.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScoutError {
    /// A limit is zero or above its maximum.
    InvalidLimits,
    /// [`Scout::stop`] was called.
    Stopping,
    /// Some call is still running. Nothing is released; call [`Scout::stop`] again.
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

/// [`lock`], unless somebody else holds it now.
fn lock_now<T>(mutex: &Mutex<T>) -> Option<MutexGuard<'_, T>> {
    match mutex.try_lock() {
        Ok(guard) => Some(guard),
        Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
        Err(TryLockError::WouldBlock) => None,
    }
}

/// Counts the running calls. After `stop` none can start.
#[derive(Default)]
struct Gate {
    running: Mutex<usize>,
    stopping: AtomicBool,
}

impl Gate {
    fn enter(self: &Arc<Self>) -> Result<Running, ScoutError> {
        let mut running = lock(&self.running);
        if self.is_stopping() {
            return Err(ScoutError::Stopping);
        }
        *running += 1;
        Ok(Running(Arc::clone(self)))
    }

    /// Takes effect without waiting for the count. A call that still gets past it holds the
    /// count until it is in, so `wait` sees it.
    fn stop(&self) {
        self.stopping.store(true, Ordering::SeqCst);
    }

    fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }

    /// Whether the last call ended in time. This asks again and again because a condition
    /// variable only returns once it has the lock back, however long that takes.
    fn wait(&self, limit: &StopLimit) -> bool {
        let none_left = || lock_now(&self.running).is_some_and(|running| *running == 0);
        wait_for(limit, none_left, std::thread::sleep)
    }
}

/// The time limit all parts of a stop share. It does not matter as long as nothing had to be
/// waited for. After the first wait, whatever ends past the deadline is too late, in that part
/// and in every later one.
struct StopLimit {
    /// What is left until the deadline, if anything.
    left: Box<dyn Fn() -> Option<Duration> + Send + Sync>,
    waited: AtomicBool,
}

impl StopLimit {
    fn after(timeout: Duration) -> Self {
        let deadline = Deadline::after(timeout);
        Self {
            left: Box::new(move || deadline.remaining().ok()),
            waited: AtomicBool::new(false),
        }
    }

    /// For a caller that has to wait now.
    fn left_to_wait(&self) -> Option<Duration> {
        self.waited.store(true, Ordering::SeqCst);
        (self.left)()
    }

    fn is_kept(&self) -> bool {
        !self.waited.load(Ordering::SeqCst) || (self.left)().is_some()
    }
}

/// Asks `done` until it holds or the time is up, with `pause` in between. Returns whether it
/// held in time.
fn wait_for(
    limit: &StopLimit,
    mut done: impl FnMut() -> bool,
    mut pause: impl FnMut(Duration),
) -> bool {
    while !done() {
        let Some(left) = limit.left_to_wait() else {
            return false;
        };
        pause(left.min(LOOK_AGAIN));
    }
    limit.is_kept()
}

/// Waiting for a lock that somebody else holds counts as waiting too.
fn lock_within<'a, T>(mutex: &'a Mutex<T>, limit: &StopLimit) -> Option<MutexGuard<'a, T>> {
    let mut guard = None;
    let take = || {
        guard = lock_now(mutex);
        guard.is_some()
    };
    let in_time = wait_for(limit, take, std::thread::sleep);
    guard.filter(|_| in_time)
}

struct Running(Arc<Gate>);

impl Drop for Running {
    fn drop(&mut self) {
        *lock(&self.0.running) -= 1;
    }
}

struct Offer {
    id: u64,
    deadline: u64,
    offer: PendingOffer,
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
    offers: Mutex<Offers>,
    sessions: Mutex<Vec<Weak<Shared>>>,
}

impl Inner {
    fn now(&self) -> Option<u64> {
        let mut floor = lock(&self.clock_floor);
        let now = self.clock.now_ms().filter(|now| *now >= *floor)?;
        *floor = now;
        Some(now)
    }
}

fn live(sessions: &mut Vec<Weak<Shared>>) -> Vec<Arc<Shared>> {
    sessions.retain(|session| session.strong_count() > 0);
    sessions.iter().filter_map(Weak::upgrade).collect()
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
        Ok(Scout {
            inner: Arc::new(Inner {
                limits: self.limits,
                gate: Arc::default(),
                clock: self.clock,
                clock_floor: Mutex::new(0),
                connect,
                offers: Mutex::default(),
                sessions: Mutex::default(),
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
        let inner = &self.inner;
        let _running = inner.gate.enter()?;
        let mut offer_id = [0; 16];
        SystemRandom::new()
            .fill(&mut offer_id)
            .map_err(|_| ScoutError::Identity)?;
        let identity = ClientIdentity::generate().map_err(|_| ScoutError::Identity)?;
        let offer = PendingOffer::new(target, Id16::from_bytes(offer_id), identity.pin().clone());
        let ttl = u64::try_from(inner.limits.offer_ttl.as_millis()).unwrap_or(u64::MAX);
        let now = inner.now();

        let mut offers = lock(&inner.offers);
        // `stop` clears the offers once this can no longer pass.
        if inner.gate.is_stopping() {
            return Err(ScoutError::Stopping);
        }
        offers.sweep(now);
        let deadline = now
            .and_then(|now| now.checked_add(ttl))
            .ok_or(ScoutError::ClockUnavailable)?;
        if offers.waiting.iter().any(|o| *o.offer.target() == target) {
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
        let now = self.inner.now();
        lock(&self.inner.offers).sweep(now);
        let sessions = live(&mut lock(&self.inner.sessions));
        for session in sessions {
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
        lock_within(&inner.offers, limit)
            .ok_or(ScoutError::StopTimedOut)?
            .waiting
            .clear();
        if !inner.gate.wait(limit) {
            return Err(ScoutError::StopTimedOut);
        }
        let sessions = lock_within(&inner.sessions, limit)
            .map(|mut sessions| live(&mut sessions))
            .ok_or(ScoutError::StopTimedOut)?;
        // `tidy` and the calls that only look at a session are not counted, and one of them may
        // have a session now. A closed session stays closed, so each is waited for once.
        for session in sessions {
            if !wait_for(limit, || session.finish(), std::thread::sleep) {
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
        let now = self.inner.now();
        let mut offers = lock(&self.inner.offers);
        offers.sweep(now);
        let at = offers.position(self.id)?;
        Ok(offers.waiting[at].offer.encode())
    }

    /// Imports the approval, and the binding confirmation that came through the trusted host
    /// channel. Success uses the offer up; after an error in the material it keeps waiting, with
    /// its deadline unchanged. No connection is opened yet.
    ///
    /// # Errors
    /// [`ScoutError::Pairing`], [`ScoutError::OfferGone`], [`ScoutError::TooManySessions`] or
    /// [`ScoutError::Stopping`].
    pub fn complete(
        &self,
        approval: &[u8],
        binding: Option<&[u8]>,
    ) -> Result<ScoutSession, ScoutError> {
        let inner = &self.inner;
        let _running = inner.gate.enter()?;
        let now = inner.now();
        let mut offers = lock(&inner.offers);
        offers.sweep(now);
        let at = offers.position(self.id)?;
        let mut sessions = lock(&inner.sessions);
        sessions.retain(|session| session.strong_count() > 0);
        if sessions.len() >= inner.limits.sessions {
            return Err(ScoutError::TooManySessions);
        }
        let grant = offers.waiting[at].offer.import(approval, binding)?;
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
        lock(&self.inner.offers)
            .waiting
            .retain(|offer| offer.id != self.id);
    }
}

impl core::fmt::Debug for Pairing {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Pairing(..)")
    }
}
