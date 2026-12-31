//! External management: the local endpoint of one control epoch, pairing in two steps, and what
//! a trusted page needs to share a slot. See `include/keynexus_control.h`.
//!
//! The host decides everything. This drives the endpoint of `keynexus-transport` on the threads
//! of the caller and keeps the order in which it is opened and closed.

#![allow(non_camel_case_types)]

mod events;
mod onboarding;
mod settings;

pub use events::*;
pub use onboarding::*;
pub use settings::*;

use core::ffi::c_void;
use core::mem::{offset_of, size_of};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use keynexus_core::{ClockSample, MonotonicClock};
use keynexus_host::wire::{
    decode_pairing_offer_json, encode_binding_confirmation_json, encode_directed_target_json,
    encode_pairing_approval_json,
};
use keynexus_host::{
    BindingDisclosureSpec, ControlRuntime, ControlStartConfig, LocalNexusRuntime,
    PendingPairingConfirmation,
};
use keynexus_transport::{
    AcceptError, ConnectionError, EndpointError, Incoming, Listener, Publication, RunDirectory,
    ServeError, ServerIdentity, TlsAcceptor,
};
use keynexus_types::limits::{
    MAX_GRANTS_PER_SLOT, MAX_HOST_AUDIT_EVENTS, MAX_KEY_READ_AUDIT_EVENTS,
    MAX_ONBOARDING_BATCH_ROWS, MAX_PAIRING_MATERIAL_BYTES,
};
use keynexus_types::{
    ApprovedGrantMaterial, AuthScheme, CertFingerprint, DisplayLabel, GrantCapabilities, GrantId,
    NexusError, OwnerId, ProfileId, ProviderId, ReadId, RuntimeLifecycleState, ShutdownDeadline,
    SlotAccessPolicy, SlotId, SlotVisibility, VersionLabel,
};

use crate::abi::{
    KF_BUFFER_TOO_SMALL, KF_BUSY, KF_CONFLICT, KF_INVALID_ARGUMENT, KF_NOT_FOUND, KF_NOT_VERIFIED,
    KF_OK, KF_STOPPED, KF_STRUCT_VERSION, KF_TIMED_OUT, KF_UNAVAILABLE, Sized32, kf_bytes_view_t,
    kf_id16_t, kf_local_setting_t, kf_model_spec_t, kf_status_t, kf_text64_t, kf_text256_t, status,
    tls_boundary,
};
use crate::guard::{
    Checked, Child, Count, Handle, Root, Versioned, bytes, clear, copy_out, flag, free, give,
    kf_local_admin_t, kf_nexus_t, out, out_handle, out_items, shared, text, versioned,
};

/// Between two looks at whether a waiting call should end.
const WAKE: Duration = Duration::from_millis(50);
/// For taking back an epoch that could not be opened. Nobody uses it yet.
const UNDO: Duration = Duration::from_secs(1);

constants! {
    KF_CONTROL_SERVING = 1;
    KF_CONTROL_DRAINING = 2;
    KF_CONTROL_STOPPED = 3;

    KF_GRANT_INSPECT = 1;
    KF_GRANT_WRITE = 2;
    KF_GRANT_RENEW = 4;
    KF_GRANT_GET_KEY = 8;
    KF_GRANT_PREVIEW_CONFIG = 16;
    KF_GRANT_EDIT_OWN_SETTINGS = 32;

    KF_ACCESS_PUBLIC = 1;
    KF_ACCESS_DISCOVER = 2;
    KF_ACCESS_PAIR = 4;
    KF_ACCESS_INSPECT = 8;
    KF_ACCESS_WRITE_KEY = 16;
    KF_ACCESS_GET_KEY = 32;
    KF_ACCESS_PREVIEW_CONFIG = 64;
    KF_ACCESS_WRITE_CONFIG = 128;

    KF_AUTH_BEARER = 1;
    KF_AUTH_X_API_KEY = 2;
    KF_AUTH_X_GOOG_API_KEY = 3;

    KF_MATERIAL_APPROVAL = 1;
    KF_MATERIAL_BINDING = 2;

    KF_CONTROL_MAX_MATERIAL_BYTES = 8192;
    KF_MAX_SLOT_GRANTS = 8;

    KF_AUDIT_SET_KEY = 1;
    KF_AUDIT_CLEAR_KEY = 2;
    KF_AUDIT_BLOCK_AND_DISARM = 3;
    KF_AUDIT_CLOSE_SLOT = 4;
    KF_AUDIT_SET_ACCESS = 5;
    KF_AUDIT_ALLOW_EXTERNAL = 6;
    KF_AUDIT_PAUSE_EXTERNAL = 7;
    KF_AUDIT_APPROVE_GRANT = 8;
    KF_AUDIT_REMOVE_GRANT = 9;
    KF_AUDIT_KEY_READ = 10;
    KF_AUDIT_SOURCE_SWITCH = 11;
    KF_AUDIT_SETTING_PUBLISHED = 12;
    KF_AUDIT_ROUTE_PUBLISHED = 13;
    KF_AUDIT_TURN_ADMITTED = 14;

    KF_MAX_AUDIT_EVENTS = 256;
    KF_MAX_KEY_READS = 128;

    KF_USE_NONE = 0;
    KF_USE_LOCAL = 1;
    KF_USE_GRANT = 2;

    KF_MAX_ONBOARDING_ROWS = 8;
}

const _: () = assert!(KF_CONTROL_MAX_MATERIAL_BYTES as usize == MAX_PAIRING_MATERIAL_BYTES);
const _: () = assert!(KF_MAX_SLOT_GRANTS as usize == MAX_GRANTS_PER_SLOT);
const _: () = assert!(KF_MAX_AUDIT_EVENTS as usize == MAX_HOST_AUDIT_EVENTS);
const _: () = assert!(KF_MAX_KEY_READS as usize == MAX_KEY_READ_AUDIT_EVENTS);
const _: () = assert!(KF_MAX_ONBOARDING_ROWS as usize == MAX_ONBOARDING_BATCH_ROWS);

pub type kf_clock_sample_t =
    unsafe extern "C" fn(context: *mut c_void, earliest: *mut u64, latest: *mut u64) -> kf_status_t;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct kf_control_options_t {
    pub size: u32,
    pub version: u32,
    pub clock_sample: Option<kf_clock_sample_t>,
    pub clock_context: *mut c_void,
    pub label: kf_text64_t,
    pub reserved_tail: [u8; 7],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct kf_control_info_t {
    pub size: u32,
    pub version: u32,
    pub state: u32,
    pub connections: u32,
    pub clock_failed: u8,
    pub published: u8,
    pub reserved: [u8; 6],
    pub instance_id: kf_id16_t,
    pub epoch: kf_id16_t,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct kf_grant_request_t {
    pub size: u32,
    pub version: u32,
    pub capabilities: u32,
    pub has_owner: u8,
    pub has_binding: u8,
    pub reserved: [u8; 2],
    pub ttl_ms: u64,
    pub owner_id: kf_id16_t,
    pub auth_scheme: u32,
    pub tls_boundary: u32,
    pub audience: kf_bytes_view_t,
    pub scope: kf_bytes_view_t,
    pub dialect: kf_text64_t,
    pub api_version: kf_text64_t,
    pub reserved_tail: [u8; 6],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct kf_confirmation_info_t {
    pub size: u32,
    pub version: u32,
    pub ttl_ms: u64,
    pub observed_rev: u64,
    pub deadline_ms: u64,
    pub capabilities: u32,
    pub approved: u8,
    pub reserved: [u8; 3],
    pub instance_id: kf_id16_t,
    pub epoch: kf_id16_t,
    pub slot_id: kf_id16_t,
    pub offer_id: kf_id16_t,
    pub client_leaf_sha256: [u8; 32],
    pub profile_id: kf_text64_t,
    pub reserved_tail: [u8; 7],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct kf_grant_t {
    pub remaining_ms: u64,
    pub capabilities: u32,
    pub holds_lease: u8,
    pub pending_key_read: u8,
    pub reserved: [u8; 2],
    pub grant_id: kf_id16_t,
    pub client_leaf_sha256: [u8; 32],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct kf_audit_event_t {
    pub rev: u64,
    pub credential_rev: u64,
    pub elapsed_us: u64,
    pub action: u32,
    pub outcome: kf_status_t,
    pub has_instance: u8,
    pub has_slot: u8,
    pub has_grant: u8,
    pub reserved: [u8; 5],
    pub instance_id: kf_id16_t,
    pub slot_id: kf_id16_t,
    pub grant_id: kf_id16_t,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct kf_key_read_t {
    pub recorded_at_ms: u64,
    pub policy_rev: u64,
    pub credential_rev: u64,
    pub slot_id: kf_id16_t,
    pub grant_id: kf_id16_t,
    pub client_leaf_sha256: [u8; 32],
    pub profile_id: kf_text64_t,
    pub reserved_tail: [u8; 7],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct kf_setting_t {
    pub setting_rev: u64,
    pub dispatch_rev: u64,
    pub operations: u32,
    pub use_kind: u32,
    pub model_count: u32,
    pub has_owner: u8,
    pub has_slot: u8,
    pub disabled: u8,
    pub reserved: u8,
    pub setting_id: kf_id16_t,
    pub scope_slot_id: kf_id16_t,
    pub slot_id: kf_id16_t,
    pub binding_id: kf_id16_t,
    pub owner_id: kf_id16_t,
    pub grant_id: kf_id16_t,
    pub label: kf_text64_t,
    pub reserved_tail: [u8; 7],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct kf_setting_model_t {
    pub operations: u32,
    pub enabled: u8,
    pub reserved: [u8; 3],
    pub model_entry_id: kf_id16_t,
    pub provider_model_id: kf_text256_t,
    pub label: kf_text64_t,
    pub reserved_tail: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct kf_offer_info_t {
    pub size: u32,
    pub version: u32,
    pub instance_id: kf_id16_t,
    pub epoch: kf_id16_t,
    pub offer_id: kf_id16_t,
    pub client_leaf_sha256: [u8; 32],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct kf_onboarding_row_t {
    pub new_setting: *const kf_local_setting_t,
    pub models: *const kf_model_spec_t,
    pub model_count: usize,
    pub request: *const kf_grant_request_t,
    pub offer: kf_bytes_view_t,
    pub access: u32,
    pub profile_id: kf_text64_t,
    pub reserved_tail: [u8; 3],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct kf_onboarding_result_t {
    pub size: u32,
    pub version: u32,
    pub status: kf_status_t,
    pub reserved: u32,
    pub rev: u64,
    pub setting_id: kf_id16_t,
    pub slot_id: kf_id16_t,
    pub grant_id: kf_id16_t,
}

layout! {
    kf_control_options_t = 96 { clock_sample = 8, clock_context = 16, label = 24 }
    kf_control_info_t = 56 { state = 8, connections = 12, clock_failed = 16, published = 17, instance_id = 24, epoch = 40 }
    kf_grant_request_t = 216 { capabilities = 8, has_owner = 12, has_binding = 13, ttl_ms = 16, owner_id = 24, auth_scheme = 40, tls_boundary = 44, audience = 48, scope = 64, dialect = 80, api_version = 145 }
    kf_confirmation_info_t = 208 { ttl_ms = 8, observed_rev = 16, deadline_ms = 24, capabilities = 32, approved = 36, instance_id = 40, epoch = 56, slot_id = 72, offer_id = 88, client_leaf_sha256 = 104, profile_id = 136 }
    kf_grant_t = 64 { capabilities = 8, holds_lease = 12, pending_key_read = 13, grant_id = 16, client_leaf_sha256 = 32 }
    kf_audit_event_t = 88 { credential_rev = 8, elapsed_us = 16, action = 24, outcome = 28, has_instance = 32, has_slot = 33, has_grant = 34, instance_id = 40, slot_id = 56, grant_id = 72 }
    kf_key_read_t = 160 { policy_rev = 8, credential_rev = 16, slot_id = 24, grant_id = 40, client_leaf_sha256 = 56, profile_id = 88 }
    kf_setting_t = 200 { dispatch_rev = 8, operations = 16, use_kind = 20, model_count = 24, has_owner = 28, has_slot = 29, disabled = 30, setting_id = 32, scope_slot_id = 48, slot_id = 64, binding_id = 80, owner_id = 96, grant_id = 112, label = 128 }
    kf_setting_model_t = 348 { enabled = 4, model_entry_id = 8, provider_model_id = 24, label = 282 }
    kf_offer_info_t = 88 { instance_id = 8, epoch = 24, offer_id = 40, client_leaf_sha256 = 56 }
    kf_onboarding_row_t = 120 { models = 8, model_count = 16, request = 24, offer = 32, access = 48, profile_id = 52 }
    kf_onboarding_result_t = 72 { status = 8, rev = 16, setting_id = 24, slot_id = 40, grant_id = 56 }
}

sized32!(
    kf_control_info_t,
    kf_grant_request_t,
    kf_confirmation_info_t,
    kf_offer_info_t,
    kf_onboarding_result_t
);

// SAFETY: as in `abi.rs`. An all-zero function pointer is `None`, and any other value is a
// function by the caller.
unsafe impl Sized32 for kf_control_options_t {
    fn set_header(&mut self, size: u32) {
        self.size = size;
        self.version = KF_STRUCT_VERSION;
    }
}
const _: () = assert!(
    offset_of!(kf_control_options_t, size) == 0 && offset_of!(kf_control_options_t, version) == 4
);

/// Nothing behind these locks can be left half done, so a panic elsewhere does not matter.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What is left until `end`, for the host.
fn until(end: Instant) -> ShutdownDeadline {
    ShutdownDeadline::from_duration(end.saturating_duration_since(Instant::now()))
}

thread_local! {
    /// This thread is inside the caller's clock.
    static IN_CLOCK: Cell<bool> = const { Cell::new(false) };
}

/// A stop from inside the clock would wait for the call that asked for the time.
fn not_in_clock() -> Checked<()> {
    if IN_CLOCK.get() { Err(KF_BUSY) } else { Ok(()) }
}

struct HostClock {
    sample: kf_clock_sample_t,
    context: *mut c_void,
    running: AtomicUsize,
    closed: AtomicBool,
}

// SAFETY: the header requires a clock that any thread may ask, also at the same time.
unsafe impl Send for HostClock {}
// SAFETY: as above.
unsafe impl Sync for HostClock {}

impl HostClock {
    /// `true` once the caller's function does not run and never will again.
    fn close(&self) -> bool {
        self.closed.store(true, Ordering::SeqCst);
        self.running.load(Ordering::SeqCst) == 0
    }
}

impl MonotonicClock for HostClock {
    fn sample(&self) -> Result<ClockSample, NexusError> {
        // Counted before looking, see `close`.
        let _running = Count::new(&self.running);
        if self.closed.load(Ordering::SeqCst) {
            return Err(NexusError::ClockFault);
        }
        let (mut earliest, mut latest) = (u64::MAX, 0);
        let outer = IN_CLOCK.replace(true);
        // SAFETY: by the caller; `close` has not returned `true`.
        let status = unsafe { (self.sample)(self.context, &mut earliest, &mut latest) };
        IN_CLOCK.set(outer);
        if status != KF_OK {
            return Err(NexusError::ClockFault);
        }
        ClockSample::interval(earliest, latest)
    }
}

/// Where a runtime keeps its one control epoch.
#[derive(Default)]
pub(crate) struct Place(Mutex<Occupied>);

#[derive(Default)]
enum Occupied {
    #[default]
    Free,
    Opening,
    Open(Arc<Epoch>),
}

/// Frees the place again unless the epoch was opened.
struct Claim<'a>(&'a Place);

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        let mut place = lock(&self.0.0);
        if matches!(*place, Occupied::Opening) {
            *place = Occupied::Free;
        }
    }
}

impl Place {
    fn claim(&self) -> Checked<Claim<'_>> {
        let mut place = lock(&self.0);
        if !matches!(*place, Occupied::Free) {
            return Err(KF_BUSY);
        }
        *place = Occupied::Opening;
        Ok(Claim(self))
    }

    fn epoch(&self) -> Option<Arc<Epoch>> {
        match &*lock(&self.0) {
            Occupied::Open(epoch) => Some(Arc::clone(epoch)),
            _ => None,
        }
    }

    /// Before the runtime stops, so that nobody is invited any more and no call keeps waiting for
    /// clients. Returns the time that is left.
    pub(crate) fn close_for_host_stop(
        &self,
        runtime: &LocalNexusRuntime,
        timeout_ms: u32,
    ) -> Checked<u32> {
        not_in_clock()?;
        let Some(epoch) = self.epoch() else {
            return Ok(timeout_ms);
        };
        let end = Instant::now() + Duration::from_millis(timeout_ms.into());
        // Local requests as well are refused from here on, however long the rest takes.
        runtime.request_stop();
        epoch.close(end)?;
        let left = end.saturating_duration_since(Instant::now()).as_millis();
        Ok(left.try_into().unwrap_or(timeout_ms))
    }
}

/// One control epoch with its endpoint.
struct Epoch {
    control: ControlRuntime,
    acceptor: TlsAcceptor,
    run: RunDirectory,
    clock: Arc<HostClock>,
    port: Mutex<Port>,
    /// The listener was put back.
    changed: Condvar,
    /// `None` while there is nothing to discover.
    published: Mutex<Option<Publication>>,
}

enum Port {
    Waiting(Listener),
    /// One call waits for a client with it.
    Lent,
    Closed,
}

/// Puts the listener back, also after a panic.
struct Lent<'a> {
    epoch: &'a Epoch,
    listener: Option<Listener>,
}

impl Drop for Lent<'_> {
    fn drop(&mut self) {
        if let Some(listener) = self.listener.take() {
            *lock(&self.epoch.port) = Port::Waiting(listener);
        }
        self.epoch.changed.notify_all();
    }
}

impl Epoch {
    fn is_serving(&self) -> bool {
        self.control.lifecycle_state() == RuntimeLifecycleState::Serving
    }

    fn ready(&self) -> Checked<()> {
        if self.control.is_clock_faulted() {
            return Err(status(NexusError::ClockFault));
        }
        if self.is_serving() {
            Ok(())
        } else {
            Err(KF_STOPPED)
        }
    }

    /// One call at a time holds the listener, the others wait for their turn.
    fn next_client(&self, timeout: Duration) -> Checked<Incoming> {
        let end = Instant::now() + timeout;
        loop {
            self.ready()?;
            let left = end.saturating_duration_since(Instant::now());
            let mut port = lock(&self.port);
            let taken = match &*port {
                Port::Waiting(_) => core::mem::replace(&mut *port, Port::Lent),
                Port::Lent => {
                    if left.is_zero() {
                        return Err(KF_TIMED_OUT);
                    }
                    drop(self.changed.wait_timeout(port, left.min(WAKE)));
                    continue;
                }
                Port::Closed => return Err(KF_STOPPED),
            };
            drop(port);
            let Port::Waiting(listener) = taken else {
                return Err(KF_UNAVAILABLE);
            };
            let mut lent = Lent {
                epoch: self,
                listener: Some(listener),
            };
            // At least one look, also without any time.
            let slice = left.clamp(Duration::from_millis(1), WAKE);
            let client = match &mut lent.listener {
                Some(listener) => listener.accept(slice),
                None => return Err(KF_UNAVAILABLE),
            };
            drop(lent);
            match client {
                Ok(client) => {
                    self.ready()?;
                    return Ok(client);
                }
                Err(EndpointError::TimedOut) if left > slice => {}
                Err(EndpointError::TimedOut) => return Err(KF_TIMED_OUT),
                Err(_) => return Err(KF_UNAVAILABLE),
            }
        }
    }

    /// Publishes or withdraws the registry entry, whichever the policies of the slots ask for.
    fn refresh_publication(&self) -> Checked<()> {
        let mut published = lock(&self.published);
        // Asked under the lock. After a stop request there is no candidate any more, and `close`
        // takes the lock after that request, so nothing is published behind its back.
        match (self.control.discovery_candidate(), &*published) {
            (Some(candidate), None) => {
                *published = Some(self.run.publish(&candidate).map_err(endpoint_status)?);
            }
            // Dropping it withdraws the file.
            (None, Some(_)) => *published = None,
            _ => {}
        }
        Ok(())
    }

    /// Takes no new clients, withdraws the registry entry and frees the endpoint. Connections
    /// that are being served notice by themselves.
    fn close(&self, end: Instant) -> Checked<()> {
        self.control.request_stop();
        *lock(&self.published) = None;
        let mut port = lock(&self.port);
        // Nobody borrows the listener any more, so it comes back within `WAKE`.
        loop {
            if !matches!(*port, Port::Lent) {
                // Dropping the listener frees the endpoint's name.
                *port = Port::Closed;
                return Ok(());
            }
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(KF_BUSY);
            }
            port = self
                .changed
                .wait_timeout(port, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Only `close` leads here, so the endpoint is gone as well.
    fn is_over(&self) -> bool {
        self.control.lifecycle_state() == RuntimeLifecycleState::Stopped
    }
}

pub struct kf_control_t {
    epoch: Arc<Epoch>,
    calls: AtomicUsize,
    child: Child,
}

impl Drop for kf_control_t {
    fn drop(&mut self) {
        *lock(&self.child.0.control.0) = Occupied::Free;
    }
}

impl Handle for kf_control_t {
    fn is_unused(&self) -> bool {
        // The clock comes last: closing it cannot be taken back.
        self.calls.load(Ordering::SeqCst) == 0 && self.epoch.is_over() && self.epoch.clock.close()
    }
}

impl kf_control_t {
    fn call(&self, f: impl FnOnce(&Root, &Epoch) -> Checked<()>) -> kf_status_t {
        let _call = Count::new(&self.calls);
        let root = &self.child.0;
        root.call(|| f(root, &self.epoch))
    }
}

/// An imported offer that waits for the user, and what the approval has produced.
pub struct kf_confirmation_t {
    epoch: Arc<Epoch>,
    pending: PendingPairingConfirmation,
    owner: Option<OwnerId>,
    material: Mutex<Option<ApprovedGrantMaterial>>,
    calls: AtomicUsize,
    child: Child,
}

impl Handle for kf_confirmation_t {
    fn is_unused(&self) -> bool {
        self.calls.load(Ordering::SeqCst) == 0
    }
}

impl Drop for kf_confirmation_t {
    fn drop(&mut self) {
        if lock(&self.material).is_none() {
            // Without this the offer would stay open until its window ends.
            let _ = self
                .epoch
                .control
                .cancel_pairing_confirmation(&self.pending);
        }
    }
}

impl kf_confirmation_t {
    fn call(&self, f: impl FnOnce(&Self) -> Checked<()>) -> kf_status_t {
        let _call = Count::new(&self.calls);
        self.child.0.call(|| f(self))
    }
}

const fn endpoint_status(error: EndpointError) -> kf_status_t {
    match error {
        EndpointError::NotPrivate | EndpointError::WrongPeer => KF_NOT_VERIFIED,
        EndpointError::AlreadyExists => KF_CONFLICT,
        EndpointError::TimedOut => KF_TIMED_OUT,
        EndpointError::Unsupported
        | EndpointError::PathTooLong
        | EndpointError::Lost
        | EndpointError::Failed => KF_UNAVAILABLE,
    }
}

/// How the connection ended, for the caller's own log.
const fn end_status(end: Result<(), ServeError>) -> kf_status_t {
    match end {
        // KeyScout ends a connection by going away.
        Ok(()) | Err(ServeError::Connection(ConnectionError::Lost)) => KF_OK,
        Err(ServeError::Connection(ConnectionError::TimedOut)) => KF_TIMED_OUT,
        Err(ServeError::Accept(error)) => match error {
            AcceptError::Endpoint(error) => endpoint_status(error),
            AcceptError::ClientNotVerified | AcceptError::WrongProtocol => KF_NOT_VERIFIED,
            AcceptError::TimedOut => KF_TIMED_OUT,
            AcceptError::Lost => KF_UNAVAILABLE,
        },
        Err(ServeError::Host(error)) => status(error),
    }
}

const GRANT_BITS: u32 = KF_GRANT_INSPECT
    | KF_GRANT_WRITE
    | KF_GRANT_RENEW
    | KF_GRANT_GET_KEY
    | KF_GRANT_PREVIEW_CONFIG
    | KF_GRANT_EDIT_OWN_SETTINGS;

fn capabilities(bits: u32) -> Checked<GrantCapabilities> {
    if bits & !GRANT_BITS != 0 {
        return Err(KF_INVALID_ARGUMENT);
    }
    let has = |bit| bits & bit != 0;
    Ok(GrantCapabilities {
        inspect: has(KF_GRANT_INSPECT),
        write: has(KF_GRANT_WRITE),
        renew: has(KF_GRANT_RENEW),
        get_key: has(KF_GRANT_GET_KEY),
        preview_config: has(KF_GRANT_PREVIEW_CONFIG),
        edit_own_settings: has(KF_GRANT_EDIT_OWN_SETTINGS),
    })
}

fn capability_bits(set: GrantCapabilities) -> u32 {
    [
        (set.inspect, KF_GRANT_INSPECT),
        (set.write, KF_GRANT_WRITE),
        (set.renew, KF_GRANT_RENEW),
        (set.get_key, KF_GRANT_GET_KEY),
        (set.preview_config, KF_GRANT_PREVIEW_CONFIG),
        (set.edit_own_settings, KF_GRANT_EDIT_OWN_SETTINGS),
    ]
    .iter()
    .filter(|(on, _)| *on)
    .fold(0, |bits, (_, bit)| bits | bit)
}

fn access_policy(bits: u32) -> Checked<SlotAccessPolicy> {
    const ALL: u32 = KF_ACCESS_PUBLIC
        | KF_ACCESS_DISCOVER
        | KF_ACCESS_PAIR
        | KF_ACCESS_INSPECT
        | KF_ACCESS_WRITE_KEY
        | KF_ACCESS_GET_KEY
        | KF_ACCESS_PREVIEW_CONFIG
        | KF_ACCESS_WRITE_CONFIG;
    if bits & !ALL != 0 {
        return Err(KF_INVALID_ARGUMENT);
    }
    let has = |bit| bits & bit != 0;
    Ok(SlotAccessPolicy {
        visibility: if has(KF_ACCESS_PUBLIC) {
            SlotVisibility::Public
        } else {
            SlotVisibility::Private
        },
        discover: has(KF_ACCESS_DISCOVER),
        pair: has(KF_ACCESS_PAIR),
        inspect: has(KF_ACCESS_INSPECT),
        write_credential: has(KF_ACCESS_WRITE_KEY),
        get_key: has(KF_ACCESS_GET_KEY),
        preview_config: has(KF_ACCESS_PREVIEW_CONFIG),
        write_config: has(KF_ACCESS_WRITE_CONFIG),
    })
}

/// # Safety
/// `profile_id` and `slot_id` are null or valid.
unsafe fn slot_address(
    profile_id: *const kf_text64_t,
    slot_id: *const kf_id16_t,
) -> Checked<(ProfileId, SlotId)> {
    // SAFETY: by the caller.
    let (profile_id, slot_id) = unsafe { (shared(profile_id)?, shared(slot_id)?) };
    Ok((
        ProfileId::new(text(profile_id)?).map_err(status)?,
        SlotId::from_bytes(slot_id.bytes),
    ))
}

/// Clears a result before the work starts.
///
/// # Safety
/// `pointer` is null or writable, and zero is valid for `T`.
unsafe fn zeroed<T>(pointer: *mut T) -> Checked<*mut T> {
    // SAFETY: by the caller.
    let pointer = unsafe { out(pointer) }?;
    // SAFETY: checked above.
    unsafe { clear(pointer, 1) };
    Ok(pointer)
}

/// Stops an epoch that did not make it to the caller.
struct Undo<'a> {
    runtime: &'a LocalNexusRuntime,
    clock: Arc<HostClock>,
    done: bool,
}

impl Drop for Undo<'_> {
    fn drop(&mut self) {
        if !self.done {
            // If this is too short, the next open or the stop of the runtime finishes it.
            let _ = self
                .runtime
                .stop_control(ShutdownDeadline::from_duration(UNDO));
            // The caller gets no handle, so it may free its clock as soon as this returns, even
            // if the epoch is still draining. A local call may be asking for the time right now.
            while !self.clock.close() {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}

fn open(root: &Arc<Root>, options: &kf_control_options_t) -> Checked<Arc<Epoch>> {
    let sample = options.clock_sample.ok_or(KF_INVALID_ARGUMENT)?;
    let registry_label = match text(&options.label)? {
        "" => None,
        label => Some(DisplayLabel::new(label).map_err(status)?),
    };
    if options.reserved_tail != [0; 7] {
        return Err(KF_INVALID_ARGUMENT);
    }
    let runtime = &root.runtime;
    // What an earlier attempt could not take back in time.
    runtime
        .stop_control(ShutdownDeadline::from_millis(0))
        .map_err(status)?;
    let run = RunDirectory::open().map_err(endpoint_status)?;
    let clock = Arc::new(HostClock {
        sample,
        context: options.clock_context,
        running: AtomicUsize::new(0),
        closed: AtomicBool::new(false),
    });
    // Dropped after everything below, so that the epoch stops once its endpoint is gone.
    let mut undo = Undo {
        runtime,
        clock: Arc::clone(&clock),
        done: false,
    };
    let (control, identity) = runtime
        .start_control_with_identity(|id| {
            let identity =
                ServerIdentity::generate(&id.instance_id).map_err(|_| NexusError::Unavailable)?;
            let config = ControlStartConfig {
                clock: Arc::clone(&clock) as Arc<dyn MonotonicClock>,
                server_ca_der: identity.ca_der().to_vec(),
                server_leaf_sha256: identity.leaf_sha256(),
                registry_label,
            };
            Ok((config, identity))
        })
        .map_err(status)?;
    let id = control.control_runtime_id();
    let grants = control.clone();
    let clients = Arc::new(move |leaf: &CertFingerprint| grants.client_ca_der(leaf));
    let acceptor = TlsAcceptor::new(id, &identity, clients).map_err(|_| KF_UNAVAILABLE)?;
    let listener = Listener::bind(&run, &id.instance_id).map_err(endpoint_status)?;
    control.mark_listener_ready(id).map_err(status)?;
    let epoch = Epoch {
        control,
        acceptor,
        run,
        clock,
        port: Mutex::new(Port::Waiting(listener)),
        changed: Condvar::new(),
        published: Mutex::new(None),
    };
    epoch.refresh_publication()?;
    undo.done = true;
    Ok(Arc::new(epoch))
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_control_open(
    nexus: *mut kf_nexus_t,
    options: *const kf_control_options_t,
    out_control: *mut *mut kf_control_t,
) -> kf_status_t {
    // SAFETY: by the caller.
    let (owner, nexus) = match unsafe { (out_handle(out_control), shared(nexus)) } {
        (Ok(owner), Ok(nexus)) => (owner, nexus),
        _ => return KF_INVALID_ARGUMENT,
    };
    nexus.call(|root| {
        // SAFETY: by the caller.
        let options = unsafe { versioned(options) }?;
        not_in_clock()?;
        let _claim = root.control.claim()?;
        let epoch = open(root, &options)?;
        *lock(&root.control.0) = Occupied::Open(Arc::clone(&epoch));
        let control = kf_control_t {
            epoch,
            calls: AtomicUsize::new(0),
            child: Child::new(root),
        };
        give(owner, control);
        Ok(())
    })
}

/// # Safety
/// See the header: `out_end` may be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_control_serve(
    control: *mut kf_control_t,
    timeout_ms: u32,
    out_end: *mut kf_status_t,
) -> kf_status_t {
    // SAFETY: by the caller, for all pointers in this function.
    match unsafe { shared(control) } {
        Ok(control) => control.call(|_, epoch| {
            if !out_end.is_null() {
                // SAFETY: see above.
                unsafe { zeroed(out_end) }?;
            }
            // Tries again what a policy change may have left undone. It is no reason not to serve.
            let _ = epoch.refresh_publication();
            let client = epoch.next_client(Duration::from_millis(timeout_ms.into()))?;
            let end = end_status(epoch.acceptor.serve(&epoch.control, client));
            if !out_end.is_null() {
                // SAFETY: checked above.
                unsafe { *out_end = end };
            }
            Ok(())
        }),
        Err(status) => status,
    }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_control_stop(
    control: *mut kf_control_t,
    timeout_ms: u32,
) -> kf_status_t {
    // SAFETY: by the caller.
    match unsafe { shared(control) } {
        Ok(control) => control.call(|root, epoch| {
            not_in_clock()?;
            let end = Instant::now() + Duration::from_millis(timeout_ms.into());
            epoch.close(end)?;
            epoch.control.stop(until(end)).map_err(status)?;
            // Only forgets the epoch that has just stopped.
            root.runtime.stop_control(until(end)).map_err(status)
        }),
        Err(status) => status,
    }
}

/// # Safety
/// See the header: `owner` is null, or holds null or a handle nobody uses from now on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_control_release(owner: *mut *mut kf_control_t) -> kf_status_t {
    // SAFETY: by the caller.
    unsafe { free(owner) }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_control_info(
    control: *mut kf_control_t,
    out_info: *mut kf_control_info_t,
) -> kf_status_t {
    // SAFETY: by the caller, for all pointers in this function.
    match unsafe { shared(control) } {
        Ok(control) => control.call(|_, epoch| {
            // SAFETY: see above.
            let out_info = unsafe { Versioned::new(out_info) }?;
            let pools = epoch.control.resource_watermarks().map_err(status)?;
            let connections = pools.prebind_connections.in_use + pools.bound_connections.in_use;
            let id = epoch.control.control_runtime_id();
            let published = lock(&epoch.published).is_some();
            out_info.update(|out| {
                out.state = match epoch.control.lifecycle_state() {
                    RuntimeLifecycleState::Serving => KF_CONTROL_SERVING,
                    RuntimeLifecycleState::Stopped => KF_CONTROL_STOPPED,
                    _ => KF_CONTROL_DRAINING,
                };
                out.connections = connections.try_into().unwrap_or(u32::MAX);
                out.clock_failed = epoch.control.is_clock_faulted().into();
                out.published = published.into();
                out.instance_id = kf_id16_t::new(id.instance_id.as_bytes());
                out.epoch = kf_id16_t::new(id.epoch.as_bytes());
            });
            Ok(())
        }),
        Err(status) => status,
    }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_control_target(
    control: *mut kf_control_t,
    buffer: *mut u8,
    capacity: usize,
    out_len: *mut usize,
) -> kf_status_t {
    // SAFETY: by the caller, for all pointers in this function.
    match unsafe { shared(control) } {
        Ok(control) => control.call(|_, epoch| {
            // SAFETY: see above.
            unsafe { copy_out(&[], buffer, capacity, out_len) }?;
            epoch.ready()?;
            let target = epoch.control.directed_target().ok_or(KF_STOPPED)?;
            let locator = encode_directed_target_json(&target).map_err(|_| KF_UNAVAILABLE)?;
            // SAFETY: see above.
            unsafe { copy_out(&locator, buffer, capacity, out_len) }
        }),
        Err(status) => status,
    }
}

/// # Safety
/// The views in `request` are readable.
unsafe fn disclosure(request: &kf_grant_request_t) -> Checked<Option<BindingDisclosureSpec>> {
    // SAFETY: by the caller.
    let (audience, scope) = unsafe { (bytes(request.audience)?, bytes(request.scope)?) };
    let (dialect, api_version) = (text(&request.dialect)?, text(&request.api_version)?);
    if !flag(request.has_binding)? {
        let empty = audience.is_empty()
            && scope.is_empty()
            && dialect.is_empty()
            && api_version.is_empty()
            && request.auth_scheme == 0
            && request.tls_boundary == 0;
        // A forgotten flag must not drop what the user was shown.
        return if empty {
            Ok(None)
        } else {
            Err(KF_INVALID_ARGUMENT)
        };
    }
    let utf8 = |bytes: &[u8]| {
        core::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| KF_INVALID_ARGUMENT)
    };
    Ok(Some(BindingDisclosureSpec {
        audience: utf8(audience)?,
        dialect: ProviderId::new(dialect).map_err(status)?,
        api_version: match api_version {
            "" => None,
            version => Some(VersionLabel::new(version).map_err(status)?),
        },
        auth_scheme: match request.auth_scheme {
            KF_AUTH_BEARER => AuthScheme::Bearer,
            KF_AUTH_X_API_KEY => AuthScheme::XApiKey,
            KF_AUTH_X_GOOG_API_KEY => AuthScheme::XGoogApiKey,
            _ => return Err(KF_INVALID_ARGUMENT),
        },
        scope: if scope.is_empty() {
            None
        } else {
            Some(utf8(scope)?)
        },
        tls_boundary: tls_boundary(request.tls_boundary).ok_or(KF_INVALID_ARGUMENT)?,
    }))
}

/// What the user is asked to grant, after checking it as far as that needs no host.
struct Asked {
    capabilities: GrantCapabilities,
    owner: Option<OwnerId>,
    ttl_ms: u64,
    binding: Option<BindingDisclosureSpec>,
}

/// # Safety
/// `request` is null or valid, with readable views.
unsafe fn asked(request: *const kf_grant_request_t) -> Checked<Asked> {
    // SAFETY: by the caller.
    let request = unsafe { versioned(request) }?;
    if request.reserved != [0; 2] || request.reserved_tail != [0; 6] {
        return Err(KF_INVALID_ARGUMENT);
    }
    let has_owner = flag(request.has_owner)?;
    if !has_owner && request.owner_id != kf_id16_t::default() {
        return Err(KF_INVALID_ARGUMENT);
    }
    Ok(Asked {
        capabilities: capabilities(request.capabilities)?,
        owner: has_owner.then(|| OwnerId::from_bytes(request.owner_id.bytes)),
        ttl_ms: request.ttl_ms,
        // SAFETY: by the caller.
        binding: unsafe { disclosure(&request) }?,
    })
}

fn encode_material(kind: u32, material: Option<&ApprovedGrantMaterial>) -> Checked<Vec<u8>> {
    let encoded = match (kind, material) {
        (KF_MATERIAL_APPROVAL, Some(material)) => encode_pairing_approval_json(&material.approval),
        (KF_MATERIAL_BINDING, Some(material)) => {
            let binding = material.binding_confirmation.as_ref();
            encode_binding_confirmation_json(binding.ok_or(KF_NOT_FOUND)?)
        }
        (KF_MATERIAL_APPROVAL | KF_MATERIAL_BINDING, None) => return Err(KF_NOT_FOUND),
        _ => return Err(KF_INVALID_ARGUMENT),
    };
    encoded.map_err(|_| KF_UNAVAILABLE)
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_confirmation_open(
    control: *mut kf_control_t,
    profile_id: *const kf_text64_t,
    slot_id: *const kf_id16_t,
    offer: kf_bytes_view_t,
    request: *const kf_grant_request_t,
    out_confirmation: *mut *mut kf_confirmation_t,
) -> kf_status_t {
    // SAFETY: by the caller, for all pointers in this function.
    let (owner, control) = match unsafe { (out_handle(out_confirmation), shared(control)) } {
        (Ok(owner), Ok(control)) => (owner, control),
        _ => return KF_INVALID_ARGUMENT,
    };
    control.call(|_, epoch| {
        // SAFETY: see above.
        let (profile_id, slot_id) = unsafe { slot_address(profile_id, slot_id) }?;
        // SAFETY: see above.
        let offer = unsafe { bytes(offer) }?;
        // SAFETY: see above.
        let asked = unsafe { asked(request) }?;
        epoch.ready()?;
        let offer = decode_pairing_offer_json(offer).map_err(|_| KF_INVALID_ARGUMENT)?;
        let pending = epoch
            .control
            .import_pairing_offer(
                &profile_id,
                slot_id,
                offer,
                asked.capabilities,
                asked.ttl_ms,
                asked.binding,
            )
            .map_err(status)?;
        let confirmation = kf_confirmation_t {
            epoch: Arc::clone(&control.epoch),
            pending,
            owner: asked.owner,
            material: Mutex::new(None),
            calls: AtomicUsize::new(0),
            child: Child::new(&control.child.0),
        };
        give(owner, confirmation);
        Ok(())
    })
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_confirmation_info(
    confirmation: *mut kf_confirmation_t,
    out_info: *mut kf_confirmation_info_t,
) -> kf_status_t {
    // SAFETY: by the caller, for all pointers in this function.
    match unsafe { shared(confirmation) } {
        Ok(confirmation) => confirmation.call(|this| {
            // SAFETY: see above.
            let out_info = unsafe { Versioned::new(out_info) }?;
            let (pending, offer) = (&this.pending, &this.pending.offer);
            let approved = lock(&this.material).is_some();
            out_info.update(|out| {
                out.ttl_ms = pending.grant_ttl_ms;
                out.observed_rev = pending.observed_rev;
                out.deadline_ms = pending.deadline_ms;
                out.capabilities = capability_bits(pending.capabilities);
                out.approved = approved.into();
                out.instance_id = kf_id16_t::new(offer.instance_id.as_bytes());
                out.epoch = kf_id16_t::new(offer.epoch.as_bytes());
                out.slot_id = kf_id16_t::new(pending.slot_id.as_bytes());
                out.offer_id = kf_id16_t::new(offer.offer_id.as_bytes());
                out.client_leaf_sha256 = *offer.client_leaf_sha256.as_bytes();
                out.profile_id = kf_text64_t::new(pending.profile_id.as_str());
            });
            Ok(())
        }),
        Err(status) => status,
    }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_confirmation_approve(
    confirmation: *mut kf_confirmation_t,
    out_grant_id: *mut kf_id16_t,
    out_rev: *mut u64,
) -> kf_status_t {
    // SAFETY: by the caller, for all pointers in this function.
    match unsafe { shared(confirmation) } {
        Ok(confirmation) => confirmation.call(|this| {
            // SAFETY: see above.
            let (out_grant_id, out_rev) = unsafe { (zeroed(out_grant_id)?, zeroed(out_rev)?) };
            // Not held while the host decides: it may ask the caller's clock.
            if lock(&this.material).is_some() {
                return Err(KF_CONFLICT);
            }
            this.epoch.ready()?;
            // The host approves a ticket once, whoever comes first.
            let (rev, material) = this
                .epoch
                .control
                .approve_grant_with_owner(&this.pending, this.owner)
                .map_err(status)?;
            let grant_id = kf_id16_t::new(material.approval.grant_id.as_bytes());
            *lock(&this.material) = Some(material);
            // SAFETY: checked above.
            unsafe {
                *out_grant_id = grant_id;
                *out_rev = rev;
            }
            Ok(())
        }),
        Err(status) => status,
    }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_confirmation_material(
    confirmation: *mut kf_confirmation_t,
    kind: u32,
    buffer: *mut u8,
    capacity: usize,
    out_len: *mut usize,
) -> kf_status_t {
    // SAFETY: by the caller, for all pointers in this function.
    match unsafe { shared(confirmation) } {
        Ok(confirmation) => confirmation.call(|this| {
            // SAFETY: see above.
            unsafe { copy_out(&[], buffer, capacity, out_len) }?;
            let encoded = encode_material(kind, lock(&this.material).as_ref())?;
            // SAFETY: see above.
            unsafe { copy_out(&encoded, buffer, capacity, out_len) }
        }),
        Err(status) => status,
    }
}

/// # Safety
/// See the header: `owner` is null, or holds null or a handle nobody uses from now on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_confirmation_release(
    owner: *mut *mut kf_confirmation_t,
) -> kf_status_t {
    // SAFETY: by the caller.
    unsafe { free(owner) }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_control_approve_key_read(
    control: *mut kf_control_t,
    profile_id: *const kf_text64_t,
    slot_id: *const kf_id16_t,
    grant_id: *const kf_id16_t,
    expected_policy_rev: u64,
    expected_credential_rev: u64,
    out_read_id: *mut kf_id16_t,
) -> kf_status_t {
    // SAFETY: by the caller, for all pointers in this function.
    match unsafe { shared(control) } {
        Ok(control) => control.call(|_, epoch| {
            // SAFETY: see above.
            let out_read_id = unsafe { zeroed(out_read_id) }?;
            // SAFETY: see above.
            let (profile_id, slot_id) = unsafe { slot_address(profile_id, slot_id) }?;
            // SAFETY: see above.
            let grant_id = GrantId::from_bytes(unsafe { shared(grant_id) }?.bytes);
            epoch.ready()?;
            let approved = epoch
                .control
                .approve_key_read(
                    &profile_id,
                    slot_id,
                    grant_id,
                    expected_policy_rev,
                    expected_credential_rev,
                )
                .map_err(status)?;
            // SAFETY: checked above.
            unsafe { *out_read_id = kf_id16_t::new(approved.read_id.as_bytes()) };
            Ok(())
        }),
        Err(status) => status,
    }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_control_cancel_key_read(
    control: *mut kf_control_t,
    profile_id: *const kf_text64_t,
    slot_id: *const kf_id16_t,
    grant_id: *const kf_id16_t,
    read_id: *const kf_id16_t,
    out_cancelled: *mut u8,
) -> kf_status_t {
    // SAFETY: by the caller, for all pointers in this function.
    match unsafe { shared(control) } {
        Ok(control) => control.call(|_, epoch| {
            // SAFETY: see above.
            let out_cancelled = unsafe { zeroed(out_cancelled) }?;
            // SAFETY: see above.
            let (profile_id, slot_id) = unsafe { slot_address(profile_id, slot_id) }?;
            // SAFETY: see above.
            let (grant_id, read_id) = unsafe { (shared(grant_id)?, shared(read_id)?) };
            let cancelled = epoch
                .control
                .cancel_key_read(
                    &profile_id,
                    slot_id,
                    GrantId::from_bytes(grant_id.bytes),
                    ReadId::from_bytes(read_id.bytes),
                )
                .map_err(status)?;
            // SAFETY: checked above.
            unsafe { *out_cancelled = cancelled.into() };
            Ok(())
        }),
        Err(status) => status,
    }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_local_set_access(
    admin: *mut kf_local_admin_t,
    if_rev: u64,
    access: u32,
    out_rev: *mut u64,
) -> kf_status_t {
    // SAFETY: by the caller, for all pointers in this function.
    match unsafe { shared(admin) } {
        Ok(admin) => admin.call_with_root(|root, admin| {
            // SAFETY: see above.
            let out_rev = unsafe { zeroed(out_rev) }?;
            let rev = admin
                .set_access_policy(if_rev, access_policy(access)?)
                .map_err(status)?;
            // SAFETY: checked above.
            unsafe { *out_rev = rev };
            // The change stands whatever becomes of the file; `published` tells, and the next
            // `kf_control_serve` tries again.
            if let Some(epoch) = root.control.epoch() {
                let _ = epoch.refresh_publication();
            }
            Ok(())
        }),
        Err(status) => status,
    }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_local_allow_external(
    admin: *mut kf_local_admin_t,
    if_rev: u64,
    out_rev: *mut u64,
) -> kf_status_t {
    // SAFETY: by the caller, for all pointers in this function.
    match unsafe { shared(admin) } {
        Ok(admin) => admin.call(|admin| {
            // SAFETY: see above.
            let out_rev = unsafe { zeroed(out_rev) }?;
            let rev = admin.allow_external(if_rev).map_err(status)?;
            // SAFETY: checked above.
            unsafe { *out_rev = rev };
            Ok(())
        }),
        Err(status) => status,
    }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_local_pause_external(
    admin: *mut kf_local_admin_t,
    if_rev: u64,
    out_rev: *mut u64,
) -> kf_status_t {
    // SAFETY: by the caller, for all pointers in this function.
    match unsafe { shared(admin) } {
        Ok(admin) => admin.call(|admin| {
            // SAFETY: see above.
            let out_rev = unsafe { zeroed(out_rev) }?;
            let rev = admin.pause_external(if_rev).map_err(status)?;
            // SAFETY: checked above.
            unsafe { *out_rev = rev };
            Ok(())
        }),
        Err(status) => status,
    }
}

/// # Safety
/// See the header: `items` has room for `capacity` items.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_local_list_grants(
    admin: *mut kf_local_admin_t,
    items: *mut kf_grant_t,
    capacity: usize,
    out_count: *mut usize,
) -> kf_status_t {
    // SAFETY: by the caller, for all pointers in this function.
    match unsafe { shared(admin) } {
        Ok(admin) => admin.call(|admin| {
            // SAFETY: see above.
            let out_count = unsafe { zeroed(out_count) }?;
            // SAFETY: see above.
            unsafe { out_items(items, capacity) }?;
            let grants = admin.list_grants().map_err(status)?;
            // SAFETY: checked above.
            unsafe { *out_count = grants.len() };
            if grants.len() > capacity {
                return Err(KF_BUFFER_TOO_SMALL);
            }
            for (at, grant) in grants.iter().enumerate() {
                let item = kf_grant_t {
                    remaining_ms: grant.remaining_ms,
                    capabilities: capability_bits(grant.capabilities),
                    holds_lease: grant.holds_active_lease.into(),
                    pending_key_read: grant.pending_key_read.into(),
                    reserved: [0; 2],
                    grant_id: kf_id16_t::new(grant.grant_id.as_bytes()),
                    client_leaf_sha256: *grant.client_leaf_sha256.as_bytes(),
                };
                // SAFETY: `at` is less than `capacity`.
                unsafe { items.add(at).write(item) };
            }
            Ok(())
        }),
        Err(status) => status,
    }
}

/// # Safety
/// See the header: `out_rev` may be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_local_remove_grant(
    admin: *mut kf_local_admin_t,
    grant_id: *const kf_id16_t,
    out_rev: *mut u64,
) -> kf_status_t {
    // SAFETY: by the caller, for all pointers in this function.
    match unsafe { shared(admin) } {
        Ok(admin) => admin.call(|admin| {
            // Nothing about the output may keep the revocation from happening.
            // SAFETY: see above.
            let out_rev = unsafe { zeroed(out_rev) };
            // SAFETY: see above.
            let grant_id = GrantId::from_bytes(unsafe { shared(grant_id) }?.bytes);
            let (rev, removed) = admin.remove_grant(grant_id).map_err(status)?;
            if let Ok(out_rev) = out_rev {
                // SAFETY: checked above.
                unsafe { *out_rev = rev };
            }
            if removed { Ok(()) } else { Err(KF_NOT_FOUND) }
        }),
        Err(status) => status,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keynexus_host::NexusBuilder;
    use keynexus_types::ApplicationId;

    unsafe extern "C" fn count(context: *mut c_void, earliest: *mut u64, latest: *mut u64) -> u32 {
        // SAFETY: the tests pass a counter that outlives the clock, and the outputs are valid.
        unsafe {
            (*context.cast::<AtomicUsize>()).fetch_add(1, Ordering::SeqCst);
            (*earliest, *latest) = (1, 2);
        }
        KF_OK
    }

    fn clock(calls: &AtomicUsize) -> Arc<HostClock> {
        Arc::new(HostClock {
            sample: count,
            context: core::ptr::from_ref(calls).cast_mut().cast(),
            running: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
        })
    }

    #[test]
    fn a_closed_clock_is_never_asked_again() {
        let calls = AtomicUsize::new(0);
        let clock = clock(&calls);
        assert_eq!(clock.sample(), ClockSample::interval(1, 2));
        clock.running.store(1, Ordering::SeqCst);
        assert!(!clock.close(), "somebody is asking");
        clock.running.store(0, Ordering::SeqCst);
        assert!(clock.close());
        assert_eq!(clock.sample(), Err(NexusError::ClockFault));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    /// Not on Linux, where the run directory of a build machine is not certain; the rule is the
    /// same there.
    #[cfg(windows)]
    #[test]
    fn a_stopped_epoch_waits_for_running_calls() {
        let calls = AtomicUsize::new(0);
        let application = ApplicationId::new("ffi-test").unwrap();
        let runtime = NexusBuilder::new(application)
            .start_local()
            .unwrap()
            .runtime;
        let nexus = kf_nexus_t::new(runtime);
        let options = kf_control_options_t {
            size: size_of::<kf_control_options_t>() as u32,
            version: KF_STRUCT_VERSION,
            clock_sample: Some(count),
            clock_context: core::ptr::from_ref(&calls).cast_mut().cast(),
            label: kf_text64_t::new(""),
            reserved_tail: [0; 7],
        };
        let mut control = core::ptr::null_mut();
        // SAFETY: living handles and valid pointers.
        unsafe {
            let nexus = core::ptr::from_ref(&nexus).cast_mut();
            assert_eq!(kf_control_open(nexus, &options, &mut control), KF_OK);
            assert_eq!(kf_control_stop(control, 5_000), KF_OK);
            (*control).calls.store(1, Ordering::SeqCst);
            assert_eq!(kf_control_release(&mut control), KF_BUSY);
            (*control).calls.store(0, Ordering::SeqCst);
            assert_eq!(kf_control_release(&mut control), KF_OK);
        }
        assert!(control.is_null());
    }

    /// The caller may free its clock after a failed open, even if the epoch is still draining.
    #[test]
    fn a_failed_open_gives_the_clock_back() {
        let calls = AtomicUsize::new(0);
        let application = ApplicationId::new("ffi-test").unwrap();
        let builder = NexusBuilder::new(application);
        let runtime = builder.start_local().unwrap().runtime;
        for done in [true, false] {
            let clock = clock(&calls);
            let undo = Undo {
                runtime: &runtime,
                clock: Arc::clone(&clock),
                done,
            };
            // A local call is asking for the time right now.
            clock.running.store(1, Ordering::SeqCst);
            let begin = Instant::now();
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    std::thread::sleep(Duration::from_millis(50));
                    clock.running.store(0, Ordering::SeqCst);
                });
                drop(undo);
                assert_eq!(begin.elapsed() >= Duration::from_millis(50), !done);
            });
            assert_eq!(clock.closed.load(Ordering::SeqCst), !done);
        }
    }
}
