use core::fmt;

/// Typed, non-secret error codes returned by KeyNexus operations.
///
/// Error values never echo secret inputs, authorization headers, or raw
/// untrusted payloads.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum NexusError {
    /// Input failed structural, character-set, or length validation.
    InvalidArgument,
    /// Secret byte length is zero or exceeds `MAX_API_KEY_LEN`.
    InvalidSecretLength,
    /// Secret contains a byte outside printable ASCII (`0x21..=0x7e`).
    InvalidSecretByte,
    /// Caller output buffer cannot fit the full secret value.
    BufferTooSmall,
    /// Access policy combination violates visibility or capability dependencies.
    InvalidPolicy,
    /// Destination URL failed canonicalization or safety validation.
    InvalidDestination,
    /// Target host runtime, profile, slot, setting, or binding does not match.
    WrongTarget,
    /// Compare-and-swap revision, state, or selection precondition failed.
    Conflict,
    /// Slot currently holds no active credential value.
    NoCurrentValue,
    /// Target slot has entered the irreversible `closed` state.
    Closed,
    /// Operation rejected because the runtime is stopping or closed.
    RuntimeStopping,
    /// Runtime is still draining in-flight registrations.
    RuntimeDraining,
    /// Runtime has already reached `Stopped`.
    RuntimeStopped,
    /// Fixed capacity pool or issued-ID budget is exhausted.
    CapacityExhausted,
    /// Requested action is forbidden by current policy or authority boundary.
    Forbidden,
    /// Operation is unavailable (e.g. revision ceiling reached or control disabled).
    Unavailable,
    /// Selected model is disabled or host-blocked for dispatch.
    ModelDisabled,
    /// Setting has no selected model for an operation that requires one.
    NoModelSelected,
    /// Requested operation is not allowed by the approved binding or model.
    OperationNotAllowed,
    /// Verified connection or destination does not match the approved binding.
    DestinationMismatch,
    /// Bounded shutdown wait expired before sealing or draining completed.
    ShutdownTimeout,
    /// Callback attempted to wait synchronously on the drain of its own runtime.
    CallbackReentrancy,
    /// Duplicate identifier or profile/slot registration attempted.
    AlreadyExists,
    /// Target profile, slot, setting, or model was not found.
    NotFound,
    /// Temporary resource limit, pending confirmation conflict, or server processing deadline exceeded.
    Busy,
    /// Hard protocol quota or input byte budget exceeded.
    LimitExceeded,
    /// Write or query sequence skipped past `highWater + 1`.
    SeqGap,
    /// Historical sequence retried with a different method or canonical parameters.
    SeqReuse,
    /// Historical sequence was previously accepted but its receipt has expired.
    OutcomeExpired,
    /// Monotonic-with-sleep control clock failed verification, overflowed, or faulted.
    ClockFault,
    /// Unrecoverable connection binding or post-consume send-fence failure requiring disconnect.
    ConnectionClosed,
    /// Valid authorized pagination cursor expired or its visible projection generation changed.
    CursorStale,
}

impl fmt::Display for NexusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidArgument => "invalid argument",
            Self::InvalidSecretLength => "invalid secret length",
            Self::InvalidSecretByte => "invalid secret byte",
            Self::BufferTooSmall => "output buffer too small",
            Self::InvalidPolicy => "invalid slot access policy",
            Self::InvalidDestination => "invalid canonical destination",
            Self::WrongTarget => "target mismatch",
            Self::Conflict => "state or revision conflict",
            Self::NoCurrentValue => "slot has no active credential",
            Self::Closed => "slot is permanently closed",
            Self::RuntimeStopping => "runtime is stopping",
            Self::RuntimeDraining => "runtime is draining",
            Self::RuntimeStopped => "runtime is stopped",
            Self::CapacityExhausted => "fixed capacity exhausted",
            Self::Forbidden => "operation forbidden",
            Self::Unavailable => "operation unavailable",
            Self::ModelDisabled => "selected model is disabled or blocked",
            Self::NoModelSelected => "no model selected for operation",
            Self::OperationNotAllowed => "operation not allowed by binding or model",
            Self::DestinationMismatch => "verified destination mismatch",
            Self::ShutdownTimeout => "shutdown wait timed out",
            Self::CallbackReentrancy => "callback cannot wait on its own runtime drain",
            Self::AlreadyExists => "identifier already exists",
            Self::NotFound => "target not found",
            Self::Busy => "temporary capacity or processing deadline exceeded",
            Self::LimitExceeded => "hard quota or input budget exceeded",
            Self::SeqGap => "operation sequence skipped past next expected sequence",
            Self::SeqReuse => "operation sequence reused with different canonical input",
            Self::OutcomeExpired => "accepted operation receipt expired",
            Self::ClockFault => "control monotonic clock faulted or overflowed",
            Self::ConnectionClosed => "control connection closed",
            Self::CursorStale => "pagination cursor expired or projection changed",
        };
        f.write_str(message)
    }
}

impl std::error::Error for NexusError {}
