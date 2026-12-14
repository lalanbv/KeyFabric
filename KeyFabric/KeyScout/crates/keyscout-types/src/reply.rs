use crate::ValueError;

/// Top-level error codes, plus `CONFLICT` which only appears inside a write outcome.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum ErrorCode {
    BadRequest,
    Forbidden,
    Busy,
    LimitExceeded,
    Unavailable,
    SeqGap,
    SeqReuse,
    OutcomeExpired,
    CursorStale,
    Conflict,
}

impl ErrorCode {
    pub const ALL: [Self; 10] = [
        Self::BadRequest,
        Self::Forbidden,
        Self::Busy,
        Self::LimitExceeded,
        Self::Unavailable,
        Self::SeqGap,
        Self::SeqReuse,
        Self::OutcomeExpired,
        Self::CursorStale,
        Self::Conflict,
    ];

    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::BadRequest => "BAD_REQUEST",
            Self::Forbidden => "FORBIDDEN",
            Self::Busy => "BUSY",
            Self::LimitExceeded => "LIMIT_EXCEEDED",
            Self::Unavailable => "UNAVAILABLE",
            Self::SeqGap => "SEQ_GAP",
            Self::SeqReuse => "SEQ_REUSE",
            Self::OutcomeExpired => "OUTCOME_EXPIRED",
            Self::CursorStale => "CURSOR_STALE",
            Self::Conflict => "CONFLICT",
        }
    }
}

/// One grant capability as reported in a slot snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Capability {
    Inspect,
    Write,
    Renew,
    GetKey,
    PreviewConfig,
    EditOwnSettings,
}

impl Capability {
    pub const ALL: [Self; 6] = [
        Self::Inspect,
        Self::Write,
        Self::Renew,
        Self::GetKey,
        Self::PreviewConfig,
        Self::EditOwnSettings,
    ];

    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Inspect => "inspect",
            Self::Write => "write",
            Self::Renew => "renew",
            Self::GetKey => "get_key",
            Self::PreviewConfig => "preview_config",
            Self::EditOwnSettings => "edit_own_settings",
        }
    }

    const fn bit(self) -> u8 {
        1 << (self as u8)
    }
}

/// The caller's capabilities from a snapshot. Always contains `inspect` and respects
/// `renew ⇒ write` and `edit_own_settings ⇒ preview_config` (`slot-snapshot.md`).
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
pub struct Capabilities(u8);

impl Capabilities {
    /// # Errors
    /// [`ValueError::Invalid`] for repeats, a missing `inspect` or a broken dependency.
    pub fn new(list: &[Capability]) -> Result<Self, ValueError> {
        let mut bits = 0u8;
        for c in list {
            if bits & c.bit() != 0 {
                return Err(ValueError::Invalid);
            }
            bits |= c.bit();
        }
        let set = Self(bits);
        let needs = |a: Capability, b: Capability| !set.contains(a) || set.contains(b);
        if !set.contains(Capability::Inspect)
            || !needs(Capability::Renew, Capability::Write)
            || !needs(Capability::EditOwnSettings, Capability::PreviewConfig)
        {
            return Err(ValueError::Invalid);
        }
        Ok(set)
    }

    #[must_use]
    pub const fn contains(self, c: Capability) -> bool {
        self.0 & c.bit() != 0
    }
}

impl core::fmt::Debug for Capabilities {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_set()
            .entries(Capability::ALL.into_iter().filter(|c| self.contains(*c)))
            .finish()
    }
}

/// Slot state in a successful snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum SlotState {
    Blocked,
    Baseline,
    Leased,
}

/// Whether a listed setting belongs to the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum OwnerRelation {
    /// The caller's own object.
    Own,
    /// Someone else's object the caller may view.
    Shared,
}

/// Whether a listed setting references the session's target slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum CredentialRelation {
    None,
    Target,
}

/// Catalog evidence for a model entry. Grants no dispatch permission.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum CatalogEvidence {
    Unverified,
    PublicCatalog,
    AuthenticatedCatalog,
}
