use crate::NexusError;

/// Visibility mode of a credential slot (`15-visibility-getkey-sharing-hotreload.md`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum SlotVisibility {
    /// Never advertised for automatic discovery and never permits external `GetKey`.
    Private,
    /// Eligible for explicit discovery and explicit one-time external `GetKey` approval.
    Public,
}

/// Authoritative external access switches for a slot.
///
/// The default policy is [`SlotAccessPolicy::private`], which disables all
/// external operations while keeping trusted local host management available.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct SlotAccessPolicy {
    pub visibility: SlotVisibility,
    pub discover: bool,
    pub pair: bool,
    pub inspect: bool,
    pub preview_config: bool,
    pub get_key: bool,
    pub write_credential: bool,
    pub write_config: bool,
}

impl SlotAccessPolicy {
    /// Returns the default least-privilege private policy with all external switches off.
    #[must_use]
    pub const fn private() -> Self {
        Self {
            visibility: SlotVisibility::Private,
            discover: false,
            pair: false,
            inspect: false,
            preview_config: false,
            get_key: false,
            write_credential: false,
            write_config: false,
        }
    }

    /// Validates that visibility and switch dependencies satisfy `04-protocol.md` and `15`.
    pub const fn validate(&self) -> Result<(), NexusError> {
        if matches!(self.visibility, SlotVisibility::Private) && (self.discover || self.get_key) {
            return Err(NexusError::InvalidPolicy);
        }
        if self.write_credential && !self.inspect {
            return Err(NexusError::InvalidPolicy);
        }
        if self.preview_config && !self.inspect {
            return Err(NexusError::InvalidPolicy);
        }
        if self.write_config && !self.preview_config {
            return Err(NexusError::InvalidPolicy);
        }
        Ok(())
    }

    /// Returns true if external credential writes are allowed by policy switches alone.
    #[must_use]
    pub const fn allows_external_credential_write(&self) -> bool {
        self.inspect && self.write_credential
    }
}

impl Default for SlotAccessPolicy {
    fn default() -> Self {
        Self::private()
    }
}

/// Lifecycle state of a slot (`04-protocol.md` §3).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum SlotStateKind {
    /// No active credential can be admitted.
    Blocked,
    /// Active locally configured credential; independent of control runtime.
    Baseline,
    /// Active externally leased credential.
    Leased,
    /// Irreversibly terminated slot (`rev == u64::MAX`).
    Closed,
}

impl SlotStateKind {
    /// Returns the lowercase wire protocol state name.
    #[must_use]
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Blocked => "blocked",
            Self::Baseline => "baseline",
            Self::Leased => "leased",
            Self::Closed => "closed",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_policy_rejects_discover_and_get_key() {
        assert_eq!(SlotAccessPolicy::private().validate(), Ok(()));

        let bad_discover = SlotAccessPolicy {
            discover: true,
            ..SlotAccessPolicy::private()
        };
        assert_eq!(bad_discover.validate(), Err(NexusError::InvalidPolicy));

        let bad_get_key = SlotAccessPolicy {
            get_key: true,
            ..SlotAccessPolicy::private()
        };
        assert_eq!(bad_get_key.validate(), Err(NexusError::InvalidPolicy));
    }

    #[test]
    fn switch_dependencies_are_enforced() {
        let write_without_inspect = SlotAccessPolicy {
            write_credential: true,
            ..SlotAccessPolicy::private()
        };
        assert_eq!(
            write_without_inspect.validate(),
            Err(NexusError::InvalidPolicy)
        );

        let write_cfg_without_preview = SlotAccessPolicy {
            inspect: true,
            write_config: true,
            ..SlotAccessPolicy::private()
        };
        assert_eq!(
            write_cfg_without_preview.validate(),
            Err(NexusError::InvalidPolicy)
        );

        let valid_public = SlotAccessPolicy {
            visibility: SlotVisibility::Public,
            discover: true,
            pair: true,
            inspect: true,
            preview_config: true,
            get_key: true,
            write_credential: true,
            write_config: true,
        };
        assert_eq!(valid_public.validate(), Ok(()));
    }
}
