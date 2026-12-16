use crate::{
    CanonicalDestination, ExistingEntryId, ModelEntryId, NexusError, NoAuthDestination,
    OperationKind, ProfileId, ProviderModelId, SettingId, SwitchId,
};

/// Non-secret reference to a host application's own legacy credential entry (`Existing`).
///
/// KeyNexus never mirrors, scans, or overwrites credentials belonging to an `Existing` entry
/// (`14-existing-app-integration.md` §2).
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct ExistingTarget {
    pub existing_id: ExistingEntryId,
    pub provider_model_id: Option<ProviderModelId>,
    pub operation: OperationKind,
}

/// Non-secret target for an explicitly approved credential-free (`NoAuth`) dispatch path
/// (`16-provider-catalog.md` §认证绑定, `14-existing-app-integration.md` §2-3).
///
/// Permits either a validated HTTPS [`CanonicalDestination`] or a loopback-only HTTP
/// [`NoAuthDestination`] (`http://127.0.0.1`, `http://[::1]`, `http://localhost`).
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct NoAuthTarget {
    pub destination: NoAuthDestination,
    pub operation: OperationKind,
}

impl NoAuthTarget {
    /// Constructs a `NoAuth` target pointing at a validated HTTPS endpoint.
    #[must_use]
    pub fn https(destination: CanonicalDestination, operation: OperationKind) -> Self {
        Self {
            destination: NoAuthDestination::Https(destination),
            operation,
        }
    }

    /// Constructs a `NoAuth` target pointing at a validated loopback-only HTTP endpoint
    /// (`http://127.0.0.1`, `http://[::1]`, or `http://localhost`).
    pub fn loopback_http(raw_url: &str, operation: OperationKind) -> Result<Self, NexusError> {
        Ok(Self {
            destination: NoAuthDestination::parse_loopback_http(raw_url)?,
            operation,
        })
    }
}

/// Unified credential-source selection for one host profile (`14-existing-app-integration.md` §2–3).
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum SelectedSource {
    /// Legacy host-native credential path; authoritative storage and client stay in the host app.
    Existing(ExistingTarget),
    /// KeyNexus-managed setting (`Baseline` or `Leased`), resolved by stable IDs.
    Nexus {
        setting_id: SettingId,
        model_entry_id: ModelEntryId,
        operation: OperationKind,
    },
    /// Approved credential-free local/no-auth transport path; never admits a KeyNexus secret.
    NoAuth(NoAuthTarget),
}

/// Reason why a profile is blocked awaiting explicit user confirmation instead of falling back.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum BlockedConfirmationReason {
    /// The persisted source requires a new selection after restart (`14-existing-app-integration.md` §4).
    RestartRequiresConfirmation,
    /// A scoped source switch experienced an unknown persistence or crash outcome before commit.
    SwitchOutcomeUnknown,
    /// Saved non-secret source intent was corrupted or incomplete; never treated as "never enabled".
    CorruptedOrIncompleteIntent,
}

/// Non-secret authoritative intent state for one profile (`14-existing-app-integration.md` §4).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SourceIntentState {
    /// No active credential source selected yet.
    Unselected,
    /// An active credential source is open for dispatch.
    Active(SelectedSource),
    /// A scoped source switch is draining existing in-flight dispatches before publishing `target`.
    PendingSwitch {
        switch_id: SwitchId,
        target: SelectedSource,
    },
    /// Dispatch is explicitly blocked until the user confirms a new selection (no silent fallback).
    BlockedPendingConfirmation {
        reason: BlockedConfirmationReason,
        last_intended: Option<SelectedSource>,
    },
}

/// Non-secret source-intent snapshot suitable for host persistence and restart restoration.
///
/// Contains zero secrets, zero runtime handles, and zero control tokens.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceIntentRecord {
    pub profile_id: ProfileId,
    pub selection_rev: u64,
    pub state: SourceIntentState,
}

impl SourceIntentRecord {
    /// Derives the safe post-restart state from a persisted non-secret [`SourceIntentRecord`]
    /// (`14-existing-app-integration.md` §4):
    /// - `Unselected` and `Active(Existing | NoAuth)` retain their state without enabling control.
    ///   This record-only conversion does not verify startup or exit markers. A mixed-source host
    ///   must verify previous clean exit and confirm its own durable startup before dispatch.
    /// - `Active(Nexus)` and `PendingSwitch` and `BlockedPendingConfirmation` boot into
    ///   `BlockedPendingConfirmation` and NEVER silently fall back to `Existing`.
    #[must_use]
    pub fn into_post_restart_state(self) -> SourceIntentState {
        match self.state {
            SourceIntentState::Unselected => SourceIntentState::Unselected,
            SourceIntentState::Active(source @ SelectedSource::Existing(_))
            | SourceIntentState::Active(source @ SelectedSource::NoAuth(_)) => {
                SourceIntentState::Active(source)
            }
            SourceIntentState::Active(nexus @ SelectedSource::Nexus { .. }) => {
                SourceIntentState::BlockedPendingConfirmation {
                    reason: BlockedConfirmationReason::RestartRequiresConfirmation,
                    last_intended: Some(nexus),
                }
            }
            SourceIntentState::PendingSwitch { target, .. } => {
                SourceIntentState::BlockedPendingConfirmation {
                    reason: BlockedConfirmationReason::SwitchOutcomeUnknown,
                    last_intended: Some(target),
                }
            }
            SourceIntentState::BlockedPendingConfirmation {
                reason,
                last_intended,
            } => SourceIntentState::BlockedPendingConfirmation {
                reason,
                last_intended,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restart_restoration_resumes_existing_but_blocks_nexus_and_pending_switch() {
        let profile_id = ProfileId::new("work").unwrap();
        let existing = SelectedSource::Existing(ExistingTarget {
            existing_id: ExistingEntryId::new("legacy-openai").unwrap(),
            provider_model_id: None,
            operation: OperationKind::OpenAiChatCompletions,
        });
        let nexus = SelectedSource::Nexus {
            setting_id: SettingId::from_bytes([1; 16]),
            model_entry_id: ModelEntryId::from_bytes([2; 16]),
            operation: OperationKind::OpenAiChatCompletions,
        };

        let existing_rec = SourceIntentRecord {
            profile_id: profile_id.clone(),
            selection_rev: 3,
            state: SourceIntentState::Active(existing.clone()),
        };
        assert_eq!(
            existing_rec.into_post_restart_state(),
            SourceIntentState::Active(existing)
        );

        let nexus_rec = SourceIntentRecord {
            profile_id: profile_id.clone(),
            selection_rev: 4,
            state: SourceIntentState::Active(nexus.clone()),
        };
        assert_eq!(
            nexus_rec.into_post_restart_state(),
            SourceIntentState::BlockedPendingConfirmation {
                reason: BlockedConfirmationReason::RestartRequiresConfirmation,
                last_intended: Some(nexus.clone()),
            }
        );

        let pending_rec = SourceIntentRecord {
            profile_id,
            selection_rev: 5,
            state: SourceIntentState::PendingSwitch {
                switch_id: SwitchId::from_bytes([9; 16]),
                target: nexus.clone(),
            },
        };
        assert_eq!(
            pending_rec.into_post_restart_state(),
            SourceIntentState::BlockedPendingConfirmation {
                reason: BlockedConfirmationReason::SwitchOutcomeUnknown,
                last_intended: Some(nexus),
            }
        );
    }
}
