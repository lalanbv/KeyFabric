use core::fmt;

use crate::{
    AutoRecoveryApprovalId, BindingId, BlockedConfirmationReason, CanonicalDestination, HostRunId,
    NexusError, ProfileId, SecretRefId, SettingId, SlotId, SourceIntentRecord, StorageTaskId,
};

/// Current non-secret persistence metadata schema version (`G13`).
pub const PERSISTENCE_SCHEMA_VERSION: u32 = 1;

/// Durable lifecycle state of one locally saved credential entry (`18-implementation-review.md` §持久化与恢复).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum PersistedEntryState {
    /// Saved to secure vault and metadata committed, waiting for explicit user application.
    SavedUnapplied,
    /// Saved and explicitly applied to the runtime slot.
    SavedAndApplied,
    /// Durably disabled; saved secret reference is preserved but loading is refused until re-enabled.
    Disabled,
    /// Durably deleted; loading is immediately refused while physical vault cleanup is pending.
    DeletedPendingCleanup,
    /// Durably deleted and physical vault cleanup confirmed.
    DeletedCleaned,
}

/// Kind of in-flight or unresolved per-entry storage mutation recorded in the bounded intent journal.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum PendingStorageOpKind {
    SaveNewVersion {
        new_secret_ref: SecretRefId,
        replacing_ref: Option<SecretRefId>,
    },
    Disable,
    Delete {
        ref_to_cleanup: Option<SecretRefId>,
    },
    RevokeAutoRecovery,
}

/// Bounded non-secret pending intent record for crash recovery and unknown-outcome reconciliation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct PendingStorageIntent {
    pub task_id: StorageTaskId,
    pub setting_id: SettingId,
    pub expected_storage_rev: u64,
    pub kind: PendingStorageOpKind,
    pub outcome_unknown: bool,
}

/// Explicit opt-in auto-recovery approval bound to one exact saved local version (`18` §可选的本地自动恢复).
///
/// Replacement never inherits an approval; unclean exit, backup restore, `ClearLocal`,
/// `BlockAndDisarm`, or `Disable` permanently invalidates it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct AutoRecoveryApproval {
    pub approval_id: AutoRecoveryApprovalId,
    pub setting_id: SettingId,
    pub slot_id: SlotId,
    pub binding_id: BindingId,
    pub secret_ref_id: SecretRefId,
    pub storage_rev: u64,
}

/// Non-secret scope metadata stored alongside an encrypted secret in the secure vault
/// and verified on every load (`18` §持久化与恢复 #1).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultRecordMetadata {
    pub profile_id: ProfileId,
    pub setting_id: SettingId,
    pub binding_id: BindingId,
    pub destination: CanonicalDestination,
    pub storage_rev: u64,
}

/// Non-secret transactional metadata record persisted per locally saved setting (`18` §持久化与恢复).
///
/// Never contains secret bytes or auth headers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PersistedMetadataRecord {
    pub profile_id: ProfileId,
    pub setting_id: SettingId,
    pub slot_id: SlotId,
    pub binding_id: BindingId,
    pub destination: CanonicalDestination,
    pub storage_rev: u64,
    pub active_secret_ref: Option<SecretRefId>,
    /// Immutable `storage_rev` at the time `active_secret_ref` was written to the secure vault.
    pub active_secret_storage_rev: Option<u64>,
    pub state: PersistedEntryState,
    pub auto_recovery: Option<AutoRecoveryApproval>,
    pub pending_cleanup_refs: Vec<SecretRefId>,
    pub pending_intent: Option<PendingStorageIntent>,
}

/// Durable run-exit state used to gate conditional local auto-recovery on startup (`G13`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum RunExitMarkerState {
    /// Host is currently running (or crashed before recording a clean exit).
    Running,
    /// Host sealed its scope, drained storage ops, and confirmed all revocations before exiting.
    CleanExit,
    /// Marker was corrupted or could not be verified.
    CorruptedOrUnknown,
}

/// Durable marker tracking the last host run's exit status and backup-restore detection (`G13`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct CleanExitMarker {
    pub last_host_run_id: HostRunId,
    pub state: RunExitMarkerState,
    pub restored_from_backup: bool,
}

/// Typed non-secret error returned by pluggable local storage backends.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum StorageError {
    /// Storage backend is locked, offline, or temporarily unavailable.
    Unavailable,
    /// Storage quota or disk budget is exhausted.
    QuotaExceeded,
    /// Write or delete outcome could not be confirmed (crash/I/O interruption).
    WriteOutcomeUnknown,
    /// Referenced secret or metadata entry was not found.
    NotFound,
    /// Metadata schema version is unrecognized or record is corrupted.
    CorruptedOrUnknownSchema,
    /// Exclusive writer lock could not be acquired.
    LockConflict,
    /// Vault record metadata scope did not match the expected profile/setting/binding/storageRev.
    ScopeMismatch,
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::Unavailable => "local storage unavailable",
            Self::QuotaExceeded => "local storage quota exceeded",
            Self::WriteOutcomeUnknown => "local storage write outcome unknown",
            Self::NotFound => "local storage entry not found",
            Self::CorruptedOrUnknownSchema => "local storage schema unknown or corrupted",
            Self::LockConflict => "local storage writer lock conflict",
            Self::ScopeMismatch => "vault record scope mismatch",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for StorageError {}

/// Explicit stage-by-stage report for local save, apply, disable, and delete mutations
/// (`18` §持久化与恢复, `20` §宿主操作和影响范围).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum PersistenceStageOutcome {
    /// Saved durably and applied to the runtime slot.
    SavedAndApplied {
        storage_rev: u64,
        slot_rev: u64,
        secret_ref_id: SecretRefId,
    },
    /// Saved durably to vault + metadata, NOT applied to runtime (e.g. CAS conflict).
    SavedNotApplied {
        storage_rev: u64,
        secret_ref_id: SecretRefId,
        runtime_error: NexusError,
    },
    /// Runtime was blocked first, but durable disable/delete metadata commit failed or is unknown.
    RuntimeBlockedDurabilityUnconfirmed { storage_error: StorageError },
    /// Metadata durably disabled (preserving saved secret ref).
    DurablyDisabled { storage_rev: u64 },
    /// Metadata durably deleted (refusing loads), but physical vault cleanup is still pending.
    DurablyDeletedPendingCleanup {
        storage_rev: u64,
        pending_ref: SecretRefId,
        cleanup_error: StorageError,
    },
    /// Metadata durably deleted and physical vault cleanup confirmed.
    DurablyDeletedCleaned { storage_rev: u64 },
}

/// Reason why a saved entry was held for explicit user confirmation on startup instead of auto-applying.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum RecoveryHoldReason {
    /// Default policy: saved local keys wait for explicit user application.
    ManualApplyDefault,
    /// Previous run did not record a clean exit; old auto-recovery approvals were durably revoked.
    UncleanPreviousExit,
    /// Storage was restored from a backup; old auto-recovery approvals were durably revoked.
    RestoredFromBackup,
    /// Startup could not durably record the `Running` marker; auto-recovery stays blocked.
    StartupMarkerWriteFailed,
    /// Auto-recovery approval was missing, revoked, or did not match the active saved version.
    ApprovalRevokedOrStale,
    /// Metadata schema version was unrecognized or corrupted.
    SchemaOrMetadataCorrupted,
}

/// Per-entry startup recovery result returned by [`crate::StartupRecoveryReport`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum EntryRecoveryOutcome {
    /// Entry met every G13 condition and its exact approved local version was loaded into runtime.
    AutoRecovered {
        setting_id: SettingId,
        slot_rev: u64,
        storage_rev: u64,
    },
    /// Saved entry remains preserved on disk, waiting for explicit user application.
    WaitingExplicitUserApply {
        setting_id: SettingId,
        storage_rev: u64,
        reason: RecoveryHoldReason,
    },
    /// Durably disabled entry was not loaded and awaits explicit re-enable.
    DisabledWaitingEnable {
        setting_id: SettingId,
        storage_rev: u64,
    },
    /// Durably deleted entry was refused and ignored on startup.
    DeletedIgnored {
        setting_id: SettingId,
        storage_rev: u64,
    },
    /// Entry could not be loaded due to vault/runtime error and remains blocked.
    BlockedError {
        setting_id: SettingId,
        storage_error: Option<StorageError>,
        runtime_error: Option<NexusError>,
    },
}

/// Startup recovery summary returned by the local persistence coordinator (`G13`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StartupRecoveryReport {
    pub clean_previous_exit: bool,
    pub revoked_stale_approvals: bool,
    pub entries: Vec<EntryRecoveryOutcome>,
}

/// Outcome of a two-phase durable mixed-source switch (`14-existing-app-integration.md` §4,
/// `18-implementation-review.md` §持久化与恢复 #4).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DurableSourceSwitchOutcome {
    /// Pending intent was persisted, in-flight dispatches drained, runtime switched, and final
    /// `Active` intent was durably confirmed.
    Committed(SourceIntentRecord),
    /// Definite pre-commit failure (no durable switch committed); original source remains intact.
    AbortedUncommitted {
        restored_record: SourceIntentRecord,
        storage_error: StorageError,
    },
    /// Pending or final intent write returned an unknown/post-commit failure; runtime profile is
    /// explicitly blocked (`BlockedPendingConfirmation`) and NEVER silently falls back to `Existing`.
    BlockedSwitchOutcomeUnknown {
        record: SourceIntentRecord,
        storage_error: StorageError,
    },
}

/// Outcome of restoring a mixed-source profile's durable [`SourceIntentRecord`] on host startup
/// (`14-existing-app-integration.md` §4, `18-implementation-review.md` §持久化与恢复 #4).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SourceIntentRestoreOutcome {
    /// Verified, non-backup-restored `Active(Existing | NoAuth)` or `Unselected` intent resumed.
    Resumed(SourceIntentRecord),
    /// Profile booted into `BlockedPendingConfirmation` (missing, corrupted, backup-restored,
    /// pending switch, or previously targeting `Nexus`) and requires explicit user confirmation.
    BlockedPendingConfirmation {
        record: SourceIntentRecord,
        reason: BlockedConfirmationReason,
    },
}
