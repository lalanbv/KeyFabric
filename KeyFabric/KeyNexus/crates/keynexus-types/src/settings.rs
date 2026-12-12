use crate::limits::{MAX_CURSOR_BYTES, MAX_PAGE_ITEMS};
use crate::{
    AllowedOperations, BindingId, ControlRuntimeId, DisplayLabel, EndpointId, GrantId,
    ModelEntryId, NexusError, OwnerId, ProviderId, ProviderModelId, SettingId, UseAuthId,
};

/// Trusted host-recorded owner of a setting object (`15-visibility-getkey-sharing-hotreload.md`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum SettingOwner {
    /// Owned directly by the trusted local host.
    LocalHost,
    /// Owned by a trusted controller identity registered by the host (`ownerId`).
    Controller(OwnerId),
}

/// Wire `ownerRelation` in `ExternalSettingProjection` (`Contracts/0/settings.md`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum OwnerRelation {
    SelfOwned,
    Shared,
}

impl OwnerRelation {
    #[must_use]
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::SelfOwned => "self",
            Self::Shared => "shared",
        }
    }
}

/// Wire `credentialRelation` in `ExternalSettingProjection` (`Contracts/0/settings.md`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum CredentialRelation {
    None,
    Target,
}

impl CredentialRelation {
    #[must_use]
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Target => "target",
        }
    }
}

/// Wire `catalogEvidence` in `ExternalModelProjection` (`Contracts/0/settings.md`).
///
/// Evidence is strictly descriptive and never grants dispatch authorization.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum CatalogEvidence {
    #[default]
    Unverified,
    PublicCatalog,
    AuthenticatedCatalog,
}

/// Host setting projection application state (`15-visibility-getkey-sharing-hotreload.md` §通知与热更新).
///
/// Distinguishes hot-applied projections from in-flight rebuilds (`PendingApply`),
/// non-hot-reloadable legacy clients (`NeedsRestart`), and unconfirmed apply states (`Unknown`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum ProjectionApplyState {
    #[default]
    Applied,
    PendingApply {
        expected_dispatch_rev: u64,
        task_seq: u64,
    },
    NeedsRestart {
        required_dispatch_rev: u64,
    },
    Unknown,
}

impl CatalogEvidence {
    #[must_use]
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Unverified => "unverified",
            Self::PublicCatalog => "publicCatalog",
            Self::AuthenticatedCatalog => "authenticatedCatalog",
        }
    }
}

/// Host-approved runtime `use` authority attached to a bound setting (`15` §使用权在发送时单独检查).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum SettingUseAuthority {
    /// Local host-approved `use` independent of any external control grant.
    IndependentLocal { use_auth_id: UseAuthId },
    /// Host-approved `use` explicitly dependent on one exact grant on the SAME canonical source slot
    /// in the specified control epoch. Checked at admission without locking a second slot.
    GrantDependent {
        use_auth_id: UseAuthId,
        control_runtime: ControlRuntimeId,
        grant_id: GrantId,
    },
}

impl SettingUseAuthority {
    /// Returns the unique identity of this `use` approval record.
    #[must_use]
    pub const fn use_auth_id(&self) -> UseAuthId {
        match self {
            Self::IndependentLocal { use_auth_id } | Self::GrantDependent { use_auth_id, .. } => {
                *use_auth_id
            }
        }
    }
}

/// Per-grant, per-object sharing ACL for non-owner access (`15` §多 KeyScout 共享与独立编辑).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub struct SettingObjectAcl {
    pub can_view: bool,
    pub can_copy: bool,
}

impl SettingObjectAcl {
    /// Validates ACL invariants (`can_copy` requires `can_view`).
    pub const fn validate(&self) -> Result<(), NexusError> {
        if self.can_copy && !self.can_view {
            return Err(NexusError::InvalidPolicy);
        }
        Ok(())
    }

    /// Returns true if no permission is enabled.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        !self.can_view && !self.can_copy
    }
}

/// Closed 8-field non-secret setting projection returned by `ListSettings` / `PreviewConfig`
/// (`Contracts/0/settings.md`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExternalSettingProjection {
    pub setting_id: SettingId,
    pub setting_rev: u64,
    pub owner_relation: OwnerRelation,
    pub binding_id: Option<BindingId>,
    pub credential_relation: CredentialRelation,
    pub label: DisplayLabel,
    pub provider_id: Option<ProviderId>,
    pub endpoint_id: Option<EndpointId>,
}

/// Closed 6-field non-secret model projection returned by `ListSettingModels`
/// (`Contracts/0/settings.md`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExternalModelProjection {
    pub model_entry_id: ModelEntryId,
    pub provider_model_id: ProviderModelId,
    pub label: DisplayLabel,
    pub operations: AllowedOperations,
    pub enabled: bool,
    pub catalog_evidence: CatalogEvidence,
}

/// Paginated `ListSettings` result (`Contracts/0/settings.md`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExternalSettingsPage {
    pub items: Vec<ExternalSettingProjection>,
    pub next_cursor: Option<String>,
}

/// Paginated `ListSettingModels` result (`Contracts/0/settings.md`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExternalSettingModelsPage {
    pub setting_id: SettingId,
    pub items: Vec<ExternalModelProjection>,
    pub next_cursor: Option<String>,
}

/// Typed `UpdateOwnSetting.change` union matching `Contracts/0/settings.md` tags `1..=5`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SettingChange {
    /// Tag 1: rename setting label (`settingRev` advances; `dispatchRev` unchanged).
    Rename { label: DisplayLabel },
    /// Tag 2: add model entry (`providerModelId`, `label`, non-empty `operations`).
    AddModel {
        provider_model_id: ProviderModelId,
        label: DisplayLabel,
        operations: AllowedOperations,
    },
    /// Tag 3: rename existing model entry label.
    RenameModel {
        model_entry_id: ModelEntryId,
        label: DisplayLabel,
    },
    /// Tag 4: toggle `enabled` on existing model entry (does not bypass host blocks).
    SetModelEnabled {
        model_entry_id: ModelEntryId,
        enabled: bool,
    },
    /// Tag 5: remove existing model entry (preserves user selection intent).
    RemoveModel { model_entry_id: ModelEntryId },
}

impl SettingChange {
    /// Returns the canonical `change.kind` tag byte (`1..=5`).
    #[must_use]
    pub const fn canonical_tag(&self) -> u8 {
        match self {
            Self::Rename { .. } => 1,
            Self::AddModel { .. } => 2,
            Self::RenameModel { .. } => 3,
            Self::SetModelEnabled { .. } => 4,
            Self::RemoveModel { .. } => 5,
        }
    }

    /// Validates structural constraints on `SettingChange` (e.g. non-empty `operations`).
    pub const fn validate(&self) -> Result<(), NexusError> {
        if let Self::AddModel { operations, .. } = self {
            if operations.is_empty() {
                return Err(NexusError::InvalidArgument);
            }
        }
        Ok(())
    }
}

/// Validates a `ListSettings` / `ListSettingModels` page `limit` (`1..=16`).
pub const fn validate_page_limit(limit: u8) -> Result<usize, NexusError> {
    if limit == 0 || limit > MAX_PAGE_ITEMS {
        return Err(NexusError::InvalidArgument);
    }
    Ok(limit as usize)
}

/// Validates an optional pagination cursor (`None` or 1..=256 graphic ASCII bytes `0x21..=0x7e`).
pub fn validate_cursor_token(cursor: Option<&str>) -> Result<(), NexusError> {
    if let Some(token) = cursor {
        if token.is_empty()
            || token.len() > MAX_CURSOR_BYTES
            || !token.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(NexusError::InvalidArgument);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_page_limit_cursor_and_object_acl() {
        assert_eq!(validate_page_limit(0), Err(NexusError::InvalidArgument));
        assert_eq!(validate_page_limit(1), Ok(1));
        assert_eq!(validate_page_limit(16), Ok(16));
        assert_eq!(validate_page_limit(17), Err(NexusError::InvalidArgument));

        assert_eq!(validate_cursor_token(None), Ok(()));
        assert_eq!(validate_cursor_token(Some("opaque-1.~")), Ok(()));
        assert_eq!(
            validate_cursor_token(Some("")),
            Err(NexusError::InvalidArgument)
        );
        assert_eq!(
            validate_cursor_token(Some("has space")),
            Err(NexusError::InvalidArgument)
        );
        assert_eq!(
            validate_cursor_token(Some("\x7f")),
            Err(NexusError::InvalidArgument)
        );
        let max_ok = "#".repeat(256);
        assert_eq!(validate_cursor_token(Some(&max_ok)), Ok(()));
        let too_long = "#".repeat(257);
        assert_eq!(
            validate_cursor_token(Some(&too_long)),
            Err(NexusError::InvalidArgument)
        );

        assert_eq!(
            SettingObjectAcl {
                can_view: false,
                can_copy: true,
            }
            .validate(),
            Err(NexusError::InvalidPolicy)
        );
        assert_eq!(
            SettingObjectAcl {
                can_view: true,
                can_copy: true,
            }
            .validate(),
            Ok(())
        );
    }
}
