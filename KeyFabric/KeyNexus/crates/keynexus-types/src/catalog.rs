use crate::limits::{
    MAX_CATALOG_PAGE_BYTES, MAX_CATALOG_PAGE_ITEMS, MAX_UPSTREAM_PAGE_TOKEN_BYTES,
};
use crate::{
    AllowedOperations, BindingId, CatalogTaskId, DisplayLabel, EndpointId, ExistingEntryId,
    HostRunId, ModelEntryId, NexusError, OperationKind, ProbeTaskId, ProfileId, ProviderModelId,
    SettingId, SlotId, UseAuthId,
};

/// Source backing a setting's catalog refresh or probe isolation key (`16-provider-catalog.md`).
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum CatalogSourceRef {
    /// Managed or local KeyNexus slot.
    NexusSlot(SlotId),
    /// Existing host credential entry.
    Existing(ExistingEntryId),
    /// Explicit credential-free local endpoint (`NoAuth`).
    NoAuth(EndpointId),
}

/// Credential generation component of a catalog or probe isolation key (`16-provider-catalog.md`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum AuthGeneration {
    /// Active KeyNexus slot `credentialRev`.
    NexusCredentialRev(u64),
    /// Host-verified local credential generation for an existing source.
    VerifiedLocalSourceGen(u64),
    /// Source generation for an explicit `NoAuth` endpoint (never implies key verification).
    NoAuthSourceGen(u64),
    /// Existing source whose credential generation cannot be verified on read/commit
    /// (may only publish `PublicReference` catalogs).
    UnverifiableExisting,
    /// Public/unauthenticated probe or catalog query that did not read any credential.
    Unauthenticated,
}

/// Provenance layer of a reference model catalog (`16-provider-catalog.md` §零到任意数量的模型).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum CatalogSourceKind {
    /// User or host manually configured model entries.
    Manual,
    /// Unauthenticated or unverifiable public reference catalog.
    PublicReference,
    /// Catalog retrieved using the current entry's authenticated credential.
    AuthenticatedList,
    /// Model verified by a dedicated probe for a specific operation.
    ProbedModelOperation,
}

/// Completeness state of a setting's reference catalog (`16-provider-catalog.md`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum CatalogCompleteness {
    NotLoaded,
    Loading,
    PartialTruncated,
    Failed,
    Unsupported,
    CompleteEmpty,
    CompleteNonEmpty,
    Stale,
}

/// Typed, non-secret catalog query scope (`16-provider-catalog.md`).
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct CatalogQueryScope {
    /// Optional operation dialect filter.
    pub operation: Option<OperationKind>,
    /// Optional non-secret display filter prefix.
    pub filter_prefix: Option<DisplayLabel>,
    /// True when querying a known public reference catalog without sending a key.
    pub public_reference_only: bool,
}

impl CatalogQueryScope {
    /// Creates a default authenticated catalog query scope for the setting.
    #[must_use]
    pub const fn authenticated(operation: Option<OperationKind>) -> Self {
        Self {
            operation,
            filter_prefix: None,
            public_reference_only: false,
        }
    }

    /// Creates a credential-free public reference catalog query scope.
    #[must_use]
    pub const fn public_reference(operation: Option<OperationKind>) -> Self {
        Self {
            operation,
            filter_prefix: None,
            public_reference_only: true,
        }
    }
}

/// Complete isolation key for catalog refresh and probe evidence (`16-provider-catalog.md` §零到任意数量的模型).
///
/// `(hostRunId, profileId, settingId, sourceId, bindingId, dispatchRev,
///   authGeneration, refreshGeneration, queryScope)`
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct CatalogIsolationKey {
    pub host_run_id: HostRunId,
    pub profile_id: ProfileId,
    pub setting_id: SettingId,
    pub source_id: CatalogSourceRef,
    pub binding_id: BindingId,
    pub dispatch_rev: u64,
    pub auth_generation: AuthGeneration,
    pub refresh_generation: u64,
    pub query_scope: CatalogQueryScope,
    /// Present when the setting relies on host-approved `use` authority at capture time.
    pub use_auth_id: Option<UseAuthId>,
}

/// Validated opaque upstream pagination token (`16-provider-catalog.md`).
///
/// Bound strictly to the active refresh task and isolation key; never treated as a URL
/// and never returned raw over external control protocols.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct UpstreamPageToken(String);

impl UpstreamPageToken {
    /// Validates and wraps a raw opaque upstream page token.
    ///
    /// Rejects empty tokens, tokens exceeding [`MAX_UPSTREAM_PAGE_TOKEN_BYTES`], control
    /// characters, whitespace, URL schemes (`://`), and path traversal (`..`).
    pub fn new(raw: impl Into<String>) -> Result<Self, NexusError> {
        let token = raw.into();
        if token.is_empty() || token.len() > MAX_UPSTREAM_PAGE_TOKEN_BYTES {
            return Err(NexusError::InvalidArgument);
        }
        if token.contains("://") || token.contains("..") {
            return Err(NexusError::InvalidArgument);
        }
        if token
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
        {
            return Err(NexusError::InvalidArgument);
        }
        Ok(Self(token))
    }

    /// Returns the opaque token string for use by the trusted provider adapter.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Typed, sanitized non-secret model item extracted from an upstream catalog response.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CatalogModelItem {
    pub provider_model_id: ProviderModelId,
    pub display_label: Option<DisplayLabel>,
    pub candidate_operations: AllowedOperations,
    pub estimated_bytes: usize,
}

impl CatalogModelItem {
    /// Creates a sanitized catalog model item with a bounded byte estimate.
    #[must_use]
    pub fn new(
        provider_model_id: ProviderModelId,
        display_label: Option<DisplayLabel>,
        candidate_operations: AllowedOperations,
    ) -> Self {
        let mut item = Self {
            provider_model_id,
            display_label,
            candidate_operations,
            estimated_bytes: 0,
        };
        item.estimated_bytes = item.minimum_bytes();
        item
    }

    /// Computes the minimum conservative memory footprint for this item.
    #[must_use]
    pub fn minimum_bytes(&self) -> usize {
        let label_bytes = self.display_label.as_ref().map_or(0, |l| l.as_str().len());
        self.provider_model_id
            .as_str()
            .len()
            .saturating_add(label_bytes)
            .saturating_add(32)
    }

    /// Returns the effective cache accounting size (never smaller than [`Self::minimum_bytes`]).
    #[must_use]
    pub fn effective_bytes(&self) -> usize {
        self.estimated_bytes.max(self.minimum_bytes())
    }
}

/// Bounded upstream catalog page submitted by a provider adapter for two-phase host commit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CatalogPageDraft {
    pub page_index: usize,
    pub items: Vec<CatalogModelItem>,
    pub decoded_bytes: usize,
    pub next_page_token: Option<UpstreamPageToken>,
    /// True when the upstream page or adapter hit a size/item truncation cap.
    pub truncated: bool,
}

impl CatalogPageDraft {
    /// Validates page item count and decoded byte limits (`16-provider-catalog.md`).
    pub fn validate(&self) -> Result<(), NexusError> {
        if self.items.len() > MAX_CATALOG_PAGE_ITEMS {
            return Err(NexusError::LimitExceeded);
        }
        if self.decoded_bytes > MAX_CATALOG_PAGE_BYTES {
            return Err(NexusError::LimitExceeded);
        }
        let mut accounted_bytes: usize = 0;
        for item in &self.items {
            accounted_bytes = accounted_bytes.saturating_add(item.effective_bytes());
            if accounted_bytes > MAX_CATALOG_PAGE_BYTES {
                return Err(NexusError::LimitExceeded);
            }
        }
        Ok(())
    }
}

/// Authoritative non-secret reference catalog snapshot published by the host for one setting.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CatalogSnapshot {
    pub task_id: CatalogTaskId,
    pub isolation_key: CatalogIsolationKey,
    pub source_kind: CatalogSourceKind,
    pub completeness: CatalogCompleteness,
    pub items: Vec<CatalogModelItem>,
    pub pages_fetched: usize,
    pub cached_bytes: usize,
    /// True if the setting's binding, `dispatchRev`, `credentialRev`, or `use` authority
    /// has moved since this catalog was published.
    pub is_stale: bool,
}

/// Host-initiated provider probe kinds (`16-provider-catalog.md` §测试接口与结果).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum ProbeKind {
    /// Credential-free destination, DNS, TLS, and optional public endpoint check.
    TestBaseUrl,
    /// Low-impact authenticated probe using the entry's bound key.
    TestAuthentication,
    /// Low-impact dialect/protocol shape verification.
    TestProtocol,
    /// Bounded model list probe.
    FetchModels,
    /// Explicit user-confirmed billable synthetic inference probe.
    TestInference,
}

impl ProbeKind {
    /// Returns true if this probe requires explicit user confirmation because it may incur billing.
    #[must_use]
    pub const fn requires_billable_confirmation(self) -> bool {
        matches!(self, Self::TestInference)
    }

    /// Returns true if this probe must NOT read or transmit any API key.
    #[must_use]
    pub const fn is_keyless(self) -> bool {
        matches!(self, Self::TestBaseUrl)
    }
}

/// Fixed non-secret probe result codes (`16-provider-catalog.md` §测试接口与结果).
///
/// Never echoes raw HTTP responses, upstream error strings, URL queries, or auth headers.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum ProbeResultCode {
    Verified,
    AuthUnverified,
    Unsupported,
    NoActiveCredential,
    BindingMismatch,
    TransportFailed,
    UnexpectedRedirect,
    AuthRejected401,
    AuthRejected403,
    ProtocolIncompatible,
    ModelNotFound,
    ModelPermissionDenied,
    RateLimited,
    ResponseLimitExceeded,
    Cancelled,
}

/// Non-secret host-recorded evidence for one provider/protocol probe (`16-provider-catalog.md`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProbeEvidence {
    pub probe_task_id: ProbeTaskId,
    pub host_run_id: HostRunId,
    pub profile_id: ProfileId,
    pub setting_id: SettingId,
    pub source_id: CatalogSourceRef,
    pub binding_id: BindingId,
    pub dispatch_rev: u64,
    pub auth_generation: AuthGeneration,
    pub use_auth_id: Option<UseAuthId>,
    pub probe_kind: ProbeKind,
    pub operation: Option<OperationKind>,
    pub model_entry_id: Option<ModelEntryId>,
    pub provider_model_id: Option<ProviderModelId>,
    pub result_code: ProbeResultCode,
    pub duration_ms: u64,
    /// True when the entry's binding, `dispatchRev`, `credentialRev`, or `use` authority
    /// has changed since this evidence was recorded.
    pub is_stale: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_page_token_rejects_urls_traversal_whitespace_and_oversized() {
        assert!(UpstreamPageToken::new("cursor_page_2").is_ok());
        assert_eq!(UpstreamPageToken::new(""), Err(NexusError::InvalidArgument));
        assert_eq!(
            UpstreamPageToken::new("https://api.example.com/v1/models?page=2"),
            Err(NexusError::InvalidArgument)
        );
        assert_eq!(
            UpstreamPageToken::new("../escape"),
            Err(NexusError::InvalidArgument)
        );
        assert_eq!(
            UpstreamPageToken::new("bad token"),
            Err(NexusError::InvalidArgument)
        );
        assert_eq!(
            UpstreamPageToken::new("a".repeat(MAX_UPSTREAM_PAGE_TOKEN_BYTES + 1)),
            Err(NexusError::InvalidArgument)
        );
    }

    #[test]
    fn catalog_page_draft_enforces_item_and_byte_limits() {
        let mut draft = CatalogPageDraft {
            page_index: 0,
            items: Vec::new(),
            decoded_bytes: MAX_CATALOG_PAGE_BYTES,
            next_page_token: None,
            truncated: false,
        };
        assert!(draft.validate().is_ok());
        draft.decoded_bytes = MAX_CATALOG_PAGE_BYTES + 1;
        assert_eq!(draft.validate(), Err(NexusError::LimitExceeded));

        let mut spoofed_item = CatalogModelItem::new(
            ProviderModelId::new("model-spoof").unwrap(),
            Some(DisplayLabel::new("Spoof").unwrap()),
            AllowedOperations::single(OperationKind::OpenAiResponses),
        );
        let expected_min = spoofed_item.minimum_bytes();
        spoofed_item.estimated_bytes = 0;
        assert_eq!(spoofed_item.effective_bytes(), expected_min);
    }
}
