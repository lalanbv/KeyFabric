#![forbid(unsafe_code)]

//! Versioned, least-privilege trusted host plugin contract for KeyNexus
//! (`12-rust-sdk.md` §1 & §5.2, `KeyNexus/Docs/rust-sdk.md` §宿主插件).
//!
//! This crate intentionally depends ONLY on [`keynexus_types`] (no `keynexus-core`,
//! `keynexus-host`, I/O, or async runtime), allowing trusted provider plugins to
//! compile against a minimal, explicitly versioned boundary without gaining access
//! to host internals, slot policies, grant management, or route decisions.

use keynexus_types::{
    AuthMode, CanonicalDestination, IntegrationLevel, NexusError, OperationKind, ProviderModelId,
};

/// Current supported KeyNexus host plugin API contract version.
///
/// Plugins reporting any other version are rejected before credential admission.
pub const PLUGIN_API_VERSION: u32 = 0;

/// Non-secret versioned declaration describing a trusted host plugin's boundary claims.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PluginDescriptor {
    pub api_version: u32,
    pub integration_level: IntegrationLevel,
    pub proves_verified_request_boundary: bool,
}

impl PluginDescriptor {
    /// Validates that this descriptor targets [`PLUGIN_API_VERSION`] and proves
    /// ownership of the real outbound request boundary.
    pub const fn validate(&self) -> Result<IntegrationLevel, NexusError> {
        if self.api_version != PLUGIN_API_VERSION {
            return Err(NexusError::InvalidArgument);
        }
        if !self.proves_verified_request_boundary {
            return Err(NexusError::Forbidden);
        }
        if !self.integration_level.proves_verified_request_boundary() {
            return Err(NexusError::Forbidden);
        }
        Ok(self.integration_level)
    }
}

/// Read-only cancellation probe supplied by the host runtime to a plugin call.
pub trait CancellationProbe: Send + Sync {
    /// Returns true if the host or caller has cancelled this attempt.
    fn is_cancelled(&self) -> bool;
}

/// Non-secret cancellation signal passed to a trusted host plugin during one bounded send.
pub struct PluginCancellationToken<'a> {
    probe: &'a dyn CancellationProbe,
}

impl<'a> PluginCancellationToken<'a> {
    /// Constructs a cancellation token backed by a host-owned [`CancellationProbe`].
    #[must_use]
    pub fn from_probe(probe: &'a dyn CancellationProbe) -> Self {
        Self { probe }
    }

    /// Returns true if the host or caller has cancelled this attempt.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.probe.is_cancelled()
    }
}

/// Non-secret metadata handed to a trusted [`HostPluginAdapter`] (`rust-sdk.md` §宿主插件).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PluginAdmissionRequest {
    pub verified_destination: CanonicalDestination,
    pub auth_mode: AuthMode,
    pub operation: OperationKind,
    pub provider_model_id: ProviderModelId,
    pub credential_rev: u64,
    pub integration_level: IntegrationLevel,
}

/// Non-secret outcome reported by a [`HostPluginAdapter`] after one bounded send attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum PluginAdmissionOutcome {
    Delivered,
    Cancelled,
    TransportFailed,
    RejectedByUpstream,
    Unsupported,
}

/// Trusted host provider plugin boundary (`rust-sdk.md` §宿主插件).
///
/// Plugins receive ONLY:
/// - a verified destination and auth mode ([`PluginAdmissionRequest`]),
/// - a transient slice into a host-owned fixed-capacity auth buffer (immediately zeroized
///   by the host upon return),
/// - a non-secret `credential_rev`, cancellation signal, and result code.
///
/// Plugins cannot obtain a permanent secret handle, mutate slot policy, pair controllers,
/// create grants, or decide routes. Adapters that cannot prove they own the actual request
/// boundary are capped at [`IntegrationLevel::Bridge`] and rejected for managed admission.
pub trait HostPluginAdapter: Send + Sync {
    /// Version of the KeyNexus host plugin API targeted by this adapter.
    ///
    /// Defaults to [`PLUGIN_API_VERSION`]. Adapters reporting a mismatched version are rejected.
    fn plugin_api_version(&self) -> u32 {
        PLUGIN_API_VERSION
    }

    /// Integration level claimed by this plugin.
    fn integration_level(&self) -> IntegrationLevel;

    /// Returns true ONLY when this plugin controls and verifies the actual outbound TLS peer
    /// and request handoff boundary.
    fn proves_verified_request_boundary(&self) -> bool;

    /// Returns a non-secret [`PluginDescriptor`] summarizing this plugin's version and claims.
    fn descriptor(&self) -> PluginDescriptor {
        PluginDescriptor {
            api_version: self.plugin_api_version(),
            integration_level: self.integration_level(),
            proves_verified_request_boundary: self.proves_verified_request_boundary(),
        }
    }

    /// Performs one bounded outbound send using the transient `auth_bytes` slice.
    ///
    /// Implementations MUST NOT persist or log `auth_bytes` beyond this single handoff.
    fn send_with_admitted_auth(
        &self,
        request: &PluginAdmissionRequest,
        auth_bytes: &[u8],
        cancel: &PluginCancellationToken<'_>,
    ) -> Result<PluginAdmissionOutcome, NexusError>;
}

/// Validates that a plugin's API version and claimed [`IntegrationLevel`] are consistent with
/// its ability to prove the actual request boundary (`rust-sdk.md` §宿主插件).
pub fn validate_plugin_boundary(
    plugin: &dyn HostPluginAdapter,
) -> Result<IntegrationLevel, NexusError> {
    plugin.descriptor().validate()
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    struct AtomicProbe(AtomicBool);

    impl CancellationProbe for AtomicProbe {
        fn is_cancelled(&self) -> bool {
            self.0.load(Ordering::Acquire)
        }
    }

    struct StubPlugin {
        api_version: u32,
        level: IntegrationLevel,
        proves: bool,
    }

    impl HostPluginAdapter for StubPlugin {
        fn plugin_api_version(&self) -> u32 {
            self.api_version
        }

        fn integration_level(&self) -> IntegrationLevel {
            self.level
        }

        fn proves_verified_request_boundary(&self) -> bool {
            self.proves
        }

        fn send_with_admitted_auth(
            &self,
            _request: &PluginAdmissionRequest,
            _auth_bytes: &[u8],
            cancel: &PluginCancellationToken<'_>,
        ) -> Result<PluginAdmissionOutcome, NexusError> {
            if cancel.is_cancelled() {
                Ok(PluginAdmissionOutcome::Cancelled)
            } else {
                Ok(PluginAdmissionOutcome::Delivered)
            }
        }
    }

    #[test]
    fn descriptor_and_boundary_reject_version_mismatch_and_unproven_plugins() {
        let valid = StubPlugin {
            api_version: PLUGIN_API_VERSION,
            level: IntegrationLevel::NexusHost,
            proves: true,
        };
        assert_eq!(
            validate_plugin_boundary(&valid),
            Ok(IntegrationLevel::NexusHost)
        );

        let wrong_version = StubPlugin {
            api_version: PLUGIN_API_VERSION + 1,
            level: IntegrationLevel::NexusHost,
            proves: true,
        };
        assert_eq!(
            validate_plugin_boundary(&wrong_version),
            Err(NexusError::InvalidArgument)
        );

        let unproven = StubPlugin {
            api_version: PLUGIN_API_VERSION,
            level: IntegrationLevel::NexusHost,
            proves: false,
        };
        assert_eq!(
            validate_plugin_boundary(&unproven),
            Err(NexusError::Forbidden)
        );

        let bridge = StubPlugin {
            api_version: PLUGIN_API_VERSION,
            level: IntegrationLevel::Bridge,
            proves: true,
        };
        assert_eq!(
            validate_plugin_boundary(&bridge),
            Err(NexusError::Forbidden)
        );
    }

    #[test]
    fn cancellation_token_observes_probe_transitions() {
        let probe = AtomicProbe(AtomicBool::new(false));
        let token = PluginCancellationToken::from_probe(&probe);
        assert!(!token.is_cancelled());
        probe.0.store(true, Ordering::Release);
        assert!(token.is_cancelled());
    }
}
