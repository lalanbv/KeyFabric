//! Fixed protocol and reference runtime capacity bounds from the I0/M0 contracts.

/// Maximum API key length in bytes (`04-protocol.md` §2).
pub const MAX_API_KEY_LEN: usize = 4096;

/// Maximum length in bytes of restricted ASCII identifier labels (`04-protocol.md` §3).
pub const MAX_ASCII_LABEL_LEN: usize = 64;

/// Maximum UTF-8 byte length of display and setting/model labels (`Contracts/0/settings.md`).
pub const MAX_DISPLAY_LABEL_BYTES: usize = 64;

/// Maximum UTF-8 byte length of a provider model identifier (`Contracts/0/settings.md`).
pub const MAX_PROVIDER_MODEL_ID_BYTES: usize = 256;

/// Maximum slots per host runtime (`Contracts/0/runtime-budgets.md`).
pub const MAX_SLOTS_PER_HOST: usize = 64;

/// Maximum concurrent local-independent host task registrations (`Contracts/0/runtime-budgets.md`).
pub const MAX_HOST_LOCAL_REGISTRATIONS: usize = 64;

/// Maximum concurrent control-linked host task registrations (`Contracts/0/runtime-budgets.md`).
pub const MAX_HOST_CONTROL_REGISTRATIONS: usize = 64;

/// Maximum concurrent local write preparations per host (`Contracts/0/runtime-budgets.md`).
pub const MAX_LOCAL_WRITE_PREPARATIONS: usize = 8;

/// Maximum concurrent local key views per host (`Contracts/0/runtime-budgets.md`).
pub const MAX_LOCAL_VIEWS: usize = 4;

/// Maximum concurrent in-flight local business attempts per host (`Contracts/0/runtime-budgets.md`).
pub const MAX_LOCAL_ATTEMPTS: usize = 32;

/// Maximum concurrent local subscriptions per host (`Contracts/0/runtime-budgets.md`).
pub const MAX_LOCAL_SUBSCRIPTIONS: usize = 64;

/// Maximum issued slot IDs tracked per host runtime (`Contracts/0/runtime-budgets.md`).
pub const MAX_ISSUED_SLOT_IDS_PER_HOST: usize = 4096;

/// Maximum issued control instance IDs tracked per host runtime (`Contracts/0/runtime-budgets.md`).
pub const MAX_ISSUED_INSTANCE_IDS_PER_HOST: usize = 4096;

/// Maximum issued control epoch IDs tracked per host runtime (`Contracts/0/runtime-budgets.md`).
pub const MAX_ISSUED_EPOCH_IDS_PER_HOST: usize = 4096;

/// Reserved slot revision that represents the irreversible `closed` state (`04-protocol.md` §3).
pub const CLOSED_REV: u64 = u64::MAX;

/// Minimum external grant TTL in milliseconds (`04-protocol.md` §2).
pub const MIN_GRANT_TTL_MS: u64 = 1_000;

/// Maximum external grant TTL in milliseconds (`04-protocol.md` §2).
pub const MAX_GRANT_TTL_MS: u64 = 3_600_000;

/// Minimum external lease TTL in milliseconds (`04-protocol.md` §2).
pub const MIN_LEASE_TTL_MS: u64 = 1_000;

/// Maximum external lease TTL in milliseconds (`04-protocol.md` §2).
pub const MAX_LEASE_TTL_MS: u64 = 900_000;

/// Maximum local pairing confirmation window in milliseconds (`Contracts/0/pairing.md`).
pub const CONFIRMATION_WINDOW_MS: u64 = 60_000;

/// Maximum operation receipt retention window in milliseconds (`04-protocol.md` §5).
pub const OPERATION_RETENTION_MS: u64 = 60_000;

/// Maximum external `GetKey` approval window in milliseconds (`Contracts/0/get-key.md`).
pub const KEY_READ_APPROVAL_WINDOW_MS: u64 = 30_000;

/// Maximum live grants per control instance (`04-protocol.md` §7).
pub const MAX_GRANTS_PER_INSTANCE: usize = 128;

/// Maximum live grants per slot (`04-protocol.md` §7).
pub const MAX_GRANTS_PER_SLOT: usize = 8;

/// Maximum retained unexpired operation receipts per writable grant (`04-protocol.md` §7).
pub const MAX_RECEIPTS_PER_GRANT: usize = 8;

/// Maximum used `offerId` and client leaf records retained per control epoch (`04-protocol.md` §7).
pub const MAX_USED_IDENTITIES_PER_EPOCH: usize = 2_048;

/// Maximum issued `grantId` values per control epoch (`Contracts/0/runtime-budgets.md`).
pub const MAX_ISSUED_GRANT_IDS_PER_EPOCH: usize = 2_048;

/// Maximum issued `leaseId` values per control epoch (`Contracts/0/runtime-budgets.md`).
pub const MAX_ISSUED_LEASE_IDS_PER_EPOCH: usize = 16_384;

/// Maximum issued `readId` values per control epoch (`Contracts/0/runtime-budgets.md`).
pub const MAX_ISSUED_READ_IDS_PER_EPOCH: usize = 16_384;

/// Maximum concurrent pre-binding control connections (`04-protocol.md` §7).
pub const MAX_PREBIND_CONNECTIONS: usize = 4;

/// Maximum concurrent bound control connections (`04-protocol.md` §7).
pub const MAX_BOUND_CONNECTIONS: usize = 12;

/// Maximum concurrent control runtime registrations per epoch (`Contracts/0/runtime-budgets.md`).
pub const MAX_CONTROL_REGISTRATIONS: usize = 64;

/// Maximum concurrent control-dependent business dispatch attempts (`Contracts/0/runtime-budgets.md`).
pub const MAX_CONTROL_DISPATCH_ATTEMPTS: usize = 16;

/// Maximum concurrent external `GetKey` reads (`Contracts/0/runtime-budgets.md`).
pub const MAX_EXTERNAL_GET_KEY_CONCURRENT: usize = 12;

/// Bounded audit event pool size for external `GetKey` (`Contracts/0/runtime-budgets.md`).
pub const MAX_KEY_READ_AUDIT_EVENTS: usize = 128;

/// Bounded in-memory host security audit ring capacity (`05-security.md` §4).
pub const MAX_HOST_AUDIT_EVENTS: usize = 256;

/// Maximum concurrent setting projection builds per host (`Contracts/0/runtime-budgets.md`).
pub const MAX_CONCURRENT_PROJECTION_BUILDS: usize = 4;

/// Maximum retired setting projections retained while active readers drain (`Contracts/0/runtime-budgets.md`).
pub const MAX_RETIRED_PROJECTIONS: usize = 8;

/// Maximum pending single-use conditional turn tickets per host (`21-conversation-continuity.md`).
pub const MAX_CONDITIONAL_TURN_TICKETS: usize = 64;

/// Maximum onboarding rows approved in one host review batch (`04-protocol.md` §7).
pub const MAX_ONBOARDING_BATCH_ROWS: usize = 8;

/// Maximum DER byte length of a pairing CA certificate (`Contracts/0/pairing.md`).
pub const MAX_CA_DER_BYTES: usize = 4_096;

/// Maximum byte length of canonical MAC input staging buffer (`Contracts/0/runtime-budgets.md`).
pub const MAX_CANONICAL_MAC_INPUT_BYTES: usize = 8_192;

/// Maximum byte length of a `keyfabric/0` control frame body (`04-protocol.md` §2).
pub const MAX_FRAME_BODY_BYTES: usize = 16_384;

/// Maximum JSON container nesting depth in `keyfabric/0` frames and pairing materials (`04-protocol.md` §2).
pub const MAX_JSON_DEPTH: usize = 6;

/// Maximum UTF-8 byte length of a `Registry` discovery candidate JSON file (`Contracts/0/pairing.md`).
pub const MAX_REGISTRY_BYTES: usize = 2_048;

/// Maximum UTF-8 byte length of `DirectedTarget`, `PairingOffer`, `PairingApproval`, or
/// `BindingConfirmation` JSON materials (`Contracts/0/pairing.md`).
pub const MAX_PAIRING_MATERIAL_BYTES: usize = 8_192;

/// Maximum directory entries inspected in one discovery scan (`04-protocol.md` §7).
pub const MAX_DISCOVERY_SCAN_ENTRIES: usize = 256;

/// Control TLS handshake timeout in milliseconds (`04-protocol.md` §7).
pub const CONTROL_HANDSHAKE_TIMEOUT_MS: u64 = 2_000;

/// Pre-binding `BindTarget` timeout in milliseconds (`04-protocol.md` §7).
pub const CONTROL_PREBIND_TIMEOUT_MS: u64 = 2_000;

/// Control full-frame read timeout in milliseconds (`04-protocol.md` §7).
pub const CONTROL_FRAME_READ_TIMEOUT_MS: u64 = 2_000;

/// Control server request processing timeout in milliseconds (`04-protocol.md` §7).
pub const CONTROL_PROCESSING_TIMEOUT_MS: u64 = 2_000;

/// Control full-frame write timeout in milliseconds (`04-protocol.md` §7).
pub const CONTROL_FRAME_WRITE_TIMEOUT_MS: u64 = 2_000;

/// Maximum lifetime of a bound control connection in milliseconds (`04-protocol.md` §7).
pub const CONTROL_BOUND_MAX_LIFETIME_MS: u64 = 60_000;

/// Idle timeout of a bound control connection in milliseconds (`04-protocol.md` §7).
pub const CONTROL_BOUND_IDLE_TIMEOUT_MS: u64 = 30_000;

/// Maximum page item limit for `ListSettings` and `ListSettingModels` (`Contracts/0/settings.md`).
pub const MAX_PAGE_ITEMS: u8 = 16;

/// Maximum raw UTF-8 JSON byte length of a paginated `result` object (`Contracts/0/settings.md`).
pub const MAX_PAGE_RESULT_BYTES: usize = 12 * 1024;

/// Maximum ASCII byte length of an opaque pagination cursor token (`Contracts/0/settings.md`).
pub const MAX_CURSOR_BYTES: usize = 256;

/// Maximum active pagination cursor chains per grant (`Contracts/0/settings.md`).
pub const MAX_ACTIVE_CURSOR_CHAINS_PER_GRANT: usize = 2;

/// Maximum lifetime of a pagination cursor chain in milliseconds (`Contracts/0/settings.md`).
pub const CURSOR_TTL_MS: u64 = 30_000;

/// Maximum setting drafts/copies per grant (`17-multi-config-catalog.md` §5).
pub const MAX_DRAFTS_PER_GRANT: usize = 8;

/// Maximum model definitions copied in one `CopySetting` call (`17-multi-config-catalog.md` §5).
pub const MAX_COPY_MODELS: usize = 128;

/// Maximum typed byte budget copied in one `CopySetting` call (`17-multi-config-catalog.md` §5).
pub const MAX_COPY_TYPED_BYTES: usize = 64 * 1024;

/// Maximum concurrent conversations tracked per host runtime (`21-conversation-continuity.md` §4).
pub const MAX_CONVERSATIONS_PER_HOST: usize = 64;

/// Maximum concurrent active conversation turns per host runtime.
pub const MAX_ACTIVE_TURNS_PER_HOST: usize = 32;

/// Maximum registered tool actions per conversation turn.
pub const MAX_TOOL_ACTIONS_PER_TURN: usize = 32;

/// Maximum members in one host route group (`07-validation.md` §性能预算).
pub const MAX_MEMBERS_PER_ROUTE_GROUP: usize = 64;

/// Maximum concurrent provider probes or catalog refreshes across a host runtime (`16-provider-catalog.md`).
pub const MAX_HOST_CONCURRENT_PROBES: usize = 4;

/// Maximum concurrent provider probes or catalog refreshes per profile (`16-provider-catalog.md`).
pub const MAX_PROFILE_CONCURRENT_PROBES: usize = 2;

/// Maximum concurrent catalog refreshes per setting (`16-provider-catalog.md`).
pub const MAX_SETTING_CONCURRENT_REFRESHES: usize = 1;

/// Maximum items decoded from one upstream catalog page (`16-provider-catalog.md`).
pub const MAX_CATALOG_PAGE_ITEMS: usize = 256;

/// Maximum decoded UTF-8 bytes accepted from one upstream catalog page (`16-provider-catalog.md`).
pub const MAX_CATALOG_PAGE_BYTES: usize = 1024 * 1024;

/// Maximum upstream catalog pages fetched in one refresh round (`16-provider-catalog.md`).
pub const MAX_CATALOG_PAGES_PER_ROUND: usize = 8;

/// Maximum host-wide reference catalog cache size in bytes (`16-provider-catalog.md`).
pub const MAX_HOST_REFERENCE_CATALOG_CACHE_BYTES: usize = 8 * 1024 * 1024;

/// Candidate per-page timeout in milliseconds for catalog fetches (`16-provider-catalog.md`).
pub const CATALOG_PAGE_TIMEOUT_MS: u64 = 5_000;

/// Candidate per-round timeout in milliseconds for catalog refreshes (`16-provider-catalog.md`).
pub const CATALOG_ROUND_TIMEOUT_MS: u64 = 30_000;

/// Maximum UTF-8 byte length of an opaque upstream pagination token (`16-provider-catalog.md`).
pub const MAX_UPSTREAM_PAGE_TOKEN_BYTES: usize = 512;

/// Maximum retained probe evidence entries per setting.
pub const MAX_PROBE_EVIDENCES_PER_SETTING: usize = 64;

/// Maximum route entries per profile (`07-validation.md` §性能预算).
pub const MAX_ROUTES_PER_PROFILE: usize = 64;

/// Maximum route groups per profile (`11-routing.md` §4).
pub const MAX_ROUTE_GROUPS_PER_PROFILE: usize = 128;

/// Maximum direct members per route group (`11-routing.md` §4).
pub const MAX_ROUTE_GROUP_DIRECT_MEMBERS: usize = 64;

/// Maximum nested route group depth (`11-routing.md` §4).
pub const MAX_ROUTE_GROUP_DEPTH: usize = 8;

/// Maximum expanded distinct leaves per route group (`11-routing.md` §4).
pub const MAX_ROUTE_GROUP_EXPANDED_LEAVES: usize = 256;

/// Maximum total group-to-member edges in one route projection (`11-routing.md` §4).
pub const MAX_ROUTE_TOTAL_EDGES: usize = 1024;

/// Maximum estimated byte budget for one compiled route projection (`11-routing.md` §4).
pub const MAX_ROUTE_PROJECTION_BYTES: usize = 256 * 1024;

/// Maximum authoritative install receipts retained per route entry (`11-routing.md` §3).
pub const MAX_ROUTE_RECEIPTS_PER_ROUTE: usize = 8;
