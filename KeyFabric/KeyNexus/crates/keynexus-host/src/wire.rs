//! I/O-free, zero-dependency, secret-safe `keyfabric/0` wire codec, 5-type pairing
//! material codec, and 14-method host control dispatcher (`04-protocol.md`,
//! `Contracts/0/*`).
//!
//! Gated behind the opt-in `control` Cargo feature (`12-rust-sdk.md` §1).
//!
//! Security properties:
//! - Enforces 4-byte big-endian length prefix (`1..=16384`) before reading/parsing body.
//! - Rejects UTF-8 BOM, outer whitespace, invalid UTF-8, nesting depth > 6, duplicate
//!   decoded object keys, unknown/missing fields, and non-canonical encodings.
//! - Decodes `Acquire`/`Rotate` `apiKey` directly into a zeroizable [`SecretBuffer`]
//!   without constructing a generic JSON AST or plain `String`.
//! - Encodes `GetKey` responses exclusively via [`ControlRuntime::handoff_get_key_wire_frame`]
//!   into a caller-owned zeroizable [`SecretWireFrameBuffer`] after passing the second
//!   send-admission fence (`Contracts/0/get-key.md` §4).

use std::collections::{HashSet, VecDeque};
use std::sync::Arc;

use keynexus_core::{
    ClockSample, PoolLease, PreparedExternalKeyRead, RevealBuffer, SecretBuffer, SecretInput,
};
use keynexus_types::limits::{
    CONTROL_PROCESSING_TIMEOUT_MS, MAX_API_KEY_LEN, MAX_CA_DER_BYTES, MAX_CURSOR_BYTES,
    MAX_FRAME_BODY_BYTES, MAX_GRANT_TTL_MS, MAX_JSON_DEPTH, MAX_LEASE_TTL_MS,
    MAX_PAIRING_MATERIAL_BYTES, MAX_REGISTRY_BYTES, MIN_GRANT_TTL_MS, MIN_LEASE_TTL_MS,
};
use keynexus_types::{
    AcquireMode, AllowedOperations, AuthScheme, BindingConfirmation, BindingId,
    CanonicalDestination, CertFingerprint, DirectedTarget, DisplayLabel, EpochId,
    ExternalModelProjection, ExternalSettingModelsPage, ExternalSettingProjection,
    ExternalSettingsPage, ExternalSlotSnapshot, GrantCapabilities, GrantId, InstanceId, LeaseId,
    LeaseProjection, ModelEntryId, NexusError, OfferId, OperationKind, OperationOutcome,
    OperationQueryResult, PairingApproval, PairingOffer, ProfileId, ProviderId, ProviderModelId,
    ReadId, RegistryCandidate, SettingChange, SettingId, SlotId, SlotLabel, SlotStateKind,
    TargetAddress, TlsBoundary, VerifiedPeerIdentity, VersionLabel,
};
use zeroize::Zeroize;

use crate::control::{BoundRequestGuard, ControlRuntime};

mod connection;
pub use connection::{WireConnection, WirePhase};

/// <summary>带物理连接所有权的收帧上下文。绑定提交时将可持有的名额交回传输。</summary>
struct WireReceipt {
    received_at: ClockSample,
    bound_lease: Option<Arc<PoolLease>>,
}

/// Maximum wire frame size including the 4-byte big-endian length prefix (`16388` B).
pub const MAX_WIRE_FRAME_BYTES: usize = MAX_FRAME_BODY_BYTES + 4;

/// Top-level `keyfabric/0` wire error codes (`Contracts/0/credential-responses.md`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum WireErrorCode {
    BadRequest,
    Forbidden,
    Busy,
    LimitExceeded,
    Unavailable,
    SeqGap,
    SeqReuse,
    OutcomeExpired,
    CursorStale,
}

impl WireErrorCode {
    /// Returns the exact protocol wire string for this error code.
    #[must_use]
    pub const fn as_wire_str(self) -> &'static str {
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
        }
    }
}

/// Validates a 4-byte big-endian `keyfabric/0` frame length prefix before reading body bytes.
///
/// Rejects `0` as [`WireErrorCode::BadRequest`] and values `> 16384` as
/// [`WireErrorCode::LimitExceeded`] (`04-protocol.md` §2, `Contracts/0/README.md`).
pub fn decode_frame_length(prefix: [u8; 4]) -> Result<usize, WireErrorCode> {
    let len = u32::from_be_bytes(prefix) as usize;
    if len == 0 {
        return Err(WireErrorCode::BadRequest);
    }
    if len > MAX_FRAME_BODY_BYTES {
        return Err(WireErrorCode::LimitExceeded);
    }
    Ok(len)
}

/// Wraps a UTF-8 JSON body in a 4-byte big-endian length prefix (`1..=16384` B).
pub fn encode_frame_bytes(body: &[u8]) -> Result<Vec<u8>, WireErrorCode> {
    if body.is_empty() {
        return Err(WireErrorCode::BadRequest);
    }
    if body.len() > MAX_FRAME_BODY_BYTES {
        return Err(WireErrorCode::LimitExceeded);
    }
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

/// Bounded incremental stream reassembler for length-prefixed `keyfabric/0` frames
/// (`Contracts/0/pairing.md` §拒绝与分帧).
///
/// Handles split reads and coalesced multi-frame chunks, checks declared length before
/// reading the body, and zeroizes buffered bytes on [`Self::clear`] and [`Drop`].
pub struct FrameReadAccumulator {
    buf: VecDeque<u8>,
}

impl Default for FrameReadAccumulator {
    fn default() -> Self {
        Self::new()
    }
}

impl FrameReadAccumulator {
    const MAX_BUFFER_BYTES: usize = MAX_WIRE_FRAME_BYTES * 2;

    /// Creates an empty accumulator capped at two maximum frames (`32776` B).
    ///
    /// Pre-allocates the full bounded capacity up front so incoming secret frames never
    /// trigger heap `realloc` copies of unzeroized bytes.
    #[must_use]
    pub fn new() -> Self {
        Self {
            buf: VecDeque::with_capacity(Self::MAX_BUFFER_BYTES),
        }
    }

    /// Appends bytes received from the ordered stream.
    ///
    /// Rejects oversized frame prefixes immediately once 4 bytes are available.
    pub fn push_bytes(&mut self, chunk: &[u8]) -> Result<(), WireErrorCode> {
        if chunk.len() > Self::MAX_BUFFER_BYTES - self.buf.len() {
            self.clear();
            return Err(WireErrorCode::LimitExceeded);
        }
        // Validate the leading prefix before copying any more body bytes. A coalesced
        // successor is checked only after delivering all preceding complete frames.
        let prefix_bytes = 4usize.saturating_sub(self.buf.len()).min(chunk.len());
        self.buf.extend(&chunk[..prefix_bytes]);
        self.front_frame_len()?;
        self.buf.extend(&chunk[prefix_bytes..]);
        Ok(())
    }

    /// <summary>前缀收齐后立即核对长度，单帧接线与多帧队列共用这一判定。</summary>
    fn declared_frame_len(&mut self) -> Result<Option<usize>, WireErrorCode> {
        if self.buf.len() < 4 {
            return Ok(None);
        }
        let prefix = [self.buf[0], self.buf[1], self.buf[2], self.buf[3]];
        let body_len = match decode_frame_length(prefix) {
            Ok(len) => len,
            Err(err) => {
                self.clear();
                return Err(err);
            }
        };
        Ok(Some(4 + body_len))
    }

    /// <summary>验证队首帧长度，收齐后返回包含前缀的帧长。</summary>
    fn front_frame_len(&mut self) -> Result<Option<usize>, WireErrorCode> {
        Ok(self
            .declared_frame_len()?
            .filter(|&total| self.buf.len() >= total))
    }

    /// <summary>按顺序复制完整帧，先擦除占用的两段数据再归还环形缓冲空间。</summary>
    fn consume_frame(&mut self, out: &mut [u8]) {
        let (front, back) = self.buf.as_mut_slices();
        let (first, second) = out.split_at_mut(front.len().min(out.len()));
        let front = &mut front[..first.len()];
        let back = &mut back[..second.len()];
        first.copy_from_slice(front);
        second.copy_from_slice(back);
        // Zeroize the vacated spans so coalesced secret frames never leave residue in spare capacity.
        front.zeroize();
        back.zeroize();
        self.buf.drain(..out.len());
    }

    /// Pops the next complete length-prefixed frame (including its 4-byte prefix), or
    /// returns `Ok(None)` if more bytes are needed. The caller owns and clears the returned
    /// allocation. Prefer [`Self::try_pop_frame_into`] when reusing a receive buffer.
    pub fn try_pop_frame(&mut self) -> Result<Option<Vec<u8>>, WireErrorCode> {
        let Some(total) = self.front_frame_len()? else {
            return Ok(None);
        };
        let mut frame = vec![0; total];
        self.consume_frame(&mut frame);
        Ok(Some(frame))
    }

    /// <summary>将下一完整帧连同四字节前缀写入可复用的接收缓冲，取帧期间无需堆分配。</summary>
    ///
    /// 返回帧长。数据不足时返回 `Ok(None)` 并保留已收片段。非法前缀清空接收队列。
    /// 每次调用先清空 `out`，成功后由调用方在处理结束时清零或释放该缓冲。
    /// 接收和发送使用独立缓冲，避免覆盖尚未交接的响应。
    pub fn try_pop_frame_into(
        &mut self,
        out: &mut SecretWireFrameBuffer,
    ) -> Result<Option<usize>, WireErrorCode> {
        out.clear();
        let Some(total) = self.front_frame_len()? else {
            return Ok(None);
        };
        self.consume_frame(&mut out.bytes[..total]);
        out.len = total;
        Ok(Some(total))
    }

    /// Returns the number of currently buffered bytes.
    #[must_use]
    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    /// Zeroizes and clears all buffered bytes.
    pub fn clear(&mut self) {
        let (front, back) = self.buf.as_mut_slices();
        front.zeroize();
        back.zeroize();
        self.buf.clear();
    }
}

impl Drop for FrameReadAccumulator {
    fn drop(&mut self) {
        self.clear();
    }
}

/// Dedicated fixed-capacity zeroizable buffer for an encoded `GetKey` wire response frame
/// (`04-protocol.md` §4, `Contracts/0/get-key.md`) or a single received frame.
///
/// Holds the 4-byte length prefix plus UTF-8 JSON body (`<= 16388` B). Intentionally does
/// not implement `Clone`, `Debug`, or `Display`, and zeroizes active bytes on [`Self::clear`]
/// and [`Drop`].
pub struct SecretWireFrameBuffer {
    bytes: [u8; MAX_WIRE_FRAME_BYTES],
    len: usize,
}

impl Default for SecretWireFrameBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl SecretWireFrameBuffer {
    /// Creates an empty zeroed secret frame buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bytes: [0u8; MAX_WIRE_FRAME_BYTES],
            len: 0,
        }
    }

    /// Returns the encoded length-prefixed bytes for immediate decoding or TLS write handoff.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// Returns the active encoded length in bytes (`0` when empty).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns true if no encoded frame is currently held.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Zeroizes active bytes and resets length to zero.
    pub fn clear(&mut self) {
        if self.len > 0 {
            self.bytes[..self.len].zeroize();
            self.len = 0;
        }
    }

    fn push_slice(&mut self, data: &[u8]) -> Result<(), NexusError> {
        let end = self
            .len
            .checked_add(data.len())
            .ok_or(NexusError::LimitExceeded)?;
        if end > self.bytes.len() {
            return Err(NexusError::LimitExceeded);
        }
        self.bytes[self.len..end].copy_from_slice(data);
        self.len = end;
        Ok(())
    }

    fn push_byte(&mut self, b: u8) -> Result<(), NexusError> {
        if self.len >= self.bytes.len() {
            return Err(NexusError::LimitExceeded);
        }
        self.bytes[self.len] = b;
        self.len += 1;
        Ok(())
    }

    fn push_u64_decimal(&mut self, mut value: u64) -> Result<(), NexusError> {
        let mut digits = [0u8; 20];
        let mut idx = digits.len();
        if value == 0 {
            return self.push_byte(b'0');
        }
        while value > 0 {
            idx -= 1;
            digits[idx] = b'0' + (value % 10) as u8;
            value /= 10;
        }
        self.push_slice(&digits[idx..])
    }
}

impl Drop for SecretWireFrameBuffer {
    fn drop(&mut self) {
        self.clear();
    }
}

/// Decoded `keyfabric/0` method payload (all 14 methods from `request-schema.json`).
///
/// Intentionally omits `Debug` because `Acquire` and `Rotate` hold a [`SecretBuffer`].
pub enum WireMethodRequest {
    BindTarget,
    GetSlot,
    GetKey {
        read_id: ReadId,
        expected_credential_rev: u64,
    },
    Acquire {
        seq: u64,
        if_rev: u64,
        mode: AcquireMode,
        ttl_ms: u32,
        api_key: SecretBuffer,
    },
    Rotate {
        seq: u64,
        if_rev: u64,
        lease_id: LeaseId,
        api_key: SecretBuffer,
    },
    Renew {
        seq: u64,
        if_rev: u64,
        lease_id: LeaseId,
        ttl_ms: u32,
    },
    Release {
        seq: u64,
        if_rev: u64,
        lease_id: LeaseId,
    },
    GetOperation {
        seq: u64,
    },
    ListSettings {
        cursor: Option<String>,
        limit: u8,
    },
    PreviewConfig {
        setting_id: SettingId,
    },
    ListSettingModels {
        setting_id: SettingId,
        cursor: Option<String>,
        limit: u8,
    },
    CreateSetting {
        seq: u64,
        if_rev: u64,
        label: DisplayLabel,
    },
    CopySetting {
        seq: u64,
        if_rev: u64,
        setting_id: SettingId,
        if_setting_rev: u64,
        label: DisplayLabel,
    },
    UpdateOwnSetting {
        seq: u64,
        if_rev: u64,
        setting_id: SettingId,
        if_setting_rev: u64,
        change: SettingChange,
    },
}

impl WireMethodRequest {
    /// Returns the exact `keyfabric/0` method name string.
    #[must_use]
    pub const fn method_name(&self) -> &'static str {
        match self {
            Self::BindTarget => "BindTarget",
            Self::GetSlot => "GetSlot",
            Self::GetKey { .. } => "GetKey",
            Self::Acquire { .. } => "Acquire",
            Self::Rotate { .. } => "Rotate",
            Self::Renew { .. } => "Renew",
            Self::Release { .. } => "Release",
            Self::GetOperation { .. } => "GetOperation",
            Self::ListSettings { .. } => "ListSettings",
            Self::PreviewConfig { .. } => "PreviewConfig",
            Self::ListSettingModels { .. } => "ListSettingModels",
            Self::CreateSetting { .. } => "CreateSetting",
            Self::CopySetting { .. } => "CopySetting",
            Self::UpdateOwnSetting { .. } => "UpdateOwnSetting",
        }
    }

    const fn is_write_method(&self) -> bool {
        matches!(
            self,
            Self::Acquire { .. }
                | Self::Rotate { .. }
                | Self::Renew { .. }
                | Self::Release { .. }
                | Self::CreateSetting { .. }
                | Self::CopySetting { .. }
                | Self::UpdateOwnSetting { .. }
        )
    }
}

/// Strictly validated `keyfabric/0` control request envelope (`request-schema.json`).
pub struct WireRequest {
    pub id: u64,
    pub target: TargetAddress,
    pub grant_id: GrantId,
    pub method: WireMethodRequest,
}

/// Host transport action returned by [`ControlRuntime::dispatch_wire_frame`].
pub enum WireDispatchAction {
    /// Send the framed non-secret JSON response and keep the connection open.
    SendFrame(Vec<u8>),
    /// Send the framed non-secret JSON response (typically a `BindTarget` rejection or
    /// final `u64::MAX` request id response) and close the connection.
    SendFrameAndClose(Vec<u8>),
    /// First `GetKey` fence succeeded. The transport layer MUST call
    /// [`ControlRuntime::handoff_get_key_wire_frame`] right before writing to TLS and
    /// MUST NOT place the secret into a shared queue. Retain the prepared read until
    /// the output has been handed off and cleared, even if the scheduler guard has ended.
    PreparedGetKey {
        request_id: u64,
        target: TargetAddress,
        prepared: Box<PreparedExternalKeyRead>,
        close_after_send: bool,
    },
    /// Close the connection immediately without sending a frame.
    CloseConnection,
}

/// Decoded `Registry` discovery candidate JSON (`Contracts/0/pairing.md`).
///
/// Uses [`SlotLabel`] for `label` because `pairing-schema.json` permits empty `""`
/// (`0..=64` UTF-8 bytes) when the optional `label` member is present.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedRegistryCandidate {
    pub instance_id: InstanceId,
    pub epoch: EpochId,
    pub label: Option<SlotLabel>,
}

/// Decodes a complete length-prefixed `keyfabric/0` request frame (`4-byte BE len + body`).
pub fn decode_wire_request_frame(frame: &[u8]) -> Result<WireRequest, WireErrorCode> {
    if frame.len() < 4 {
        return Err(WireErrorCode::BadRequest);
    }
    let prefix = [frame[0], frame[1], frame[2], frame[3]];
    let declared_len = decode_frame_length(prefix)?;
    let body = &frame[4..];
    if body.len() != declared_len {
        return Err(WireErrorCode::BadRequest);
    }
    decode_wire_request_body(body)
}

/// Decodes a `keyfabric/0` UTF-8 JSON request body (`1..=16384` B, `request-schema.json`).
pub fn decode_wire_request_body(body: &[u8]) -> Result<WireRequest, WireErrorCode> {
    if body.is_empty() {
        return Err(WireErrorCode::BadRequest);
    }
    if body.len() > MAX_FRAME_BODY_BYTES {
        return Err(WireErrorCode::LimitExceeded);
    }
    let text = validate_outer_json_object(body)?;
    let mut cur = JsonCursor::new(text, 0);
    cur.expect_byte(b'{')?;
    cur.enter_container()?;

    let mut seen = HashSet::with_capacity(8);
    let mut id: Option<u64> = None;
    let mut method_str: Option<String> = None;
    let mut instance_id: Option<InstanceId> = None;
    let mut epoch: Option<EpochId> = None;
    let mut profile_id: Option<ProfileId> = None;
    let mut slot_id: Option<SlotId> = None;
    let mut grant_id: Option<GrantId> = None;
    let mut params_span: Option<(usize, usize)> = None;

    cur.skip_ws();
    if cur.peek() == Some(b'}') {
        return Err(WireErrorCode::BadRequest);
    }

    loop {
        cur.skip_ws();
        let key = cur.read_string()?;
        if !seen.insert(key.clone()) {
            return Err(WireErrorCode::BadRequest);
        }
        cur.skip_ws();
        cur.expect_byte(b':')?;
        cur.skip_ws();

        match key.as_str() {
            "id" => {
                let raw = cur.read_string()?;
                id = Some(parse_positive_u64(&raw)?);
            }
            "method" => {
                method_str = Some(cur.read_string()?);
            }
            "instanceId" => {
                let raw = cur.read_string()?;
                instance_id =
                    Some(InstanceId::from_base64url(&raw).map_err(|_| WireErrorCode::BadRequest)?);
            }
            "epoch" => {
                let raw = cur.read_string()?;
                epoch = Some(EpochId::from_base64url(&raw).map_err(|_| WireErrorCode::BadRequest)?);
            }
            "profileId" => {
                let raw = cur.read_string()?;
                profile_id = Some(ProfileId::new(raw).map_err(|_| WireErrorCode::BadRequest)?);
            }
            "slotId" => {
                let raw = cur.read_string()?;
                slot_id =
                    Some(SlotId::from_base64url(&raw).map_err(|_| WireErrorCode::BadRequest)?);
            }
            "grantId" => {
                let raw = cur.read_string()?;
                grant_id =
                    Some(GrantId::from_base64url(&raw).map_err(|_| WireErrorCode::BadRequest)?);
            }
            "params" => {
                if cur.peek() != Some(b'{') {
                    return Err(WireErrorCode::BadRequest);
                }
                let start = cur.pos;
                cur.skip_value()?;
                let end = cur.pos;
                params_span = Some((start, end));
            }
            _ => return Err(WireErrorCode::BadRequest),
        }

        cur.skip_ws();
        match cur.peek() {
            Some(b',') => {
                cur.pos += 1;
            }
            Some(b'}') => {
                cur.pos += 1;
                cur.exit_container();
                break;
            }
            _ => return Err(WireErrorCode::BadRequest),
        }
    }

    if !cur.is_eof() {
        return Err(WireErrorCode::BadRequest);
    }

    let id = id.ok_or(WireErrorCode::BadRequest)?;
    let method_name = method_str.ok_or(WireErrorCode::BadRequest)?;
    let target = TargetAddress {
        instance_id: instance_id.ok_or(WireErrorCode::BadRequest)?,
        epoch: epoch.ok_or(WireErrorCode::BadRequest)?,
        profile_id: profile_id.ok_or(WireErrorCode::BadRequest)?,
        slot_id: slot_id.ok_or(WireErrorCode::BadRequest)?,
    };
    let grant_id = grant_id.ok_or(WireErrorCode::BadRequest)?;
    let (p_start, p_end) = params_span.ok_or(WireErrorCode::BadRequest)?;
    let method = parse_method_params(&method_name, &text[p_start..p_end])?;

    Ok(WireRequest {
        id,
        target,
        grant_id,
        method,
    })
}

fn parse_method_params(
    method: &str,
    params_json: &str,
) -> Result<WireMethodRequest, WireErrorCode> {
    let mut cur = JsonCursor::new(params_json, 1);
    match method {
        "BindTarget" => {
            parse_empty_object(&mut cur)?;
            Ok(WireMethodRequest::BindTarget)
        }
        "GetSlot" => {
            parse_empty_object(&mut cur)?;
            Ok(WireMethodRequest::GetSlot)
        }
        "GetKey" => {
            let mut read_id = None;
            let mut expected_credential_rev = None;
            parse_closed_object(&mut cur, |key, c| match key {
                "readId" => {
                    let s = c.read_string()?;
                    read_id =
                        Some(ReadId::from_base64url(&s).map_err(|_| WireErrorCode::BadRequest)?);
                    Ok(())
                }
                "expectedCredentialRev" => {
                    let s = c.read_string()?;
                    expected_credential_rev = Some(parse_credential_rev(&s)?);
                    Ok(())
                }
                _ => Err(WireErrorCode::BadRequest),
            })?;
            Ok(WireMethodRequest::GetKey {
                read_id: read_id.ok_or(WireErrorCode::BadRequest)?,
                expected_credential_rev: expected_credential_rev
                    .ok_or(WireErrorCode::BadRequest)?,
            })
        }
        "Acquire" => {
            let mut seq = None;
            let mut if_rev = None;
            let mut mode = None;
            let mut ttl_ms = None;
            let mut api_key = None;
            parse_closed_object(&mut cur, |key, c| match key {
                "seq" => {
                    seq = Some(parse_positive_u64(&c.read_string()?)?);
                    Ok(())
                }
                "ifRev" => {
                    if_rev = Some(parse_u64_decimal(&c.read_string()?)?);
                    Ok(())
                }
                "mode" => {
                    mode = Some(match c.read_string()?.as_str() {
                        "unleased" => AcquireMode::Unleased,
                        "replace" => AcquireMode::Replace,
                        _ => return Err(WireErrorCode::BadRequest),
                    });
                    Ok(())
                }
                "ttlMs" => {
                    let val = c.read_strict_u64_int()?;
                    if !(MIN_LEASE_TTL_MS..=MAX_LEASE_TTL_MS).contains(&val) {
                        return Err(WireErrorCode::BadRequest);
                    }
                    ttl_ms = Some(val as u32);
                    Ok(())
                }
                "apiKey" => {
                    api_key = Some(c.read_secret_api_key()?);
                    Ok(())
                }
                _ => Err(WireErrorCode::BadRequest),
            })?;
            Ok(WireMethodRequest::Acquire {
                seq: seq.ok_or(WireErrorCode::BadRequest)?,
                if_rev: if_rev.ok_or(WireErrorCode::BadRequest)?,
                mode: mode.ok_or(WireErrorCode::BadRequest)?,
                ttl_ms: ttl_ms.ok_or(WireErrorCode::BadRequest)?,
                api_key: api_key.ok_or(WireErrorCode::BadRequest)?,
            })
        }
        "Rotate" => {
            let mut seq = None;
            let mut if_rev = None;
            let mut lease_id = None;
            let mut api_key = None;
            parse_closed_object(&mut cur, |key, c| match key {
                "seq" => {
                    seq = Some(parse_positive_u64(&c.read_string()?)?);
                    Ok(())
                }
                "ifRev" => {
                    if_rev = Some(parse_u64_decimal(&c.read_string()?)?);
                    Ok(())
                }
                "leaseId" => {
                    let s = c.read_string()?;
                    lease_id =
                        Some(LeaseId::from_base64url(&s).map_err(|_| WireErrorCode::BadRequest)?);
                    Ok(())
                }
                "apiKey" => {
                    api_key = Some(c.read_secret_api_key()?);
                    Ok(())
                }
                _ => Err(WireErrorCode::BadRequest),
            })?;
            Ok(WireMethodRequest::Rotate {
                seq: seq.ok_or(WireErrorCode::BadRequest)?,
                if_rev: if_rev.ok_or(WireErrorCode::BadRequest)?,
                lease_id: lease_id.ok_or(WireErrorCode::BadRequest)?,
                api_key: api_key.ok_or(WireErrorCode::BadRequest)?,
            })
        }
        "Renew" => {
            let mut seq = None;
            let mut if_rev = None;
            let mut lease_id = None;
            let mut ttl_ms = None;
            parse_closed_object(&mut cur, |key, c| match key {
                "seq" => {
                    seq = Some(parse_positive_u64(&c.read_string()?)?);
                    Ok(())
                }
                "ifRev" => {
                    if_rev = Some(parse_u64_decimal(&c.read_string()?)?);
                    Ok(())
                }
                "leaseId" => {
                    let s = c.read_string()?;
                    lease_id =
                        Some(LeaseId::from_base64url(&s).map_err(|_| WireErrorCode::BadRequest)?);
                    Ok(())
                }
                "ttlMs" => {
                    let val = c.read_strict_u64_int()?;
                    if !(MIN_LEASE_TTL_MS..=MAX_LEASE_TTL_MS).contains(&val) {
                        return Err(WireErrorCode::BadRequest);
                    }
                    ttl_ms = Some(val as u32);
                    Ok(())
                }
                _ => Err(WireErrorCode::BadRequest),
            })?;
            Ok(WireMethodRequest::Renew {
                seq: seq.ok_or(WireErrorCode::BadRequest)?,
                if_rev: if_rev.ok_or(WireErrorCode::BadRequest)?,
                lease_id: lease_id.ok_or(WireErrorCode::BadRequest)?,
                ttl_ms: ttl_ms.ok_or(WireErrorCode::BadRequest)?,
            })
        }
        "Release" => {
            let mut seq = None;
            let mut if_rev = None;
            let mut lease_id = None;
            parse_closed_object(&mut cur, |key, c| match key {
                "seq" => {
                    seq = Some(parse_positive_u64(&c.read_string()?)?);
                    Ok(())
                }
                "ifRev" => {
                    if_rev = Some(parse_u64_decimal(&c.read_string()?)?);
                    Ok(())
                }
                "leaseId" => {
                    let s = c.read_string()?;
                    lease_id =
                        Some(LeaseId::from_base64url(&s).map_err(|_| WireErrorCode::BadRequest)?);
                    Ok(())
                }
                _ => Err(WireErrorCode::BadRequest),
            })?;
            Ok(WireMethodRequest::Release {
                seq: seq.ok_or(WireErrorCode::BadRequest)?,
                if_rev: if_rev.ok_or(WireErrorCode::BadRequest)?,
                lease_id: lease_id.ok_or(WireErrorCode::BadRequest)?,
            })
        }
        "GetOperation" => {
            let mut seq = None;
            parse_closed_object(&mut cur, |key, c| match key {
                "seq" => {
                    seq = Some(parse_positive_u64(&c.read_string()?)?);
                    Ok(())
                }
                _ => Err(WireErrorCode::BadRequest),
            })?;
            Ok(WireMethodRequest::GetOperation {
                seq: seq.ok_or(WireErrorCode::BadRequest)?,
            })
        }
        "ListSettings" => {
            let mut cursor: Option<Option<String>> = None;
            let mut limit = None;
            parse_closed_object(&mut cur, |key, c| match key {
                "cursor" => {
                    cursor = Some(read_nullable_cursor(c)?);
                    Ok(())
                }
                "limit" => {
                    let val = c.read_strict_u64_int()?;
                    if !(1..=16).contains(&val) {
                        return Err(WireErrorCode::BadRequest);
                    }
                    limit = Some(val as u8);
                    Ok(())
                }
                _ => Err(WireErrorCode::BadRequest),
            })?;
            Ok(WireMethodRequest::ListSettings {
                cursor: cursor.ok_or(WireErrorCode::BadRequest)?,
                limit: limit.ok_or(WireErrorCode::BadRequest)?,
            })
        }
        "PreviewConfig" => {
            let mut setting_id = None;
            parse_closed_object(&mut cur, |key, c| match key {
                "settingId" => {
                    let s = c.read_string()?;
                    setting_id =
                        Some(SettingId::from_base64url(&s).map_err(|_| WireErrorCode::BadRequest)?);
                    Ok(())
                }
                _ => Err(WireErrorCode::BadRequest),
            })?;
            Ok(WireMethodRequest::PreviewConfig {
                setting_id: setting_id.ok_or(WireErrorCode::BadRequest)?,
            })
        }
        "ListSettingModels" => {
            let mut setting_id = None;
            let mut cursor: Option<Option<String>> = None;
            let mut limit = None;
            parse_closed_object(&mut cur, |key, c| match key {
                "settingId" => {
                    let s = c.read_string()?;
                    setting_id =
                        Some(SettingId::from_base64url(&s).map_err(|_| WireErrorCode::BadRequest)?);
                    Ok(())
                }
                "cursor" => {
                    cursor = Some(read_nullable_cursor(c)?);
                    Ok(())
                }
                "limit" => {
                    let val = c.read_strict_u64_int()?;
                    if !(1..=16).contains(&val) {
                        return Err(WireErrorCode::BadRequest);
                    }
                    limit = Some(val as u8);
                    Ok(())
                }
                _ => Err(WireErrorCode::BadRequest),
            })?;
            Ok(WireMethodRequest::ListSettingModels {
                setting_id: setting_id.ok_or(WireErrorCode::BadRequest)?,
                cursor: cursor.ok_or(WireErrorCode::BadRequest)?,
                limit: limit.ok_or(WireErrorCode::BadRequest)?,
            })
        }
        "CreateSetting" => {
            let mut seq = None;
            let mut if_rev = None;
            let mut label = None;
            parse_closed_object(&mut cur, |key, c| match key {
                "seq" => {
                    seq = Some(parse_positive_u64(&c.read_string()?)?);
                    Ok(())
                }
                "ifRev" => {
                    if_rev = Some(parse_u64_decimal(&c.read_string()?)?);
                    Ok(())
                }
                "label" => {
                    let s = c.read_string()?;
                    label = Some(DisplayLabel::new(s).map_err(|_| WireErrorCode::BadRequest)?);
                    Ok(())
                }
                _ => Err(WireErrorCode::BadRequest),
            })?;
            Ok(WireMethodRequest::CreateSetting {
                seq: seq.ok_or(WireErrorCode::BadRequest)?,
                if_rev: if_rev.ok_or(WireErrorCode::BadRequest)?,
                label: label.ok_or(WireErrorCode::BadRequest)?,
            })
        }
        "CopySetting" => {
            let mut seq = None;
            let mut if_rev = None;
            let mut setting_id = None;
            let mut if_setting_rev = None;
            let mut label = None;
            parse_closed_object(&mut cur, |key, c| match key {
                "seq" => {
                    seq = Some(parse_positive_u64(&c.read_string()?)?);
                    Ok(())
                }
                "ifRev" => {
                    if_rev = Some(parse_u64_decimal(&c.read_string()?)?);
                    Ok(())
                }
                "settingId" => {
                    let s = c.read_string()?;
                    setting_id =
                        Some(SettingId::from_base64url(&s).map_err(|_| WireErrorCode::BadRequest)?);
                    Ok(())
                }
                "ifSettingRev" => {
                    if_setting_rev = Some(parse_setting_rev(&c.read_string()?)?);
                    Ok(())
                }
                "label" => {
                    let s = c.read_string()?;
                    label = Some(DisplayLabel::new(s).map_err(|_| WireErrorCode::BadRequest)?);
                    Ok(())
                }
                _ => Err(WireErrorCode::BadRequest),
            })?;
            Ok(WireMethodRequest::CopySetting {
                seq: seq.ok_or(WireErrorCode::BadRequest)?,
                if_rev: if_rev.ok_or(WireErrorCode::BadRequest)?,
                setting_id: setting_id.ok_or(WireErrorCode::BadRequest)?,
                if_setting_rev: if_setting_rev.ok_or(WireErrorCode::BadRequest)?,
                label: label.ok_or(WireErrorCode::BadRequest)?,
            })
        }
        "UpdateOwnSetting" => {
            let mut seq = None;
            let mut if_rev = None;
            let mut setting_id = None;
            let mut if_setting_rev = None;
            let mut change = None;
            parse_closed_object(&mut cur, |key, c| match key {
                "seq" => {
                    seq = Some(parse_positive_u64(&c.read_string()?)?);
                    Ok(())
                }
                "ifRev" => {
                    if_rev = Some(parse_u64_decimal(&c.read_string()?)?);
                    Ok(())
                }
                "settingId" => {
                    let s = c.read_string()?;
                    setting_id =
                        Some(SettingId::from_base64url(&s).map_err(|_| WireErrorCode::BadRequest)?);
                    Ok(())
                }
                "ifSettingRev" => {
                    if_setting_rev = Some(parse_setting_rev(&c.read_string()?)?);
                    Ok(())
                }
                "change" => {
                    change = Some(parse_setting_change(c)?);
                    Ok(())
                }
                _ => Err(WireErrorCode::BadRequest),
            })?;
            Ok(WireMethodRequest::UpdateOwnSetting {
                seq: seq.ok_or(WireErrorCode::BadRequest)?,
                if_rev: if_rev.ok_or(WireErrorCode::BadRequest)?,
                setting_id: setting_id.ok_or(WireErrorCode::BadRequest)?,
                if_setting_rev: if_setting_rev.ok_or(WireErrorCode::BadRequest)?,
                change: change.ok_or(WireErrorCode::BadRequest)?,
            })
        }
        _ => Err(WireErrorCode::BadRequest),
    }
}

fn parse_setting_change(cur: &mut JsonCursor<'_>) -> Result<SettingChange, WireErrorCode> {
    if cur.peek() != Some(b'{') {
        return Err(WireErrorCode::BadRequest);
    }
    let start = cur.pos;
    let base_depth = cur.depth;
    cur.skip_value()?;
    let end = cur.pos;
    let slice = &cur.src[start..end];

    // Pass 1: find `kind` while checking duplicate keys.
    let mut scan = JsonCursor::new(slice, base_depth);
    let mut kind: Option<String> = None;
    parse_closed_object(&mut scan, |k, c| {
        if k == "kind" {
            kind = Some(c.read_string()?);
        } else {
            c.skip_value()?;
        }
        Ok(())
    })?;
    let kind = kind.ok_or(WireErrorCode::BadRequest)?;

    // Pass 2: parse exact closed variant fields.
    let mut c2 = JsonCursor::new(slice, base_depth);
    match kind.as_str() {
        "rename" => {
            let mut label = None;
            parse_closed_object(&mut c2, |k, c| match k {
                "kind" => {
                    let _ = c.read_string()?;
                    Ok(())
                }
                "label" => {
                    label = Some(
                        DisplayLabel::new(c.read_string()?)
                            .map_err(|_| WireErrorCode::BadRequest)?,
                    );
                    Ok(())
                }
                _ => Err(WireErrorCode::BadRequest),
            })?;
            Ok(SettingChange::Rename {
                label: label.ok_or(WireErrorCode::BadRequest)?,
            })
        }
        "addModel" => {
            let mut provider_model_id = None;
            let mut label = None;
            let mut operations = None;
            parse_closed_object(&mut c2, |k, c| match k {
                "kind" => {
                    let _ = c.read_string()?;
                    Ok(())
                }
                "providerModelId" => {
                    provider_model_id = Some(
                        ProviderModelId::new(c.read_string()?)
                            .map_err(|_| WireErrorCode::BadRequest)?,
                    );
                    Ok(())
                }
                "label" => {
                    label = Some(
                        DisplayLabel::new(c.read_string()?)
                            .map_err(|_| WireErrorCode::BadRequest)?,
                    );
                    Ok(())
                }
                "operations" => {
                    operations = Some(read_model_operations(c)?);
                    Ok(())
                }
                _ => Err(WireErrorCode::BadRequest),
            })?;
            Ok(SettingChange::AddModel {
                provider_model_id: provider_model_id.ok_or(WireErrorCode::BadRequest)?,
                label: label.ok_or(WireErrorCode::BadRequest)?,
                operations: operations.ok_or(WireErrorCode::BadRequest)?,
            })
        }
        "renameModel" => {
            let mut model_entry_id = None;
            let mut label = None;
            parse_closed_object(&mut c2, |k, c| match k {
                "kind" => {
                    let _ = c.read_string()?;
                    Ok(())
                }
                "modelEntryId" => {
                    let s = c.read_string()?;
                    model_entry_id = Some(
                        ModelEntryId::from_base64url(&s).map_err(|_| WireErrorCode::BadRequest)?,
                    );
                    Ok(())
                }
                "label" => {
                    label = Some(
                        DisplayLabel::new(c.read_string()?)
                            .map_err(|_| WireErrorCode::BadRequest)?,
                    );
                    Ok(())
                }
                _ => Err(WireErrorCode::BadRequest),
            })?;
            Ok(SettingChange::RenameModel {
                model_entry_id: model_entry_id.ok_or(WireErrorCode::BadRequest)?,
                label: label.ok_or(WireErrorCode::BadRequest)?,
            })
        }
        "setModelEnabled" => {
            let mut model_entry_id = None;
            let mut enabled = None;
            parse_closed_object(&mut c2, |k, c| match k {
                "kind" => {
                    let _ = c.read_string()?;
                    Ok(())
                }
                "modelEntryId" => {
                    let s = c.read_string()?;
                    model_entry_id = Some(
                        ModelEntryId::from_base64url(&s).map_err(|_| WireErrorCode::BadRequest)?,
                    );
                    Ok(())
                }
                "enabled" => {
                    enabled = Some(c.read_bool()?);
                    Ok(())
                }
                _ => Err(WireErrorCode::BadRequest),
            })?;
            Ok(SettingChange::SetModelEnabled {
                model_entry_id: model_entry_id.ok_or(WireErrorCode::BadRequest)?,
                enabled: enabled.ok_or(WireErrorCode::BadRequest)?,
            })
        }
        "removeModel" => {
            let mut model_entry_id = None;
            parse_closed_object(&mut c2, |k, c| match k {
                "kind" => {
                    let _ = c.read_string()?;
                    Ok(())
                }
                "modelEntryId" => {
                    let s = c.read_string()?;
                    model_entry_id = Some(
                        ModelEntryId::from_base64url(&s).map_err(|_| WireErrorCode::BadRequest)?,
                    );
                    Ok(())
                }
                _ => Err(WireErrorCode::BadRequest),
            })?;
            Ok(SettingChange::RemoveModel {
                model_entry_id: model_entry_id.ok_or(WireErrorCode::BadRequest)?,
            })
        }
        _ => Err(WireErrorCode::BadRequest),
    }
}

fn read_nullable_cursor(cur: &mut JsonCursor<'_>) -> Result<Option<String>, WireErrorCode> {
    if cur.try_read_null() {
        return Ok(None);
    }
    let s = cur.read_string()?;
    if s.is_empty() || s.len() > MAX_CURSOR_BYTES || s.bytes().any(|b| !(0x21..=0x7e).contains(&b))
    {
        return Err(WireErrorCode::BadRequest);
    }
    Ok(Some(s))
}

fn read_model_operations(cur: &mut JsonCursor<'_>) -> Result<AllowedOperations, WireErrorCode> {
    cur.expect_byte(b'[')?;
    cur.enter_container()?;
    cur.skip_ws();
    if cur.peek() == Some(b']') {
        return Err(WireErrorCode::BadRequest);
    }
    let mut ops = AllowedOperations::empty();
    let mut count = 0usize;
    loop {
        cur.skip_ws();
        let s = cur.read_string()?;
        let op = match s.as_str() {
            "openai.responses" => OperationKind::OpenAiResponses,
            "openai.chat_completions" => OperationKind::OpenAiChatCompletions,
            "anthropic.messages" => OperationKind::AnthropicMessages,
            "gemini.generate_content" => OperationKind::GeminiGenerateContent,
            "gemini.embed_content" => OperationKind::GeminiEmbedContent,
            _ => return Err(WireErrorCode::BadRequest),
        };
        if ops.contains(op) {
            return Err(WireErrorCode::BadRequest);
        }
        ops = ops.with(op);
        count += 1;
        if count > 5 {
            return Err(WireErrorCode::BadRequest);
        }
        cur.skip_ws();
        match cur.peek() {
            Some(b',') => cur.pos += 1,
            Some(b']') => {
                cur.pos += 1;
                cur.exit_container();
                break;
            }
            _ => return Err(WireErrorCode::BadRequest),
        }
    }
    Ok(ops)
}

// ============================================================================
// Response Frame Encoding (`response-schema.json`)
// ============================================================================

/// Encodes a top-level `keyfabric/0` error response frame (`{"id":"…","error":{"code":"…"}}`).
pub fn encode_error_response_frame(
    request_id: u64,
    code: WireErrorCode,
) -> Result<Vec<u8>, WireErrorCode> {
    let body = format!(
        r#"{{"id":"{request_id}","error":{{"code":"{}"}}}}"#,
        code.as_wire_str()
    );
    encode_frame_bytes(body.as_bytes())
}

/// Encodes a `BindTarget` success response frame (`{"id":"…","result":{}}`).
pub fn encode_bind_target_response_frame(request_id: u64) -> Result<Vec<u8>, WireErrorCode> {
    let body = format!(r#"{{"id":"{request_id}","result":{{}}}}"#);
    encode_frame_bytes(body.as_bytes())
}

/// Encodes a `GetSlot` non-secret snapshot response frame (`Contracts/0/slot-snapshot.md`).
pub fn encode_get_slot_response_frame(
    request_id: u64,
    snap: &ExternalSlotSnapshot,
) -> Result<Vec<u8>, WireErrorCode> {
    let mut out = String::with_capacity(512);
    out.push_str(r#"{"id":""#);
    out.push_str(&request_id.to_string());
    out.push_str(r#"","result":{"instanceId":""#);
    out.push_str(&snap.instance_id.to_base64url());
    out.push_str(r#"","epoch":""#);
    out.push_str(&snap.epoch.to_base64url());
    out.push_str(r#"","profileId":"#);
    push_json_str(&mut out, snap.profile_id.as_str());
    out.push_str(r#","slotId":""#);
    out.push_str(&snap.slot_id.to_base64url());
    out.push_str(r#"","applicationId":"#);
    push_json_str(&mut out, snap.application_id.as_str());
    out.push_str(r#","displayName":"#);
    match &snap.display_name {
        Some(v) => push_json_str(&mut out, v.as_str()),
        None => out.push_str("null"),
    }
    out.push_str(r#","applicationVersion":"#);
    match &snap.application_version {
        Some(v) => push_json_str(&mut out, v.as_str()),
        None => out.push_str("null"),
    }
    out.push_str(r#","keynexusSdkVersion":"#);
    match &snap.keynexus_sdk_version {
        Some(v) => push_json_str(&mut out, v.as_str()),
        None => out.push_str("null"),
    }
    out.push_str(r#","slotLabel":"#);
    match &snap.slot_label {
        Some(v) => push_json_str(&mut out, v.as_str()),
        None => out.push_str("null"),
    }
    out.push_str(r#","providerId":"#);
    push_json_str(&mut out, snap.provider_id.as_str());
    out.push_str(r#","endpointId":"#);
    push_json_str(&mut out, snap.endpoint_id.as_str());
    out.push_str(r#","authMode":"#);
    push_json_str(&mut out, snap.auth_mode.as_wire_str());
    out.push_str(r#","state":""#);
    out.push_str(match snap.state {
        SlotStateKind::Blocked => "blocked",
        SlotStateKind::Baseline => "baseline",
        SlotStateKind::Leased => "leased",
        SlotStateKind::Closed => return Err(WireErrorCode::Forbidden),
    });
    out.push_str(r#"","rev":""#);
    out.push_str(&snap.rev.to_string());
    out.push_str(r#"","policyRev":""#);
    out.push_str(&snap.policy_rev.to_string());
    out.push_str(r#"","credentialRev":"#);
    match snap.credential_rev {
        Some(r) => {
            out.push('"');
            out.push_str(&r.to_string());
            out.push('"');
        }
        None => out.push_str("null"),
    }
    out.push_str(r#","lastAdmittedCredentialRev":"#);
    match snap.last_admitted_credential_rev {
        Some(r) => {
            out.push('"');
            out.push_str(&r.to_string());
            out.push('"');
        }
        None => out.push_str("null"),
    }
    out.push_str(r#","capabilities":["#);
    for (idx, cap) in snap.capabilities.as_wire_names().iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_str(&mut out, cap);
    }
    out.push_str(r#"],"externalWritesAllowed":"#);
    out.push_str(if snap.external_writes_allowed {
        "true"
    } else {
        "false"
    });
    out.push_str(r#","lease":"#);
    match &snap.lease {
        None => out.push_str("null"),
        Some(LeaseProjection::SelfLease {
            lease_id,
            remaining_ms,
        }) => {
            if *remaining_ms > keynexus_types::limits::MAX_LEASE_TTL_MS {
                return Err(WireErrorCode::BadRequest);
            }
            out.push_str(r#"{"relation":"self","leaseId":""#);
            out.push_str(&lease_id.to_base64url());
            out.push_str(r#"","remainingMs":"#);
            out.push_str(&remaining_ms.to_string());
            out.push('}');
        }
        Some(LeaseProjection::OtherLease { remaining_ms }) => {
            if *remaining_ms > keynexus_types::limits::MAX_LEASE_TTL_MS {
                return Err(WireErrorCode::BadRequest);
            }
            out.push_str(r#"{"relation":"other","remainingMs":"#);
            out.push_str(&remaining_ms.to_string());
            out.push('}');
        }
    }
    out.push_str("}}");
    encode_frame_bytes(out.as_bytes())
}

/// Encodes a write or `GetOperation` response frame (`Contracts/0/credential-responses.md`).
pub fn encode_operation_query_response_frame(
    request_id: u64,
    result: OperationQueryResult,
) -> Result<Vec<u8>, WireErrorCode> {
    let mut out = String::with_capacity(256);
    out.push_str(r#"{"id":""#);
    out.push_str(&request_id.to_string());
    out.push_str(r#"","result":{"status":""#);
    match result {
        OperationQueryResult::Complete { seq, outcome } => {
            out.push_str(r#"complete","seq":""#);
            out.push_str(&seq.to_string());
            out.push_str(r#"","outcome":"#);
            match outcome {
                OperationOutcome::Acquire { rev, lease_id } => {
                    out.push_str(r#"{"result":{"rev":""#);
                    out.push_str(&rev.to_string());
                    out.push_str(r#"","leaseId":""#);
                    out.push_str(&lease_id.to_base64url());
                    out.push_str(r#""}}"#);
                }
                OperationOutcome::Rotate { rev }
                | OperationOutcome::Renew { rev }
                | OperationOutcome::Release { rev } => {
                    out.push_str(r#"{"result":{"rev":""#);
                    out.push_str(&rev.to_string());
                    out.push_str(r#""}}"#);
                }
                OperationOutcome::CreateSetting {
                    setting_id,
                    setting_rev,
                }
                | OperationOutcome::CopySetting {
                    setting_id,
                    setting_rev,
                } => {
                    out.push_str(r#"{"result":{"settingId":""#);
                    out.push_str(&setting_id.to_base64url());
                    out.push_str(r#"","settingRev":""#);
                    out.push_str(&setting_rev.to_string());
                    out.push_str(r#""}}"#);
                }
                OperationOutcome::UpdateOwnSetting {
                    setting_id,
                    setting_rev,
                    added_model_entry_id,
                } => {
                    out.push_str(r#"{"result":{"settingId":""#);
                    out.push_str(&setting_id.to_base64url());
                    out.push_str(r#"","settingRev":""#);
                    out.push_str(&setting_rev.to_string());
                    if let Some(mid) = added_model_entry_id {
                        out.push_str(r#"","modelEntryId":""#);
                        out.push_str(&mid.to_base64url());
                    }
                    out.push_str(r#""}}"#);
                }
                OperationOutcome::Conflict => {
                    out.push_str(r#"{"error":{"code":"CONFLICT"}}"#);
                }
            }
            out.push_str("}}");
        }
        OperationQueryResult::NotSeen { seq } => {
            out.push_str(r#"notSeen","seq":""#);
            out.push_str(&seq.to_string());
            out.push_str(r#""}}"#);
        }
        OperationQueryResult::OutcomeExpired { seq } => {
            out.push_str(r#"outcomeExpired","seq":""#);
            out.push_str(&seq.to_string());
            out.push_str(r#""}}"#);
        }
    }
    encode_frame_bytes(out.as_bytes())
}

/// Encodes a `ListSettings` response frame (`Contracts/0/settings.md`).
pub fn encode_settings_page_response_frame(
    request_id: u64,
    page: &ExternalSettingsPage,
) -> Result<Vec<u8>, WireErrorCode> {
    let mut out = String::with_capacity(512);
    out.push_str(r#"{"id":""#);
    out.push_str(&request_id.to_string());
    out.push_str(r#"","result":"#);
    let result_start = out.len();
    out.push_str(r#"{"items":["#);
    for (idx, item) in page.items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_setting_projection(&mut out, item);
    }
    out.push_str(r#"],"nextCursor":"#);
    match &page.next_cursor {
        Some(c) => push_json_str(&mut out, c),
        None => out.push_str("null"),
    }
    out.push('}');
    if out.len() - result_start > keynexus_types::limits::MAX_PAGE_RESULT_BYTES {
        return Err(WireErrorCode::LimitExceeded);
    }
    out.push('}');
    encode_frame_bytes(out.as_bytes())
}

/// Encodes a `PreviewConfig` response frame (`Contracts/0/settings.md`).
pub fn encode_preview_config_response_frame(
    request_id: u64,
    item: &ExternalSettingProjection,
) -> Result<Vec<u8>, WireErrorCode> {
    let mut out = String::with_capacity(256);
    out.push_str(r#"{"id":""#);
    out.push_str(&request_id.to_string());
    out.push_str(r#"","result":"#);
    push_setting_projection(&mut out, item);
    out.push('}');
    encode_frame_bytes(out.as_bytes())
}

/// Encodes a `ListSettingModels` response frame (`Contracts/0/settings.md`).
pub fn encode_setting_models_page_response_frame(
    request_id: u64,
    page: &ExternalSettingModelsPage,
) -> Result<Vec<u8>, WireErrorCode> {
    let mut out = String::with_capacity(512);
    out.push_str(r#"{"id":""#);
    out.push_str(&request_id.to_string());
    out.push_str(r#"","result":"#);
    let result_start = out.len();
    out.push_str(r#"{"settingId":""#);
    out.push_str(&page.setting_id.to_base64url());
    out.push_str(r#"","items":["#);
    for (idx, item) in page.items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_model_projection(&mut out, item);
    }
    out.push_str(r#"],"nextCursor":"#);
    match &page.next_cursor {
        Some(c) => push_json_str(&mut out, c),
        None => out.push_str("null"),
    }
    out.push('}');
    if out.len() - result_start > keynexus_types::limits::MAX_PAGE_RESULT_BYTES {
        return Err(WireErrorCode::LimitExceeded);
    }
    out.push('}');
    encode_frame_bytes(out.as_bytes())
}

fn push_setting_projection(out: &mut String, item: &ExternalSettingProjection) {
    out.push_str(r#"{"settingId":""#);
    out.push_str(&item.setting_id.to_base64url());
    out.push_str(r#"","settingRev":""#);
    out.push_str(&item.setting_rev.to_string());
    out.push_str(r#"","ownerRelation":""#);
    out.push_str(item.owner_relation.as_wire_str());
    out.push_str(r#"","bindingId":"#);
    match item.binding_id {
        Some(bid) => {
            out.push('"');
            out.push_str(&bid.to_base64url());
            out.push('"');
        }
        None => out.push_str("null"),
    }
    out.push_str(r#","credentialRelation":""#);
    out.push_str(item.credential_relation.as_wire_str());
    out.push_str(r#"","label":"#);
    push_json_str(out, item.label.as_str());
    out.push_str(r#","providerId":"#);
    match &item.provider_id {
        Some(pid) => push_json_str(out, pid.as_str()),
        None => out.push_str("null"),
    }
    out.push_str(r#","endpointId":"#);
    match &item.endpoint_id {
        Some(eid) => push_json_str(out, eid.as_str()),
        None => out.push_str("null"),
    }
    out.push('}');
}

fn push_model_projection(out: &mut String, item: &ExternalModelProjection) {
    out.push_str(r#"{"modelEntryId":""#);
    out.push_str(&item.model_entry_id.to_base64url());
    out.push_str(r#"","providerModelId":"#);
    push_json_str(out, item.provider_model_id.as_str());
    out.push_str(r#","label":"#);
    push_json_str(out, item.label.as_str());
    out.push_str(r#","operations":["#);
    let mut first = true;
    for op in [
        OperationKind::OpenAiResponses,
        OperationKind::OpenAiChatCompletions,
        OperationKind::AnthropicMessages,
        OperationKind::GeminiGenerateContent,
        OperationKind::GeminiEmbedContent,
    ] {
        if item.operations.contains(op) {
            if !first {
                out.push(',');
            }
            first = false;
            push_json_str(out, op.as_wire_str());
        }
    }
    out.push_str(r#"],"enabled":"#);
    out.push_str(if item.enabled { "true" } else { "false" });
    out.push_str(r#","catalogEvidence":""#);
    out.push_str(item.catalog_evidence.as_wire_str());
    out.push_str(r#""}"#);
}

// ============================================================================
// Host Control Wire Dispatcher (`ControlRuntime`)
// ============================================================================

impl ControlRuntime {
    /// Dispatches one complete length-prefixed `keyfabric/0` frame on `conn_id` through the
    /// authoritative host control state machine (`04-protocol.md`, `Contracts/0/*`).
    ///
    /// - On pre-binding connections: enforces the 2 s prebind timeout and mandatory
    ///   first-request `BindTarget` rule.
    /// - On bound connections: enforces 30 s idle / 60 s max connection lifetime, strictly
    ///   increasing per-connection request `id`, single in-flight guard, and 2 s server
    ///   processing deadline.
    /// - For `GetKey`: returns [`WireDispatchAction::PreparedGetKey`] without serializing the
    ///   key into a plain queue; the transport layer MUST call [`Self::handoff_get_key_wire_frame`]
    ///   immediately before TLS write handoff.
    pub fn dispatch_wire_frame(
        &self,
        conn_id: u64,
        peer: Option<VerifiedPeerIdentity>,
        frame: &[u8],
    ) -> WireDispatchAction {
        self.dispatch_received_wire_frame(conn_id, peer, frame, None)
    }

    /// <summary>传输入口沿用完整收帧时的采样，确保等待调度和解析共用同一处理期限。</summary>
    fn dispatch_received_wire_frame(
        &self,
        conn_id: u64,
        peer: Option<VerifiedPeerIdentity>,
        frame: &[u8],
        receipt: Option<&mut WireReceipt>,
    ) -> WireDispatchAction {
        if self.is_prebind_connection(conn_id) {
            return self.dispatch_prebind_wire_frame(conn_id, peer, frame, receipt);
        }
        if !self.is_bound_connection(conn_id) {
            return WireDispatchAction::CloseConnection;
        }
        // Compute conservative 2 s server processing deadline from receipt time with checked overflow.
        // Parsing is part of the processing budget, even for a complete in-memory frame.
        let transport_owns_write = receipt.is_some();
        let received = receipt.map_or_else(
            || self.inner.clock_guard.sample_verified(),
            |receipt| Ok(receipt.received_at),
        );
        let req = match decode_wire_request_frame(frame) {
            Ok(req) => req,
            Err(_) => {
                // Frame structure/length failed: cannot safely associate request id; close.
                self.disconnect(conn_id);
                return WireDispatchAction::CloseConnection;
            }
        };
        let request_id = req.id;
        let deadline = received.and_then(|sample| {
            self.inner
                .clock_guard
                .deadline_after(sample, CONTROL_PROCESSING_TIMEOUT_MS)
        });
        let guard = match deadline.and_then(|deadline| {
            self.reserve_bound_request(
                conn_id,
                req.target.clone(),
                req.grant_id,
                Some(deadline),
                Some((request_id, peer)),
            )
        }) {
            Ok(guard) => guard,
            Err(err) => return self.wire_admission_error(conn_id, &req, err, transport_owns_write),
        };
        // Keep the reservation until the terminal transition is complete.
        let action = self.dispatch_accepted_wire_request(&guard, req);
        self.finish_wire_action(
            conn_id,
            request_id == u64::MAX,
            action,
            transport_owns_write,
        )
    }

    /// <summary>直接派发和排队请求共用错误映射与编号耗尽处理。</summary>
    fn wire_admission_error(
        &self,
        conn_id: u64,
        req: &WireRequest,
        err: NexusError,
        transport_owns_write: bool,
    ) -> WireDispatchAction {
        if err == NexusError::ConnectionClosed {
            return WireDispatchAction::CloseConnection;
        }
        let action = encode_error_or_close(req.id, map_error_for_method(err, &req.method));
        self.finish_wire_action(
            conn_id,
            req.id == u64::MAX || err == NexusError::ClockFault,
            action,
            transport_owns_write,
        )
    }

    /// <summary>无应答时立即回收。由连接状态机持有的末次应答沿用绑定至写回结束。</summary>
    /// <remarks>低层直接派发仍在返回末次普通应答前断开。待发送复核的读取由传输发完再关闭。</remarks>
    fn finish_wire_action(
        &self,
        conn_id: u64,
        close: bool,
        mut action: WireDispatchAction,
        transport_owns_write: bool,
    ) -> WireDispatchAction {
        match action {
            WireDispatchAction::SendFrame(frame) if close => {
                if !transport_owns_write {
                    self.disconnect(conn_id);
                }
                return WireDispatchAction::SendFrameAndClose(frame);
            }
            WireDispatchAction::CloseConnection => {
                self.disconnect(conn_id);
            }
            WireDispatchAction::SendFrameAndClose(_) if !transport_owns_write => {
                self.disconnect(conn_id);
            }
            WireDispatchAction::PreparedGetKey {
                ref mut close_after_send,
                ..
            } => {
                *close_after_send = close;
            }
            WireDispatchAction::SendFrame(_) | WireDispatchAction::SendFrameAndClose(_) => {}
        }
        action
    }

    fn dispatch_prebind_wire_frame(
        &self,
        conn_id: u64,
        peer: Option<VerifiedPeerIdentity>,
        frame: &[u8],
        receipt: Option<&mut WireReceipt>,
    ) -> WireDispatchAction {
        // 预检、解析、转池及应答构造共用一次登记，避免停机越过首帧的首次采样。
        let Ok(registration) = self.check_prebind_not_expired(conn_id) else {
            return WireDispatchAction::CloseConnection;
        };
        let req = match decode_wire_request_frame(frame) {
            Ok(req) => req,
            Err(_) => {
                self.disconnect(conn_id);
                return WireDispatchAction::CloseConnection;
            }
        };
        if !matches!(req.method, WireMethodRequest::BindTarget) {
            let _ = self.reject_non_bind_first_request(conn_id);
            return WireDispatchAction::CloseConnection;
        }
        let request_id = req.id;
        let transport_owns_write = receipt.is_some();
        match self.bind_target_with_initial_id(
            &registration,
            peer,
            req.target,
            req.grant_id,
            request_id,
        ) {
            Ok(lease) => {
                if let Some(receipt) = receipt {
                    receipt.bound_lease = Some(lease);
                }
                self.finish_wire_action(
                    conn_id,
                    request_id == u64::MAX,
                    encode_or_close(encode_bind_target_response_frame(request_id)),
                    transport_owns_write,
                )
            }
            Err(NexusError::ConnectionClosed) => WireDispatchAction::CloseConnection,
            Err(err) => {
                let code = map_error_for_method(err, &WireMethodRequest::BindTarget);
                self.finish_wire_action(
                    conn_id,
                    true,
                    encode_error_or_close(request_id, code),
                    transport_owns_write,
                )
            }
        }
    }

    /// Dispatches a decoded bound [`WireRequest`] under an already-acquired [`BoundRequestGuard`]
    /// (for example after dequeuing from [`crate::ControlFairScheduler`]).
    /// A guard permits a single dispatch on its original runtime. An expired request
    /// consumes its id and returns `BUSY`. Drop the guard when handling completes.
    pub fn dispatch_wire_request_with_guard(
        &self,
        guard: &BoundRequestGuard,
        req: WireRequest,
    ) -> WireDispatchAction {
        let conn_id = guard.conn_id();
        let request_id = req.id;
        if let Err(err) =
            self.claim_guarded_wire_request(guard, request_id, &req.target, req.grant_id)
        {
            return self.wire_admission_error(conn_id, &req, err, false);
        }
        let action = self.dispatch_accepted_wire_request(guard, req);
        self.finish_wire_action(conn_id, request_id == u64::MAX, action, false)
    }

    /// <summary>仅在取得连接名额且已消费一次请求编号后执行方法。</summary>
    fn dispatch_accepted_wire_request(
        &self,
        guard: &BoundRequestGuard,
        req: WireRequest,
    ) -> WireDispatchAction {
        let conn_id = guard.conn_id();
        let request_id = req.id;
        let deadline = guard.processing_deadline_ms();
        let target = &req.target;
        let grant_id = req.grant_id;

        if matches!(req.method, WireMethodRequest::BindTarget) {
            // `BindTarget` is only valid as the first request before binding.
            return encode_error_or_close(request_id, WireErrorCode::Forbidden);
        }

        match req.method {
            WireMethodRequest::BindTarget => unreachable!(),
            WireMethodRequest::GetSlot => match self.get_slot(conn_id, target, grant_id) {
                Ok(snap) => encode_or_close(encode_get_slot_response_frame(request_id, &snap)),
                Err(err) => encode_error_or_close(
                    request_id,
                    map_error_for_method(err, &WireMethodRequest::GetSlot),
                ),
            },
            WireMethodRequest::GetKey {
                read_id,
                expected_credential_rev,
            } => match self.commit_bound_key_read(
                conn_id,
                target,
                grant_id,
                read_id,
                expected_credential_rev,
                deadline,
                Some(request_id),
            ) {
                Ok(prepared) => WireDispatchAction::PreparedGetKey {
                    request_id,
                    target: req.target,
                    prepared: Box::new(prepared),
                    close_after_send: false,
                },
                Err(NexusError::ConnectionClosed) => WireDispatchAction::CloseConnection,
                Err(err) => encode_error_or_close(
                    request_id,
                    map_error_for_method(
                        err,
                        &WireMethodRequest::GetKey {
                            read_id,
                            expected_credential_rev,
                        },
                    ),
                ),
            },
            WireMethodRequest::Acquire {
                seq,
                if_rev,
                mode,
                ttl_ms,
                api_key,
            } => {
                let res = api_key.as_secret_input().and_then(|input| {
                    self.acquire(
                        conn_id, target, grant_id, seq, if_rev, mode, ttl_ms, input, deadline,
                    )
                });
                encode_op_result(request_id, res, true)
            }
            WireMethodRequest::Rotate {
                seq,
                if_rev,
                lease_id,
                api_key,
            } => {
                let res = api_key.as_secret_input().and_then(|input| {
                    self.rotate(
                        conn_id, target, grant_id, seq, if_rev, lease_id, input, deadline,
                    )
                });
                encode_op_result(request_id, res, true)
            }
            WireMethodRequest::Renew {
                seq,
                if_rev,
                lease_id,
                ttl_ms,
            } => {
                let res = self.renew(
                    conn_id, target, grant_id, seq, if_rev, lease_id, ttl_ms, deadline,
                );
                encode_op_result(request_id, res, true)
            }
            WireMethodRequest::Release {
                seq,
                if_rev,
                lease_id,
            } => {
                let res = self.release(conn_id, target, grant_id, seq, if_rev, lease_id, deadline);
                encode_op_result(request_id, res, true)
            }
            WireMethodRequest::GetOperation { seq } => {
                let res = self.get_operation(conn_id, target, grant_id, seq);
                encode_op_result(request_id, res, false)
            }
            WireMethodRequest::ListSettings { cursor, limit } => {
                match self.list_settings(conn_id, target, grant_id, cursor.as_deref(), limit) {
                    Ok(page) => {
                        encode_or_close(encode_settings_page_response_frame(request_id, &page))
                    }
                    Err(err) => encode_error_or_close(
                        request_id,
                        map_error_for_method(
                            err,
                            &WireMethodRequest::ListSettings { cursor, limit },
                        ),
                    ),
                }
            }
            WireMethodRequest::PreviewConfig { setting_id } => {
                match self.preview_config(conn_id, target, grant_id, setting_id) {
                    Ok(item) => {
                        encode_or_close(encode_preview_config_response_frame(request_id, &item))
                    }
                    Err(err) => encode_error_or_close(
                        request_id,
                        map_error_for_method(err, &WireMethodRequest::PreviewConfig { setting_id }),
                    ),
                }
            }
            WireMethodRequest::ListSettingModels {
                setting_id,
                cursor,
                limit,
            } => match self.list_setting_models(
                conn_id,
                target,
                grant_id,
                setting_id,
                cursor.as_deref(),
                limit,
            ) {
                Ok(page) => {
                    encode_or_close(encode_setting_models_page_response_frame(request_id, &page))
                }
                Err(err) => encode_error_or_close(
                    request_id,
                    map_error_for_method(
                        err,
                        &WireMethodRequest::ListSettingModels {
                            setting_id,
                            cursor,
                            limit,
                        },
                    ),
                ),
            },
            WireMethodRequest::CreateSetting { seq, if_rev, label } => {
                let res =
                    self.create_setting(conn_id, target, grant_id, seq, if_rev, label, deadline);
                encode_op_result(request_id, res, true)
            }
            WireMethodRequest::CopySetting {
                seq,
                if_rev,
                setting_id,
                if_setting_rev,
                label,
            } => {
                let res = self.copy_setting(
                    conn_id,
                    target,
                    grant_id,
                    seq,
                    if_rev,
                    setting_id,
                    if_setting_rev,
                    label,
                    deadline,
                );
                encode_op_result(request_id, res, true)
            }
            WireMethodRequest::UpdateOwnSetting {
                seq,
                if_rev,
                setting_id,
                if_setting_rev,
                change,
            } => {
                let res = self.update_own_setting(
                    conn_id,
                    target,
                    grant_id,
                    seq,
                    if_rev,
                    setting_id,
                    if_setting_rev,
                    change,
                    deadline,
                );
                encode_op_result(request_id, res, true)
            }
        }
    }

    /// Second `GetKey` send-admission fence plus dedicated zeroizable wire frame encoding
    /// (`04-protocol.md` §4, `Contracts/0/get-key.md` §4).
    ///
    /// Executes [`Self::handoff_get_key`] into a transient zeroized [`RevealBuffer`], then
    /// encodes `4-byte length + {"id":"…","result":{"credentialRev":"…","apiKey":"…"}}`
    /// directly into `out` (escaping only `"` and `\` per protocol). On any failure, clears
    /// `out`, disconnects the bound connection, keeps the approval consumed, and returns
    /// [`NexusError::ConnectionClosed`].
    pub fn handoff_get_key_wire_frame(
        &self,
        request_id: u64,
        target: &TargetAddress,
        prepared: &mut PreparedExternalKeyRead,
        out: &mut SecretWireFrameBuffer,
    ) -> Result<usize, NexusError> {
        out.clear();
        // 只比较本次读取的编号。忙碌应答可能已经推进连接的最新编号。
        if request_id == 0
            || prepared
                .wire_request_id()
                .is_some_and(|id| id != request_id)
        {
            // 连接编号只在原控制期内唯一，不得误关新控制期的同号连接。
            if prepared.control_runtime_id() == self.control_runtime_id() {
                self.disconnect(prepared.connection_id());
            }
            prepared.cancel_and_clear();
            return Err(NexusError::ConnectionClosed);
        }
        let credential_rev = prepared.credential_rev();
        let mut reveal = RevealBuffer::<MAX_API_KEY_LEN>::new();
        let handoff = self.handoff_get_key(target, prepared, &mut reveal);
        if let Err(err) = handoff {
            reveal.clear();
            out.clear();
            return Err(err);
        }
        let encoded = encode_get_key_frame_into(request_id, credential_rev, reveal.as_bytes(), out);
        reveal.clear();
        match encoded {
            Ok(len) => Ok(len),
            Err(_) => {
                out.clear();
                self.disconnect(prepared.connection_id());
                prepared.cancel_and_clear();
                Err(NexusError::ConnectionClosed)
            }
        }
    }
}

fn encode_get_key_frame_into(
    request_id: u64,
    credential_rev: u64,
    api_key: &[u8],
    out: &mut SecretWireFrameBuffer,
) -> Result<usize, NexusError> {
    out.clear();
    // Reserve 4-byte length prefix placeholder and encode directly into `out` with 0 heap allocations.
    out.push_slice(&[0, 0, 0, 0])?;
    out.push_slice(br#"{"id":""#)?;
    out.push_u64_decimal(request_id)?;
    out.push_slice(br#"","result":{"credentialRev":""#)?;
    out.push_u64_decimal(credential_rev)?;
    out.push_slice(br#"","apiKey":""#)?;
    for &b in api_key {
        if !(0x21..=0x7e).contains(&b) {
            return Err(NexusError::InvalidSecretByte);
        }
        if b == b'"' || b == b'\\' {
            out.push_byte(b'\\')?;
        }
        out.push_byte(b)?;
    }
    out.push_slice(br#""}}"#)?;
    let body_len = out.len().saturating_sub(4);
    if body_len == 0 || body_len > MAX_FRAME_BODY_BYTES {
        return Err(NexusError::LimitExceeded);
    }
    out.bytes[..4].copy_from_slice(&(body_len as u32).to_be_bytes());
    Ok(out.len())
}

fn encode_or_close(encoded: Result<Vec<u8>, WireErrorCode>) -> WireDispatchAction {
    match encoded {
        Ok(frame) => WireDispatchAction::SendFrame(frame),
        Err(_) => WireDispatchAction::CloseConnection,
    }
}

fn encode_error_or_close(request_id: u64, code: WireErrorCode) -> WireDispatchAction {
    match encode_error_response_frame(request_id, code) {
        Ok(frame) => WireDispatchAction::SendFrame(frame),
        Err(_) => WireDispatchAction::CloseConnection,
    }
}

fn encode_op_result(
    request_id: u64,
    res: Result<OperationQueryResult, NexusError>,
    is_write: bool,
) -> WireDispatchAction {
    match res {
        Ok(op) => encode_or_close(encode_operation_query_response_frame(request_id, op)),
        Err(err) => {
            let code = map_nexus_error(err, is_write, !is_write, false);
            encode_error_or_close(request_id, code)
        }
    }
}

fn map_error_for_method(err: NexusError, method: &WireMethodRequest) -> WireErrorCode {
    let allow_cursor_stale = matches!(
        method,
        WireMethodRequest::ListSettings {
            cursor: Some(_),
            ..
        } | WireMethodRequest::ListSettingModels {
            cursor: Some(_),
            ..
        }
    );
    map_nexus_error(
        err,
        method.is_write_method(),
        matches!(method, WireMethodRequest::GetOperation { .. }),
        allow_cursor_stale,
    )
}

fn map_nexus_error(
    err: NexusError,
    allow_write_codes: bool,
    allow_seq_gap: bool,
    allow_cursor_stale: bool,
) -> WireErrorCode {
    match err {
        NexusError::InvalidArgument
        | NexusError::InvalidPolicy
        | NexusError::InvalidDestination
        | NexusError::InvalidSecretLength
        | NexusError::InvalidSecretByte
        | NexusError::BufferTooSmall => WireErrorCode::BadRequest,
        NexusError::Forbidden
        | NexusError::NotFound
        | NexusError::WrongTarget
        | NexusError::DestinationMismatch
        | NexusError::OperationNotAllowed
        | NexusError::NoCurrentValue
        | NexusError::NoModelSelected
        | NexusError::ModelDisabled
        | NexusError::Closed
        | NexusError::AlreadyExists => WireErrorCode::Forbidden,
        NexusError::Busy | NexusError::CapacityExhausted | NexusError::ShutdownTimeout => {
            WireErrorCode::Busy
        }
        NexusError::LimitExceeded => WireErrorCode::LimitExceeded,
        NexusError::SeqGap if allow_write_codes || allow_seq_gap => WireErrorCode::SeqGap,
        NexusError::SeqReuse if allow_write_codes => WireErrorCode::SeqReuse,
        NexusError::OutcomeExpired if allow_write_codes => WireErrorCode::OutcomeExpired,
        NexusError::CursorStale if allow_cursor_stale => WireErrorCode::CursorStale,
        NexusError::Unavailable
        | NexusError::ClockFault
        | NexusError::RuntimeDraining
        | NexusError::RuntimeStopping
        | NexusError::RuntimeStopped
        | NexusError::ConnectionClosed
        | NexusError::CallbackReentrancy
        | NexusError::Conflict
        | NexusError::SeqGap
        | NexusError::SeqReuse
        | NexusError::OutcomeExpired
        | NexusError::CursorStale => WireErrorCode::Unavailable,
    }
}

// ============================================================================
// 5-Type Pairing Material Codec (`Contracts/0/pairing.md`, `pairing-schema.json`)
// ============================================================================

/// Encodes a [`RegistryCandidate`] as strict UTF-8 JSON (`<= 2048` B).
pub fn encode_registry_candidate_json(
    candidate: &RegistryCandidate,
) -> Result<Vec<u8>, WireErrorCode> {
    let mut out = String::with_capacity(160);
    out.push_str(r#"{"versions":[0],"instanceId":""#);
    out.push_str(&candidate.instance_id.to_base64url());
    out.push_str(r#"","epoch":""#);
    out.push_str(&candidate.epoch.to_base64url());
    out.push('"');
    if let Some(label) = &candidate.label {
        out.push_str(r#","label":"#);
        push_json_str(&mut out, label.as_str());
    }
    out.push('}');
    let bytes = out.into_bytes();
    if bytes.len() > MAX_REGISTRY_BYTES {
        return Err(WireErrorCode::LimitExceeded);
    }
    Ok(bytes)
}

/// Decodes and validates a `Registry` JSON material (`<= 2048` B), optionally verifying
/// its filename matches `<lowercase-hex-of-instanceId>.json` (`pairing-schema.json`).
pub fn decode_registry_candidate_json(
    bytes: &[u8],
    filename: Option<&str>,
) -> Result<DecodedRegistryCandidate, WireErrorCode> {
    if bytes.len() > MAX_REGISTRY_BYTES {
        return Err(WireErrorCode::LimitExceeded);
    }
    let text = validate_outer_json_object(bytes)?;
    let mut cur = JsonCursor::new(text, 0);
    let mut versions_ok = false;
    let mut instance_id: Option<InstanceId> = None;
    let mut epoch: Option<EpochId> = None;
    let mut label: Option<SlotLabel> = None;

    parse_closed_object(&mut cur, |key, c| match key {
        "versions" => {
            read_versions_zero(c)?;
            versions_ok = true;
            Ok(())
        }
        "instanceId" => {
            let s = c.read_string()?;
            instance_id =
                Some(InstanceId::from_base64url(&s).map_err(|_| WireErrorCode::BadRequest)?);
            Ok(())
        }
        "epoch" => {
            let s = c.read_string()?;
            epoch = Some(EpochId::from_base64url(&s).map_err(|_| WireErrorCode::BadRequest)?);
            Ok(())
        }
        "label" => {
            let s = c.read_string()?;
            label = Some(SlotLabel::new(s).map_err(|_| WireErrorCode::BadRequest)?);
            Ok(())
        }
        _ => Err(WireErrorCode::BadRequest),
    })?;
    if !versions_ok || !cur.is_eof() {
        return Err(WireErrorCode::BadRequest);
    }
    let instance_id = instance_id.ok_or(WireErrorCode::BadRequest)?;
    let epoch = epoch.ok_or(WireErrorCode::BadRequest)?;
    if let Some(fname) = filename {
        let expected = format!("{}.json", instance_id.to_hex());
        if fname != expected {
            return Err(WireErrorCode::BadRequest);
        }
    }
    Ok(DecodedRegistryCandidate {
        instance_id,
        epoch,
        label,
    })
}

/// Encodes a [`DirectedTarget`] as strict UTF-8 JSON (`<= 8192` B).
pub fn encode_directed_target_json(target: &DirectedTarget) -> Result<Vec<u8>, WireErrorCode> {
    let body = format!(
        r#"{{"versions":[0],"instanceId":"{}","epoch":"{}"}}"#,
        target.instance_id.to_base64url(),
        target.epoch.to_base64url()
    );
    let bytes = body.into_bytes();
    if bytes.len() > MAX_PAIRING_MATERIAL_BYTES {
        return Err(WireErrorCode::LimitExceeded);
    }
    Ok(bytes)
}

/// Decodes and validates a `DirectedTarget` JSON material (`<= 8192` B).
pub fn decode_directed_target_json(bytes: &[u8]) -> Result<DirectedTarget, WireErrorCode> {
    if bytes.len() > MAX_PAIRING_MATERIAL_BYTES {
        return Err(WireErrorCode::LimitExceeded);
    }
    let text = validate_outer_json_object(bytes)?;
    let mut cur = JsonCursor::new(text, 0);
    let mut versions_ok = false;
    let mut instance_id = None;
    let mut epoch = None;

    parse_closed_object(&mut cur, |key, c| match key {
        "versions" => {
            read_versions_zero(c)?;
            versions_ok = true;
            Ok(())
        }
        "instanceId" => {
            let s = c.read_string()?;
            instance_id =
                Some(InstanceId::from_base64url(&s).map_err(|_| WireErrorCode::BadRequest)?);
            Ok(())
        }
        "epoch" => {
            let s = c.read_string()?;
            epoch = Some(EpochId::from_base64url(&s).map_err(|_| WireErrorCode::BadRequest)?);
            Ok(())
        }
        _ => Err(WireErrorCode::BadRequest),
    })?;
    if !versions_ok || !cur.is_eof() {
        return Err(WireErrorCode::BadRequest);
    }
    Ok(DirectedTarget {
        instance_id: instance_id.ok_or(WireErrorCode::BadRequest)?,
        epoch: epoch.ok_or(WireErrorCode::BadRequest)?,
    })
}

/// Encodes a [`PairingOffer`] as strict UTF-8 JSON (`<= 8192` B).
pub fn encode_pairing_offer_json(offer: &PairingOffer) -> Result<Vec<u8>, WireErrorCode> {
    offer.validate().map_err(|_| WireErrorCode::BadRequest)?;
    let mut out = String::with_capacity(256 + offer.client_ca_der.len() * 4 / 3);
    out.push_str(r#"{"version":0,"offerId":""#);
    out.push_str(&offer.offer_id.to_base64url());
    out.push_str(r#"","instanceId":""#);
    out.push_str(&offer.instance_id.to_base64url());
    out.push_str(r#"","epoch":""#);
    out.push_str(&offer.epoch.to_base64url());
    out.push_str(r#"","clientCaDer":""#);
    out.push_str(&encode_b64url_unpadded(&offer.client_ca_der));
    out.push_str(r#"","clientLeafSha256":""#);
    out.push_str(&offer.client_leaf_sha256.to_lower_hex());
    out.push_str(r#""}"#);
    let bytes = out.into_bytes();
    if bytes.len() > MAX_PAIRING_MATERIAL_BYTES {
        return Err(WireErrorCode::LimitExceeded);
    }
    Ok(bytes)
}

/// Decodes and validates a `PairingOffer` JSON material (`<= 8192` B, `pairing-schema.json`).
pub fn decode_pairing_offer_json(bytes: &[u8]) -> Result<PairingOffer, WireErrorCode> {
    if bytes.len() > MAX_PAIRING_MATERIAL_BYTES {
        return Err(WireErrorCode::LimitExceeded);
    }
    let text = validate_outer_json_object(bytes)?;
    let mut cur = JsonCursor::new(text, 0);
    let mut version_ok = false;
    let mut offer_id = None;
    let mut instance_id = None;
    let mut epoch = None;
    let mut client_ca_der = None;
    let mut client_leaf_sha256 = None;

    parse_closed_object(&mut cur, |key, c| match key {
        "version" => {
            if c.read_strict_u64_int()? != 0 {
                return Err(WireErrorCode::BadRequest);
            }
            version_ok = true;
            Ok(())
        }
        "offerId" => {
            offer_id = Some(
                OfferId::from_base64url(&c.read_string()?)
                    .map_err(|_| WireErrorCode::BadRequest)?,
            );
            Ok(())
        }
        "instanceId" => {
            instance_id = Some(
                InstanceId::from_base64url(&c.read_string()?)
                    .map_err(|_| WireErrorCode::BadRequest)?,
            );
            Ok(())
        }
        "epoch" => {
            epoch = Some(
                EpochId::from_base64url(&c.read_string()?)
                    .map_err(|_| WireErrorCode::BadRequest)?,
            );
            Ok(())
        }
        "clientCaDer" => {
            let der = decode_b64url_unpadded(&c.read_string()?, 1, MAX_CA_DER_BYTES)?;
            client_ca_der = Some(der);
            Ok(())
        }
        "clientLeafSha256" => {
            let fp = CertFingerprint::from_lower_hex(&c.read_string()?)
                .map_err(|_| WireErrorCode::BadRequest)?;
            client_leaf_sha256 = Some(fp);
            Ok(())
        }
        _ => Err(WireErrorCode::BadRequest),
    })?;
    if !version_ok || !cur.is_eof() {
        return Err(WireErrorCode::BadRequest);
    }
    let offer = PairingOffer {
        offer_id: offer_id.ok_or(WireErrorCode::BadRequest)?,
        instance_id: instance_id.ok_or(WireErrorCode::BadRequest)?,
        epoch: epoch.ok_or(WireErrorCode::BadRequest)?,
        client_ca_der: client_ca_der.ok_or(WireErrorCode::BadRequest)?,
        client_leaf_sha256: client_leaf_sha256.ok_or(WireErrorCode::BadRequest)?,
    };
    offer.validate().map_err(|_| WireErrorCode::BadRequest)?;
    Ok(offer)
}

/// Encodes a [`PairingApproval`] as strict UTF-8 JSON (`<= 8192` B).
pub fn encode_pairing_approval_json(approval: &PairingApproval) -> Result<Vec<u8>, WireErrorCode> {
    approval.validate().map_err(|_| WireErrorCode::BadRequest)?;
    let mut out = String::with_capacity(384 + approval.server_ca_der.len() * 4 / 3);
    out.push_str(r#"{"version":0,"offerId":""#);
    out.push_str(&approval.offer_id.to_base64url());
    out.push_str(r#"","instanceId":""#);
    out.push_str(&approval.instance_id.to_base64url());
    out.push_str(r#"","epoch":""#);
    out.push_str(&approval.epoch.to_base64url());
    out.push_str(r#"","profileId":"#);
    push_json_str(&mut out, approval.profile_id.as_str());
    out.push_str(r#","slotId":""#);
    out.push_str(&approval.slot_id.to_base64url());
    out.push_str(r#"","grantId":""#);
    out.push_str(&approval.grant_id.to_base64url());
    out.push_str(r#"","capabilities":["#);
    for (idx, cap) in approval.capabilities.as_wire_names().iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_str(&mut out, cap);
    }
    out.push_str(r#"],"grantTtlMs":"#);
    out.push_str(&approval.grant_ttl_ms.to_string());
    out.push_str(r#","serverCaDer":""#);
    out.push_str(&encode_b64url_unpadded(&approval.server_ca_der));
    out.push_str(r#"","serverLeafSha256":""#);
    out.push_str(&approval.server_leaf_sha256.to_lower_hex());
    out.push_str(r#""}"#);
    let bytes = out.into_bytes();
    if bytes.len() > MAX_PAIRING_MATERIAL_BYTES {
        return Err(WireErrorCode::LimitExceeded);
    }
    Ok(bytes)
}

/// Decodes and validates a `PairingApproval` JSON material (`<= 8192` B).
pub fn decode_pairing_approval_json(bytes: &[u8]) -> Result<PairingApproval, WireErrorCode> {
    if bytes.len() > MAX_PAIRING_MATERIAL_BYTES {
        return Err(WireErrorCode::LimitExceeded);
    }
    let text = validate_outer_json_object(bytes)?;
    let mut cur = JsonCursor::new(text, 0);
    let mut version_ok = false;
    let mut offer_id = None;
    let mut instance_id = None;
    let mut epoch = None;
    let mut profile_id = None;
    let mut slot_id = None;
    let mut grant_id = None;
    let mut capabilities = None;
    let mut grant_ttl_ms = None;
    let mut server_ca_der = None;
    let mut server_leaf_sha256 = None;

    parse_closed_object(&mut cur, |key, c| match key {
        "version" => {
            if c.read_strict_u64_int()? != 0 {
                return Err(WireErrorCode::BadRequest);
            }
            version_ok = true;
            Ok(())
        }
        "offerId" => {
            offer_id = Some(
                OfferId::from_base64url(&c.read_string()?)
                    .map_err(|_| WireErrorCode::BadRequest)?,
            );
            Ok(())
        }
        "instanceId" => {
            instance_id = Some(
                InstanceId::from_base64url(&c.read_string()?)
                    .map_err(|_| WireErrorCode::BadRequest)?,
            );
            Ok(())
        }
        "epoch" => {
            epoch = Some(
                EpochId::from_base64url(&c.read_string()?)
                    .map_err(|_| WireErrorCode::BadRequest)?,
            );
            Ok(())
        }
        "profileId" => {
            profile_id =
                Some(ProfileId::new(c.read_string()?).map_err(|_| WireErrorCode::BadRequest)?);
            Ok(())
        }
        "slotId" => {
            slot_id = Some(
                SlotId::from_base64url(&c.read_string()?).map_err(|_| WireErrorCode::BadRequest)?,
            );
            Ok(())
        }
        "grantId" => {
            grant_id = Some(
                GrantId::from_base64url(&c.read_string()?)
                    .map_err(|_| WireErrorCode::BadRequest)?,
            );
            Ok(())
        }
        "capabilities" => {
            capabilities = Some(read_capabilities(c)?);
            Ok(())
        }
        "grantTtlMs" => {
            let v = c.read_strict_u64_int()?;
            if !(MIN_GRANT_TTL_MS..=MAX_GRANT_TTL_MS).contains(&v) {
                return Err(WireErrorCode::BadRequest);
            }
            grant_ttl_ms = Some(v);
            Ok(())
        }
        "serverCaDer" => {
            server_ca_der = Some(decode_b64url_unpadded(
                &c.read_string()?,
                1,
                MAX_CA_DER_BYTES,
            )?);
            Ok(())
        }
        "serverLeafSha256" => {
            server_leaf_sha256 = Some(
                CertFingerprint::from_lower_hex(&c.read_string()?)
                    .map_err(|_| WireErrorCode::BadRequest)?,
            );
            Ok(())
        }
        _ => Err(WireErrorCode::BadRequest),
    })?;
    if !version_ok || !cur.is_eof() {
        return Err(WireErrorCode::BadRequest);
    }
    let approval = PairingApproval {
        offer_id: offer_id.ok_or(WireErrorCode::BadRequest)?,
        instance_id: instance_id.ok_or(WireErrorCode::BadRequest)?,
        epoch: epoch.ok_or(WireErrorCode::BadRequest)?,
        profile_id: profile_id.ok_or(WireErrorCode::BadRequest)?,
        slot_id: slot_id.ok_or(WireErrorCode::BadRequest)?,
        grant_id: grant_id.ok_or(WireErrorCode::BadRequest)?,
        capabilities: capabilities.ok_or(WireErrorCode::BadRequest)?,
        grant_ttl_ms: grant_ttl_ms.ok_or(WireErrorCode::BadRequest)?,
        server_ca_der: server_ca_der.ok_or(WireErrorCode::BadRequest)?,
        server_leaf_sha256: server_leaf_sha256.ok_or(WireErrorCode::BadRequest)?,
    };
    approval.validate().map_err(|_| WireErrorCode::BadRequest)?;
    Ok(approval)
}

/// Encodes a [`BindingConfirmation`] as strict UTF-8 JSON (`<= 8192` B).
pub fn encode_binding_confirmation_json(
    binding: &BindingConfirmation,
) -> Result<Vec<u8>, WireErrorCode> {
    binding.validate().map_err(|_| WireErrorCode::BadRequest)?;
    let mut out = String::with_capacity(512);
    out.push_str(r#"{"version":0,"offerId":""#);
    out.push_str(&binding.offer_id.to_base64url());
    out.push_str(r#"","instanceId":""#);
    out.push_str(&binding.instance_id.to_base64url());
    out.push_str(r#"","epoch":""#);
    out.push_str(&binding.epoch.to_base64url());
    out.push_str(r#"","profileId":"#);
    push_json_str(&mut out, binding.profile_id.as_str());
    out.push_str(r#","slotId":""#);
    out.push_str(&binding.slot_id.to_base64url());
    out.push_str(r#"","grantId":""#);
    out.push_str(&binding.grant_id.to_base64url());
    out.push_str(r#"","bindingId":""#);
    out.push_str(&binding.binding_id.to_base64url());
    out.push_str(r#"","audience":"#);
    push_json_str(&mut out, &binding.audience);
    out.push_str(r#","baseUrl":"#);
    push_json_str(&mut out, &binding.base_url.canonical_url());
    out.push_str(r#","dialect":"#);
    push_json_str(&mut out, binding.dialect.as_str());
    out.push_str(r#","apiVersion":"#);
    match &binding.api_version {
        Some(v) => push_json_str(&mut out, v.as_str()),
        None => out.push_str("null"),
    }
    out.push_str(r#","authScheme":""#);
    out.push_str(binding.auth_scheme.as_wire_str());
    out.push_str(r#"","scope":"#);
    match &binding.scope {
        Some(s) => push_json_str(&mut out, s),
        None => out.push_str("null"),
    }
    out.push_str(r#","tlsBoundary":""#);
    out.push_str(binding.tls_boundary.as_wire_str());
    out.push('"');
    if let Some(sid) = binding.setting_id {
        out.push_str(r#","settingId":""#);
        out.push_str(&sid.to_base64url());
        out.push('"');
    }
    out.push('}');
    let bytes = out.into_bytes();
    if bytes.len() > MAX_PAIRING_MATERIAL_BYTES {
        return Err(WireErrorCode::LimitExceeded);
    }
    Ok(bytes)
}

/// Decodes and validates a `BindingConfirmation` JSON material (`<= 8192` B).
pub fn decode_binding_confirmation_json(
    bytes: &[u8],
) -> Result<BindingConfirmation, WireErrorCode> {
    if bytes.len() > MAX_PAIRING_MATERIAL_BYTES {
        return Err(WireErrorCode::LimitExceeded);
    }
    let text = validate_outer_json_object(bytes)?;
    let mut cur = JsonCursor::new(text, 0);
    let mut version_ok = false;
    let mut offer_id = None;
    let mut instance_id = None;
    let mut epoch = None;
    let mut profile_id = None;
    let mut slot_id = None;
    let mut grant_id = None;
    let mut binding_id = None;
    let mut audience = None;
    let mut base_url = None;
    let mut dialect = None;
    let mut api_version: Option<Option<VersionLabel>> = None;
    let mut auth_scheme = None;
    let mut scope: Option<Option<String>> = None;
    let mut tls_boundary = None;
    let mut setting_id = None;

    parse_closed_object(&mut cur, |key, c| match key {
        "version" => {
            if c.read_strict_u64_int()? != 0 {
                return Err(WireErrorCode::BadRequest);
            }
            version_ok = true;
            Ok(())
        }
        "offerId" => {
            offer_id = Some(
                OfferId::from_base64url(&c.read_string()?)
                    .map_err(|_| WireErrorCode::BadRequest)?,
            );
            Ok(())
        }
        "instanceId" => {
            instance_id = Some(
                InstanceId::from_base64url(&c.read_string()?)
                    .map_err(|_| WireErrorCode::BadRequest)?,
            );
            Ok(())
        }
        "epoch" => {
            epoch = Some(
                EpochId::from_base64url(&c.read_string()?)
                    .map_err(|_| WireErrorCode::BadRequest)?,
            );
            Ok(())
        }
        "profileId" => {
            profile_id =
                Some(ProfileId::new(c.read_string()?).map_err(|_| WireErrorCode::BadRequest)?);
            Ok(())
        }
        "slotId" => {
            slot_id = Some(
                SlotId::from_base64url(&c.read_string()?).map_err(|_| WireErrorCode::BadRequest)?,
            );
            Ok(())
        }
        "grantId" => {
            grant_id = Some(
                GrantId::from_base64url(&c.read_string()?)
                    .map_err(|_| WireErrorCode::BadRequest)?,
            );
            Ok(())
        }
        "bindingId" => {
            binding_id = Some(
                BindingId::from_base64url(&c.read_string()?)
                    .map_err(|_| WireErrorCode::BadRequest)?,
            );
            Ok(())
        }
        "audience" => {
            audience = Some(c.read_string()?);
            Ok(())
        }
        "baseUrl" => {
            let s = c.read_string()?;
            validate_pairing_base_url(&s)?;
            base_url =
                Some(CanonicalDestination::parse_https(&s).map_err(|_| WireErrorCode::BadRequest)?);
            Ok(())
        }
        "dialect" => {
            dialect =
                Some(ProviderId::new(c.read_string()?).map_err(|_| WireErrorCode::BadRequest)?);
            Ok(())
        }
        "apiVersion" => {
            if c.try_read_null() {
                api_version = Some(None);
            } else {
                let v =
                    VersionLabel::new(c.read_string()?).map_err(|_| WireErrorCode::BadRequest)?;
                api_version = Some(Some(v));
            }
            Ok(())
        }
        "authScheme" => {
            auth_scheme = Some(match c.read_string()?.as_str() {
                "bearer" => AuthScheme::Bearer,
                "x-api-key" => AuthScheme::XApiKey,
                "x-goog-api-key" => AuthScheme::XGoogApiKey,
                _ => return Err(WireErrorCode::BadRequest),
            });
            Ok(())
        }
        "scope" => {
            if c.try_read_null() {
                scope = Some(None);
            } else {
                scope = Some(Some(c.read_string()?));
            }
            Ok(())
        }
        "tlsBoundary" => {
            tls_boundary = Some(match c.read_string()?.as_str() {
                "direct" => TlsBoundary::Direct,
                "proxy-tunnel" => TlsBoundary::ProxyTunnel,
                "approved-termination" => TlsBoundary::ApprovedTermination,
                _ => return Err(WireErrorCode::BadRequest),
            });
            Ok(())
        }
        "settingId" => {
            setting_id = Some(
                SettingId::from_base64url(&c.read_string()?)
                    .map_err(|_| WireErrorCode::BadRequest)?,
            );
            Ok(())
        }
        _ => Err(WireErrorCode::BadRequest),
    })?;
    if !version_ok || !cur.is_eof() {
        return Err(WireErrorCode::BadRequest);
    }
    let binding = BindingConfirmation {
        offer_id: offer_id.ok_or(WireErrorCode::BadRequest)?,
        instance_id: instance_id.ok_or(WireErrorCode::BadRequest)?,
        epoch: epoch.ok_or(WireErrorCode::BadRequest)?,
        profile_id: profile_id.ok_or(WireErrorCode::BadRequest)?,
        slot_id: slot_id.ok_or(WireErrorCode::BadRequest)?,
        grant_id: grant_id.ok_or(WireErrorCode::BadRequest)?,
        binding_id: binding_id.ok_or(WireErrorCode::BadRequest)?,
        audience: audience.ok_or(WireErrorCode::BadRequest)?,
        base_url: base_url.ok_or(WireErrorCode::BadRequest)?,
        dialect: dialect.ok_or(WireErrorCode::BadRequest)?,
        api_version: api_version.ok_or(WireErrorCode::BadRequest)?,
        auth_scheme: auth_scheme.ok_or(WireErrorCode::BadRequest)?,
        scope: scope.ok_or(WireErrorCode::BadRequest)?,
        tls_boundary: tls_boundary.ok_or(WireErrorCode::BadRequest)?,
        setting_id,
    };
    binding.validate().map_err(|_| WireErrorCode::BadRequest)?;
    Ok(binding)
}

fn validate_pairing_base_url(s: &str) -> Result<(), WireErrorCode> {
    if !(9..=1024).contains(&s.len()) {
        return Err(WireErrorCode::BadRequest);
    }
    if !s.starts_with("https://") {
        return Err(WireErrorCode::BadRequest);
    }
    if s.bytes()
        .any(|b| !(0x21..=0x7e).contains(&b) || matches!(b, b'?' | b'#' | b'\\' | b'@'))
    {
        return Err(WireErrorCode::BadRequest);
    }
    let rest = &s["https://".len()..];
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return Err(WireErrorCode::BadRequest);
    }
    Ok(())
}

fn read_versions_zero(cur: &mut JsonCursor<'_>) -> Result<(), WireErrorCode> {
    cur.expect_byte(b'[')?;
    cur.enter_container()?;
    cur.skip_ws();
    if cur.read_strict_u64_int()? != 0 {
        return Err(WireErrorCode::BadRequest);
    }
    cur.skip_ws();
    cur.expect_byte(b']')?;
    cur.exit_container();
    Ok(())
}

fn read_capabilities(cur: &mut JsonCursor<'_>) -> Result<GrantCapabilities, WireErrorCode> {
    cur.expect_byte(b'[')?;
    cur.enter_container()?;
    cur.skip_ws();
    let mut caps = GrantCapabilities::empty();
    if cur.peek() == Some(b']') {
        cur.pos += 1;
        cur.exit_container();
        return Ok(caps);
    }
    let mut seen = HashSet::with_capacity(6);
    loop {
        cur.skip_ws();
        let s = cur.read_string()?;
        if !seen.insert(s.clone()) {
            return Err(WireErrorCode::BadRequest);
        }
        match s.as_str() {
            "inspect" => caps.inspect = true,
            "write" => caps.write = true,
            "renew" => caps.renew = true,
            "get_key" => caps.get_key = true,
            "preview_config" => caps.preview_config = true,
            "edit_own_settings" => caps.edit_own_settings = true,
            _ => return Err(WireErrorCode::BadRequest),
        }
        cur.skip_ws();
        match cur.peek() {
            Some(b',') => cur.pos += 1,
            Some(b']') => {
                cur.pos += 1;
                cur.exit_container();
                break;
            }
            _ => return Err(WireErrorCode::BadRequest),
        }
    }
    caps.validate().map_err(|_| WireErrorCode::BadRequest)?;
    Ok(caps)
}

// ============================================================================
// Strict Zero-AST JSON Cursor & Canonical Encoders
// ============================================================================

fn validate_outer_json_object(bytes: &[u8]) -> Result<&str, WireErrorCode> {
    if bytes.is_empty() {
        return Err(WireErrorCode::BadRequest);
    }
    // Reject UTF-8 BOM explicitly.
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(WireErrorCode::BadRequest);
    }
    // Outer bytes must be exact `{` and `}` (no leading/trailing padding or whitespace).
    if bytes.first() != Some(&b'{') || bytes.last() != Some(&b'}') {
        return Err(WireErrorCode::BadRequest);
    }
    core::str::from_utf8(bytes).map_err(|_| WireErrorCode::BadRequest)
}

fn parse_empty_object(cur: &mut JsonCursor<'_>) -> Result<(), WireErrorCode> {
    cur.expect_byte(b'{')?;
    cur.enter_container()?;
    cur.skip_ws();
    cur.expect_byte(b'}')?;
    cur.exit_container();
    if !cur.is_eof() {
        return Err(WireErrorCode::BadRequest);
    }
    Ok(())
}

fn parse_closed_object<F>(cur: &mut JsonCursor<'_>, mut on_field: F) -> Result<(), WireErrorCode>
where
    F: FnMut(&str, &mut JsonCursor<'_>) -> Result<(), WireErrorCode>,
{
    cur.expect_byte(b'{')?;
    cur.enter_container()?;
    cur.skip_ws();
    if cur.peek() == Some(b'}') {
        cur.pos += 1;
        cur.exit_container();
        return Ok(());
    }
    let mut seen = HashSet::new();
    loop {
        cur.skip_ws();
        let key = cur.read_string()?;
        if !seen.insert(key.clone()) {
            return Err(WireErrorCode::BadRequest);
        }
        cur.skip_ws();
        cur.expect_byte(b':')?;
        cur.skip_ws();
        on_field(&key, cur)?;
        cur.skip_ws();
        match cur.peek() {
            Some(b',') => cur.pos += 1,
            Some(b'}') => {
                cur.pos += 1;
                cur.exit_container();
                break;
            }
            _ => return Err(WireErrorCode::BadRequest),
        }
    }
    Ok(())
}

struct SecretDecodeStaging {
    bytes: [u8; MAX_API_KEY_LEN],
    len: usize,
}

impl SecretDecodeStaging {
    /// <summary>仅在必须展开转义时建立暂存，测试计数按线程隔离。</summary>
    fn new() -> Self {
        #[cfg(test)]
        secret_decode_tests::STAGING_COUNT.with(|count| count.set(count.get() + 1));
        Self {
            bytes: [0u8; MAX_API_KEY_LEN],
            len: 0,
        }
    }

    fn push(&mut self, b: u8) -> Result<(), WireErrorCode> {
        if !(0x21..=0x7e).contains(&b) || self.len >= MAX_API_KEY_LEN {
            return Err(WireErrorCode::BadRequest);
        }
        self.bytes[self.len] = b;
        self.len += 1;
        Ok(())
    }
}

impl Drop for SecretDecodeStaging {
    fn drop(&mut self) {
        if self.len > 0 {
            self.bytes[..self.len].zeroize();
            self.len = 0;
        }
    }
}

struct JsonCursor<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonCursor<'a> {
    const fn new(src: &'a str, initial_depth: usize) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            depth: initial_depth,
        }
    }

    const fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn enter_container(&mut self) -> Result<(), WireErrorCode> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(WireErrorCode::BadRequest);
        }
        Ok(())
    }

    fn exit_container(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), WireErrorCode> {
        if self.peek() == Some(expected) {
            self.pos += 1;
            Ok(())
        } else {
            Err(WireErrorCode::BadRequest)
        }
    }

    fn try_read_null(&mut self) -> bool {
        if self.bytes[self.pos..].starts_with(b"null") {
            self.pos += 4;
            true
        } else {
            false
        }
    }

    fn read_bool(&mut self) -> Result<bool, WireErrorCode> {
        if self.bytes[self.pos..].starts_with(b"true") {
            self.pos += 4;
            Ok(true)
        } else if self.bytes[self.pos..].starts_with(b"false") {
            self.pos += 5;
            Ok(false)
        } else {
            Err(WireErrorCode::BadRequest)
        }
    }

    fn read_strict_u64_int(&mut self) -> Result<u64, WireErrorCode> {
        let start = self.pos;
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if self
                    .peek()
                    .is_some_and(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E'))
                {
                    return Err(WireErrorCode::BadRequest);
                }
                Ok(0)
            }
            Some(b'1'..=b'9') => {
                while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                    self.pos += 1;
                }
                if self.peek().is_some_and(|b| matches!(b, b'.' | b'e' | b'E')) {
                    return Err(WireErrorCode::BadRequest);
                }
                self.src[start..self.pos]
                    .parse::<u64>()
                    .map_err(|_| WireErrorCode::BadRequest)
            }
            _ => Err(WireErrorCode::BadRequest),
        }
    }

    fn read_string(&mut self) -> Result<String, WireErrorCode> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                return Err(WireErrorCode::BadRequest);
            }
            if b == b'\\' {
                self.pos += 1;
                let ch = self.read_escape_char()?;
                out.push(ch);
            } else if b < 0x80 {
                out.push(b as char);
                self.pos += 1;
            } else {
                let ch = self.src[self.pos..]
                    .chars()
                    .next()
                    .ok_or(WireErrorCode::BadRequest)?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(WireErrorCode::BadRequest)
    }

    /// <summary>无转义时直接借用帧内字节，校验后只写入目标缓冲。</summary>
    /// Decodes a JSON string directly into a zeroizable [`SecretBuffer`] (`0x21..=0x7e`, 1..=4096 B).
    fn read_secret_api_key(&mut self) -> Result<SecretBuffer, WireErrorCode> {
        self.expect_byte(b'"')?;
        let remaining = &self.bytes[self.pos..];
        let boundary = remaining
            .iter()
            .take(MAX_API_KEY_LEN + 1)
            .position(|byte| matches!(byte, b'"' | b'\\'))
            .ok_or(WireErrorCode::BadRequest)?;
        if remaining[boundary] == b'\\' {
            return self.read_escaped_api_key();
        }
        let input = SecretInput::from_bytes(&remaining[..boundary])
            .map_err(|_| WireErrorCode::BadRequest)?;
        self.pos += boundary + 1;
        Ok(SecretBuffer::from_input(input))
    }

    /// <summary>游标仍在首字节，从头处理转义，按解码长度限额，任何返回都清理暂存。</summary>
    fn read_escaped_api_key(&mut self) -> Result<SecretBuffer, WireErrorCode> {
        let mut staging = SecretDecodeStaging::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                if staging.len == 0 {
                    return Err(WireErrorCode::BadRequest);
                }
                let input = SecretInput::from_bytes(&staging.bytes[..staging.len])
                    .map_err(|_| WireErrorCode::BadRequest)?;
                return Ok(SecretBuffer::from_input(input));
            }
            if b < 0x20 {
                return Err(WireErrorCode::BadRequest);
            }
            if b == b'\\' {
                self.pos += 1;
                let ch = self.read_escape_char()?;
                if !ch.is_ascii() {
                    return Err(WireErrorCode::BadRequest);
                }
                staging.push(ch as u8)?;
            } else {
                staging.push(b)?;
                self.pos += 1;
            }
        }
        Err(WireErrorCode::BadRequest)
    }

    fn read_escape_char(&mut self) -> Result<char, WireErrorCode> {
        let esc = self.peek().ok_or(WireErrorCode::BadRequest)?;
        self.pos += 1;
        match esc {
            b'"' => Ok('"'),
            b'\\' => Ok('\\'),
            b'/' => Ok('/'),
            b'b' => Ok('\u{0008}'),
            b'f' => Ok('\u{000C}'),
            b'n' => Ok('\n'),
            b'r' => Ok('\r'),
            b't' => Ok('\t'),
            b'u' => {
                let first = self.read_hex4()?;
                if (0xD800..=0xDBFF).contains(&first) {
                    if !self.bytes[self.pos..].starts_with(b"\\u") {
                        return Err(WireErrorCode::BadRequest);
                    }
                    self.pos += 2;
                    let second = self.read_hex4()?;
                    if !(0xDC00..=0xDFFF).contains(&second) {
                        return Err(WireErrorCode::BadRequest);
                    }
                    let cp = 0x10000
                        + (((u32::from(first) - 0xD800) << 10) | (u32::from(second) - 0xDC00));
                    char::from_u32(cp).ok_or(WireErrorCode::BadRequest)
                } else if (0xDC00..=0xDFFF).contains(&first) {
                    Err(WireErrorCode::BadRequest)
                } else {
                    char::from_u32(u32::from(first)).ok_or(WireErrorCode::BadRequest)
                }
            }
            _ => Err(WireErrorCode::BadRequest),
        }
    }

    fn read_hex4(&mut self) -> Result<u16, WireErrorCode> {
        if self.pos + 4 > self.bytes.len() {
            return Err(WireErrorCode::BadRequest);
        }
        let mut val = 0u16;
        for &b in &self.bytes[self.pos..self.pos + 4] {
            let nibble = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => return Err(WireErrorCode::BadRequest),
            };
            val = (val << 4) | nibble;
        }
        self.pos += 4;
        Ok(val)
    }

    fn skip_string(&mut self) -> Result<(), WireErrorCode> {
        self.expect_byte(b'"')?;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(());
            }
            if b < 0x20 {
                return Err(WireErrorCode::BadRequest);
            }
            if b == b'\\' {
                self.pos += 1;
                let _ = self.read_escape_char()?;
            } else {
                self.pos += 1;
            }
        }
        Err(WireErrorCode::BadRequest)
    }

    fn skip_number(&mut self) -> Result<(), WireErrorCode> {
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                    self.pos += 1;
                }
            }
            _ => return Err(WireErrorCode::BadRequest),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !self.peek().is_some_and(|b| b.is_ascii_digit()) {
                return Err(WireErrorCode::BadRequest);
            }
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        if self.peek().is_some_and(|b| matches!(b, b'e' | b'E')) {
            self.pos += 1;
            if self.peek().is_some_and(|b| matches!(b, b'+' | b'-')) {
                self.pos += 1;
            }
            if !self.peek().is_some_and(|b| b.is_ascii_digit()) {
                return Err(WireErrorCode::BadRequest);
            }
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        Ok(())
    }

    /// Structurally validates and skips one JSON value without storing string payloads.
    fn skip_value(&mut self) -> Result<(), WireErrorCode> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => {
                self.pos += 1;
                self.enter_container()?;
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    self.exit_container();
                    return Ok(());
                }
                loop {
                    self.skip_ws();
                    self.skip_string()?;
                    self.skip_ws();
                    self.expect_byte(b':')?;
                    self.skip_value()?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            self.exit_container();
                            return Ok(());
                        }
                        _ => return Err(WireErrorCode::BadRequest),
                    }
                }
            }
            Some(b'[') => {
                self.pos += 1;
                self.enter_container()?;
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    self.exit_container();
                    return Ok(());
                }
                loop {
                    self.skip_value()?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            self.exit_container();
                            return Ok(());
                        }
                        _ => return Err(WireErrorCode::BadRequest),
                    }
                }
            }
            Some(b'"') => self.skip_string(),
            Some(b't') => {
                let _ = self.read_bool()?;
                Ok(())
            }
            Some(b'f') => {
                let _ = self.read_bool()?;
                Ok(())
            }
            Some(b'n') => {
                if self.try_read_null() {
                    Ok(())
                } else {
                    Err(WireErrorCode::BadRequest)
                }
            }
            Some(b'-' | b'0'..=b'9') => self.skip_number(),
            _ => Err(WireErrorCode::BadRequest),
        }
    }
}

fn parse_u64_decimal(s: &str) -> Result<u64, WireErrorCode> {
    if s == "0" {
        return Ok(0);
    }
    parse_positive_u64(s)
}

fn parse_positive_u64(s: &str) -> Result<u64, WireErrorCode> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 20 || bytes[0] == b'0' {
        return Err(WireErrorCode::BadRequest);
    }
    if bytes.iter().any(|b| !b.is_ascii_digit()) {
        return Err(WireErrorCode::BadRequest);
    }
    s.parse::<u64>().map_err(|_| WireErrorCode::BadRequest)
}

fn parse_credential_rev(s: &str) -> Result<u64, WireErrorCode> {
    let v = parse_positive_u64(s)?;
    if v == u64::MAX {
        return Err(WireErrorCode::BadRequest);
    }
    Ok(v)
}

fn parse_setting_rev(s: &str) -> Result<u64, WireErrorCode> {
    let v = parse_u64_decimal(s)?;
    if v == u64::MAX {
        return Err(WireErrorCode::BadRequest);
    }
    Ok(v)
}

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use core::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

const B64URL_ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn encode_b64url_unpadded(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 3 <= input.len() {
        let b0 = input[i];
        let b1 = input[i + 1];
        let b2 = input[i + 2];
        out.push(B64URL_ALPHA[(b0 >> 2) as usize] as char);
        out.push(B64URL_ALPHA[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        out.push(B64URL_ALPHA[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        out.push(B64URL_ALPHA[(b2 & 0x3f) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let b0 = input[i];
        out.push(B64URL_ALPHA[(b0 >> 2) as usize] as char);
        out.push(B64URL_ALPHA[((b0 & 0x03) << 4) as usize] as char);
    } else if rem == 2 {
        let b0 = input[i];
        let b1 = input[i + 1];
        out.push(B64URL_ALPHA[(b0 >> 2) as usize] as char);
        out.push(B64URL_ALPHA[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        out.push(B64URL_ALPHA[((b1 & 0x0f) << 2) as usize] as char);
    }
    out
}

fn decode_b64url_unpadded(
    encoded: &str,
    min_bytes: usize,
    max_bytes: usize,
) -> Result<Vec<u8>, WireErrorCode> {
    let raw = encoded.as_bytes();
    if raw.is_empty() || raw.len() % 4 == 1 {
        return Err(WireErrorCode::BadRequest);
    }
    let decoded_len = (raw.len() / 4) * 3
        + match raw.len() % 4 {
            0 => 0,
            2 => 1,
            3 => 2,
            _ => unreachable!(),
        };
    if decoded_len < min_bytes || decoded_len > max_bytes {
        return Err(WireErrorCode::BadRequest);
    }
    let mut out = Vec::with_capacity(decoded_len);
    let mut i = 0;
    while i + 4 <= raw.len() {
        let v0 = b64url_val(raw[i])?;
        let v1 = b64url_val(raw[i + 1])?;
        let v2 = b64url_val(raw[i + 2])?;
        let v3 = b64url_val(raw[i + 3])?;
        out.push((v0 << 2) | (v1 >> 4));
        out.push((v1 << 4) | (v2 >> 2));
        out.push((v2 << 6) | v3);
        i += 4;
    }
    match raw.len() - i {
        0 => {}
        2 => {
            let v0 = b64url_val(raw[i])?;
            let v1 = b64url_val(raw[i + 1])?;
            // Enforce canonical unpadded base64url: low 4 bits must be zero.
            if v1 & 0x0f != 0 {
                return Err(WireErrorCode::BadRequest);
            }
            out.push((v0 << 2) | (v1 >> 4));
        }
        3 => {
            let v0 = b64url_val(raw[i])?;
            let v1 = b64url_val(raw[i + 1])?;
            let v2 = b64url_val(raw[i + 2])?;
            // Enforce canonical unpadded base64url: low 2 bits must be zero.
            if v2 & 0x03 != 0 {
                return Err(WireErrorCode::BadRequest);
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        }
        _ => return Err(WireErrorCode::BadRequest),
    }
    Ok(out)
}

fn b64url_val(b: u8) -> Result<u8, WireErrorCode> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'-' => Ok(62),
        b'_' => Ok(63),
        _ => Err(WireErrorCode::BadRequest),
    }
}

#[cfg(test)]
mod secret_decode_tests {
    use std::cell::Cell;

    use super::{JsonCursor, MAX_API_KEY_LEN, WireErrorCode};

    thread_local! {
        pub(super) static STAGING_COUNT: Cell<usize> = const { Cell::new(0) };
    }

    /// <summary>直接区分原帧借用与临时区解码，验证首个转义前后的数据和游标边界。</summary>
    #[test]
    fn only_escaped_keys_use_decode_staging() {
        STAGING_COUNT.set(0);
        let maximum = format!(r#""{}","#, "A".repeat(MAX_API_KEY_LEN));
        let mut plain = JsonCursor::new(&maximum, 0);
        assert_eq!(plain.read_secret_api_key().unwrap().len(), MAX_API_KEY_LEN);
        assert_eq!(plain.peek(), Some(b','));
        let mut invalid = JsonCursor::new(r#""bad value""#, 0);
        assert!(matches!(
            invalid.read_secret_api_key(),
            Err(WireErrorCode::BadRequest)
        ));
        assert_eq!(STAGING_COUNT.get(), 0);

        let mut escaped = JsonCursor::new(r#""a\u0042c","#, 0);
        assert_eq!(escaped.read_secret_api_key().unwrap().len(), 3);
        assert_eq!(escaped.peek(), Some(b','));
        assert_eq!(STAGING_COUNT.get(), 1);
    }
}
