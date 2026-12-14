use keyscout_types::{
    AcquireMode, CredentialRev, Id16, LeaseTtl, Method, ModelOperations, PageLimit,
    ProviderModelId, RequestId, Rev, Seq, SettingLabel, SettingRev, SettingsCursor, Target,
};

use crate::frame::{FrameBuffer, Overflow};

/// A borrowed API key checked against `[!-~]{1,4096}`. Never copied except into a
/// [`FrameBuffer`], and never shown by `Debug`.
#[derive(Clone, Copy)]
pub struct ApiKeyRef<'a>(&'a [u8]);

impl<'a> ApiKeyRef<'a> {
    pub const MAX_BYTES: usize = 4_096;

    /// # Errors
    /// [`keyscout_types::ValueError::Invalid`] when empty, too long, or outside visible ASCII.
    pub fn new(key: &'a [u8]) -> Result<Self, keyscout_types::ValueError> {
        if key.is_empty()
            || key.len() > Self::MAX_BYTES
            || !key.iter().all(|b| matches!(b, b'!'..=b'~'))
        {
            return Err(keyscout_types::ValueError::Invalid);
        }
        Ok(Self(key))
    }

    /// Rebuilds a key that already passed [`Self::new`].
    pub(crate) const fn from_checked(key: &'a [u8]) -> Self {
        Self(key)
    }

    pub(crate) const fn as_bytes(self) -> &'a [u8] {
        self.0
    }
}

impl core::fmt::Debug for ApiKeyRef<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ApiKeyRef(..)")
    }
}

/// One `UpdateOwnSetting` change.
#[derive(Clone, Copy, Debug)]
pub enum SettingChange<'a> {
    Rename {
        label: &'a SettingLabel,
    },
    AddModel {
        provider_model_id: &'a ProviderModelId,
        label: &'a SettingLabel,
        operations: ModelOperations,
    },
    RenameModel {
        model_entry_id: Id16,
        label: &'a SettingLabel,
    },
    SetModelEnabled {
        model_entry_id: Id16,
        enabled: bool,
    },
    RemoveModel {
        model_entry_id: Id16,
    },
}

/// A request body for one of the fourteen methods. All values are already validated.
#[derive(Clone, Copy, Debug)]
pub enum Request<'a> {
    BindTarget,
    GetSlot,
    GetKey {
        read_id: Id16,
        expected_credential_rev: CredentialRev,
    },
    Acquire {
        seq: Seq,
        if_rev: Rev,
        mode: AcquireMode,
        ttl: LeaseTtl,
        api_key: ApiKeyRef<'a>,
    },
    Rotate {
        seq: Seq,
        if_rev: Rev,
        lease_id: Id16,
        api_key: ApiKeyRef<'a>,
    },
    Renew {
        seq: Seq,
        if_rev: Rev,
        lease_id: Id16,
        ttl: LeaseTtl,
    },
    Release {
        seq: Seq,
        if_rev: Rev,
        lease_id: Id16,
    },
    GetOperation {
        seq: Seq,
    },
    ListSettings {
        cursor: Option<&'a SettingsCursor>,
        limit: PageLimit,
    },
    PreviewConfig {
        setting_id: Id16,
    },
    ListSettingModels {
        setting_id: Id16,
        cursor: Option<&'a SettingsCursor>,
        limit: PageLimit,
    },
    CreateSetting {
        seq: Seq,
        if_rev: Rev,
        label: &'a SettingLabel,
    },
    CopySetting {
        seq: Seq,
        if_rev: Rev,
        setting_id: Id16,
        if_setting_rev: SettingRev,
        label: &'a SettingLabel,
    },
    UpdateOwnSetting {
        seq: Seq,
        if_rev: Rev,
        setting_id: Id16,
        if_setting_rev: SettingRev,
        change: SettingChange<'a>,
    },
}

impl Request<'_> {
    #[must_use]
    pub const fn method(&self) -> Method {
        match self {
            Self::BindTarget => Method::BindTarget,
            Self::GetSlot => Method::GetSlot,
            Self::GetKey { .. } => Method::GetKey,
            Self::Acquire { .. } => Method::Acquire,
            Self::Rotate { .. } => Method::Rotate,
            Self::Renew { .. } => Method::Renew,
            Self::Release { .. } => Method::Release,
            Self::GetOperation { .. } => Method::GetOperation,
            Self::ListSettings { .. } => Method::ListSettings,
            Self::PreviewConfig { .. } => Method::PreviewConfig,
            Self::ListSettingModels { .. } => Method::ListSettingModels,
            Self::CreateSetting { .. } => Method::CreateSetting,
            Self::CopySetting { .. } => Method::CopySetting,
            Self::UpdateOwnSetting { .. } => Method::UpdateOwnSetting,
        }
    }

    /// The write sequence number, for the seven write methods and `GetOperation`.
    #[must_use]
    pub const fn seq(&self) -> Option<Seq> {
        match self {
            Self::Acquire { seq, .. }
            | Self::Rotate { seq, .. }
            | Self::Renew { seq, .. }
            | Self::Release { seq, .. }
            | Self::GetOperation { seq }
            | Self::CreateSetting { seq, .. }
            | Self::CopySetting { seq, .. }
            | Self::UpdateOwnSetting { seq, .. } => Some(*seq),
            _ => None,
        }
    }
}

/// Encoding failed; the buffer has been wiped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EncodeError {
    /// The body would exceed 16 384 bytes. Unreachable with validated values; kept as a guard.
    TooLarge,
}

impl core::fmt::Display for EncodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("request body exceeds the keyfabric/0 frame limit")
    }
}

impl std::error::Error for EncodeError {}

/// Encodes one request frame into `out`, replacing (and wiping) what it held.
///
/// Member order is fixed for readability only; the host must not depend on it.
///
/// # Errors
/// [`EncodeError::TooLarge`] if the body would not fit; `out` is then empty.
pub fn encode_request(
    id: RequestId,
    target: &Target,
    request: &Request<'_>,
    out: &mut FrameBuffer,
) -> Result<(), EncodeError> {
    out.begin();
    let written = Writer { out }
        .request(id, target, request)
        .and_then(|()| out.finish());
    if written.is_err() {
        out.clear();
        return Err(EncodeError::TooLarge);
    }
    Ok(())
}

struct Writer<'b> {
    out: &'b mut FrameBuffer,
}

type W = Result<(), Overflow>;

impl Writer<'_> {
    fn request(mut self, id: RequestId, target: &Target, request: &Request<'_>) -> W {
        self.raw(b"{\"id\":")?;
        self.decimal(id.get())?;
        self.raw(b",\"method\":\"")?;
        self.raw(request.method().wire_name().as_bytes())?;
        self.raw(b"\",\"instanceId\":")?;
        self.id(target.instance_id)?;
        self.raw(b",\"epoch\":")?;
        self.id(target.epoch)?;
        self.raw(b",\"profileId\":")?;
        self.string(target.profile_id.as_str().as_bytes())?;
        self.raw(b",\"slotId\":")?;
        self.id(target.slot_id)?;
        self.raw(b",\"grantId\":")?;
        self.id(target.grant_id)?;
        self.raw(b",\"params\":{")?;
        self.params(request)?;
        self.raw(b"}}")
    }

    fn params(&mut self, request: &Request<'_>) -> W {
        match *request {
            Request::BindTarget | Request::GetSlot => Ok(()),
            Request::GetKey {
                read_id,
                expected_credential_rev,
            } => {
                self.key_first("readId")?;
                self.id(read_id)?;
                self.key("expectedCredentialRev")?;
                self.decimal(expected_credential_rev.get())
            }
            Request::Acquire {
                seq,
                if_rev,
                mode,
                ttl,
                api_key,
            } => {
                self.write_head(seq, if_rev)?;
                self.key("mode")?;
                self.string(mode.wire_name().as_bytes())?;
                self.key("ttlMs")?;
                self.integer(u64::from(ttl.as_millis()))?;
                self.key("apiKey")?;
                self.string(api_key.0)
            }
            Request::Rotate {
                seq,
                if_rev,
                lease_id,
                api_key,
            } => {
                self.write_head(seq, if_rev)?;
                self.key("leaseId")?;
                self.id(lease_id)?;
                self.key("apiKey")?;
                self.string(api_key.0)
            }
            Request::Renew {
                seq,
                if_rev,
                lease_id,
                ttl,
            } => {
                self.write_head(seq, if_rev)?;
                self.key("leaseId")?;
                self.id(lease_id)?;
                self.key("ttlMs")?;
                self.integer(u64::from(ttl.as_millis()))
            }
            Request::Release {
                seq,
                if_rev,
                lease_id,
            } => {
                self.write_head(seq, if_rev)?;
                self.key("leaseId")?;
                self.id(lease_id)
            }
            Request::GetOperation { seq } => {
                self.key_first("seq")?;
                self.decimal(seq.get())
            }
            Request::ListSettings { cursor, limit } => self.page(cursor, limit, false),
            Request::PreviewConfig { setting_id } => {
                self.key_first("settingId")?;
                self.id(setting_id)
            }
            Request::ListSettingModels {
                setting_id,
                cursor,
                limit,
            } => {
                self.key_first("settingId")?;
                self.id(setting_id)?;
                self.page(cursor, limit, true)
            }
            Request::CreateSetting { seq, if_rev, label } => {
                self.write_head(seq, if_rev)?;
                self.key("label")?;
                self.string(label.as_str().as_bytes())
            }
            Request::CopySetting {
                seq,
                if_rev,
                setting_id,
                if_setting_rev,
                label,
            } => {
                self.setting_head(seq, if_rev, setting_id, if_setting_rev)?;
                self.key("label")?;
                self.string(label.as_str().as_bytes())
            }
            Request::UpdateOwnSetting {
                seq,
                if_rev,
                setting_id,
                if_setting_rev,
                change,
            } => {
                self.setting_head(seq, if_rev, setting_id, if_setting_rev)?;
                self.key("change")?;
                self.change(change)
            }
        }
    }

    fn write_head(&mut self, seq: Seq, if_rev: Rev) -> W {
        self.key_first("seq")?;
        self.decimal(seq.get())?;
        self.key("ifRev")?;
        self.decimal(if_rev.0)
    }

    fn setting_head(
        &mut self,
        seq: Seq,
        if_rev: Rev,
        setting_id: Id16,
        if_setting_rev: SettingRev,
    ) -> W {
        self.write_head(seq, if_rev)?;
        self.key("settingId")?;
        self.id(setting_id)?;
        self.key("ifSettingRev")?;
        self.decimal(if_setting_rev.get())
    }

    fn page(&mut self, cursor: Option<&SettingsCursor>, limit: PageLimit, after: bool) -> W {
        if after {
            self.key("cursor")?;
        } else {
            self.key_first("cursor")?;
        }
        match cursor {
            Some(c) => self.string(c.as_str().as_bytes())?,
            None => self.raw(b"null")?,
        }
        self.key("limit")?;
        self.integer(u64::from(limit.get()))
    }

    fn change(&mut self, change: SettingChange<'_>) -> W {
        self.raw(b"{\"kind\":")?;
        match change {
            SettingChange::Rename { label } => {
                self.string(b"rename")?;
                self.key("label")?;
                self.string(label.as_str().as_bytes())?;
            }
            SettingChange::AddModel {
                provider_model_id,
                label,
                operations,
            } => {
                self.string(b"addModel")?;
                self.key("providerModelId")?;
                self.string(provider_model_id.as_str().as_bytes())?;
                self.key("label")?;
                self.string(label.as_str().as_bytes())?;
                self.key("operations")?;
                self.raw(b"[")?;
                for (i, op) in operations.iter().enumerate() {
                    if i > 0 {
                        self.raw(b",")?;
                    }
                    self.string(op.wire_name().as_bytes())?;
                }
                self.raw(b"]")?;
            }
            SettingChange::RenameModel {
                model_entry_id,
                label,
            } => {
                self.string(b"renameModel")?;
                self.key("modelEntryId")?;
                self.id(model_entry_id)?;
                self.key("label")?;
                self.string(label.as_str().as_bytes())?;
            }
            SettingChange::SetModelEnabled {
                model_entry_id,
                enabled,
            } => {
                self.string(b"setModelEnabled")?;
                self.key("modelEntryId")?;
                self.id(model_entry_id)?;
                self.key("enabled")?;
                self.raw(if enabled { b"true" } else { b"false" })?;
            }
            SettingChange::RemoveModel { model_entry_id } => {
                self.string(b"removeModel")?;
                self.key("modelEntryId")?;
                self.id(model_entry_id)?;
            }
        }
        self.raw(b"}")
    }

    fn key_first(&mut self, name: &str) -> W {
        self.raw(b"\"")?;
        self.raw(name.as_bytes())?;
        self.raw(b"\":")
    }

    fn key(&mut self, name: &str) -> W {
        self.raw(b",")?;
        self.key_first(name)
    }

    fn id(&mut self, id: Id16) -> W {
        self.raw(b"\"")?;
        self.raw(&id.to_wire())?;
        self.raw(b"\"")
    }

    /// Canonical decimal in a JSON string, as every `u64` field on the wire.
    fn decimal(&mut self, value: u64) -> W {
        self.raw(b"\"")?;
        self.integer(value)?;
        self.raw(b"\"")
    }

    /// A bare JSON integer (`ttlMs`, `limit`).
    fn integer(&mut self, value: u64) -> W {
        let mut digits = [0u8; 20];
        let mut at = digits.len();
        let mut v = value;
        loop {
            at -= 1;
            digits[at] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        self.raw(&digits[at..])
    }

    /// A JSON string of already-validated text. Validation excludes every control character,
    /// so only `"` and `\` need escaping; all other bytes, including non-ASCII UTF-8, pass through.
    fn string(&mut self, text: &[u8]) -> W {
        self.raw(b"\"")?;
        let mut start = 0;
        for (i, &b) in text.iter().enumerate() {
            if b == b'"' || b == b'\\' {
                self.raw(&text[start..i])?;
                self.raw(if b == b'"' { b"\\\"" } else { b"\\\\" })?;
                start = i + 1;
            }
        }
        self.raw(&text[start..])?;
        self.raw(b"\"")
    }

    fn raw(&mut self, data: &[u8]) -> W {
        self.out.push(data)
    }
}
