//! `credential-responses-4` decoding, judged against the request the session is waiting on.
//!
//! Rules come from `Docs/Contracts/0/credential-responses.md`, `slot-snapshot.md`,
//! `settings.md` and `get-key.md`. A reply that breaks any of them, or does not correlate
//! with the pending request, is [`DecodeError::Invalid`]; the session must then treat the
//! request's outcome as unknown, never as a refusal.

use keyscout_types::{
    Capabilities, Capability, CatalogEvidence, CredentialRelation, CredentialRev, DisplayText,
    ErrorCode, Id16, ModelOperation, ModelOperations, OwnerRelation, PageLimit, ProfileId,
    ProviderModelId, RequestId, Seq, SettingLabel, SettingRev, SettingsCursor, SlotState, Target,
    VersionLabel,
};

use crate::frame::MAX_BODY_BYTES;
use crate::json::{Doc, Invalid, NodeId, Parser};
use crate::request::{Request, SettingChange};
use crate::reveal::RevealBuffer;

/// Largest UTF-8 JSON text of one settings or models page `result`.
pub const MAX_PAGE_RESULT_BYTES: usize = 12_288;
/// Largest `remainingMs` in a lease projection.
pub const MAX_REMAINING_MS: u32 = 900_000;

/// Why a reply was refused. Carries no copy of the frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecodeError {
    /// The length prefix declares more than 16 384 body bytes; the body was not read.
    TooLarge,
    /// Framing, JSON, schema, range or correlation failure.
    Invalid,
}

impl core::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "response frame exceeds the keyfabric/0 limit",
            Self::Invalid => "response violates keyfabric/0 or does not match the pending request",
        })
    }
}

impl std::error::Error for DecodeError {}

impl From<Invalid> for DecodeError {
    fn from(_: Invalid) -> Self {
        Self::Invalid
    }
}

type R<T> = Result<T, DecodeError>;

/// Which write a result belongs to. `GetOperation` replies are read through the original.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WriteKind {
    Acquire,
    Rotate,
    Renew,
    Release,
    CreateSetting,
    CopySetting { source: Id16 },
    UpdateOwnSetting { setting_id: Id16, adds_model: bool },
}

#[derive(Clone, Copy, Debug)]
struct Page {
    limit: PageLimit,
    cursor: Option<SettingsCursor>,
}

#[derive(Clone, Copy, Debug)]
enum Expect {
    Bind,
    Slot(Target),
    Key(CredentialRev),
    List(Page),
    Preview(Id16),
    ListModels(Id16, Page),
    Write(WriteKind, Seq),
    Query(WriteKind, Seq),
}

/// The request a reply must answer: its connection `id` and everything needed to read the
/// result. Holds no secret.
#[derive(Clone, Copy, Debug)]
pub struct Pending {
    id: RequestId,
    expect: Expect,
}

/// [`Pending`] could not be built from the given request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PendingError {
    /// `GetOperation` must be built with [`Pending::for_query`].
    NeedsOriginalWrite,
    /// The request passed as the original is not one of the seven writes.
    NotAWrite,
}

impl Pending {
    /// Pending state for a just-sent request other than `GetOperation`.
    ///
    /// # Errors
    /// [`PendingError::NeedsOriginalWrite`] for `GetOperation`.
    pub fn new(
        id: RequestId,
        target: &Target,
        request: &Request<'_>,
    ) -> Result<Self, PendingError> {
        let expect = match *request {
            Request::BindTarget => Expect::Bind,
            Request::GetSlot => Expect::Slot(*target),
            Request::GetKey {
                expected_credential_rev,
                ..
            } => Expect::Key(expected_credential_rev),
            Request::ListSettings { cursor, limit } => Expect::List(Page {
                limit,
                cursor: cursor.copied(),
            }),
            Request::PreviewConfig { setting_id } => Expect::Preview(setting_id),
            Request::ListSettingModels {
                setting_id,
                cursor,
                limit,
            } => Expect::ListModels(
                setting_id,
                Page {
                    limit,
                    cursor: cursor.copied(),
                },
            ),
            Request::GetOperation { .. } => return Err(PendingError::NeedsOriginalWrite),
            ref write => {
                let (kind, seq) = write_kind(write).ok_or(PendingError::NotAWrite)?;
                Expect::Write(kind, seq)
            }
        };
        Ok(Self { id, expect })
    }

    /// Pending state for `GetOperation` asking about `original`'s `seq`. The wire request
    /// only carries the `seq`; the original method and parameters stay here to interpret
    /// a retained receipt (`write-recovery.md`).
    ///
    /// # Errors
    /// [`PendingError::NotAWrite`] if `original` is not one of the seven writes.
    pub fn for_query(id: RequestId, original: &Request<'_>) -> Result<Self, PendingError> {
        let (kind, seq) = write_kind(original).ok_or(PendingError::NotAWrite)?;
        Ok(Self {
            id,
            expect: Expect::Query(kind, seq),
        })
    }

    #[must_use]
    pub const fn id(&self) -> RequestId {
        self.id
    }

    /// The same expectation for a request sent with another `id`.
    pub(crate) const fn with_id(self, id: RequestId) -> Self {
        Self { id, ..self }
    }
}

fn write_kind(request: &Request<'_>) -> Option<(WriteKind, Seq)> {
    Some(match *request {
        Request::Acquire { seq, .. } => (WriteKind::Acquire, seq),
        Request::Rotate { seq, .. } => (WriteKind::Rotate, seq),
        Request::Renew { seq, .. } => (WriteKind::Renew, seq),
        Request::Release { seq, .. } => (WriteKind::Release, seq),
        Request::CreateSetting { seq, .. } => (WriteKind::CreateSetting, seq),
        Request::CopySetting {
            seq, setting_id, ..
        } => (WriteKind::CopySetting { source: setting_id }, seq),
        Request::UpdateOwnSetting {
            seq,
            setting_id,
            change,
            ..
        } => (
            WriteKind::UpdateOwnSetting {
                setting_id,
                adds_model: matches!(change, SettingChange::AddModel { .. }),
            },
            seq,
        ),
        _ => return None,
    })
}

/// A decoded, correlated reply.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Response {
    /// A top-level error allowed for this method.
    Error(ErrorCode),
    Bound,
    Slot(Box<SlotSnapshot>),
    /// The key is in the caller's [`RevealBuffer`].
    KeyRead {
        credential_rev: CredentialRev,
    },
    /// A write's own reply, or a `GetOperation` reply about it.
    Write(WriteStatus),
    SettingsPage(SettingsPage),
    Setting(SettingView),
    ModelsPage(ModelsPage),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WriteStatus {
    /// The host decided the write; the current state must be read separately.
    Complete(Outcome),
    /// `GetOperation` only: the `seq` was not accepted (yet).
    NotSeen,
    /// `GetOperation` only: accepted once, result no longer retained.
    OutcomeExpired,
}

/// The original decision recorded for an accepted write.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// Accepted but the CAS or lease precondition failed. The `seq` is consumed.
    Conflict,
    Acquired {
        rev: u64,
        lease_id: Id16,
    },
    /// `Rotate`, `Renew` or `Release`.
    Revised {
        rev: u64,
    },
    /// `CreateSetting` or `CopySetting`; the new draft starts at setting version 0.
    SettingCreated {
        setting_id: Id16,
    },
    UpdatedSetting {
        setting_id: Id16,
        setting_rev: u64,
        /// Present exactly when the change was `addModel`.
        model_entry_id: Option<Id16>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeaseView {
    Own { lease_id: Id16, remaining_ms: u32 },
    Other { remaining_ms: u32 },
}

/// Non-secret slot snapshot (`slot-snapshot.md`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SlotSnapshot {
    pub instance_id: Id16,
    pub epoch: Id16,
    pub profile_id: ProfileId,
    pub slot_id: Id16,
    pub application_id: ProfileId,
    pub display_name: Option<DisplayText>,
    pub application_version: Option<VersionLabel>,
    pub keynexus_sdk_version: Option<VersionLabel>,
    pub slot_label: Option<DisplayText>,
    pub provider_id: ProfileId,
    pub endpoint_id: ProfileId,
    pub state: SlotState,
    pub rev: u64,
    pub policy_rev: u64,
    pub credential_rev: Option<CredentialRev>,
    pub last_admitted_credential_rev: Option<CredentialRev>,
    pub capabilities: Capabilities,
    pub external_writes_allowed: bool,
    pub lease: Option<LeaseView>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SettingBinding {
    pub binding_id: Id16,
    pub provider_id: ProfileId,
    pub endpoint_id: ProfileId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SettingView {
    pub setting_id: Id16,
    pub setting_rev: SettingRev,
    pub owner: OwnerRelation,
    pub binding: Option<SettingBinding>,
    pub credential_relation: CredentialRelation,
    pub label: SettingLabel,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ModelView {
    pub model_entry_id: Id16,
    pub provider_model_id: ProviderModelId,
    pub label: SettingLabel,
    pub operations: ModelOperations,
    pub enabled: bool,
    pub catalog_evidence: CatalogEvidence,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SettingsPage {
    pub items: Vec<SettingView>,
    pub next_cursor: Option<SettingsCursor>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelsPage {
    pub setting_id: Id16,
    pub items: Vec<ModelView>,
    pub next_cursor: Option<SettingsCursor>,
}

/// Reusable decoder. Keeps its parse tables between replies.
#[derive(Default)]
pub struct ResponseDecoder {
    parser: Parser,
}

impl core::fmt::Debug for ResponseDecoder {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ResponseDecoder")
    }
}

impl ResponseDecoder {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Decodes one complete frame (4-byte length prefix plus body) as the reply to `pending`.
    ///
    /// `reveal` is only written for a `GetKey` reply: it is cleared first, receives the key
    /// only when the whole reply is valid, and is cleared again otherwise. The caller owns
    /// the frame bytes and must wipe them after a `GetKey` reply.
    ///
    /// # Errors
    /// See [`DecodeError`].
    pub fn decode(
        &mut self,
        frame: &[u8],
        pending: &Pending,
        reveal: &mut RevealBuffer,
    ) -> R<Response> {
        let is_key = matches!(pending.expect, Expect::Key(_));
        if is_key {
            reveal.clear();
        }
        let result = self.decode_inner(frame, pending, Some(reveal));
        if is_key && !matches!(result, Ok(Response::KeyRead { .. })) {
            reveal.clear();
        }
        result
    }

    /// Decodes a non-`GetKey` reply frame without allocating or passing a [`RevealBuffer`].
    pub(crate) fn decode_non_key(&mut self, frame: &[u8], pending: &Pending) -> R<Response> {
        self.decode_inner(frame, pending, None)
    }

    fn decode_inner(
        &mut self,
        frame: &[u8],
        pending: &Pending,
        reveal: Option<&mut RevealBuffer>,
    ) -> R<Response> {
        let (prefix, body) = frame.split_at_checked(4).ok_or(DecodeError::Invalid)?;
        let declared = u32::from_be_bytes(prefix.try_into().map_err(|_| DecodeError::Invalid)?);
        if declared as usize > MAX_BODY_BYTES {
            return Err(DecodeError::TooLarge);
        }
        if declared as usize != body.len() {
            return Err(DecodeError::Invalid);
        }
        let (doc, root) = self.parser.parse(body)?;
        let r = Reader { doc: &doc };
        let [id, result, error] =
            doc.exact(root, [("id", true), ("result", false), ("error", false)])?;
        if r.positive(id.ok_or(Invalid)?)? != pending.id.get() {
            return Err(DecodeError::Invalid);
        }
        match (result, error) {
            (Some(result), None) => r.result(result, &pending.expect, reveal),
            (None, Some(error)) => r.top_level_error(error, &pending.expect),
            _ => Err(DecodeError::Invalid),
        }
    }
}

struct Reader<'d, 'p, 'f> {
    doc: &'d Doc<'p, 'f>,
}

impl Reader<'_, '_, '_> {
    // ---- scalar readers -------------------------------------------------------------

    /// Canonical decimal string `0|[1-9][0-9]{0,19}` within `u64`.
    fn decimal(&self, id: NodeId) -> R<u64> {
        let (bytes, len) = self.doc.small_str::<20>(id)?;
        let digits = &bytes[..len];
        if digits.is_empty() || (digits[0] == b'0' && len > 1) {
            return Err(DecodeError::Invalid);
        }
        let mut value = 0u64;
        for &d in digits {
            if !d.is_ascii_digit() {
                return Err(DecodeError::Invalid);
            }
            value = value
                .checked_mul(10)
                .and_then(|v| v.checked_add(u64::from(d - b'0')))
                .ok_or(DecodeError::Invalid)?;
        }
        Ok(value)
    }

    fn positive(&self, id: NodeId) -> R<u64> {
        match self.decimal(id)? {
            0 => Err(DecodeError::Invalid),
            v => Ok(v),
        }
    }

    /// `slotRev` / `settingRev`: `0..=u64::MAX - 1`.
    fn version(&self, id: NodeId) -> R<u64> {
        match self.decimal(id)? {
            u64::MAX => Err(DecodeError::Invalid),
            v => Ok(v),
        }
    }

    /// `admittedRev`: `1..=u64::MAX - 1`.
    fn admitted(&self, id: NodeId) -> R<u64> {
        match self.version(id)? {
            0 => Err(DecodeError::Invalid),
            v => Ok(v),
        }
    }

    fn id16(&self, id: NodeId) -> R<Id16> {
        let (bytes, len) = self.doc.small_str::<22>(id)?;
        let text = core::str::from_utf8(&bytes[..len]).map_err(|_| DecodeError::Invalid)?;
        Id16::parse_wire(text).map_err(|_| DecodeError::Invalid)
    }

    fn text<const N: usize, T>(
        &self,
        id: NodeId,
        make: fn(&str) -> Result<T, keyscout_types::ValueError>,
    ) -> R<T> {
        let (bytes, len) = self.doc.small_str::<N>(id)?;
        let text = core::str::from_utf8(&bytes[..len]).map_err(|_| DecodeError::Invalid)?;
        make(text).map_err(|_| DecodeError::Invalid)
    }

    fn label(&self, id: NodeId) -> R<ProfileId> {
        self.text::<64, _>(id, ProfileId::new)
    }

    fn nullable<T>(&self, id: NodeId, read: impl FnOnce(NodeId) -> R<T>) -> R<Option<T>> {
        if self.doc.is_null(id) {
            Ok(None)
        } else {
            read(id).map(Some)
        }
    }

    fn one_of<T: Copy>(&self, id: NodeId, choices: &[(&str, T)]) -> R<T> {
        choices
            .iter()
            .find(|(name, _)| self.doc.str_eq(id, name))
            .map(|(_, v)| *v)
            .ok_or(DecodeError::Invalid)
    }

    fn cursor(&self, id: NodeId) -> R<Option<SettingsCursor>> {
        self.nullable(id, |n| self.text::<256, _>(n, SettingsCursor::new))
    }

    // ---- envelope -------------------------------------------------------------------

    fn top_level_error(&self, error: NodeId, expect: &Expect) -> R<Response> {
        let [code] = self.doc.exact(error, [("code", true)])?;
        let code = self.one_of(
            code.ok_or(Invalid)?,
            &ErrorCode::ALL.map(|c| (c.wire_name(), c)),
        )?;
        let allowed = match code {
            ErrorCode::BadRequest
            | ErrorCode::Forbidden
            | ErrorCode::Busy
            | ErrorCode::LimitExceeded
            | ErrorCode::Unavailable => true,
            ErrorCode::SeqGap => matches!(expect, Expect::Write(..) | Expect::Query(..)),
            ErrorCode::SeqReuse | ErrorCode::OutcomeExpired => matches!(expect, Expect::Write(..)),
            ErrorCode::CursorStale => matches!(
                expect,
                Expect::List(Page {
                    cursor: Some(_),
                    ..
                }) | Expect::ListModels(
                    _,
                    Page {
                        cursor: Some(_),
                        ..
                    }
                )
            ),
            ErrorCode::Conflict => false,
        };
        if allowed {
            Ok(Response::Error(code))
        } else {
            Err(DecodeError::Invalid)
        }
    }

    fn result(
        &self,
        result: NodeId,
        expect: &Expect,
        reveal: Option<&mut RevealBuffer>,
    ) -> R<Response> {
        match *expect {
            Expect::Bind => {
                self.doc.exact::<0>(result, [])?;
                Ok(Response::Bound)
            }
            Expect::Slot(target) => self
                .slot(result, &target)
                .map(|s| Response::Slot(Box::new(s))),
            Expect::Key(expected) => {
                let reveal = reveal.ok_or(DecodeError::Invalid)?;
                self.key_read(result, expected, reveal)
            }
            Expect::List(page) => {
                self.page_budget(result)?;
                let [items, next] = self
                    .doc
                    .exact(result, [("items", true), ("nextCursor", true)])?;
                let (items, next_cursor) = self.page(
                    items.ok_or(Invalid)?,
                    next.ok_or(Invalid)?,
                    &page,
                    |n| self.setting(n),
                    |s| s.setting_id,
                )?;
                Ok(Response::SettingsPage(SettingsPage { items, next_cursor }))
            }
            Expect::Preview(setting_id) => {
                let view = self.setting(result)?;
                if view.setting_id != setting_id {
                    return Err(DecodeError::Invalid);
                }
                Ok(Response::Setting(view))
            }
            Expect::ListModels(setting_id, page) => {
                self.page_budget(result)?;
                let [id, items, next] = self.doc.exact(
                    result,
                    [("settingId", true), ("items", true), ("nextCursor", true)],
                )?;
                if self.id16(id.ok_or(Invalid)?)? != setting_id {
                    return Err(DecodeError::Invalid);
                }
                let (items, next_cursor) = self.page(
                    items.ok_or(Invalid)?,
                    next.ok_or(Invalid)?,
                    &page,
                    |n| self.model(n),
                    |m| m.model_entry_id,
                )?;
                Ok(Response::ModelsPage(ModelsPage {
                    setting_id,
                    items,
                    next_cursor,
                }))
            }
            Expect::Write(kind, seq) => self.operation(result, kind, seq, false),
            Expect::Query(kind, seq) => self.operation(result, kind, seq, true),
        }
    }

    // ---- GetKey ---------------------------------------------------------------------

    fn key_read(
        &self,
        result: NodeId,
        expected: CredentialRev,
        reveal: &mut RevealBuffer,
    ) -> R<Response> {
        let [rev, key] = self
            .doc
            .exact(result, [("credentialRev", true), ("apiKey", true)])?;
        if self.admitted(rev.ok_or(Invalid)?)? != expected.get() {
            return Err(DecodeError::Invalid);
        }
        let space = reveal.space();
        let len = self.doc.decode_into(key.ok_or(Invalid)?, space)?;
        if len == 0 || !space[..len].iter().all(|b| matches!(b, b'!'..=b'~')) {
            return Err(DecodeError::Invalid);
        }
        reveal.set_len(len);
        Ok(Response::KeyRead {
            credential_rev: expected,
        })
    }

    // ---- GetSlot --------------------------------------------------------------------

    fn slot(&self, result: NodeId, target: &Target) -> R<SlotSnapshot> {
        let f = self.doc.exact(
            result,
            [
                ("instanceId", true),
                ("epoch", true),
                ("profileId", true),
                ("slotId", true),
                ("applicationId", true),
                ("displayName", true),
                ("applicationVersion", true),
                ("keynexusSdkVersion", true),
                ("slotLabel", true),
                ("providerId", true),
                ("endpointId", true),
                ("authMode", true),
                ("state", true),
                ("rev", true),
                ("policyRev", true),
                ("credentialRev", true),
                ("lastAdmittedCredentialRev", true),
                ("capabilities", true),
                ("externalWritesAllowed", true),
                ("lease", true),
            ],
        )?;
        let f = f.map(|n| n.ok_or(Invalid));
        let display = |n: NodeId| self.nullable(n, |n| self.text::<64, _>(n, DisplayText::new));
        let version = |n: NodeId| self.nullable(n, |n| self.text::<64, _>(n, VersionLabel::new));
        let credential = |n: NodeId| {
            self.nullable(n, |n| {
                CredentialRev::new(self.admitted(n)?).map_err(|_| DecodeError::Invalid)
            })
        };
        let snapshot = SlotSnapshot {
            instance_id: self.id16(f[0]?)?,
            epoch: self.id16(f[1]?)?,
            profile_id: self.label(f[2]?)?,
            slot_id: self.id16(f[3]?)?,
            application_id: self.label(f[4]?)?,
            display_name: display(f[5]?)?,
            application_version: version(f[6]?)?,
            keynexus_sdk_version: version(f[7]?)?,
            slot_label: display(f[8]?)?,
            provider_id: self.label(f[9]?)?,
            endpoint_id: self.label(f[10]?)?,
            state: self.one_of(
                f[12]?,
                &[
                    ("blocked", SlotState::Blocked),
                    ("baseline", SlotState::Baseline),
                    ("leased", SlotState::Leased),
                ],
            )?,
            rev: self.version(f[13]?)?,
            policy_rev: self.version(f[14]?)?,
            credential_rev: credential(f[15]?)?,
            last_admitted_credential_rev: credential(f[16]?)?,
            capabilities: self.capabilities(f[17]?)?,
            external_writes_allowed: self.doc.boolean(f[18]?)?,
            lease: None,
        };
        if !self.doc.str_eq(f[11]?, "api-key") {
            return Err(DecodeError::Invalid);
        }
        if snapshot.instance_id != target.instance_id
            || snapshot.epoch != target.epoch
            || snapshot.profile_id != target.profile_id
            || snapshot.slot_id != target.slot_id
        {
            return Err(DecodeError::Invalid);
        }
        let current = snapshot.credential_rev.map(CredentialRev::get);
        let last = snapshot
            .last_admitted_credential_rev
            .map(CredentialRev::get);
        let consistent = snapshot.policy_rev <= snapshot.rev
            && current.is_none() == (snapshot.state == SlotState::Blocked)
            && current.is_none_or(|c| c <= snapshot.rev)
            && last.is_none_or(|l| l <= current.unwrap_or(snapshot.rev));
        if !consistent {
            return Err(DecodeError::Invalid);
        }
        let lease = f[19]?;
        let lease = match snapshot.state {
            SlotState::Leased => Some(self.lease(lease)?),
            _ if self.doc.is_null(lease) => None,
            _ => return Err(DecodeError::Invalid),
        };
        Ok(SlotSnapshot { lease, ..snapshot })
    }

    fn capabilities(&self, id: NodeId) -> R<Capabilities> {
        let mut list = [Capability::Inspect; 6];
        let mut n = 0;
        for item in self.doc.array(id)? {
            let c = self.one_of(item, &Capability::ALL.map(|c| (c.wire_name(), c)))?;
            // More than six entries must repeat one; `Capabilities::new` rejects repeats.
            *list.get_mut(n).ok_or(DecodeError::Invalid)? = c;
            n += 1;
        }
        Capabilities::new(&list[..n]).map_err(|_| DecodeError::Invalid)
    }

    fn lease(&self, id: NodeId) -> R<LeaseView> {
        let [relation, lease_id, remaining] = self
            .doc
            .exact(
                id,
                [
                    ("relation", true),
                    ("remainingMs", true),
                    ("leaseId", false),
                ],
            )
            .map(|[a, b, c]| [a, c, b])?;
        let remaining = self.doc.unsigned(remaining.ok_or(Invalid)?)?;
        let remaining_ms = u32::try_from(remaining)
            .ok()
            .filter(|ms| *ms <= MAX_REMAINING_MS)
            .ok_or(DecodeError::Invalid)?;
        let own = self.one_of(
            relation.ok_or(Invalid)?,
            &[("self", true), ("other", false)],
        )?;
        match (own, lease_id) {
            (true, Some(lease_id)) => Ok(LeaseView::Own {
                lease_id: self.id16(lease_id)?,
                remaining_ms,
            }),
            (false, None) => Ok(LeaseView::Other { remaining_ms }),
            _ => Err(DecodeError::Invalid),
        }
    }

    // ---- settings -------------------------------------------------------------------

    fn page_budget(&self, result: NodeId) -> R<()> {
        if self.doc.raw_len(result) > MAX_PAGE_RESULT_BYTES {
            return Err(DecodeError::Invalid);
        }
        Ok(())
    }

    /// Items strictly ascending by decoded 16-byte ID, at most `limit`; a non-final page
    /// has at least one item and a new cursor (`settings.md` 可见投影与分页).
    fn page<T>(
        &self,
        items: NodeId,
        next: NodeId,
        page: &Page,
        read: impl Fn(NodeId) -> R<T>,
        key: impl Fn(&T) -> Id16,
    ) -> R<(Vec<T>, Option<SettingsCursor>)> {
        let limit = usize::from(page.limit.get());
        let mut out = Vec::with_capacity(limit);
        for item in self.doc.array(items)? {
            if out.len() == limit {
                return Err(DecodeError::Invalid);
            }
            let value = read(item)?;
            if out.last().is_some_and(|prev| key(prev) >= key(&value)) {
                return Err(DecodeError::Invalid);
            }
            out.push(value);
        }
        let next_cursor = self.cursor(next)?;
        if next_cursor.is_some() && (out.is_empty() || next_cursor == page.cursor) {
            return Err(DecodeError::Invalid);
        }
        Ok((out, next_cursor))
    }

    fn setting(&self, id: NodeId) -> R<SettingView> {
        let f = self.doc.exact(
            id,
            [
                ("settingId", true),
                ("settingRev", true),
                ("ownerRelation", true),
                ("bindingId", true),
                ("credentialRelation", true),
                ("label", true),
                ("providerId", true),
                ("endpointId", true),
            ],
        )?;
        let f = f.map(|n| n.ok_or(Invalid));
        let binding_id = self.nullable(f[3]?, |n| self.id16(n))?;
        let provider_id = self.nullable(f[6]?, |n| self.label(n))?;
        let endpoint_id = self.nullable(f[7]?, |n| self.label(n))?;
        let binding = match (binding_id, provider_id, endpoint_id) {
            (Some(binding_id), Some(provider_id), Some(endpoint_id)) => Some(SettingBinding {
                binding_id,
                provider_id,
                endpoint_id,
            }),
            (None, None, None) => None,
            _ => return Err(DecodeError::Invalid),
        };
        let credential_relation = self.one_of(
            f[4]?,
            &[
                ("none", CredentialRelation::None),
                ("target", CredentialRelation::Target),
            ],
        )?;
        if credential_relation == CredentialRelation::Target && binding.is_none() {
            return Err(DecodeError::Invalid);
        }
        Ok(SettingView {
            setting_id: self.id16(f[0]?)?,
            setting_rev: SettingRev::new(self.version(f[1]?)?).map_err(|_| DecodeError::Invalid)?,
            owner: self.one_of(
                f[2]?,
                &[
                    ("self", OwnerRelation::Own),
                    ("shared", OwnerRelation::Shared),
                ],
            )?,
            binding,
            credential_relation,
            label: self.text::<64, _>(f[5]?, SettingLabel::new)?,
        })
    }

    fn model(&self, id: NodeId) -> R<ModelView> {
        let f = self.doc.exact(
            id,
            [
                ("modelEntryId", true),
                ("providerModelId", true),
                ("label", true),
                ("operations", true),
                ("enabled", true),
                ("catalogEvidence", true),
            ],
        )?;
        let f = f.map(|n| n.ok_or(Invalid));
        let mut ops = [ModelOperation::OpenAiResponses; 5];
        let mut n = 0;
        for item in self.doc.array(f[3]?)? {
            let op = self.one_of(item, &ModelOperation::ALL.map(|o| (o.wire_name(), o)))?;
            *ops.get_mut(n).ok_or(DecodeError::Invalid)? = op;
            n += 1;
        }
        Ok(ModelView {
            model_entry_id: self.id16(f[0]?)?,
            provider_model_id: self.text::<256, _>(f[1]?, ProviderModelId::new)?,
            label: self.text::<64, _>(f[2]?, SettingLabel::new)?,
            operations: ModelOperations::new(&ops[..n]).map_err(|_| DecodeError::Invalid)?,
            enabled: self.doc.boolean(f[4]?)?,
            catalog_evidence: self.one_of(
                f[5]?,
                &[
                    ("unverified", CatalogEvidence::Unverified),
                    ("publicCatalog", CatalogEvidence::PublicCatalog),
                    (
                        "authenticatedCatalog",
                        CatalogEvidence::AuthenticatedCatalog,
                    ),
                ],
            )?,
        })
    }

    // ---- writes and GetOperation ------------------------------------------------------

    fn operation(&self, result: NodeId, kind: WriteKind, seq: Seq, query: bool) -> R<Response> {
        let [status, got_seq, outcome] = self.doc.exact(
            result,
            [("status", true), ("seq", true), ("outcome", false)],
        )?;
        if self.positive(got_seq.ok_or(Invalid)?)? != seq.get() {
            return Err(DecodeError::Invalid);
        }
        let status = self.one_of(
            status.ok_or(Invalid)?,
            &[("complete", 0u8), ("notSeen", 1), ("outcomeExpired", 2)],
        )?;
        let reply = match (status, outcome) {
            (0, Some(outcome)) => WriteStatus::Complete(self.outcome(outcome, kind)?),
            (1, None) if query => WriteStatus::NotSeen,
            (2, None) if query => WriteStatus::OutcomeExpired,
            _ => return Err(DecodeError::Invalid),
        };
        Ok(Response::Write(reply))
    }

    fn outcome(&self, id: NodeId, kind: WriteKind) -> R<Outcome> {
        let [result, error] = self.doc.exact(id, [("result", false), ("error", false)])?;
        let result = match (result, error) {
            (Some(result), None) => result,
            (None, Some(error)) => {
                let [code] = self.doc.exact(error, [("code", true)])?;
                return if self.doc.str_eq(code.ok_or(Invalid)?, "CONFLICT") {
                    Ok(Outcome::Conflict)
                } else {
                    Err(DecodeError::Invalid)
                };
            }
            _ => return Err(DecodeError::Invalid),
        };
        match kind {
            WriteKind::Acquire => {
                let [rev, lease] = self.doc.exact(result, [("rev", true), ("leaseId", true)])?;
                Ok(Outcome::Acquired {
                    rev: self.admitted(rev.ok_or(Invalid)?)?,
                    lease_id: self.id16(lease.ok_or(Invalid)?)?,
                })
            }
            WriteKind::Rotate | WriteKind::Renew | WriteKind::Release => {
                let [rev] = self.doc.exact(result, [("rev", true)])?;
                Ok(Outcome::Revised {
                    rev: self.admitted(rev.ok_or(Invalid)?)?,
                })
            }
            WriteKind::CreateSetting | WriteKind::CopySetting { .. } => {
                let [id, rev] = self
                    .doc
                    .exact(result, [("settingId", true), ("settingRev", true)])?;
                let setting_id = self.id16(id.ok_or(Invalid)?)?;
                let fresh = self.version(rev.ok_or(Invalid)?)? == 0;
                let distinct = match kind {
                    WriteKind::CopySetting { source } => setting_id != source,
                    _ => true,
                };
                if !fresh || !distinct {
                    return Err(DecodeError::Invalid);
                }
                Ok(Outcome::SettingCreated { setting_id })
            }
            WriteKind::UpdateOwnSetting {
                setting_id,
                adds_model,
            } => {
                let [id, rev, entry] = self.doc.exact(
                    result,
                    [
                        ("settingId", true),
                        ("settingRev", true),
                        ("modelEntryId", false),
                    ],
                )?;
                if self.id16(id.ok_or(Invalid)?)? != setting_id || entry.is_some() != adds_model {
                    return Err(DecodeError::Invalid);
                }
                Ok(Outcome::UpdatedSetting {
                    setting_id,
                    setting_rev: self.admitted(rev.ok_or(Invalid)?)?,
                    model_entry_id: entry.map(|e| self.id16(e)).transpose()?,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `GetKey` reply that fails after the key bytes were copied must leave the buffer
    /// zeroed, not merely empty.
    #[test]
    fn rejected_key_reply_leaves_no_key_bytes_behind() {
        let target = Target {
            instance_id: Id16::from_bytes([1; 16]),
            epoch: Id16::from_bytes([2; 16]),
            profile_id: ProfileId::new("p").unwrap(),
            slot_id: Id16::from_bytes([3; 16]),
            grant_id: Id16::from_bytes([4; 16]),
        };
        let pending = Pending::new(
            RequestId::new(2).unwrap(),
            &target,
            &Request::GetKey {
                read_id: Id16::from_bytes([5; 16]),
                expected_credential_rev: CredentialRev::new(7).unwrap(),
            },
        )
        .unwrap();
        // The key is copied before the space inside it is found to be invalid.
        let body = br#"{"id":"2","result":{"credentialRev":"7","apiKey":"kf-secret x"}}"#;
        let mut frame = (body.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(body);
        let mut reveal = RevealBuffer::new();
        assert_eq!(
            ResponseDecoder::new().decode(&frame, &pending, &mut reveal),
            Err(DecodeError::Invalid)
        );
        assert!(reveal.is_empty());
        assert!(reveal.raw_for_test().iter().all(|&b| b == 0));
    }
}
