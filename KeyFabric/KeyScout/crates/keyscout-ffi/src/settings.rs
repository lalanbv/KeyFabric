//! Settings of the target: pages, previews and the controller's own drafts.

use core::slice;

use keyscout_core::{ModelView, ReadIntent, Reply, SettingChange, SettingView, WriteIntent};
use keyscout_transport::ScoutSession;
use keyscout_types::{
    CatalogEvidence, CredentialRelation, Id16, ModelOperation, ModelOperations, OwnerRelation,
    PageLimit, ProviderModelId, Rev, SettingLabel, SettingRev, SettingsCursor,
};

use crate::abi::*;
use crate::guard::{Checked, bytes, clear, kf_target_session_t, out, shared};
use crate::session::{with, write};

const OPERATIONS: [(ModelOperation, u32); 5] = [
    (ModelOperation::OpenAiResponses, KF_OP_OPENAI_RESPONSES),
    (
        ModelOperation::OpenAiChatCompletions,
        KF_OP_OPENAI_CHAT_COMPLETIONS,
    ),
    (ModelOperation::AnthropicMessages, KF_OP_ANTHROPIC_MESSAGES),
    (
        ModelOperation::GeminiGenerateContent,
        KF_OP_GEMINI_GENERATE_CONTENT,
    ),
    (
        ModelOperation::GeminiEmbedContent,
        KF_OP_GEMINI_EMBED_CONTENT,
    ),
];

pub(crate) fn operations(bits: u32) -> Checked<ModelOperations> {
    let known = OPERATIONS.iter().fold(0, |all, (_, bit)| all | bit);
    if bits & !known != 0 {
        return Err(KF_INVALID_ARGUMENT);
    }
    let mut list = [ModelOperation::OpenAiResponses; OPERATIONS.len()];
    let mut len = 0;
    for (operation, bit) in OPERATIONS {
        if bits & bit != 0 {
            list[len] = operation;
            len += 1;
        }
    }
    ModelOperations::new(&list[..len]).map_err(|_| KF_INVALID_ARGUMENT)
}

fn setting(view: &SettingView) -> kf_setting_view_t {
    let binding = view.binding.as_ref();
    let text = |text: Option<kf_text64_t>| text.unwrap_or(kf_text64_t::EMPTY);
    kf_setting_view_t {
        setting_rev: view.setting_rev.get(),
        setting_id: view.setting_id.into(),
        binding_id: binding.map_or(kf_id16_t::default(), |b| b.binding_id.into()),
        owner: match view.owner {
            OwnerRelation::Own => KF_OWNER_SELF,
            OwnerRelation::Shared => KF_OWNER_SHARED,
        },
        credential_relation: match view.credential_relation {
            CredentialRelation::None => KF_CREDENTIAL_NONE,
            CredentialRelation::Target => KF_CREDENTIAL_TARGET,
        },
        has_binding: binding.is_some().into(),
        label: (&view.label).into(),
        provider_id: text(binding.map(|b| (&b.provider_id).into())),
        endpoint_id: text(binding.map(|b| (&b.endpoint_id).into())),
        reserved: [0; 4],
    }
}

fn model(view: &ModelView) -> kf_model_view_t {
    kf_model_view_t {
        model_entry_id: view.model_entry_id.into(),
        operations: OPERATIONS
            .iter()
            .filter(|(operation, _)| view.operations.contains(*operation))
            .fold(0, |bits, (_, bit)| bits | bit),
        catalog_evidence: match view.catalog_evidence {
            CatalogEvidence::Unverified => KF_CATALOG_UNVERIFIED,
            CatalogEvidence::PublicCatalog => KF_CATALOG_PUBLIC,
            CatalogEvidence::AuthenticatedCatalog => KF_CATALOG_AUTHENTICATED,
        },
        enabled: view.enabled.into(),
        reserved: 0,
        provider_model_id: kf_text256_t::new(view.provider_model_id.as_str()),
        label: (&view.label).into(),
        reserved_tail: [0; 3],
    }
}

/// Where one page goes.
struct PageOut<T> {
    items: *mut T,
    capacity: usize,
    out_count: *mut usize,
    out_next_cursor: *mut kf_text256_t,
}

impl<T> PageOut<T> {
    /// Reads `cursor`, which may be `out_next_cursor` itself, before clearing all outputs.
    ///
    /// # Safety
    /// See the header: `items` has room for `capacity` items, the rest is null or valid.
    unsafe fn prepare(
        &self,
        cursor: *const kf_text256_t,
    ) -> Checked<(Option<SettingsCursor>, PageLimit)> {
        // SAFETY: by the caller.
        let out_count = unsafe { out(self.out_count) }?;
        // SAFETY: by the caller.
        let out_next_cursor = unsafe { out(self.out_next_cursor) }?;
        // SAFETY: by the caller.
        let items = unsafe { out(self.items) }?;
        let cursor = if cursor.is_null() {
            None
        } else {
            // SAFETY: by the caller.
            Some(*unsafe { shared(cursor) }?)
        };
        // SAFETY: checked above.
        unsafe {
            *out_count = 0;
            *out_next_cursor = kf_text256_t::EMPTY;
            clear(items, self.capacity);
        }
        let limit = self.capacity.min(KF_MAX_PAGE_ITEMS as usize) as u8;
        let limit = PageLimit::new(limit).map_err(|_| KF_INVALID_ARGUMENT)?;
        let cursor = match cursor {
            Some(cursor) if cursor.len != 0 => {
                let text = cursor.as_str().ok_or(KF_INVALID_ARGUMENT)?;
                Some(SettingsCursor::new(text).map_err(|_| KF_INVALID_ARGUMENT)?)
            }
            _ => None,
        };
        Ok((cursor, limit))
    }

    /// # Safety
    /// [`Self::prepare`] has succeeded.
    unsafe fn fill<V>(
        &self,
        page: &[V],
        next: Option<&SettingsCursor>,
        item: impl Fn(&V) -> T,
    ) -> Checked<()> {
        // The decoder has checked this against the limit already.
        if page.len() > self.capacity {
            return Err(KF_NOT_VERIFIED);
        }
        // SAFETY: `prepare` has zeroed `capacity` items, and zero is valid for them.
        let items = unsafe { slice::from_raw_parts_mut(self.items, page.len()) };
        for (place, view) in items.iter_mut().zip(page) {
            *place = item(view);
        }
        let next = next.map_or(kf_text256_t::EMPTY, |next| kf_text256_t::new(next.as_str()));
        // SAFETY: checked by `prepare`.
        unsafe {
            *self.out_count = page.len();
            *self.out_next_cursor = next;
        }
        Ok(())
    }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_scout_list_settings(
    session: *mut kf_target_session_t,
    cursor: *const kf_text256_t,
    items: *mut kf_setting_view_t,
    capacity: usize,
    out_count: *mut usize,
    out_next_cursor: *mut kf_text256_t,
) -> kf_status_t {
    let read = |session: &ScoutSession| {
        let page = PageOut {
            items,
            capacity,
            out_count,
            out_next_cursor,
        };
        // SAFETY: by the caller.
        let (cursor, limit) = unsafe { page.prepare(cursor) }?;
        let cursor = cursor.as_ref();
        match session.read(ReadIntent::ListSettings { cursor, limit }) {
            Ok(Reply::SettingsPage(found)) => {
                // SAFETY: prepared above.
                unsafe { page.fill(&found.items, found.next_cursor.as_ref(), setting) }
            }
            Ok(_) => Err(KF_NOT_VERIFIED),
            Err(error) => Err(status(error)),
        }
    };
    // SAFETY: by the caller.
    unsafe { with(session, KF_UNAVAILABLE, read) }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_scout_list_setting_models(
    session: *mut kf_target_session_t,
    setting_id: *const kf_id16_t,
    cursor: *const kf_text256_t,
    items: *mut kf_model_view_t,
    capacity: usize,
    out_count: *mut usize,
    out_next_cursor: *mut kf_text256_t,
) -> kf_status_t {
    let read = |session: &ScoutSession| {
        let page = PageOut {
            items,
            capacity,
            out_count,
            out_next_cursor,
        };
        // SAFETY: by the caller.
        let (cursor, limit) = unsafe { page.prepare(cursor) }?;
        let intent = ReadIntent::ListSettingModels {
            // SAFETY: by the caller.
            setting_id: unsafe { id(setting_id) }?,
            cursor: cursor.as_ref(),
            limit,
        };
        match session.read(intent) {
            Ok(Reply::ModelsPage(found)) => {
                // SAFETY: prepared above.
                unsafe { page.fill(&found.items, found.next_cursor.as_ref(), model) }
            }
            Ok(_) => Err(KF_NOT_VERIFIED),
            Err(error) => Err(status(error)),
        }
    };
    // SAFETY: by the caller.
    unsafe { with(session, KF_UNAVAILABLE, read) }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_scout_preview_config(
    session: *mut kf_target_session_t,
    setting_id: *const kf_id16_t,
    out_setting: *mut kf_setting_view_t,
) -> kf_status_t {
    let read = |session: &ScoutSession| {
        // SAFETY: by the caller.
        let out_setting = unsafe { out(out_setting) }?;
        // SAFETY: checked above.
        unsafe { clear(out_setting, 1) };
        // SAFETY: by the caller.
        let setting_id = unsafe { id(setting_id) }?;
        match session.read(ReadIntent::PreviewConfig { setting_id }) {
            Ok(Reply::Setting(found)) => {
                // SAFETY: checked above.
                unsafe { *out_setting = setting(&found) };
                Ok(())
            }
            Ok(_) => Err(KF_NOT_VERIFIED),
            Err(error) => Err(status(error)),
        }
    };
    // SAFETY: by the caller.
    unsafe { with(session, KF_UNAVAILABLE, read) }
}

/// # Safety
/// `pointer` is null or valid.
unsafe fn id(pointer: *const kf_id16_t) -> Checked<Id16> {
    // SAFETY: by the caller.
    Ok((*unsafe { shared(pointer) }?).into())
}

/// # Safety
/// The view describes readable memory.
pub(crate) unsafe fn label(view: kf_bytes_view_t) -> Checked<SettingLabel> {
    // SAFETY: by the caller.
    let text = core::str::from_utf8(unsafe { bytes(view) }?).map_err(|_| KF_INVALID_ARGUMENT)?;
    SettingLabel::new(text).map_err(|_| KF_INVALID_ARGUMENT)
}

/// # Safety
/// The view describes readable memory.
pub(crate) unsafe fn provider_model_id(view: kf_bytes_view_t) -> Checked<ProviderModelId> {
    // SAFETY: by the caller.
    let text = core::str::from_utf8(unsafe { bytes(view) }?).map_err(|_| KF_INVALID_ARGUMENT)?;
    ProviderModelId::new(text).map_err(|_| KF_INVALID_ARGUMENT)
}

pub(crate) const fn flag(value: u8) -> Checked<bool> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(KF_INVALID_ARGUMENT),
    }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_scout_create_setting(
    session: *mut kf_target_session_t,
    if_rev: u64,
    new_label: kf_bytes_view_t,
    out_report: *mut kf_write_report_t,
) -> kf_status_t {
    let mut kept = None;
    let place = &mut kept;
    let intent = move || {
        // Moved, so that the reference may leave the closure.
        let place = place;
        Ok(WriteIntent::CreateSetting {
            if_rev: Rev(if_rev),
            // SAFETY: by the caller.
            label: place.insert(unsafe { label(new_label) }?),
        })
    };
    // SAFETY: by the caller.
    unsafe { write(session, out_report, intent) }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_scout_copy_setting(
    session: *mut kf_target_session_t,
    if_rev: u64,
    setting_id: *const kf_id16_t,
    if_setting_rev: u64,
    new_label: kf_bytes_view_t,
    out_report: *mut kf_write_report_t,
) -> kf_status_t {
    let mut kept = None;
    let place = &mut kept;
    let intent = move || {
        // Moved, so that the reference may leave the closure.
        let place = place;
        Ok(WriteIntent::CopySetting {
            if_rev: Rev(if_rev),
            // SAFETY: by the caller.
            setting_id: unsafe { id(setting_id) }?,
            if_setting_rev: SettingRev::new(if_setting_rev).map_err(|_| KF_INVALID_ARGUMENT)?,
            // SAFETY: by the caller.
            label: place.insert(unsafe { label(new_label) }?),
        })
    };
    // SAFETY: by the caller.
    unsafe { write(session, out_report, intent) }
}

/// The setting a change is for, and the versions it expects.
struct Edited {
    if_rev: u64,
    setting_id: *const kf_id16_t,
    if_setting_rev: u64,
}

impl Edited {
    /// # Safety
    /// See the header; `session` and `out_report` as in [`write`].
    unsafe fn change<'a>(
        self,
        session: *mut kf_target_session_t,
        out_report: *mut kf_write_report_t,
        change: impl FnOnce() -> Checked<SettingChange<'a>>,
    ) -> kf_status_t {
        let intent = || {
            Ok(WriteIntent::UpdateOwnSetting {
                if_rev: Rev(self.if_rev),
                // SAFETY: by the caller.
                setting_id: unsafe { id(self.setting_id) }?,
                if_setting_rev: SettingRev::new(self.if_setting_rev)
                    .map_err(|_| KF_INVALID_ARGUMENT)?,
                change: change()?,
            })
        };
        // SAFETY: by the caller.
        unsafe { write(session, out_report, intent) }
    }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_scout_rename_setting(
    session: *mut kf_target_session_t,
    if_rev: u64,
    setting_id: *const kf_id16_t,
    if_setting_rev: u64,
    new_label: kf_bytes_view_t,
    out_report: *mut kf_write_report_t,
) -> kf_status_t {
    let edited = Edited {
        if_rev,
        setting_id,
        if_setting_rev,
    };
    let mut kept = None;
    let place = &mut kept;
    let change = move || {
        // Moved, so that the reference may leave the closure.
        let place = place;
        Ok(SettingChange::Rename {
            // SAFETY: by the caller.
            label: place.insert(unsafe { label(new_label) }?),
        })
    };
    // SAFETY: by the caller.
    unsafe { edited.change(session, out_report, change) }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_scout_add_model(
    session: *mut kf_target_session_t,
    if_rev: u64,
    setting_id: *const kf_id16_t,
    if_setting_rev: u64,
    provider_model_id: kf_bytes_view_t,
    new_label: kf_bytes_view_t,
    operation_bits: u32,
    out_report: *mut kf_write_report_t,
) -> kf_status_t {
    let edited = Edited {
        if_rev,
        setting_id,
        if_setting_rev,
    };
    let (mut kept_id, mut kept_label) = (None, None);
    let (id_place, label_place) = (&mut kept_id, &mut kept_label);
    let change = move || {
        // Moved, so that the references may leave the closure.
        let (id_place, label_place) = (id_place, label_place);
        Ok(SettingChange::AddModel {
            // SAFETY: by the caller.
            provider_model_id: id_place
                .insert(unsafe { self::provider_model_id(provider_model_id) }?),
            // SAFETY: by the caller.
            label: label_place.insert(unsafe { label(new_label) }?),
            operations: operations(operation_bits)?,
        })
    };
    // SAFETY: by the caller.
    unsafe { edited.change(session, out_report, change) }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_scout_rename_model(
    session: *mut kf_target_session_t,
    if_rev: u64,
    setting_id: *const kf_id16_t,
    if_setting_rev: u64,
    model_entry_id: *const kf_id16_t,
    new_label: kf_bytes_view_t,
    out_report: *mut kf_write_report_t,
) -> kf_status_t {
    let edited = Edited {
        if_rev,
        setting_id,
        if_setting_rev,
    };
    let mut kept = None;
    let place = &mut kept;
    let change = move || {
        // Moved, so that the reference may leave the closure.
        let place = place;
        Ok(SettingChange::RenameModel {
            // SAFETY: by the caller.
            model_entry_id: unsafe { id(model_entry_id) }?,
            // SAFETY: by the caller.
            label: place.insert(unsafe { label(new_label) }?),
        })
    };
    // SAFETY: by the caller.
    unsafe { edited.change(session, out_report, change) }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_scout_set_model_enabled(
    session: *mut kf_target_session_t,
    if_rev: u64,
    setting_id: *const kf_id16_t,
    if_setting_rev: u64,
    model_entry_id: *const kf_id16_t,
    enabled: u8,
    out_report: *mut kf_write_report_t,
) -> kf_status_t {
    let edited = Edited {
        if_rev,
        setting_id,
        if_setting_rev,
    };
    let change = || {
        Ok(SettingChange::SetModelEnabled {
            // SAFETY: by the caller.
            model_entry_id: unsafe { id(model_entry_id) }?,
            enabled: flag(enabled)?,
        })
    };
    // SAFETY: by the caller.
    unsafe { edited.change(session, out_report, change) }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_scout_remove_model(
    session: *mut kf_target_session_t,
    if_rev: u64,
    setting_id: *const kf_id16_t,
    if_setting_rev: u64,
    model_entry_id: *const kf_id16_t,
    out_report: *mut kf_write_report_t,
) -> kf_status_t {
    let edited = Edited {
        if_rev,
        setting_id,
        if_setting_rev,
    };
    let change = || {
        Ok(SettingChange::RemoveModel {
            // SAFETY: by the caller.
            model_entry_id: unsafe { id(model_entry_id) }?,
        })
    };
    // SAFETY: by the caller.
    unsafe { edited.change(session, out_report, change) }
}
