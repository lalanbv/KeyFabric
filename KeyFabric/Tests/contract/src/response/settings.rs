use serde::Deserialize;
use serde_json::value::RawValue;

use super::{
    Accepted, WriteMethod, object,
    slot::{nullable, valid_label},
};
use crate::settings_request::{MAX_PAGE_ITEMS, operation_set, valid_cursor, valid_settings_text};
use crate::{Id16, Rejection, Version};

const MAX_PAGE_RESULT_BYTES: usize = 12 * 1024;

pub(super) enum Read {
    List(PageRequest),
    Preview([u8; 16]),
    ListModels([u8; 16], PageRequest),
}

pub(super) struct PageRequest {
    limit: usize,
    cursor: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListContext {
    limit: u8,
    #[serde(deserialize_with = "nullable")]
    cursor: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ModelsContext {
    setting_id: Id16,
    limit: u8,
    #[serde(deserialize_with = "nullable")]
    cursor: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SettingContext {
    setting_id: Id16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct UpdateContext {
    setting_id: Id16,
    change_kind: String,
}

pub(super) fn requested_id(raw: &RawValue) -> Result<[u8; 16], Rejection> {
    let context: SettingContext = object(raw)?;
    Ok(context.setting_id.0)
}

pub(super) fn requested_update(raw: &RawValue) -> Result<([u8; 16], bool), Rejection> {
    let context: UpdateContext = object(raw)?;
    let adds_model = match context.change_kind.as_str() {
        "addModel" => true,
        "rename" | "renameModel" | "setModelEnabled" | "removeModel" => false,
        _ => return Err(Rejection::BadRequest),
    };
    Ok((context.setting_id.0, adds_model))
}

impl Read {
    pub(super) fn parse(method: &str, raw: &RawValue) -> Option<Self> {
        match method {
            "ListSettings" => {
                let context: ListContext = object(raw).ok()?;
                Some(Self::List(PageRequest::new(context.limit, context.cursor)?))
            }
            "PreviewConfig" => Some(Self::Preview(requested_id(raw).ok()?)),
            "ListSettingModels" => {
                let context: ModelsContext = object(raw).ok()?;
                Some(Self::ListModels(
                    context.setting_id.0,
                    PageRequest::new(context.limit, context.cursor)?,
                ))
            }
            _ => None,
        }
    }

    fn is_page(&self) -> bool {
        matches!(self, Self::List(_) | Self::ListModels(_, _))
    }

    pub(super) fn has_cursor(&self) -> bool {
        match self {
            Self::List(request) | Self::ListModels(_, request) => request.cursor.is_some(),
            Self::Preview(_) => false,
        }
    }

    pub(super) fn validate(&self, raw: &RawValue) -> Result<Accepted, Rejection> {
        if self.is_page() && raw.get().len() > MAX_PAGE_RESULT_BYTES {
            return Err(Rejection::BadRequest);
        }
        match self {
            Self::List(request) => {
                let page: SettingsPage<'_> = object(raw)?;
                request.validate_page(
                    &page.items,
                    page.next_cursor.as_deref(),
                    validate_setting,
                )?;
                Ok(Accepted::SettingsPage)
            }
            Self::Preview(setting_id) => {
                if validate_setting(raw)? != *setting_id {
                    return Err(Rejection::BadRequest);
                }
                Ok(Accepted::Setting)
            }
            Self::ListModels(setting_id, request) => {
                let page: SettingModelsPage<'_> = object(raw)?;
                if page.setting_id.0 != *setting_id {
                    return Err(Rejection::BadRequest);
                }
                request.validate_page(&page.items, page.next_cursor.as_deref(), validate_model)?;
                Ok(Accepted::SettingModelsPage)
            }
        }
    }
}

impl PageRequest {
    fn new(limit: u8, cursor: Option<String>) -> Option<Self> {
        if !(1..=MAX_PAGE_ITEMS).contains(&limit) || !valid_cursor(cursor.as_deref()) {
            return None;
        }
        Some(Self {
            limit: usize::from(limit),
            cursor,
        })
    }

    fn validate_page(
        &self,
        items: &[&RawValue],
        next_cursor: Option<&str>,
        validate_item: fn(&RawValue) -> Result<[u8; 16], Rejection>,
    ) -> Result<(), Rejection> {
        if items.len() > self.limit
            || !valid_cursor(next_cursor)
            || next_cursor
                .is_some_and(|next| items.is_empty() || Some(next) == self.cursor.as_deref())
        {
            return Err(Rejection::BadRequest);
        }
        let mut previous_id = None;
        for item in items {
            let id = validate_item(item)?;
            if previous_id.is_some_and(|previous| previous >= id) {
                return Err(Rejection::BadRequest);
            }
            previous_id = Some(id);
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SettingsPage<'frame> {
    #[serde(borrow)]
    items: Vec<&'frame RawValue>,
    #[serde(deserialize_with = "nullable")]
    next_cursor: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SettingModelsPage<'frame> {
    setting_id: Id16,
    #[serde(borrow)]
    items: Vec<&'frame RawValue>,
    #[serde(deserialize_with = "nullable")]
    next_cursor: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Setting {
    setting_id: Id16,
    setting_rev: Version,
    owner_relation: String,
    #[serde(deserialize_with = "nullable")]
    binding_id: Option<Id16>,
    credential_relation: String,
    label: String,
    #[serde(deserialize_with = "nullable")]
    provider_id: Option<String>,
    #[serde(deserialize_with = "nullable")]
    endpoint_id: Option<String>,
}

fn validate_setting(raw: &RawValue) -> Result<[u8; 16], Rejection> {
    let setting: Setting = object(raw)?;
    let has_binding = setting.binding_id.is_some();
    if setting.setting_rev.0 == u64::MAX
        || !matches!(setting.owner_relation.as_str(), "self" | "shared")
        || !valid_settings_text(&setting.label, 64)
        || !matches!(setting.credential_relation.as_str(), "none" | "target")
        || (setting.credential_relation == "target" && !has_binding)
        || has_binding != setting.provider_id.is_some()
        || has_binding != setting.endpoint_id.is_some()
        || [setting.provider_id, setting.endpoint_id]
            .into_iter()
            .flatten()
            .any(|id| !valid_label(&id, false))
    {
        return Err(Rejection::BadRequest);
    }
    Ok(setting.setting_id.0)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Model {
    model_entry_id: Id16,
    provider_model_id: String,
    label: String,
    operations: Vec<String>,
    #[serde(rename = "enabled")]
    _enabled: bool,
    catalog_evidence: String,
}

fn validate_model(raw: &RawValue) -> Result<[u8; 16], Rejection> {
    let model: Model = object(raw)?;
    if !valid_settings_text(&model.provider_model_id, 256)
        || !valid_settings_text(&model.label, 64)
        || model.operations.is_empty()
        || !matches!(
            model.catalog_evidence.as_str(),
            "unverified" | "publicCatalog" | "authenticatedCatalog"
        )
    {
        return Err(Rejection::BadRequest);
    }
    operation_set(&model.operations)?;
    Ok(model.model_entry_id.0)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct WriteReceipt {
    setting_id: Id16,
    setting_rev: Version,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct AddModelReceipt {
    setting_id: Id16,
    setting_rev: Version,
    #[serde(rename = "modelEntryId")]
    _model_entry_id: Id16,
}

pub(super) fn validate_receipt(raw: &RawValue, method: WriteMethod) -> Result<(), Rejection> {
    let valid = match method {
        WriteMethod::CreateSetting => object::<WriteReceipt>(raw)?.setting_rev.0 == 0,
        WriteMethod::CopySetting(source) => {
            let receipt: WriteReceipt = object(raw)?;
            receipt.setting_rev.0 == 0 && receipt.setting_id.0 != source
        }
        WriteMethod::UpdateOwnSetting {
            setting_id,
            adds_model,
        } => {
            let (received_id, version) = if adds_model {
                let receipt: AddModelReceipt = object(raw)?;
                (receipt.setting_id.0, receipt.setting_rev.0)
            } else {
                let receipt: WriteReceipt = object(raw)?;
                (receipt.setting_id.0, receipt.setting_rev.0)
            };
            received_id == setting_id && (1..u64::MAX).contains(&version)
        }
        _ => return Err(Rejection::BadRequest),
    };
    valid.then_some(()).ok_or(Rejection::BadRequest)
}
