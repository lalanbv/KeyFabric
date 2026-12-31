//! The settings of a profile, and whether one that a controller has drafted may use a key.

use keynexus_host::{ModelEntrySnapshot, SettingSnapshot};
use keynexus_types::{
    AllowedOperations, OperationKind, SettingId, SettingOwner, SettingUseAuthority,
};

use super::*;
use crate::abi::operation_bit;
use crate::host::binding;

fn operation_bits(operations: AllowedOperations) -> u32 {
    [
        OperationKind::OpenAiResponses,
        OperationKind::OpenAiChatCompletions,
        OperationKind::AnthropicMessages,
        OperationKind::GeminiGenerateContent,
        OperationKind::GeminiEmbedContent,
    ]
    .into_iter()
    .filter(|one| operations.contains(*one))
    .fold(0, |bits, one| bits | operation_bit(one))
}

/// # Safety
/// `profile_id` and `setting_id` are null or valid.
unsafe fn setting_address(
    profile_id: *const kf_text64_t,
    setting_id: *const kf_id16_t,
) -> Checked<(ProfileId, SettingId)> {
    // SAFETY: by the caller.
    let (profile_id, setting_id) = unsafe { (shared(profile_id)?, shared(setting_id)?) };
    Ok((
        ProfileId::new(text(profile_id)?).map_err(status)?,
        SettingId::from_bytes(setting_id.bytes),
    ))
}

fn setting_item(setting: &SettingSnapshot) -> kf_setting_t {
    let (use_kind, grant_id) = match setting.use_authority {
        None => (KF_USE_NONE, None),
        Some(SettingUseAuthority::IndependentLocal { .. }) => (KF_USE_LOCAL, None),
        Some(SettingUseAuthority::GrantDependent { grant_id, .. }) => {
            (KF_USE_GRANT, Some(kf_id16_t::new(grant_id.as_bytes())))
        }
    };
    let owner_id = match &setting.owner {
        SettingOwner::LocalHost => None,
        SettingOwner::Controller(owner_id) => Some(kf_id16_t::new(owner_id.as_bytes())),
    };
    let slot_id = setting
        .slot_id
        .map(|slot_id| kf_id16_t::new(slot_id.as_bytes()));
    let binding = setting.binding.as_ref();
    kf_setting_t {
        setting_rev: setting.setting_rev,
        dispatch_rev: setting.dispatch_rev,
        operations: binding.map_or(0, |binding| operation_bits(binding.allowed_operations)),
        use_kind,
        model_count: setting.models.len().try_into().unwrap_or(u32::MAX),
        has_owner: owner_id.is_some().into(),
        has_slot: slot_id.is_some().into(),
        disabled: setting.local_disabled.into(),
        reserved: 0,
        setting_id: kf_id16_t::new(setting.setting_id.as_bytes()),
        scope_slot_id: kf_id16_t::new(setting.managed_scope_slot_id.as_bytes()),
        slot_id: slot_id.unwrap_or_default(),
        binding_id: binding
            .map(|binding| kf_id16_t::new(binding.binding_id.as_bytes()))
            .unwrap_or_default(),
        owner_id: owner_id.unwrap_or_default(),
        grant_id: grant_id.unwrap_or_default(),
        label: kf_text64_t::new(setting.label.as_str()),
        reserved_tail: [0; 7],
    }
}

fn model_item(model: &ModelEntrySnapshot) -> kf_setting_model_t {
    kf_setting_model_t {
        operations: operation_bits(model.operations),
        enabled: model.enabled.into(),
        reserved: [0; 3],
        model_entry_id: kf_id16_t::new(model.model_entry_id.as_bytes()),
        provider_model_id: kf_text256_t::new(model.provider_model_id.as_str()),
        label: kf_text64_t::new(model.label.as_str()),
        reserved_tail: 0,
    }
}

/// Clears the caller's list, and fills it with all of what `find` returns or with nothing.
///
/// # Safety
/// `items` has room for `capacity` items, `out_count` is null or valid.
unsafe fn list<S, T>(
    items: *mut T,
    capacity: usize,
    out_count: *mut usize,
    find: impl FnOnce() -> Checked<Vec<S>>,
    item: impl Fn(&S) -> T,
) -> Checked<()> {
    // SAFETY: by the caller.
    let out_count = unsafe { zeroed(out_count) }?;
    // SAFETY: by the caller.
    unsafe { out_items(items, capacity) }?;
    let found = find()?;
    // SAFETY: checked above.
    unsafe { *out_count = found.len() };
    if found.len() > capacity {
        return Err(KF_BUFFER_TOO_SMALL);
    }
    for (at, one) in found.iter().enumerate() {
        // SAFETY: `at` is less than `capacity`.
        unsafe { items.add(at).write(item(one)) };
    }
    Ok(())
}

/// # Safety
/// See the header: `items` has room for `capacity` items.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_nexus_list_settings(
    nexus: *mut kf_nexus_t,
    profile_id: *const kf_text64_t,
    items: *mut kf_setting_t,
    capacity: usize,
    out_count: *mut usize,
) -> kf_status_t {
    // SAFETY: by the caller, for all pointers in this function.
    match unsafe { shared(nexus) } {
        Ok(nexus) => nexus.call(|root| {
            let find = || {
                // SAFETY: see above.
                let profile_id = text(unsafe { shared(profile_id) }?)?;
                let profile_id = ProfileId::new(profile_id).map_err(status)?;
                root.runtime.list_settings(&profile_id).map_err(status)
            };
            // SAFETY: see above.
            unsafe { list(items, capacity, out_count, find, setting_item) }
        }),
        Err(status) => status,
    }
}

/// # Safety
/// See the header: `items` has room for `capacity` items.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_nexus_list_setting_models(
    nexus: *mut kf_nexus_t,
    profile_id: *const kf_text64_t,
    setting_id: *const kf_id16_t,
    items: *mut kf_setting_model_t,
    capacity: usize,
    out_count: *mut usize,
) -> kf_status_t {
    // SAFETY: by the caller, for all pointers in this function.
    match unsafe { shared(nexus) } {
        Ok(nexus) => nexus.call(|root| {
            let find = || {
                // SAFETY: see above.
                let (profile_id, setting_id) = unsafe { setting_address(profile_id, setting_id) }?;
                let setting = root.runtime.setting_snapshot(&profile_id, setting_id);
                Ok(setting.map_err(status)?.models)
            };
            // SAFETY: see above.
            unsafe { list(items, capacity, out_count, find, model_item) }
        }),
        Err(status) => status,
    }
}

/// # Safety
/// See the header: `grant_id` may be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_nexus_approve_use(
    nexus: *mut kf_nexus_t,
    profile_id: *const kf_text64_t,
    setting_id: *const kf_id16_t,
    slot_id: *const kf_id16_t,
    endpoint: *const kf_local_setting_t,
    grant_id: *const kf_id16_t,
    out_dispatch_rev: *mut u64,
) -> kf_status_t {
    // SAFETY: by the caller, for all pointers in this function.
    match unsafe { shared(nexus) } {
        Ok(nexus) => nexus.call(|root| {
            // SAFETY: see above.
            let out_dispatch_rev = unsafe { zeroed(out_dispatch_rev) }?;
            // SAFETY: see above.
            let (profile_id, setting_id) = unsafe { setting_address(profile_id, setting_id) }?;
            // SAFETY: see above.
            let slot_id = SlotId::from_bytes(unsafe { shared(slot_id) }?.bytes);
            // SAFETY: see above.
            let endpoint = unsafe { binding(&versioned(endpoint)?) }?;
            let grant = if grant_id.is_null() {
                None
            } else {
                // SAFETY: see above.
                let grant_id = GrantId::from_bytes(unsafe { shared(grant_id) }?.bytes);
                let epoch = root.control.epoch().ok_or(KF_STOPPED)?;
                epoch.ready()?;
                Some((epoch.control.control_runtime_id(), grant_id))
            };
            let (dispatch_rev, _) = root
                .runtime
                .approve_setting_binding_and_use(&profile_id, setting_id, endpoint, slot_id, grant)
                .map_err(status)?;
            // SAFETY: checked above.
            unsafe { *out_dispatch_rev = dispatch_rev };
            Ok(())
        }),
        Err(status) => status,
    }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_nexus_revoke_use(
    nexus: *mut kf_nexus_t,
    profile_id: *const kf_text64_t,
    setting_id: *const kf_id16_t,
) -> kf_status_t {
    // SAFETY: by the caller, for all pointers in this function.
    match unsafe { shared(nexus) } {
        Ok(nexus) => nexus.call(|root| {
            // SAFETY: see above.
            let (profile_id, setting_id) = unsafe { setting_address(profile_id, setting_id) }?;
            root.runtime
                .revoke_setting_use(&profile_id, setting_id)
                .map(drop)
                .map_err(status)
        }),
        Err(status) => status,
    }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_nexus_delete_setting(
    nexus: *mut kf_nexus_t,
    profile_id: *const kf_text64_t,
    setting_id: *const kf_id16_t,
) -> kf_status_t {
    // SAFETY: by the caller, for all pointers in this function.
    match unsafe { shared(nexus) } {
        Ok(nexus) => nexus.call(|root| {
            // SAFETY: see above.
            let (profile_id, setting_id) = unsafe { setting_address(profile_id, setting_id) }?;
            root.runtime
                .delete_setting(&profile_id, setting_id)
                .map_err(status)
        }),
        Err(status) => status,
    }
}
