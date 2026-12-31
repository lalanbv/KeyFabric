//! The builder, the runtime and the selection. See `include/keynexus.h` for what callers may
//! rely on.

#![allow(non_camel_case_types)]

use core::ptr;
use std::sync::Mutex;
use std::sync::atomic::Ordering;

use keynexus_host::{
    LocalSettingSpec, ModelSpec, NexusBuilder, RegisteredLocalSetting, SelectionSpec,
};
use keynexus_types::{
    ApplicationId, AuthMode, BindingId, CanonicalDestination, DisplayLabel, EndpointId,
    ModelEntryId, ProfileId, ProviderBinding, ProviderId, ProviderModelId, SettingId,
    ShutdownDeadline, SlotAccessPolicy,
};

use crate::abi::{
    KF_CONFLICT, KF_INVALID_ARGUMENT, KF_NEXUS_ABI_VERSION, KF_UNAVAILABLE, kf_id16_t,
    kf_local_setting_t, kf_model_spec_t, kf_selection_t, kf_status_t, kf_text64_t, operation,
    operation_bit, operations, status,
};
use crate::guard::{
    Checked, Handle, Versioned, bytes, clear, flag, free, give, kf_nexus_t, out, out_handle, run,
    shared, text, versioned,
};

#[unsafe(no_mangle)]
pub extern "C" fn kf_nexus_abi_version() -> u32 {
    KF_NEXUS_ABI_VERSION
}

/// Empty once the runtime has been started.
pub struct kf_nexus_builder_t {
    builder: Mutex<Option<NexusBuilder>>,
}

impl Handle for kf_nexus_builder_t {
    fn is_unused(&self) -> bool {
        // Held for as long as a call uses the builder. A panic there leaves nothing running.
        !matches!(
            self.builder.try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        )
    }
}

impl kf_nexus_builder_t {
    fn call(&self, f: impl FnOnce(&mut Option<NexusBuilder>) -> Checked<()>) -> kf_status_t {
        run(|| {
            // After a panic the content is unknown.
            let mut builder = self.builder.lock().map_err(|_| KF_UNAVAILABLE)?;
            f(&mut builder)
        })
    }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_nexus_builder_create(
    application_id: *const kf_text64_t,
    out_builder: *mut *mut kf_nexus_builder_t,
) -> kf_status_t {
    run(|| {
        // SAFETY: by the caller.
        let owner = unsafe { out_handle(out_builder) }?;
        // SAFETY: by the caller.
        let application_id = text(unsafe { shared(application_id) }?)?;
        let application_id = ApplicationId::new(application_id).map_err(status)?;
        let builder = Mutex::new(Some(NexusBuilder::new(application_id)));
        give(owner, kf_nexus_builder_t { builder });
        Ok(())
    })
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_nexus_builder_add_profile(
    builder: *mut kf_nexus_builder_t,
    profile_id: *const kf_text64_t,
    label: *const kf_text64_t,
) -> kf_status_t {
    // SAFETY: by the caller, for all pointers in this function.
    match unsafe { shared(builder) } {
        Ok(builder) => builder.call(|builder| {
            // SAFETY: see above.
            let (profile_id, label) = unsafe { (shared(profile_id)?, shared(label)?) };
            let profile_id = ProfileId::new(text(profile_id)?).map_err(status)?;
            let label = DisplayLabel::new(text(label)?).map_err(status)?;
            let builder = builder.as_mut().ok_or(KF_CONFLICT)?;
            builder
                .register_profile(profile_id, label)
                .map_err(status)?;
            Ok(())
        }),
        Err(status) => status,
    }
}

fn model(spec: &kf_model_spec_t) -> Checked<ModelSpec> {
    if spec.reserved != 0 || spec.reserved_tail != [0; 3] {
        return Err(KF_INVALID_ARGUMENT);
    }
    let id = spec.provider_model_id.as_str().ok_or(KF_INVALID_ARGUMENT)?;
    Ok(ModelSpec {
        provider_model_id: ProviderModelId::new(id).map_err(status)?,
        label: DisplayLabel::new(text(&spec.label)?).map_err(status)?,
        operations: operations(spec.operations).ok_or(KF_INVALID_ARGUMENT)?,
        enabled: flag(spec.enabled)?,
    })
}

/// # Safety
/// The views in `setting` are readable.
unsafe fn setting(
    setting: &kf_local_setting_t,
    initial_models: Vec<ModelSpec>,
) -> Checked<LocalSettingSpec> {
    if setting.reserved != 0 || setting.reserved_tail != [0; 5] {
        return Err(KF_INVALID_ARGUMENT);
    }
    // SAFETY: by the caller.
    let base_url = unsafe { bytes(setting.base_url) }?;
    let base_url = core::str::from_utf8(base_url).map_err(|_| KF_INVALID_ARGUMENT)?;
    Ok(LocalSettingSpec {
        label: DisplayLabel::new(text(&setting.label)?).map_err(status)?,
        slot_label: None,
        binding: ProviderBinding {
            binding_id: BindingId::from_bytes(setting.binding_id.bytes),
            provider_id: ProviderId::new(text(&setting.provider_id)?).map_err(status)?,
            endpoint_id: EndpointId::new(text(&setting.endpoint_id)?).map_err(status)?,
            destination: CanonicalDestination::parse_https(base_url).map_err(status)?,
            auth_mode: AuthMode::ApiKey,
            allowed_operations: operations(setting.operations).ok_or(KF_INVALID_ARGUMENT)?,
        },
        access_policy: SlotAccessPolicy::private(),
        initial_models,
    })
}

/// # Safety
/// See the header: `models` and `out_model_entry_ids` have room for `model_count` items.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_nexus_builder_add_setting(
    builder: *mut kf_nexus_builder_t,
    profile_id: *const kf_text64_t,
    new_setting: *const kf_local_setting_t,
    models: *const kf_model_spec_t,
    model_count: usize,
    out_setting_id: *mut kf_id16_t,
    out_slot_id: *mut kf_id16_t,
    out_model_entry_ids: *mut kf_id16_t,
) -> kf_status_t {
    // SAFETY: by the caller, for all pointers in this function.
    let builder = match unsafe { shared(builder) } {
        Ok(builder) => builder,
        Err(status) => return status,
    };
    builder.call(|builder| {
        // SAFETY: see above.
        let (out_setting_id, out_slot_id) = unsafe { (out(out_setting_id)?, out(out_slot_id)?) };
        // SAFETY: checked above.
        unsafe {
            clear(out_setting_id, 1);
            clear(out_slot_id, 1);
        }
        let specs: &[kf_model_spec_t] = if model_count == 0 {
            &[]
        } else {
            // SAFETY: see above.
            let first = unsafe { shared(models) }?;
            // SAFETY: see above.
            unsafe { out(out_model_entry_ids) }?;
            if model_count > isize::MAX as usize / size_of::<kf_model_spec_t>() {
                return Err(KF_INVALID_ARGUMENT);
            }
            // SAFETY: by the caller, and the length is in range.
            unsafe {
                clear(out_model_entry_ids, model_count);
                core::slice::from_raw_parts(ptr::from_ref(first), model_count)
            }
        };
        // SAFETY: see above.
        let profile_id = text(unsafe { shared(profile_id) }?)?;
        let profile_id = ProfileId::new(profile_id).map_err(status)?;
        // SAFETY: see above.
        let given = unsafe { versioned(new_setting) }?;
        let models = specs.iter().map(model).collect::<Checked<Vec<_>>>()?;
        // SAFETY: see above.
        let spec = unsafe { setting(&given, models) }?;
        let builder = builder.as_mut().ok_or(KF_CONFLICT)?;
        let RegisteredLocalSetting {
            setting_id,
            slot_id,
            model_entry_ids,
            ..
        } = builder
            .register_local_setting(&profile_id, spec)
            .map_err(status)?;
        // SAFETY: checked above; the host returns one identifier for each model.
        unsafe {
            *out_setting_id = kf_id16_t::new(setting_id.as_bytes());
            *out_slot_id = kf_id16_t::new(slot_id.as_bytes());
            for (at, id) in model_entry_ids.iter().take(model_count).enumerate() {
                out_model_entry_ids
                    .add(at)
                    .write(kf_id16_t::new(id.as_bytes()));
            }
        }
        Ok(())
    })
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_nexus_start(
    builder: *mut kf_nexus_builder_t,
    out_nexus: *mut *mut kf_nexus_t,
) -> kf_status_t {
    // SAFETY: by the caller.
    let (owner, builder) = match unsafe { (out_handle(out_nexus), shared(builder)) } {
        (Ok(owner), Ok(builder)) => (owner, builder),
        _ => return KF_INVALID_ARGUMENT,
    };
    builder.call(|builder| {
        let builder = builder.take().ok_or(KF_CONFLICT)?;
        let started = builder.start_local().map_err(status)?;
        give(owner, kf_nexus_t::new(started.runtime));
        Ok(())
    })
}

/// # Safety
/// See the header: `owner` is null, or holds null or a builder nobody uses from now on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_nexus_builder_release(
    owner: *mut *mut kf_nexus_builder_t,
) -> kf_status_t {
    // SAFETY: by the caller.
    unsafe { free(owner) }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_nexus_stop(nexus: *mut kf_nexus_t, timeout_ms: u32) -> kf_status_t {
    // SAFETY: by the caller.
    match unsafe { shared(nexus) } {
        Ok(nexus) => nexus.call(|root| {
            #[cfg(all(feature = "control", any(windows, target_os = "linux")))]
            let timeout_ms = root
                .control
                .close_for_host_stop(&root.runtime, timeout_ms)?;
            let deadline = ShutdownDeadline::from_millis(timeout_ms.into());
            root.runtime.stop(deadline).map_err(status)?;
            root.stopped.store(true, Ordering::SeqCst);
            Ok(())
        }),
        Err(status) => status,
    }
}

/// # Safety
/// See the header: `owner` is null, or holds null or a runtime nobody uses from now on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_nexus_destroy(owner: *mut *mut kf_nexus_t) -> kf_status_t {
    // SAFETY: by the caller.
    unsafe { free(owner) }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_nexus_select(
    nexus: *mut kf_nexus_t,
    profile_id: *const kf_text64_t,
    expected_selection_rev: u64,
    setting_id: *const kf_id16_t,
    model_entry_id: *const kf_id16_t,
    operation_bit: u32,
    out_selection_rev: *mut u64,
) -> kf_status_t {
    // SAFETY: by the caller, for all pointers in this function.
    match unsafe { shared(nexus) } {
        Ok(nexus) => nexus.call(|root| {
            // SAFETY: see above.
            let out_selection_rev = unsafe { out(out_selection_rev) }?;
            // SAFETY: checked above.
            unsafe { *out_selection_rev = 0 };
            // SAFETY: see above.
            let (profile_id, setting_id, model_entry_id) = unsafe {
                (
                    shared(profile_id)?,
                    shared(setting_id)?,
                    shared(model_entry_id)?,
                )
            };
            let spec = SelectionSpec {
                profile_id: ProfileId::new(text(profile_id)?).map_err(status)?,
                setting_id: SettingId::from_bytes(setting_id.bytes),
                model_entry_id: Some(ModelEntryId::from_bytes(model_entry_id.bytes)),
                operation: operation(operation_bit).ok_or(KF_INVALID_ARGUMENT)?,
            };
            let now = root
                .runtime
                .confirm_selection(expected_selection_rev, spec)
                .map_err(status)?;
            // SAFETY: checked above.
            unsafe { *out_selection_rev = now.selection_rev };
            Ok(())
        }),
        Err(status) => status,
    }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_nexus_selection(
    nexus: *mut kf_nexus_t,
    profile_id: *const kf_text64_t,
    out_selection: *mut kf_selection_t,
) -> kf_status_t {
    // SAFETY: by the caller, for all pointers in this function.
    match unsafe { shared(nexus) } {
        Ok(nexus) => nexus.call(|root| {
            // SAFETY: see above.
            let out_selection = unsafe { Versioned::new(out_selection) }?;
            // SAFETY: see above.
            let profile_id = text(unsafe { shared(profile_id) }?)?;
            let profile_id = ProfileId::new(profile_id).map_err(status)?;
            let now = root
                .runtime
                .selection_snapshot(&profile_id)
                .map_err(status)?;
            out_selection.update(|out| {
                out.selection_rev = now.selection_rev;
                if let Some(selected) = &now.selected {
                    out.has_selection = 1;
                    out.operation = operation_bit(selected.operation);
                    out.setting_id = kf_id16_t::new(selected.setting_id.as_bytes());
                    out.model_entry_id = kf_id16_t::new(selected.model_entry_id.as_bytes());
                }
            });
            Ok(())
        }),
        Err(status) => status,
    }
}
