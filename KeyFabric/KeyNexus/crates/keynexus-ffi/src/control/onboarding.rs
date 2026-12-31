//! Several new settings at once, each with its own slot, for as many controllers' offers.

use keynexus_host::{ApprovedConfigTargetRow, ConfigTargetRowSpec};

use super::*;
use crate::guard::{items, run};
use crate::host::{binding, model};

/// Every row is decided when this exists.
pub struct kf_onboarding_t {
    rows: Vec<Checked<ApprovedConfigTargetRow>>,
    calls: AtomicUsize,
    child: Child,
}

impl Handle for kf_onboarding_t {
    fn is_unused(&self) -> bool {
        self.calls.load(Ordering::SeqCst) == 0
    }
}

impl kf_onboarding_t {
    /// Runs `f` with the outcome of one row.
    fn call(
        &self,
        row: usize,
        f: impl FnOnce(&Checked<ApprovedConfigTargetRow>) -> Checked<()>,
    ) -> kf_status_t {
        let _call = Count::new(&self.calls);
        self.child
            .0
            .call(|| f(self.rows.get(row).ok_or(KF_INVALID_ARGUMENT)?))
    }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_offer_read(
    offer: kf_bytes_view_t,
    out_info: *mut kf_offer_info_t,
) -> kf_status_t {
    run(|| {
        // SAFETY: by the caller, for all pointers in this function.
        let out_info = unsafe { Versioned::new(out_info) }?;
        // SAFETY: see above.
        let offer = unsafe { bytes(offer) }?;
        let offer = decode_pairing_offer_json(offer).map_err(|_| KF_INVALID_ARGUMENT)?;
        out_info.update(|out| {
            out.instance_id = kf_id16_t::new(offer.instance_id.as_bytes());
            out.epoch = kf_id16_t::new(offer.epoch.as_bytes());
            out.offer_id = kf_id16_t::new(offer.offer_id.as_bytes());
            out.client_leaf_sha256 = *offer.client_leaf_sha256.as_bytes();
        });
        Ok(())
    })
}

/// A row with its owner. `None` instead of the row if only the controller's offer is wrong.
///
/// # Safety
/// The pointers and views in `row` are readable.
unsafe fn read_row(
    row: &kf_onboarding_row_t,
) -> Checked<(Option<OwnerId>, Option<ConfigTargetRowSpec>)> {
    if row.reserved_tail != [0; 3] {
        return Err(KF_INVALID_ARGUMENT);
    }
    // SAFETY: by the caller, for all pointers in this function.
    let setting = unsafe { versioned(row.new_setting) }?;
    // SAFETY: see above.
    let models = unsafe { items(row.models, row.model_count) }?;
    // SAFETY: see above.
    let asked = unsafe { asked(row.request) }?;
    // SAFETY: see above.
    let offer = unsafe { bytes(row.offer) }?;
    let profile_id = ProfileId::new(text(&row.profile_id)?).map_err(status)?;
    let setting_label = DisplayLabel::new(text(&setting.label)?).map_err(status)?;
    // SAFETY: see above.
    let binding = unsafe { binding(&setting) }?;
    let access_policy = access_policy(row.access)?;
    let initial_models = models.iter().map(model).collect::<Checked<_>>()?;
    let spec = decode_pairing_offer_json(offer)
        .ok()
        .map(|offer| ConfigTargetRowSpec {
            profile_id,
            setting_label,
            slot_label: None,
            binding,
            access_policy,
            initial_models,
            offer,
            capabilities: asked.capabilities,
            grant_ttl_ms: asked.ttl_ms,
            binding_disclosure: asked.binding,
        });
    Ok((asked.owner, spec))
}

/// # Safety
/// See the header: `rows` has `row_count` items.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_onboarding_run(
    control: *mut kf_control_t,
    rows: *const kf_onboarding_row_t,
    row_count: usize,
    out_onboarding: *mut *mut kf_onboarding_t,
) -> kf_status_t {
    // SAFETY: by the caller, for all pointers in this function.
    let (owner, control) = match unsafe { (out_handle(out_onboarding), shared(control)) } {
        (Ok(owner), Ok(control)) => (owner, control),
        _ => return KF_INVALID_ARGUMENT,
    };
    control.call(|_, epoch| {
        if row_count > MAX_ONBOARDING_BATCH_ROWS {
            return Err(status(NexusError::LimitExceeded));
        }
        // SAFETY: see above.
        let rows = unsafe { items(rows, row_count) }?;
        let rows = rows
            .iter()
            // SAFETY: see above.
            .map(|row| unsafe { read_row(row) })
            .collect::<Checked<Vec<_>>>()?;
        // The host records one owner for all of them.
        let owner_id = rows.first().ok_or(KF_INVALID_ARGUMENT)?.0;
        if rows.iter().any(|(owner, _)| *owner != owner_id) {
            return Err(KF_INVALID_ARGUMENT);
        }
        epoch.ready()?;
        let readable: Vec<_> = rows.iter().map(|(_, spec)| spec.is_some()).collect();
        let specs: Vec<_> = rows.into_iter().filter_map(|(_, spec)| spec).collect();
        let decided = if specs.is_empty() {
            Vec::new()
        } else {
            epoch
                .control
                .approve_config_targets_with_owner(specs, owner_id)
                .map_err(status)?
        };
        let mut decided = decided.into_iter();
        let rows = readable
            .into_iter()
            .map(|readable| {
                if readable {
                    // The host returns one outcome for each row, in order.
                    decided
                        .next()
                        .map_or(Err(KF_UNAVAILABLE), |row| row.map_err(status))
                } else {
                    Err(KF_INVALID_ARGUMENT)
                }
            })
            .collect();
        // The rows stand whatever becomes of the file, see `kf_local_set_access`.
        let _ = epoch.refresh_publication();
        let onboarding = kf_onboarding_t {
            rows,
            calls: AtomicUsize::new(0),
            child: Child::new(&control.child.0),
        };
        give(owner, onboarding);
        Ok(())
    })
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_onboarding_result(
    onboarding: *mut kf_onboarding_t,
    row: usize,
    out_result: *mut kf_onboarding_result_t,
) -> kf_status_t {
    // SAFETY: by the caller, for all pointers in this function.
    match unsafe { shared(onboarding) } {
        Ok(onboarding) => {
            // SAFETY: see above.
            let out_result = match unsafe { Versioned::new(out_result) } {
                Ok(out_result) => out_result,
                Err(status) => return status,
            };
            onboarding.call(row, |row| {
                out_result.update(|out| match row {
                    Ok(row) => {
                        out.status = KF_OK;
                        out.rev = row.slot_rev;
                        out.setting_id = kf_id16_t::new(row.setting_id.as_bytes());
                        out.slot_id = kf_id16_t::new(row.slot_id.as_bytes());
                        out.grant_id = kf_id16_t::new(row.grant_id.as_bytes());
                    }
                    Err(status) => out.status = *status,
                });
                Ok(())
            })
        }
        Err(status) => status,
    }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_onboarding_material(
    onboarding: *mut kf_onboarding_t,
    row: usize,
    kind: u32,
    buffer: *mut u8,
    capacity: usize,
    out_len: *mut usize,
) -> kf_status_t {
    // SAFETY: by the caller, for all pointers in this function.
    match unsafe { shared(onboarding) } {
        Ok(onboarding) => {
            // SAFETY: see above.
            if let Err(status) = unsafe { copy_out(&[], buffer, capacity, out_len) } {
                return status;
            }
            onboarding.call(row, |row| {
                let material = row.as_ref().ok().map(|row| &row.material);
                let encoded = encode_material(kind, material)?;
                // SAFETY: see above.
                unsafe { copy_out(&encoded, buffer, capacity, out_len) }
            })
        }
        Err(status) => status,
    }
}

/// # Safety
/// See the header: `owner` is null, or holds null or a handle nobody uses from now on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_onboarding_release(owner: *mut *mut kf_onboarding_t) -> kf_status_t {
    // SAFETY: by the caller.
    unsafe { free(owner) }
}
