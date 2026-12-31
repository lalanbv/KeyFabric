//! One write each to several sessions, a few at a time.

#![allow(non_camel_case_types)]

use core::slice;
use std::sync::atomic::{AtomicUsize, Ordering};

use keyscout_core::{SettingChange, WriteIntent};
use keyscout_transport::{BatchCancel, BatchItem, BatchOutcome, WriteReport};
use keyscout_types::{ProviderModelId, Rev, SettingLabel, SettingRev};

use crate::abi::*;
use crate::guard::{
    Checked, Count, Handle, free, give, kf_scout_t, kf_target_session_t, out, out_handle, run,
    shared,
};
use crate::session::{NOTHING_SENT, acquire_mode, api_key, reported, ttl};
use crate::settings::{flag, label, operations, provider_model_id};

/// The means to cancel one batch.
pub struct kf_batch_t {
    cancel: BatchCancel,
    calls: AtomicUsize,
}

impl Handle for kf_batch_t {
    fn is_unused(&self) -> bool {
        self.calls.load(Ordering::SeqCst) == 0
    }
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_batch_create(out_batch: *mut *mut kf_batch_t) -> kf_status_t {
    run(|| {
        // SAFETY: by the caller.
        let owner = unsafe { out_handle(out_batch) }?;
        let batch = kf_batch_t {
            cancel: BatchCancel::new(),
            calls: AtomicUsize::new(0),
        };
        give(owner, batch);
        Ok(())
    })
}

/// # Safety
/// See the header.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_batch_cancel(batch: *const kf_batch_t) -> kf_status_t {
    run(|| {
        // SAFETY: by the caller.
        let batch = unsafe { shared(batch) }?;
        let _call = Count::new(&batch.calls);
        batch.cancel.cancel();
        Ok(())
    })
}

/// # Safety
/// See the header: `owner` is null, or holds null or a batch nobody uses from now on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_batch_release(owner: *mut *mut kf_batch_t) -> kf_status_t {
    // SAFETY: by the caller.
    unsafe { free(owner) }
}

/// Checked text of one item, which its intent borrows.
#[derive(Default)]
struct Texts {
    model: Option<ProviderModelId>,
    label: Option<SettingLabel>,
}

/// The write `item` asks for. Members it does not use are not looked at.
///
/// # Safety
/// The views describe readable memory during `'a`.
unsafe fn intent<'a>(item: &kf_batch_item_t, texts: &'a mut Texts) -> Checked<WriteIntent<'a>> {
    let if_rev = Rev(item.if_rev);
    let lease_id = item.lease_id.into();
    let setting_id = item.setting_id.into();
    let model_entry_id = item.model_entry_id.into();
    let setting_rev = || SettingRev::new(item.if_setting_rev).map_err(|_| KF_INVALID_ARGUMENT);
    // SAFETY: by the caller.
    let key = || unsafe { api_key(item.key) };
    // SAFETY: by the caller.
    let new_label = || unsafe { label(item.new_label) };
    let change = match item.write {
        KF_BATCH_ACQUIRE => {
            return Ok(WriteIntent::Acquire {
                if_rev,
                mode: acquire_mode(item.mode)?,
                ttl: ttl(item.ttl_ms)?,
                api_key: key()?,
            });
        }
        KF_BATCH_ROTATE => {
            return Ok(WriteIntent::Rotate {
                if_rev,
                lease_id,
                api_key: key()?,
            });
        }
        KF_BATCH_RENEW => {
            return Ok(WriteIntent::Renew {
                if_rev,
                lease_id,
                ttl: ttl(item.ttl_ms)?,
            });
        }
        KF_BATCH_RELEASE_LEASE => return Ok(WriteIntent::Release { if_rev, lease_id }),
        KF_BATCH_CREATE_SETTING => {
            return Ok(WriteIntent::CreateSetting {
                if_rev,
                label: texts.label.insert(new_label()?),
            });
        }
        KF_BATCH_COPY_SETTING => {
            return Ok(WriteIntent::CopySetting {
                if_rev,
                setting_id,
                if_setting_rev: setting_rev()?,
                label: texts.label.insert(new_label()?),
            });
        }
        KF_BATCH_RENAME_SETTING => SettingChange::Rename {
            label: texts.label.insert(new_label()?),
        },
        KF_BATCH_ADD_MODEL => SettingChange::AddModel {
            // SAFETY: by the caller.
            provider_model_id: texts
                .model
                .insert(unsafe { provider_model_id(item.provider_model_id) }?),
            label: texts.label.insert(new_label()?),
            operations: operations(item.operation_bits)?,
        },
        KF_BATCH_RENAME_MODEL => SettingChange::RenameModel {
            model_entry_id,
            label: texts.label.insert(new_label()?),
        },
        KF_BATCH_SET_MODEL_ENABLED => SettingChange::SetModelEnabled {
            model_entry_id,
            enabled: flag(item.enabled)?,
        },
        KF_BATCH_REMOVE_MODEL => SettingChange::RemoveModel { model_entry_id },
        _ => return Err(KF_INVALID_ARGUMENT),
    };
    Ok(WriteIntent::UpdateOwnSetting {
        if_rev,
        setting_id,
        if_setting_rev: setting_rev()?,
        change,
    })
}

/// The caller's array of results, one for each item.
struct Results {
    first: *mut kf_batch_result_t,
    count: usize,
}

impl Results {
    fn set(&self, at: usize, status: kf_status_t, report: kf_write_report_t) {
        assert!(at < self.count);
        let result = kf_batch_result_t {
            status,
            reserved: 0,
            report: kf_write_report_t {
                size: size_of::<kf_write_report_t>() as u32,
                version: KF_STRUCT_VERSION,
                ..report
            },
        };
        // SAFETY: in range, and `first` was checked where this was made.
        unsafe { self.first.add(at).write(result) };
    }

    fn set_all(&self, status: kf_status_t, report: kf_write_report_t) {
        for at in 0..self.count {
            self.set(at, status, report);
        }
    }
}

fn result(outcome: BatchOutcome) -> (kf_status_t, kf_write_report_t) {
    reported(match outcome {
        BatchOutcome::Settled { seq, outcome } => Ok(WriteReport::Settled { seq, outcome }),
        BatchOutcome::Refused { seq, code } => Ok(WriteReport::Refused { seq, code }),
        BatchOutcome::Unknown { seq } => Ok(WriteReport::Unknown { seq }),
        BatchOutcome::NotAttempted(Some(error)) => Err(error),
        BatchOutcome::NotAttempted(None) => return (KF_CANCELLED, NOTHING_SENT),
    })
}

/// # Safety
/// See the header: `items` and `results` have room for `count` items each.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kf_scout_run_batch(
    scout: *mut kf_scout_t,
    batch: *const kf_batch_t,
    items: *const kf_batch_item_t,
    count: usize,
    width: u32,
    results: *mut kf_batch_result_t,
) -> kf_status_t {
    // SAFETY: by the caller.
    let scout = match unsafe { shared(scout) } {
        Ok(scout) => scout,
        Err(status) => return status,
    };
    scout.call_or(KF_UNKNOWN_RESULT, |root| {
        // Before anything is read or written: the arrays are only as long as this allows.
        if !(1..=KF_MAX_BATCH_ITEMS as usize).contains(&count) {
            return Err(KF_INVALID_ARGUMENT);
        }
        let results = Results {
            // SAFETY: by the caller.
            first: unsafe { out(results) }?,
            count,
        };
        results.set_all(KF_INVALID_ARGUMENT, NOTHING_SENT);
        // SAFETY: by the caller.
        let items = unsafe { slice::from_raw_parts(shared(items)?, count) };
        // SAFETY: by the caller.
        let batch = match batch.is_null() {
            true => None,
            false => Some(unsafe { shared(batch) }?),
        };
        let _batch_call = batch.map(|batch| Count::new(&batch.calls));
        let sessions = items
            .iter()
            // SAFETY: by the caller.
            .map(|item| unsafe { shared(item.session) })
            .collect::<Checked<Vec<&kf_target_session_t>>>()?;
        let _session_calls: Vec<_> = sessions.iter().map(|session| session.count()).collect();
        let mut texts: Vec<_> = items.iter().map(|_| Texts::default()).collect();
        let writes = items
            .iter()
            .zip(&sessions)
            .zip(&mut texts)
            .map(|((item, session), texts)| {
                Ok(BatchItem {
                    session: &session.session,
                    // SAFETY: by the caller.
                    intent: unsafe { intent(item, texts) }?,
                })
            })
            .collect::<Checked<Vec<_>>>()?;

        let never = BatchCancel::new();
        let cancel = batch.map_or(&never, |batch| &batch.cancel);
        // Stands if a panic interrupts the call below.
        results.set_all(
            KF_UNKNOWN_RESULT,
            kf_write_report_t {
                kind: KF_WRITE_UNKNOWN,
                ..NOTHING_SENT
            },
        );
        match root.scout.run_batch(&writes, width as usize, cancel) {
            Ok(done) => {
                for (at, item) in done.iter().enumerate() {
                    let (status, report) = result(item.outcome);
                    results.set(at, status, report);
                }
                Ok(())
            }
            Err(error) => {
                let status = status(error);
                results.set_all(status, NOTHING_SENT);
                Err(status)
            }
        }
    })
}
