//! The retained input of a pending write, kept only for the single identical resend that
//! `write-recovery-2` allows after `notSeen`. Non-secret values are copied; the API key lives
//! in a fixed buffer that is wiped when the input is dropped, handed over or the session goes.

use keyscout_types::{
    AcquireMode, Id16, LeaseTtl, ModelOperations, ProviderModelId, Rev, SettingLabel, SettingRev,
};
use zeroize::Zeroize;

use crate::request::{ApiKeyRef, SettingChange};
use crate::session::WriteIntent;

/// A wiped-on-clear copy of one API key. Allocated once per session.
pub(crate) struct KeyCopy {
    bytes: Box<[u8]>,
    len: usize,
}

impl KeyCopy {
    pub(crate) fn new() -> Self {
        Self {
            bytes: vec![0u8; ApiKeyRef::MAX_BYTES].into_boxed_slice(),
            len: 0,
        }
    }

    fn store(&mut self, key: ApiKeyRef<'_>) {
        self.clear();
        let key = key.as_bytes();
        // `ApiKeyRef` holds at most `MAX_BYTES`, the buffer's size.
        self.bytes[..key.len()].copy_from_slice(key);
        self.len = key.len();
    }

    fn key(&self) -> ApiKeyRef<'_> {
        ApiKeyRef::from_checked(&self.bytes[..self.len])
    }

    #[cfg(test)]
    pub(crate) const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(crate) fn clear(&mut self) {
        self.bytes[..self.len].zeroize();
        self.len = 0;
    }
}

impl Drop for KeyCopy {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl core::fmt::Debug for KeyCopy {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("KeyCopy(..)")
    }
}

#[derive(Clone, Debug)]
pub(crate) enum Change {
    Rename {
        label: SettingLabel,
    },
    AddModel {
        /// Boxed: at 256 bytes it would dwarf the other changes.
        provider_model_id: Box<ProviderModelId>,
        label: SettingLabel,
        operations: ModelOperations,
    },
    RenameModel {
        model_entry_id: Id16,
        label: SettingLabel,
    },
    SetModelEnabled {
        model_entry_id: Id16,
        enabled: bool,
    },
    RemoveModel {
        model_entry_id: Id16,
    },
}

/// A write intent without borrows. For `Acquire` and `Rotate` the key is in the session's
/// [`KeyCopy`].
#[derive(Clone, Debug)]
pub(crate) enum Retained {
    Acquire {
        if_rev: Rev,
        mode: AcquireMode,
        ttl: LeaseTtl,
    },
    Rotate {
        if_rev: Rev,
        lease_id: Id16,
    },
    Renew {
        if_rev: Rev,
        lease_id: Id16,
        ttl: LeaseTtl,
    },
    Release {
        if_rev: Rev,
        lease_id: Id16,
    },
    CreateSetting {
        if_rev: Rev,
        label: SettingLabel,
    },
    CopySetting {
        if_rev: Rev,
        setting_id: Id16,
        if_setting_rev: SettingRev,
        label: SettingLabel,
    },
    UpdateOwnSetting {
        if_rev: Rev,
        setting_id: Id16,
        if_setting_rev: SettingRev,
        change: Change,
    },
}

impl Retained {
    /// Copies `intent`; its key, if any, goes into `key`.
    pub(crate) fn keep(intent: &WriteIntent<'_>, key: &mut KeyCopy) -> Self {
        key.clear();
        match *intent {
            WriteIntent::Acquire {
                if_rev,
                mode,
                ttl,
                api_key,
            } => {
                key.store(api_key);
                Self::Acquire { if_rev, mode, ttl }
            }
            WriteIntent::Rotate {
                if_rev,
                lease_id,
                api_key,
            } => {
                key.store(api_key);
                Self::Rotate { if_rev, lease_id }
            }
            WriteIntent::Renew {
                if_rev,
                lease_id,
                ttl,
            } => Self::Renew {
                if_rev,
                lease_id,
                ttl,
            },
            WriteIntent::Release { if_rev, lease_id } => Self::Release { if_rev, lease_id },
            WriteIntent::CreateSetting { if_rev, label } => Self::CreateSetting {
                if_rev,
                label: *label,
            },
            WriteIntent::CopySetting {
                if_rev,
                setting_id,
                if_setting_rev,
                label,
            } => Self::CopySetting {
                if_rev,
                setting_id,
                if_setting_rev,
                label: *label,
            },
            WriteIntent::UpdateOwnSetting {
                if_rev,
                setting_id,
                if_setting_rev,
                change,
            } => Self::UpdateOwnSetting {
                if_rev,
                setting_id,
                if_setting_rev,
                change: match change {
                    SettingChange::Rename { label } => Change::Rename { label: *label },
                    SettingChange::AddModel {
                        provider_model_id,
                        label,
                        operations,
                    } => Change::AddModel {
                        provider_model_id: Box::new(*provider_model_id),
                        label: *label,
                        operations,
                    },
                    SettingChange::RenameModel {
                        model_entry_id,
                        label,
                    } => Change::RenameModel {
                        model_entry_id,
                        label: *label,
                    },
                    SettingChange::SetModelEnabled {
                        model_entry_id,
                        enabled,
                    } => Change::SetModelEnabled {
                        model_entry_id,
                        enabled,
                    },
                    SettingChange::RemoveModel { model_entry_id } => {
                        Change::RemoveModel { model_entry_id }
                    }
                },
            },
        }
    }

    /// The same intent again, borrowing from `self` and `key`.
    pub(crate) fn intent<'a>(&'a self, key: &'a KeyCopy) -> WriteIntent<'a> {
        match self {
            Self::Acquire { if_rev, mode, ttl } => WriteIntent::Acquire {
                if_rev: *if_rev,
                mode: *mode,
                ttl: *ttl,
                api_key: key.key(),
            },
            Self::Rotate { if_rev, lease_id } => WriteIntent::Rotate {
                if_rev: *if_rev,
                lease_id: *lease_id,
                api_key: key.key(),
            },
            Self::Renew {
                if_rev,
                lease_id,
                ttl,
            } => WriteIntent::Renew {
                if_rev: *if_rev,
                lease_id: *lease_id,
                ttl: *ttl,
            },
            Self::Release { if_rev, lease_id } => WriteIntent::Release {
                if_rev: *if_rev,
                lease_id: *lease_id,
            },
            Self::CreateSetting { if_rev, label } => WriteIntent::CreateSetting {
                if_rev: *if_rev,
                label,
            },
            Self::CopySetting {
                if_rev,
                setting_id,
                if_setting_rev,
                label,
            } => WriteIntent::CopySetting {
                if_rev: *if_rev,
                setting_id: *setting_id,
                if_setting_rev: *if_setting_rev,
                label,
            },
            Self::UpdateOwnSetting {
                if_rev,
                setting_id,
                if_setting_rev,
                change,
            } => WriteIntent::UpdateOwnSetting {
                if_rev: *if_rev,
                setting_id: *setting_id,
                if_setting_rev: *if_setting_rev,
                change: match change {
                    Change::Rename { label } => SettingChange::Rename { label },
                    Change::AddModel {
                        provider_model_id,
                        label,
                        operations,
                    } => SettingChange::AddModel {
                        provider_model_id,
                        label,
                        operations: *operations,
                    },
                    Change::RenameModel {
                        model_entry_id,
                        label,
                    } => SettingChange::RenameModel {
                        model_entry_id: *model_entry_id,
                        label,
                    },
                    Change::SetModelEnabled {
                        model_entry_id,
                        enabled,
                    } => SettingChange::SetModelEnabled {
                        model_entry_id: *model_entry_id,
                        enabled: *enabled,
                    },
                    Change::RemoveModel { model_entry_id } => SettingChange::RemoveModel {
                        model_entry_id: *model_entry_id,
                    },
                },
            },
        }
    }
}
