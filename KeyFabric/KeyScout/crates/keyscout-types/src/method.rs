/// The fourteen `keyfabric/0` methods a session may send.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Method {
    BindTarget,
    GetSlot,
    GetKey,
    Acquire,
    Rotate,
    Renew,
    Release,
    GetOperation,
    ListSettings,
    PreviewConfig,
    ListSettingModels,
    CreateSetting,
    CopySetting,
    UpdateOwnSetting,
}

impl Method {
    pub const ALL: [Self; 14] = [
        Self::BindTarget,
        Self::GetSlot,
        Self::GetKey,
        Self::Acquire,
        Self::Rotate,
        Self::Renew,
        Self::Release,
        Self::GetOperation,
        Self::ListSettings,
        Self::PreviewConfig,
        Self::ListSettingModels,
        Self::CreateSetting,
        Self::CopySetting,
        Self::UpdateOwnSetting,
    ];

    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::BindTarget => "BindTarget",
            Self::GetSlot => "GetSlot",
            Self::GetKey => "GetKey",
            Self::Acquire => "Acquire",
            Self::Rotate => "Rotate",
            Self::Renew => "Renew",
            Self::Release => "Release",
            Self::GetOperation => "GetOperation",
            Self::ListSettings => "ListSettings",
            Self::PreviewConfig => "PreviewConfig",
            Self::ListSettingModels => "ListSettingModels",
            Self::CreateSetting => "CreateSetting",
            Self::CopySetting => "CopySetting",
            Self::UpdateOwnSetting => "UpdateOwnSetting",
        }
    }

    /// True for the seven methods that take a write `seq` and share the grant's result pool.
    #[must_use]
    pub const fn is_write(self) -> bool {
        matches!(
            self,
            Self::Acquire
                | Self::Rotate
                | Self::Renew
                | Self::Release
                | Self::CreateSetting
                | Self::CopySetting
                | Self::UpdateOwnSetting
        )
    }
}
