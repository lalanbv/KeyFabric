//! 共用的 KeyNexus 宿主夹具：注册一个合成 profile 与 slot，开启控制运行期，并按配对流程批准
//! 全能力 grant。只用合成 ID 与证书指纹。

#![allow(dead_code)]

use std::sync::Arc;

use keynexus_core::{ManualClock, MonotonicClock};
use keynexus_host::{
    BindingDisclosureSpec, ControlRuntime, ControlStartConfig, LocalNexusRuntime, LocalSettingSpec,
    ModelSpec, NexusBuilder,
};
use keynexus_types::{
    AllowedOperations, ApplicationId, AuthMode, AuthScheme, BindingId, CanonicalDestination,
    CertFingerprint, ControlRuntimeId, DisplayLabel, EndpointId, GrantCapabilities, GrantId,
    OfferId, OperationKind, OwnerId, PairingOffer, ProfileId, ProviderBinding, ProviderId,
    ProviderModelId, SettingId, SlotAccessPolicy, SlotId, SlotLabel, SlotVisibility, TargetAddress,
    TlsBoundary, VerifiedPeerIdentity, VersionLabel,
};

pub struct Host {
    pub runtime: LocalNexusRuntime,
    pub control: ControlRuntime,
    pub clock: Arc<ManualClock>,
    pub profile_id: ProfileId,
    pub slot_id: SlotId,
    /// 全部 slot，第一个就是 `slot_id`。
    pub slot_ids: Vec<SlotId>,
    /// 与 `slot_ids` 逐条对应。
    pub setting_ids: Vec<SettingId>,
    pub target: TargetAddress,
    /// 允许外部写入之后的 slot `rev`。
    pub rev_after_allow: u64,
}

/// 证书只是占位字节，不经过 TLS 的对照使用。监听已标记就绪。
pub fn start_host() -> Host {
    let (host, ()) = prepare_host(|_| {
        let leaf = CertFingerprint::from_bytes([0x51; 32]);
        (vec![0x30, 0x82, 0x01, 0x0a], leaf, ())
    });
    let id = host.control.control_runtime_id();
    host.control.mark_listener_ready(id).unwrap();
    host
}

/// 在已有宿主上开启一个新的控制期。`identity` 按预留的实例给出根证书、叶证书指纹和
/// 调用方自己保留的材料。监听就绪由调用方标记。
pub fn open_control<T>(
    runtime: &LocalNexusRuntime,
    clock: &Arc<ManualClock>,
    identity: impl FnOnce(ControlRuntimeId) -> (Vec<u8>, CertFingerprint, T),
) -> (ControlRuntime, T) {
    runtime
        .start_control_with_identity(|id| {
            let (server_ca_der, server_leaf_sha256, kept) = identity(id);
            let config = ControlStartConfig {
                clock: Arc::clone(clock) as Arc<dyn MonotonicClock>,
                server_ca_der,
                server_leaf_sha256,
                registry_label: Some(DisplayLabel::new("Interop Host").unwrap()),
            };
            Ok((config, kept))
        })
        .unwrap()
}

/// 注册一条合成配置并开启第一个控制期，见 [`open_control`]。
pub fn prepare_host<T>(
    identity: impl FnOnce(ControlRuntimeId) -> (Vec<u8>, CertFingerprint, T),
) -> (Host, T) {
    prepare_host_with(&[1], identity)
}

/// 同一 profile 下的多条配置，各有自己的 slot 与绑定；`models` 给出每条配置的模型数。
pub fn prepare_host_with<T>(
    models: &[u8],
    identity: impl FnOnce(ControlRuntimeId) -> (Vec<u8>, CertFingerprint, T),
) -> (Host, T) {
    let profile_id = ProfileId::new("interop.main").unwrap();
    let mut builder = NexusBuilder::new(ApplicationId::new("interop-host").unwrap())
        .display_name(DisplayLabel::new("Interop Host").unwrap())
        .application_version(VersionLabel::new("0.0.0").unwrap())
        .keynexus_sdk_version(VersionLabel::new("0.0.0").unwrap());
    builder
        .register_profile(profile_id.clone(), DisplayLabel::new("Main").unwrap())
        .unwrap();
    let binding = |nth: u8| ProviderBinding {
        binding_id: BindingId::from_bytes([0x41 + nth; 16]),
        provider_id: ProviderId::new("openai").unwrap(),
        endpoint_id: EndpointId::new("primary").unwrap(),
        destination: CanonicalDestination::parse_https("https://api.example.invalid/v1").unwrap(),
        auth_mode: AuthMode::ApiKey,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
    };
    let model = |nth: u8| ModelSpec {
        provider_model_id: ProviderModelId::new(match nth {
            0 => "synthetic-model",
            _ => "synthetic-model-2",
        })
        .unwrap(),
        label: DisplayLabel::new("Synthetic Model").unwrap(),
        operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        enabled: true,
    };
    for (nth, &models) in (0..).zip(models) {
        builder
            .register_local_setting(
                &profile_id,
                LocalSettingSpec {
                    label: DisplayLabel::new("Synthetic Setting").unwrap(),
                    slot_label: Some(SlotLabel::new("Synthetic Slot").unwrap()),
                    binding: binding(nth),
                    access_policy: SlotAccessPolicy {
                        visibility: SlotVisibility::Public,
                        discover: true,
                        pair: true,
                        inspect: true,
                        write_credential: true,
                        get_key: true,
                        preview_config: true,
                        write_config: true,
                    },
                    initial_models: (0..models).map(model).collect(),
                },
            )
            .unwrap();
    }
    let started = builder.start_local().unwrap();
    let runtime = started.runtime;
    let slot_ids: Vec<_> = started
        .registered_settings
        .iter()
        .map(|setting| setting.slot_id)
        .collect();
    let slot_id = slot_ids[0];
    let setting_ids = started
        .registered_settings
        .iter()
        .map(|setting| setting.setting_id)
        .collect();
    let clock = ManualClock::new(10_000);
    let (control, kept) = open_control(&runtime, &clock, identity);
    let id = control.control_runtime_id();
    let target = TargetAddress {
        instance_id: id.instance_id,
        epoch: id.epoch,
        profile_id: profile_id.clone(),
        slot_id,
    };
    let host = Host {
        runtime,
        control,
        clock,
        profile_id,
        slot_id,
        slot_ids,
        setting_ids,
        target,
        rev_after_allow: 0,
    };
    (host, kept)
}

/// 按配对流程批准一个全能力 grant，返回 grant 与对应的已验证对端身份。
pub fn approve_grant(host: &Host, seed: u8) -> (GrantId, VerifiedPeerIdentity) {
    let id = host.control.control_runtime_id();
    let offer = PairingOffer {
        offer_id: OfferId::from_bytes([seed; 16]),
        instance_id: id.instance_id,
        epoch: id.epoch,
        client_ca_der: vec![0x30, 0x45, seed],
        client_leaf_sha256: CertFingerprint::from_bytes([seed.wrapping_add(1); 32]),
    };
    let capabilities = GrantCapabilities {
        inspect: true,
        write: true,
        renew: true,
        get_key: true,
        preview_config: true,
        edit_own_settings: true,
    };
    let disclosure = BindingDisclosureSpec {
        audience: "api.example.invalid".to_owned(),
        dialect: ProviderId::new("openai").unwrap(),
        api_version: None,
        auth_scheme: AuthScheme::Bearer,
        scope: None,
        tls_boundary: TlsBoundary::Direct,
    };
    let pending = host
        .control
        .import_pairing_offer(
            &host.profile_id,
            host.slot_id,
            offer,
            capabilities,
            600_000,
            Some(disclosure),
        )
        .unwrap();
    let (_, material) = host
        .control
        .approve_grant_with_owner(&pending, Some(OwnerId::from_bytes([seed; 16])))
        .unwrap();
    let peer = VerifiedPeerIdentity {
        instance_id: id.instance_id,
        epoch: id.epoch,
        client_leaf_sha256: CertFingerprint::from_bytes([seed.wrapping_add(1); 32]),
    };
    (material.approval.grant_id, peer)
}
