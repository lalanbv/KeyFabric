//! 共用的 KeyNexus 宿主夹具：注册一个合成 profile 与 slot，开启控制运行期，并按配对流程批准
//! 全能力 grant。只用合成 ID 与证书指纹。

#![allow(dead_code)]

use std::sync::Arc;

use keynexus_core::{ManualClock, MonotonicClock};
use keynexus_host::{
    BindingDisclosureSpec, ControlRuntime, ControlStartConfig, LocalSettingSpec, ModelSpec,
    NexusBuilder,
};
use keynexus_types::{
    AllowedOperations, ApplicationId, AuthMode, AuthScheme, BindingId, CanonicalDestination,
    CertFingerprint, DisplayLabel, EndpointId, GrantCapabilities, GrantId, OfferId, OperationKind,
    OwnerId, PairingOffer, ProfileId, ProviderBinding, ProviderId, ProviderModelId,
    SlotAccessPolicy, SlotId, SlotLabel, SlotVisibility, TargetAddress, TlsBoundary,
    VerifiedPeerIdentity, VersionLabel,
};

pub struct Host {
    pub runtime: keynexus_host::LocalNexusRuntime,
    pub control: ControlRuntime,
    pub clock: Arc<ManualClock>,
    pub profile_id: ProfileId,
    pub slot_id: SlotId,
    pub target: TargetAddress,
    /// 允许外部写入之后的 slot `rev`。
    pub rev_after_allow: u64,
}

pub fn start_host() -> Host {
    let profile_id = ProfileId::new("interop.main").unwrap();
    let mut builder = NexusBuilder::new(ApplicationId::new("interop-host").unwrap())
        .display_name(DisplayLabel::new("Interop Host").unwrap())
        .application_version(VersionLabel::new("0.0.0").unwrap())
        .keynexus_sdk_version(VersionLabel::new("0.0.0").unwrap());
    builder
        .register_profile(profile_id.clone(), DisplayLabel::new("Main").unwrap())
        .unwrap();
    let binding = ProviderBinding {
        binding_id: BindingId::from_bytes([0x41; 16]),
        provider_id: ProviderId::new("openai").unwrap(),
        endpoint_id: EndpointId::new("primary").unwrap(),
        destination: CanonicalDestination::parse_https("https://api.example.invalid/v1").unwrap(),
        auth_mode: AuthMode::ApiKey,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
    };
    builder
        .register_local_setting(
            &profile_id,
            LocalSettingSpec {
                label: DisplayLabel::new("Synthetic Setting").unwrap(),
                slot_label: Some(SlotLabel::new("Synthetic Slot").unwrap()),
                binding,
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
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("synthetic-model").unwrap(),
                    label: DisplayLabel::new("Synthetic Model").unwrap(),
                    operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                    enabled: true,
                }],
            },
        )
        .unwrap();
    let started = builder.start_local().unwrap();
    let runtime = started.runtime;
    let slot_id = started.registered_settings[0].slot_id;
    let clock = ManualClock::new(10_000);
    let control = runtime
        .start_control(ControlStartConfig {
            clock: Arc::clone(&clock) as Arc<dyn MonotonicClock>,
            server_ca_der: vec![0x30, 0x82, 0x01, 0x0a],
            server_leaf_sha256: CertFingerprint::from_bytes([0x51; 32]),
            registry_label: Some(DisplayLabel::new("Interop Host").unwrap()),
        })
        .unwrap();
    let id = control.control_runtime_id();
    control.mark_listener_ready(id).unwrap();
    let target = TargetAddress {
        instance_id: id.instance_id,
        epoch: id.epoch,
        profile_id: profile_id.clone(),
        slot_id,
    };
    Host {
        runtime,
        control,
        clock,
        profile_id,
        slot_id,
        target,
        rev_after_allow: 0,
    }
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
