//! KeyScout 配对导入对 KeyNexus 真实配对流程的对照（KF-11 第五部分）。
//!
//! 控制方用 `PendingOffer` 写出提议，宿主以 `wire::decode_pairing_offer_json` 读入，
//! 经 `import_pairing_offer` 与 `approve_grant_with_owner` 批准，再以公开编码函数写出
//! 批准与绑定说明；控制方用 `PendingOffer::import` 导入，所得目标直接交 `TargetSession`
//! 绑定。核对的规则来自 `Contracts/0/pairing.md`：
//!
//! - 登记只是候选，定向材料指向可信目标；
//! - 宿主读到的提议与控制方写出的一致；
//! - 导入得到的 grant、能力、期限、服务端证书固定值与绑定说明与宿主批准的一致，
//!   并能直接绑定、读取快照；
//! - 含 `write`/`get_key` 的批准缺绑定说明、别的提议的批准、别的 grant 的绑定说明一律
//!   `FORBIDDEN`；
//! - 宿主重新交付的原批准材料导入结果不变。
//!
//! 只用合成证书字节与指纹；不打印材料。

#[path = "support/nexus_host.rs"]
mod nexus_host;
#[path = "support/scout_controller.rs"]
mod scout_controller;

use keynexus_host::BindingDisclosureSpec;
use keynexus_host::wire::{
    decode_pairing_offer_json, encode_binding_confirmation_json, encode_directed_target_json,
    encode_pairing_approval_json, encode_registry_candidate_json,
};
use keynexus_types::{
    ApprovedGrantMaterial, AuthScheme as NexusAuthScheme, CertFingerprint, GrantCapabilities,
    GrantId, OwnerId, ProviderId, TlsBoundary as NexusTlsBoundary, VerifiedPeerIdentity,
};
use keyscout_core::{
    AuthScheme, CertificatePin, PairedGrant, PairingError, PendingOffer, Reply, TlsBoundary,
    TrustedTarget, decode_directed_target, decode_registry,
};
use keyscout_types::{Capability, Id16, ProfileId};
use nexus_host::{Host, start_host};
use scout_controller::Controller;

const FULL: GrantCapabilities = GrantCapabilities {
    inspect: true,
    write: true,
    renew: true,
    get_key: true,
    preview_config: true,
    edit_own_settings: true,
};

const READ_ONLY: GrantCapabilities = GrantCapabilities {
    inspect: true,
    write: false,
    renew: false,
    get_key: false,
    preview_config: true,
    edit_own_settings: false,
};

/// 控制方经可信渠道得到的目标：定向材料加用户选定的 profile 与 slot。
fn trusted_target(host: &Host) -> TrustedTarget {
    let locator = encode_directed_target_json(&host.control.directed_target().unwrap()).unwrap();
    TrustedTarget {
        runtime: decode_directed_target(&locator).unwrap(),
        profile_id: ProfileId::new(host.profile_id.as_str()).unwrap(),
        slot_id: Id16::from_bytes(*host.slot_id.as_bytes()),
    }
}

/// 控制方自己的提议；`seed` 区分提议号与客户端身份。
fn scout_offer(host: &Host, seed: u8) -> PendingOffer {
    let pin = CertificatePin::new(&[0x30, 0x46, seed], [seed.wrapping_add(1); 32]).unwrap();
    PendingOffer::new(trusted_target(host), Id16::from_bytes([seed; 16]), pin)
}

fn peer(host: &Host, seed: u8) -> VerifiedPeerIdentity {
    let id = host.control.control_runtime_id();
    VerifiedPeerIdentity {
        instance_id: id.instance_id,
        epoch: id.epoch,
        client_leaf_sha256: CertFingerprint::from_bytes([seed.wrapping_add(1); 32]),
    }
}

/// 宿主读入控制方写出的提议并批准；`disclose` 决定是否附绑定说明。
fn host_approve(
    host: &Host,
    offer: &PendingOffer,
    capabilities: GrantCapabilities,
    disclose: bool,
) -> ApprovedGrantMaterial {
    let read = decode_pairing_offer_json(&offer.encode()).unwrap();
    let mine = offer.offer();
    assert_eq!(read.offer_id.as_bytes(), mine.offer_id.as_bytes());
    assert_eq!(
        read.instance_id.as_bytes(),
        mine.runtime.instance_id.as_bytes()
    );
    assert_eq!(read.epoch.as_bytes(), mine.runtime.epoch.as_bytes());
    assert_eq!(read.client_ca_der, mine.client.ca_der());
    assert_eq!(
        read.client_leaf_sha256.as_bytes(),
        mine.client.leaf_sha256()
    );
    let disclosure = disclose.then(|| BindingDisclosureSpec {
        audience: "api.example.invalid".to_owned(),
        dialect: ProviderId::new("openai").unwrap(),
        api_version: None,
        auth_scheme: NexusAuthScheme::Bearer,
        scope: None,
        tls_boundary: NexusTlsBoundary::Direct,
    });
    let pending = host
        .control
        .import_pairing_offer(
            &host.profile_id,
            host.slot_id,
            read,
            capabilities,
            600_000,
            disclosure,
        )
        .unwrap();
    let owner = OwnerId::from_bytes([mine.offer_id.as_bytes()[0]; 16]);
    host.control
        .approve_grant_with_owner(&pending, Some(owner))
        .unwrap()
        .1
}

fn approval_bytes(m: &ApprovedGrantMaterial) -> Vec<u8> {
    encode_pairing_approval_json(&m.approval).unwrap()
}

fn binding_bytes(m: &ApprovedGrantMaterial) -> Option<Vec<u8>> {
    m.binding_confirmation
        .as_ref()
        .map(|b| encode_binding_confirmation_json(b).unwrap())
}

fn import(offer: &PendingOffer, m: &ApprovedGrantMaterial) -> Result<PairedGrant, PairingError> {
    offer.import(&approval_bytes(m), binding_bytes(m).as_deref())
}

/// 导入结果须与宿主批准逐项一致。
fn assert_matches_host(paired: &PairedGrant, host: &Host, m: &ApprovedGrantMaterial) {
    assert_eq!(
        paired.target.grant_id.as_bytes(),
        m.approval.grant_id.as_bytes()
    );
    assert_eq!(
        paired.target.instance_id.as_bytes(),
        host.target.instance_id.as_bytes()
    );
    assert_eq!(paired.target.epoch.as_bytes(), host.target.epoch.as_bytes());
    assert_eq!(paired.target.profile_id.as_str(), host.profile_id.as_str());
    assert_eq!(paired.target.slot_id.as_bytes(), host.slot_id.as_bytes());
    assert_eq!(u64::from(paired.grant_ttl_ms), m.approval.grant_ttl_ms);
    assert_eq!(paired.server.ca_der(), &[0x30, 0x82, 0x01, 0x0a][..]);
    assert_eq!(paired.server.leaf_sha256(), &[0x51; 32]);
    let c = m.approval.capabilities;
    for (cap, granted) in [
        (Capability::Inspect, c.inspect),
        (Capability::Write, c.write),
        (Capability::Renew, c.renew),
        (Capability::GetKey, c.get_key),
        (Capability::PreviewConfig, c.preview_config),
        (Capability::EditOwnSettings, c.edit_own_settings),
    ] {
        assert_eq!(paired.capabilities.contains(cap), granted, "{cap:?}");
    }
    match (&paired.binding, &m.binding_confirmation) {
        (None, None) => {}
        (Some(mine), Some(host_side)) => {
            assert_eq!(mine.binding_id.as_bytes(), host_side.binding_id.as_bytes());
            assert_eq!(mine.audience, host_side.audience);
            assert_eq!(mine.base_url, host_side.base_url.canonical_url());
            assert_eq!(mine.dialect.as_str(), host_side.dialect.as_str());
            assert_eq!(mine.auth_scheme, AuthScheme::Bearer);
            assert_eq!(mine.tls_boundary, TlsBoundary::Direct);
            assert_eq!(
                (mine.api_version.as_deref(), mine.scope.as_deref()),
                (None, None)
            );
            assert_eq!(mine.setting_id, None);
        }
        other => panic!("绑定说明有无不一致：{:?}", other.0.is_some()),
    }
}

/// 用导入得到的目标建会话：绑定成功并读到本 grant 的快照。
fn bind_and_read(host: &Host, paired: &PairedGrant, seed: u8) {
    let mut c = Controller::with_target("paired", host, paired.target, peer(host, seed));
    assert_eq!(c.connect().1, Reply::Bound);
    let slot = c.slot();
    for cap in Capability::ALL {
        assert_eq!(
            slot.capabilities.contains(cap),
            paired.capabilities.contains(cap),
            "{cap:?}"
        );
    }
    c.lose();
}

#[test]
fn registry_is_a_candidate_and_the_locator_names_the_trusted_runtime() {
    let host = start_host();
    let candidate = host.control.discovery_candidate().unwrap();
    let file = candidate.registry_filename();
    let read =
        decode_registry(&file, &encode_registry_candidate_json(&candidate).unwrap()).unwrap();
    assert_eq!(
        read.label.map(|l| l.as_str().to_owned()).as_deref(),
        Some("Interop Host")
    );
    let target = trusted_target(&host);
    assert_eq!(read.runtime, target.runtime);
    assert_eq!(target.check_locator(read.runtime), Ok(()));
    println!("KeyScout pairing: registry candidate and directed locator read");
}

#[test]
fn scout_offer_to_host_approval_to_bound_session() {
    let host = start_host();

    // 全能力 grant，附绑定说明。
    let offer = scout_offer(&host, 0x61);
    let full = host_approve(&host, &offer, FULL, true);
    let paired = import(&offer, &full).unwrap();
    assert_matches_host(&paired, &host, &full);
    bind_and_read(&host, &paired, 0x61);

    // 只读 grant，不附绑定说明。
    let read_offer = scout_offer(&host, 0x62);
    let read_only = host_approve(&host, &read_offer, READ_ONLY, false);
    assert!(read_only.binding_confirmation.is_none());
    let read_paired = import(&read_offer, &read_only).unwrap();
    assert_matches_host(&read_paired, &host, &read_only);
    bind_and_read(&host, &read_paired, 0x62);

    // 第三个全能力 grant，用于交叉材料。
    let other_offer = scout_offer(&host, 0x63);
    let other = host_approve(&host, &other_offer, FULL, true);

    // 含 write/get_key 的批准缺绑定说明。
    assert_eq!(
        offer.import(&approval_bytes(&full), None),
        Err(PairingError::Forbidden)
    );
    // 别的提议的批准。
    assert_eq!(import(&offer, &read_only), Err(PairingError::Forbidden));
    assert_eq!(import(&read_offer, &full), Err(PairingError::Forbidden));
    // 别的 grant 的绑定说明。
    assert_eq!(
        offer.import(&approval_bytes(&full), binding_bytes(&other).as_deref()),
        Err(PairingError::Forbidden)
    );
    // 为只读批准附上别的 grant 的绑定说明。
    assert_eq!(
        read_offer.import(&approval_bytes(&read_only), binding_bytes(&full).as_deref()),
        Err(PairingError::Forbidden)
    );

    // 宿主经可信界面重新交付原批准材料：导入结果不变。
    let grant = GrantId::from_bytes(*paired.target.grant_id.as_bytes());
    let again = host
        .control
        .redeliver_grant_material(&host.profile_id, host.slot_id, grant)
        .unwrap();
    assert_eq!(import(&offer, &again).unwrap(), paired);

    // 存下的提议重新载入后照常导入。
    let restored = PendingOffer::restore(*offer.target(), &offer.encode()).unwrap();
    assert_eq!(import(&restored, &other), Err(PairingError::Forbidden));
    assert_eq!(import(&restored, &full).unwrap(), paired);

    println!(
        "KeyScout pairing: 3 host approvals, 2 imported and bound, redelivery identical, 6 crossed materials refused"
    );
}
