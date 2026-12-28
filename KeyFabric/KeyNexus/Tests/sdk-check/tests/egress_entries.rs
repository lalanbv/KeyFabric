//! 四个带出网策略的连接核验入口须作出相同判定（#318）。
//!
//! 预期由本文件的 [`allowed`] 独立给出，依据
//! [16 号供应商文档](../../../Docs/16-provider-catalog.md)“先固定传输，再附 Key”：只接受
//! 未重定向、池纪元未失效、终止边界与代理和策略一致、实际对端地址获准、目的地与证书名
//! 相符且证书链已验证的连接。地址类别直接写在 [`ADDRESSES`]，不调用 SDK 的分类函数。
//!
//! 所有地址、名称和 key 都是合成数据，不建立连接。

use std::net::IpAddr;

use keynexus_core::{AuthBuffer, SecretInput};
use keynexus_host::{
    CatalogPageAttempt, CatalogRefreshTicket, DialedConnectionEvidence, LocalNexusRuntime,
    LocalSettingSpec, ModelSpec, NexusBuilder, PreparedAttempt, PreparedRouteAttempt, ProbeAttempt,
    ProbeTicket, RegisteredLocalSetting, SelectionSpec, VerifiedConnection,
    compile_route_projection,
};
use keynexus_types::limits::MAX_API_KEY_LEN;
use keynexus_types::{
    AllowedOperations, ApplicationId, AuthMode, BindingId, CanonicalDestination, CatalogQueryScope,
    DisplayLabel, EgressNetworkPolicy, EndpointId, IntegrationLevel, NexusError, OperationKind,
    ProbeKind, ProfileId, ProviderBinding, ProviderId, ProviderModelId, RouteAdapterId,
    RouteAliasDef, RouteAliasTarget, RouteDraft, RouteId, RouteLeafTarget, RouteMode,
    ShutdownDeadline, SlotAccessPolicy, TlsBoundary, VersionLabel,
};

const HOST: &str = "egress.upstream.invalid";
const KEY: &[u8] = b"kf-egress-entries";
const PROXY: &str = "proxy.corp.invalid:8443";
const OPERATION: OperationKind = OperationKind::OpenAiResponses;
const BINDING: BindingId = BindingId::from_bytes([0x81; 16]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Class {
    Public,
    Loopback,
    Private,
    LinkLocal,
    Cgnat,
    /// 任何策略都不放行。
    Never,
}

/// 每个地址及其按 RFC 1918、3927、4193、4291、6598 所属的类别，含 IPv4 映射形式。
const ADDRESSES: [(&str, Class); 14] = [
    ("93.184.216.34", Class::Public),
    ("::ffff:93.184.216.34", Class::Public),
    ("2606:4700::1111", Class::Public),
    ("127.0.0.1", Class::Loopback),
    ("::1", Class::Loopback),
    ("::ffff:127.0.0.1", Class::Loopback),
    ("10.1.2.3", Class::Private),
    ("::ffff:192.168.1.1", Class::Private),
    ("fd00::1", Class::Private),
    ("169.254.169.254", Class::LinkLocal),
    ("fe80::1", Class::LinkLocal),
    ("::ffff:100.64.0.1", Class::Cgnat),
    ("0.0.0.0", Class::Never),
    ("224.0.0.1", Class::Never),
];

struct Entries {
    runtime: LocalNexusRuntime,
    destination: CanonicalDestination,
    dispatch: PreparedAttempt,
    route: PreparedRouteAttempt,
    page: CatalogPageAttempt,
    probe: ProbeAttempt,
    /// 释放票据会取消目录页与探测尝试。
    tickets: (CatalogRefreshTicket, ProbeTicket),
}

fn model() -> ProviderModelId {
    ProviderModelId::new("fast").unwrap()
}

fn setting(builder: &mut NexusBuilder, profile: &ProfileId) -> RegisteredLocalSetting {
    let spec = LocalSettingSpec {
        label: DisplayLabel::new("Egress").unwrap(),
        slot_label: None,
        binding: ProviderBinding {
            binding_id: BINDING,
            provider_id: ProviderId::new("openai").unwrap(),
            endpoint_id: EndpointId::new("primary").unwrap(),
            destination: destination(HOST),
            auth_mode: AuthMode::ApiKey,
            allowed_operations: AllowedOperations::single(OPERATION),
        },
        access_policy: SlotAccessPolicy::private(),
        initial_models: vec![ModelSpec {
            provider_model_id: model(),
            label: DisplayLabel::new("Model").unwrap(),
            operations: AllowedOperations::single(OPERATION),
            enabled: true,
        }],
    };
    builder.register_local_setting(profile, spec).unwrap()
}

fn destination(authority: &str) -> CanonicalDestination {
    CanonicalDestination::parse_https(&format!("https://{authority}/v1")).unwrap()
}

/// 对同一条设置同时持有四类尝试。
fn start() -> Entries {
    let profile = ProfileId::new("egress").unwrap();
    let mut builder = NexusBuilder::new(ApplicationId::new("egress-entries").unwrap());
    builder
        .register_profile(profile.clone(), DisplayLabel::new("Egress").unwrap())
        .unwrap();
    let reg = setting(&mut builder, &profile);
    let runtime = builder.start_local().unwrap().runtime;
    let key = SecretInput::from_bytes(KEY).unwrap();
    let admin = runtime.local_admin(reg.slot_id).unwrap();
    admin.set_local(0, key).unwrap();

    runtime
        .confirm_selection(
            0,
            SelectionSpec {
                profile_id: profile.clone(),
                setting_id: reg.setting_id,
                model_entry_id: Some(reg.model_entry_ids[0]),
                operation: OPERATION,
            },
        )
        .unwrap();
    let dispatch = runtime.prepare_selected_dispatch(&profile).unwrap();

    let leaf = RouteLeafTarget {
        setting_id: reg.setting_id,
        model_entry_id: reg.model_entry_ids[0],
        binding_id: BINDING,
        operation: OPERATION,
        is_gateway_entry: false,
        opaque_downstream_accepted: false,
    };
    let route_id = RouteId::from_bytes([0x82; 16]);
    let draft = RouteDraft {
        route_id,
        profile_id: profile.clone(),
        adapter_id: RouteAdapterId::from_bytes([0x83; 16]),
        source_version: VersionLabel::new("1.0.0").unwrap(),
        mode: RouteMode::Aggregation,
        verification_level: IntegrationLevel::RouteEgress,
        allowed_operations: AllowedOperations::single(OPERATION),
        aliases: vec![RouteAliasDef {
            wire_model_id: model(),
            target: RouteAliasTarget::Leaf(leaf),
            is_explicit_default: false,
            enabled: true,
        }],
        groups: Vec::new(),
        uninterpreted_semantics: Vec::new(),
        pure_preference_only: false,
        estimated_projection_bytes: 0,
    };
    let ticket = runtime
        .approve_route_draft(draft.clone(), 0, 0, 1_000, 10_000)
        .unwrap();
    let projection = compile_route_projection(&draft).unwrap();
    runtime
        .publish_route_projection(ticket, projection, 1_100)
        .unwrap();
    let route = runtime
        .prepare_route_attempt(&profile, route_id, Some(&model()), leaf)
        .unwrap();

    let refresh = runtime
        .begin_catalog_refresh(
            &profile,
            reg.setting_id,
            CatalogQueryScope::authenticated(Some(OPERATION)),
        )
        .unwrap();
    let page = runtime
        .prepare_catalog_page_attempt(&refresh, None)
        .unwrap();
    let probing = runtime
        .begin_probe(
            &profile,
            reg.setting_id,
            ProbeKind::FetchModels,
            Some(OPERATION),
            None,
            false,
        )
        .unwrap();
    let probe = runtime.prepare_probe_attempt(&probing).unwrap();
    Entries {
        runtime,
        destination: destination(HOST),
        dispatch,
        route,
        page,
        probe,
        tickets: (refresh, probing),
    }
}

type Verdict = Result<VerifiedConnection, NexusError>;

impl Entries {
    /// 依次为发送、路由、目录页、探测。
    fn with_policy(
        &self,
        evidence: &DialedConnectionEvidence,
        policy: &EgressNetworkPolicy,
    ) -> [Verdict; 4] {
        [
            VerifiedConnection::verify_with_egress_policy(&self.dispatch, evidence, policy),
            VerifiedConnection::verify_route_with_egress_policy(&self.route, evidence, policy),
            VerifiedConnection::verify_catalog_page_with_egress_policy(
                &self.page, evidence, policy,
            ),
            VerifiedConnection::verify_probe_with_egress_policy(&self.probe, evidence, policy),
        ]
    }

    /// 同上顺序的旧入口。它们收不到地址、代理、重定向和池纪元。
    fn without_policy(&self, evidence: &DialedConnectionEvidence) -> [Verdict; 4] {
        let to = || evidence.dialed_destination.clone();
        let name = evidence.verified_tls_server_name.as_str();
        let chain = evidence.tls_chain_verified;
        [
            VerifiedConnection::verify(&self.dispatch, to(), name, chain),
            VerifiedConnection::verify_route_attempt(&self.route, to(), name, chain),
            VerifiedConnection::verify_catalog_page(&self.page, to(), name, chain),
            VerifiedConnection::verify_probe(&self.probe, to(), name, chain),
        ]
    }
}

fn policy(
    [loopback, private, link_local, cgnat]: [bool; 4],
    tls_boundary: TlsBoundary,
    proxy: Option<&str>,
) -> EgressNetworkPolicy {
    EgressNetworkPolicy {
        allow_loopback: loopback,
        allow_private_network: private,
        allow_link_local: link_local,
        allow_cgnat: cgnat,
        tls_boundary,
        approved_proxy_authority: proxy.map(str::to_owned),
    }
}

/// 最后两份自相矛盾，任何连接都不得通过。
fn policies() -> [EgressNetworkPolicy; 9] {
    use TlsBoundary::{ApprovedTermination, Direct, ProxyTunnel};
    let none = [false; 4];
    [
        policy(none, Direct, None),
        policy([true, false, false, false], Direct, None),
        policy([false, true, false, false], Direct, None),
        policy([false, false, true, false], Direct, None),
        policy([false, false, false, true], Direct, None),
        policy(none, ProxyTunnel, Some(PROXY)),
        policy(none, ApprovedTermination, Some(PROXY)),
        policy(none, Direct, Some(PROXY)),
        policy(none, ProxyTunnel, None),
    ]
}

/// 旧入口也核对的部分：目的地逐项相等，证书名不分大小写，证书链已验证。
fn same_target(evidence: &DialedConnectionEvidence) -> bool {
    evidence.dialed_destination == destination(HOST)
        && evidence.verified_tls_server_name.to_ascii_lowercase() == HOST
        && evidence.tls_chain_verified
}

fn allowed(
    evidence: &DialedConnectionEvidence,
    class: Class,
    policy: &EgressNetworkPolicy,
) -> bool {
    let consistent =
        (policy.tls_boundary == TlsBoundary::Direct) == policy.approved_proxy_authority.is_none();
    let address = match class {
        Class::Public => true,
        Class::Loopback => policy.allow_loopback,
        Class::Private => policy.allow_private_network,
        Class::LinkLocal => policy.allow_link_local,
        Class::Cgnat => policy.allow_cgnat,
        Class::Never => false,
    };
    let stale =
        evidence.reused_from_pool && evidence.pool_policy_epoch != evidence.current_policy_epoch;
    consistent
        && address
        && !stale
        && !evidence.followed_redirect
        && evidence.tls_boundary == policy.tls_boundary
        && evidence.proxy_authority == policy.approved_proxy_authority
        && same_target(evidence)
}

/// 逐一给出全部证据组合。
fn for_each_evidence(mut check: impl FnMut(&DialedConnectionEvidence, Class)) {
    let targets = [
        destination(HOST),
        destination("other.upstream.invalid"),
        destination(&format!("{HOST}:8443")),
        CanonicalDestination::parse_https(&format!("https://{HOST}/v2")).unwrap(),
    ];
    let names = [HOST, "EGRESS.upstream.INVALID", "other.upstream.invalid"];
    // 是否来自连接池、建立时的策略纪元、当前纪元。新连接的纪元没有意义。
    let pools = [(false, 1, 3), (true, 3, 3), (true, 2, 3), (true, 4, 3)];
    let boundaries = [
        TlsBoundary::Direct,
        TlsBoundary::ProxyTunnel,
        TlsBoundary::ApprovedTermination,
    ];
    let proxies = [None, Some(PROXY), Some("other.corp.invalid:8443")];
    for (address, class) in ADDRESSES {
        for (reused_from_pool, pool_policy_epoch, current_policy_epoch) in pools {
            for tls_boundary in boundaries {
                for proxy in proxies {
                    for target in &targets {
                        for name in names {
                            for flags in 0..4 {
                                let evidence = DialedConnectionEvidence {
                                    dialed_destination: target.clone(),
                                    resolved_ip: address.parse::<IpAddr>().unwrap(),
                                    verified_tls_server_name: name.to_owned(),
                                    tls_chain_verified: flags & 1 == 0,
                                    tls_boundary,
                                    proxy_authority: proxy.map(str::to_owned),
                                    followed_redirect: flags & 2 != 0,
                                    reused_from_pool,
                                    pool_policy_epoch,
                                    current_policy_epoch,
                                };
                                check(&evidence, class);
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn every_policy_entry_makes_the_documented_decision() {
    let entries = start();
    let policies = policies();
    let mut accepted = [0_u32; 9];
    let mut rejected = 0_u32;
    for_each_evidence(|evidence, class| {
        let legacy = entries.without_policy(evidence);
        for verdict in &legacy {
            assert_eq!(
                verdict.is_ok(),
                same_target(evidence),
                "旧入口：{evidence:?}"
            );
        }
        for (i, policy) in policies.iter().enumerate() {
            let expected = allowed(evidence, class, policy);
            for (verdict, legacy) in entries.with_policy(evidence, policy).iter().zip(&legacy) {
                assert_eq!(verdict.is_ok(), expected, "{evidence:?}，{policy:?}");
                if expected {
                    // 令牌绑定同一宿主、同一次尝试和目的地，与旧入口签发的相等。
                    assert_eq!(verdict, legacy);
                }
            }
            if expected {
                accepted[i] += 1;
            } else {
                rejected += 1;
            }
        }
    });
    // 每份有效策略都放行过，两份矛盾策略从不放行。
    assert!(accepted[..7].iter().all(|&n| n > 0), "{accepted:?}");
    assert_eq!(accepted[7..], [0, 0]);
    assert!(rejected > 0);
}

/// 目录页与探测的令牌各自只能用于签发它的那次尝试。
#[test]
fn page_and_probe_tokens_admit_only_their_own_attempt() {
    let entries = start();
    let runtime = &entries.runtime;
    let evidence = DialedConnectionEvidence {
        dialed_destination: entries.destination.clone(),
        resolved_ip: "93.184.216.34".parse().unwrap(),
        verified_tls_server_name: HOST.to_owned(),
        tls_chain_verified: true,
        tls_boundary: TlsBoundary::Direct,
        proxy_authority: None,
        followed_redirect: false,
        reused_from_pool: false,
        pool_policy_epoch: 0,
        current_policy_epoch: 0,
    };
    let [dispatch, route, page, probe] = entries
        .with_policy(&evidence, &EgressNetworkPolicy::public_direct())
        .map(Result::unwrap);
    let mut out = AuthBuffer::<MAX_API_KEY_LEN>::new();
    for foreign in [&dispatch, &route, &probe] {
        assert!(
            runtime
                .admit_catalog_page_auth_into(&entries.page, foreign, &mut out)
                .is_err()
        );
        assert!(out.is_empty());
    }
    for foreign in [&dispatch, &route, &page] {
        assert!(
            runtime
                .admit_probe_auth_into(&entries.probe, foreign, &mut out)
                .is_err()
        );
        assert!(out.is_empty());
    }
    runtime
        .admit_catalog_page_auth_into(&entries.page, &page, &mut out)
        .unwrap();
    assert_eq!(out.as_bytes(), KEY);
    runtime
        .admit_probe_auth_into(&entries.probe, &probe, &mut out)
        .unwrap();
    assert_eq!(out.as_bytes(), KEY);
    out.clear();

    let Entries {
        runtime,
        dispatch,
        route,
        page,
        probe,
        tickets,
        ..
    } = entries;
    dispatch.finish();
    route.finish();
    page.finish();
    probe.finish();
    drop(tickets);
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}
