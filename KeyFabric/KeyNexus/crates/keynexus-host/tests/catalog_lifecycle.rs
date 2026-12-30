#![forbid(unsafe_code)]

//! KF-14 宿主目录刷新和探测生命周期，默认构建也运行。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use keynexus_core::{AuthBuffer, SecretInput};
use keynexus_host::{
    DialedConnectionEvidence, LocalNexusRuntime, LocalSettingSpec, NexusBuilder,
    RegisteredLocalSetting, VerifiedConnection,
};
use keynexus_types::{
    AllowedOperations, ApplicationId, AuthMode, BindingId, CanonicalDestination,
    CatalogCompleteness, CatalogPageDraft, CatalogQueryScope, DisplayLabel, EgressNetworkPolicy,
    EndpointId, NexusError, OperationKind, ProbeKind, ProbeResultCode, ProfileId, ProviderBinding,
    ProviderId, ShutdownDeadline, SlotAccessPolicy, TlsBoundary, UpstreamPageToken,
};

/// <summary>创建一条独立本地设置，所有请求只使用合成数据。</summary>
fn fixture() -> (LocalNexusRuntime, RegisteredLocalSetting) {
    let mut builder = NexusBuilder::new(ApplicationId::new("catalog-lifecycle").unwrap());
    let profile = builder
        .register_profile(
            ProfileId::new("default").unwrap(),
            DisplayLabel::new("Default").unwrap(),
        )
        .unwrap();
    let setting = builder
        .register_local_setting(
            &profile,
            LocalSettingSpec {
                label: DisplayLabel::new("Test").unwrap(),
                slot_label: None,
                binding: ProviderBinding {
                    binding_id: BindingId::from_bytes([42; 16]),
                    provider_id: ProviderId::new("test").unwrap(),
                    endpoint_id: EndpointId::new("local").unwrap(),
                    destination: CanonicalDestination::parse_https(
                        "https://catalog.example.test/v1",
                    )
                    .unwrap(),
                    auth_mode: AuthMode::ApiKey,
                    allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                },
                access_policy: SlotAccessPolicy::private(),
                initial_models: Vec::new(),
            },
        )
        .unwrap();
    let runtime = builder.start_local().unwrap().runtime;
    runtime
        .local_admin(setting.slot_id)
        .unwrap()
        .set_local(0, SecretInput::from_bytes(b"kf_synthetic_catalog").unwrap())
        .unwrap();
    (runtime, setting)
}

/// <summary>空页仍可包含下一页令牌，不能据此判定上游目录为空。</summary>
fn page(index: usize, next: Option<&str>) -> CatalogPageDraft {
    CatalogPageDraft {
        page_index: index,
        items: Vec::new(),
        decoded_bytes: 32,
        next_page_token: next.map(|value| UpstreamPageToken::new(value).unwrap()),
        truncated: false,
    }
}

/// <summary>只接受同一轮上一页给出的令牌，错误令牌不占用本页的准备机会。</summary>
#[test]
fn continuation_matches_the_last_accepted_page_even_for_direct_drafts() {
    let (runtime, setting) = fixture();
    let mut ticket = runtime
        .begin_catalog_refresh(
            &setting.profile_id,
            setting.setting_id,
            CatalogQueryScope::public_reference(None),
        )
        .unwrap();
    let foreign = UpstreamPageToken::new("foreign").unwrap();
    let expected = UpstreamPageToken::new("next").unwrap();
    assert_eq!(
        runtime
            .prepare_catalog_page_attempt(&ticket, Some(&foreign))
            .err(),
        Some(NexusError::Conflict)
    );
    runtime
        .commit_catalog_refresh_page(&mut ticket, page(0, Some("next")), false)
        .unwrap();
    for wrong in [None, Some(&foreign)] {
        assert_eq!(
            runtime.prepare_catalog_page_attempt(&ticket, wrong).err(),
            Some(NexusError::Conflict)
        );
    }
    let valid = runtime
        .prepare_catalog_page_attempt(&ticket, Some(&expected))
        .unwrap();
    assert_eq!(valid.page_index(), 1);
    assert!(!valid.remaining_budget().is_zero());
    assert!(valid.remaining_budget() <= Duration::from_secs(5));
    valid.finish();
    runtime
        .commit_catalog_refresh_page(&mut ticket, page(1, Some("later")), false)
        .unwrap();
    // 即使在可信适配器直接交页的路径，旧令牌也不能再次进入链内。
    assert_eq!(
        runtime.commit_catalog_refresh_page(&mut ticket, page(2, Some("next")), false),
        Err(NexusError::Conflict)
    );
    let complete = runtime
        .commit_catalog_refresh_page(&mut ticket, page(2, None), true)
        .unwrap();
    assert_eq!(complete.pages_fetched, 3);
    assert_eq!(complete.completeness, CatalogCompleteness::CompleteEmpty);
}

/// <summary>首个非尾页必须给出令牌。拒绝后原页仍可提交，缓存和并发名额不变。</summary>
#[test]
fn continuation_is_required_for_nonfinal_first_page() {
    let (runtime, setting) = fixture();
    let profile = &setting.profile_id;
    let id = setting.setting_id;
    let mut ticket = runtime
        .begin_catalog_refresh(profile, id, CatalogQueryScope::public_reference(None))
        .unwrap();
    let attempt = runtime.prepare_catalog_page_attempt(&ticket, None).unwrap();
    let before = attempt.remaining_budget();
    assert_eq!(
        runtime.commit_catalog_refresh_page(&mut ticket, page(0, None), false),
        Err(NexusError::InvalidArgument)
    );
    assert_eq!(runtime.catalog_snapshot(profile, id), Ok(None));
    assert_eq!(runtime.catalog_cached_bytes(), Ok(0));
    assert_eq!(runtime.catalog_active_operation_counts(profile), Ok((1, 1)));
    assert_eq!(
        runtime.prepare_catalog_page_attempt(&ticket, None).err(),
        Some(NexusError::Conflict)
    );
    let after = attempt.remaining_budget();
    assert!(!after.is_zero() && after <= before);

    attempt.finish();
    let complete = runtime
        .commit_catalog_refresh_page(&mut ticket, page(0, None), true)
        .unwrap();
    assert_eq!(complete.completeness, CatalogCompleteness::CompleteEmpty);
    assert_eq!(complete.pages_fetched, 1);
    assert_eq!(runtime.catalog_active_operation_counts(profile), Ok((0, 0)));
}

/// <summary>中间页缺令牌时保留已发布前缀和待提交页，并验证正确续页与主动截断。</summary>
#[test]
fn continuation_is_required_without_consuming_the_followup_page() {
    use keynexus_types::{CatalogModelItem, ProviderModelId};

    let (runtime, setting) = fixture();
    let profile = &setting.profile_id;
    let id = setting.setting_id;
    let mut ticket = runtime
        .begin_catalog_refresh(profile, id, CatalogQueryScope::public_reference(None))
        .unwrap();
    let mut first = page(0, Some("next"));
    first.items.push(CatalogModelItem::new(
        ProviderModelId::new("prefix").unwrap(),
        None,
        AllowedOperations::single(OperationKind::OpenAiResponses),
    ));
    let prefix = runtime
        .commit_catalog_refresh_page(&mut ticket, first, false)
        .unwrap();
    let expected = UpstreamPageToken::new("next").unwrap();
    let attempt = runtime
        .prepare_catalog_page_attempt(&ticket, Some(&expected))
        .unwrap();
    assert_eq!(attempt.page_index(), 1);
    assert_eq!(
        runtime.commit_catalog_refresh_page(&mut ticket, page(1, None), false),
        Err(NexusError::InvalidArgument)
    );
    assert_eq!(runtime.catalog_cached_bytes(), Ok(prefix.cached_bytes));
    assert_eq!(runtime.catalog_snapshot(profile, id), Ok(Some(prefix)));
    assert_eq!(runtime.catalog_active_operation_counts(profile), Ok((1, 1)));
    attempt.finish();

    let middle = runtime
        .commit_catalog_refresh_page(&mut ticket, page(1, Some("later")), false)
        .unwrap();
    assert_eq!(middle.completeness, CatalogCompleteness::Loading);
    assert_eq!(middle.pages_fetched, 2);
    assert_eq!(
        runtime.prepare_catalog_page_attempt(&ticket, None).err(),
        Some(NexusError::Conflict)
    );
    let later = UpstreamPageToken::new("later").unwrap();
    let next_attempt = runtime
        .prepare_catalog_page_attempt(&ticket, Some(&later))
        .unwrap();
    assert_eq!(next_attempt.page_index(), 2);
    next_attempt.finish();
    let partial = runtime
        .commit_catalog_refresh_page(&mut ticket, page(2, Some("unread")), true)
        .unwrap();
    assert_eq!(partial.completeness, CatalogCompleteness::PartialTruncated);
    assert_eq!(partial.pages_fetched, 3);
    assert_eq!(partial.items.len(), 1);
    assert_eq!(runtime.catalog_active_operation_counts(profile), Ok((0, 0)));
}

/// <summary>触达轮次页数上限时可以封存部分结果，适配器无需提供后继令牌。</summary>
#[test]
fn continuation_is_optional_when_the_page_budget_ends_the_round() {
    let (runtime, setting) = fixture();
    let profile = &setting.profile_id;
    let id = setting.setting_id;
    let mut ticket = runtime
        .begin_catalog_refresh(profile, id, CatalogQueryScope::public_reference(None))
        .unwrap();
    let cap = keynexus_types::limits::MAX_CATALOG_PAGES_PER_ROUND;
    for index in 0..(cap - 1) {
        let token = format!("page-{}", index + 1);
        let current = runtime
            .commit_catalog_refresh_page(&mut ticket, page(index, Some(&token)), false)
            .unwrap();
        assert_eq!(current.completeness, CatalogCompleteness::Loading);
    }
    let partial = runtime
        .commit_catalog_refresh_page(&mut ticket, page(cap - 1, None), false)
        .unwrap();
    assert_eq!(partial.completeness, CatalogCompleteness::PartialTruncated);
    assert_eq!(partial.pages_fetched, cap);
    assert_eq!(runtime.catalog_active_operation_counts(profile), Ok((0, 0)));
    assert_eq!(
        runtime.prepare_catalog_page_attempt(&ticket, None).err(),
        Some(NexusError::Conflict)
    );
}

/// <summary>前缀和本页正好填满缓存时结束刷新；只有已到末页才标完整。</summary>
#[test]
fn exact_cache_ceiling_ends_the_round_without_requiring_a_continuation() {
    use keynexus_types::{CatalogModelItem, ProviderModelId};

    for (is_final, next_token, completeness) in [
        (false, None, CatalogCompleteness::PartialTruncated),
        (false, Some("unused"), CatalogCompleteness::PartialTruncated),
        (true, None, CatalogCompleteness::CompleteNonEmpty),
    ] {
        let (runtime, setting) = fixture();
        let profile = &setting.profile_id;
        let setting_id = setting.setting_id;
        let first = CatalogModelItem::new(
            ProviderModelId::new("prefix").unwrap(),
            None,
            AllowedOperations::single(OperationKind::OpenAiResponses),
        );
        let second = CatalogModelItem::new(
            ProviderModelId::new("last-fit").unwrap(),
            None,
            AllowedOperations::single(OperationKind::OpenAiResponses),
        );
        let ceiling = first.minimum_bytes() + second.minimum_bytes();
        runtime.set_catalog_cache_limit_for_test(ceiling).unwrap();
        let mut ticket = runtime
            .begin_catalog_refresh(
                profile,
                setting_id,
                CatalogQueryScope::public_reference(None),
            )
            .unwrap();
        let mut initial = page(0, Some("next"));
        initial.items.push(first.clone());
        let prefix = runtime
            .commit_catalog_refresh_page(&mut ticket, initial, false)
            .unwrap();
        assert_eq!(prefix.completeness, CatalogCompleteness::Loading);

        let mut tail = page(1, next_token);
        tail.items.push(second.clone());
        let result = runtime
            .commit_catalog_refresh_page(&mut ticket, tail, is_final)
            .unwrap();
        assert_eq!(result.completeness, completeness);
        assert_eq!(result.pages_fetched, 2);
        assert_eq!(result.items, [first, second]);
        assert_eq!(result.cached_bytes, ceiling);
        assert_eq!(
            runtime.catalog_snapshot(profile, setting_id),
            Ok(Some(result))
        );
        assert_eq!(runtime.catalog_active_operation_counts(profile), Ok((0, 0)));
        let unused = UpstreamPageToken::new("unused").unwrap();
        assert_eq!(
            runtime
                .prepare_catalog_page_attempt(&ticket, Some(&unused))
                .err(),
            Some(NexusError::Conflict)
        );
    }
}

/// <summary>同页竞争只有一个准备者可以领取尝试，首个无令牌页也受约束。</summary>
#[test]
fn concurrent_preparations_share_one_page_reservation() {
    let (runtime, setting) = fixture();
    let ticket = runtime
        .begin_catalog_refresh(
            &setting.profile_id,
            setting.setting_id,
            CatalogQueryScope::authenticated(None),
        )
        .unwrap();
    let barrier = std::sync::Barrier::new(2);
    let prepare = || {
        barrier.wait();
        runtime
            .prepare_catalog_page_attempt(&ticket, None)
            .map(|attempt| attempt.page_index())
    };
    std::thread::scope(|scope| {
        let worker = scope.spawn(prepare);
        let results = [prepare(), worker.join().unwrap()];
        assert!(results.contains(&Ok(0)));
        assert!(results.contains(&Err(NexusError::Conflict)));
    });
    ticket.cancel();
    runtime.stop(ShutdownDeadline::from_millis(1_000)).unwrap();
}

/// <summary>已提交、取消或析构的刷新不能再使用旧尝试。尝试自身的排空登记保留至释放。</summary>
#[test]
fn retired_page_cannot_admit_after_advance_cancel_or_drop() {
    let (runtime, setting) = fixture();
    for action in 0..3 {
        let mut ticket = runtime
            .begin_catalog_refresh(
                &setting.profile_id,
                setting.setting_id,
                CatalogQueryScope::authenticated(None),
            )
            .unwrap();
        let attempt = runtime.prepare_catalog_page_attempt(&ticket, None).unwrap();
        let connection = VerifiedConnection::verify_catalog_page_with_egress_policy(
            &attempt,
            &direct_evidence(
                ticket.destination(),
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            ),
            &EgressNetworkPolicy::public_direct(),
        )
        .unwrap();
        match action {
            0 => {
                runtime
                    .commit_catalog_refresh_page(&mut ticket, page(0, Some("next")), false)
                    .unwrap();
            }
            1 => {
                ticket.cancel();
            }
            _ => {
                drop(ticket);
            }
        }
        let mut out = AuthBuffer::<64>::new();
        assert_eq!(
            runtime.admit_catalog_page_auth_into(&attempt, &connection, &mut out),
            Err(NexusError::Forbidden)
        );
        assert!(out.is_empty());
        assert!(attempt.is_cancelled());
        assert!(attempt.remaining_budget().is_zero());
        if action == 2 {
            assert_eq!(
                runtime.stop(ShutdownDeadline::from_millis(1)),
                Err(NexusError::ShutdownTimeout)
            );
        }
        attempt.finish();
    }
    runtime.stop(ShutdownDeadline::from_millis(1_000)).unwrap();
}

/// <summary>中止时只结束本轮已发布的前缀，下一轮没有发布时保留原快照。</summary>
#[test]
fn abandoned_refresh_seals_partial_snapshot_and_wakes_subscriber() {
    let (runtime, setting) = fixture();
    let begin = || {
        runtime
            .begin_catalog_refresh(
                &setting.profile_id,
                setting.setting_id,
                CatalogQueryScope::public_reference(None),
            )
            .unwrap()
    };
    let mut ticket = begin();
    let prefix = runtime
        .commit_catalog_refresh_page(&mut ticket, page(0, Some("more")), false)
        .unwrap();
    assert_eq!(prefix.completeness, CatalogCompleteness::Loading);
    let mut changes = runtime.subscribe().unwrap();
    drop(ticket);
    let snapshot = || {
        runtime
            .catalog_snapshot(&setting.profile_id, setting.setting_id)
            .unwrap()
            .unwrap()
    };
    assert_eq!(
        snapshot().completeness,
        CatalogCompleteness::PartialTruncated
    );
    assert!(changes.wait_change(Duration::ZERO).unwrap().is_some());
    let next = begin();
    assert!(next.isolation_key().refresh_generation > prefix.isolation_key.refresh_generation);
    next.cancel();
    assert_eq!(snapshot().task_id, prefix.task_id);
    assert_eq!(changes.wait_change(Duration::ZERO), Ok(None));
    assert_eq!(
        runtime.catalog_active_operation_counts(&setting.profile_id),
        Ok((0, 0))
    );
}

/// <summary>探测票据终止时，已准备的尝试同样失效。</summary>
#[test]
fn probe_completion_and_cancellation_retire_outstanding_attempts() {
    let (runtime, setting) = fixture();
    for complete in [false, true] {
        let ticket = runtime
            .begin_probe(
                &setting.profile_id,
                setting.setting_id,
                ProbeKind::TestProtocol,
                None,
                None,
                false,
            )
            .unwrap();
        let attempt = runtime.prepare_probe_attempt(&ticket).unwrap();
        assert_eq!(
            runtime.prepare_probe_attempt(&ticket).err(),
            Some(NexusError::Conflict)
        );
        let connection = VerifiedConnection::verify_probe_with_egress_policy(
            &attempt,
            &direct_evidence(
                ticket.destination(),
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            ),
            &EgressNetworkPolicy::public_direct(),
        )
        .unwrap();
        if complete {
            runtime
                .commit_probe_evidence(ticket, ProbeResultCode::TransportFailed, 10)
                .unwrap();
        } else {
            ticket.cancel();
        }
        let mut out = AuthBuffer::<64>::new();
        assert_eq!(
            runtime.admit_probe_auth_into(&attempt, &connection, &mut out),
            Err(NexusError::Forbidden)
        );
        assert!(out.is_empty());
        attempt.finish();
    }
    assert_eq!(
        runtime
            .probe_evidences(&setting.profile_id, setting.setting_id)
            .unwrap()
            .len(),
        1
    );
}

/// <summary>尝试先取消时，保留票据不能让迟到结果变成成功证据。</summary>
#[test]
fn cancelled_attempt_rejects_late_success_even_when_the_ticket_is_held() {
    let (runtime, setting) = fixture();
    let mut ticket = runtime
        .begin_catalog_refresh(
            &setting.profile_id,
            setting.setting_id,
            CatalogQueryScope::public_reference(None),
        )
        .unwrap();
    let attempt = runtime.prepare_catalog_page_attempt(&ticket, None).unwrap();
    attempt.cancel();
    assert!(attempt.remaining_budget().is_zero());
    assert_eq!(
        runtime.commit_catalog_refresh_page(&mut ticket, page(0, None), true),
        Err(NexusError::Conflict)
    );
    assert_eq!(
        runtime.catalog_snapshot(&setting.profile_id, setting.setting_id),
        Ok(None)
    );
    ticket.cancel();
    attempt.finish();

    for result in [ProbeResultCode::Verified, ProbeResultCode::Cancelled] {
        let ticket = runtime
            .begin_probe(
                &setting.profile_id,
                setting.setting_id,
                ProbeKind::TestProtocol,
                None,
                None,
                false,
            )
            .unwrap();
        let attempt = runtime.prepare_probe_attempt(&ticket).unwrap();
        attempt.cancel();
        let outcome = runtime.commit_probe_evidence(ticket, result, 0);
        if result == ProbeResultCode::Cancelled {
            assert_eq!(outcome.unwrap().result_code, ProbeResultCode::Cancelled);
        } else {
            assert_eq!(outcome, Err(NexusError::Conflict));
        }
    }
    assert_eq!(
        runtime.catalog_active_operation_counts(&setting.profile_id),
        Ok((0, 0))
    );
    assert_eq!(
        runtime
            .probe_evidences(&setting.profile_id, setting.setting_id)
            .unwrap()
            .len(),
        1
    );
}

/// <summary>同一设置重开后，迟到的旧尝试清理只释放自己的宿主登记。</summary>
#[test]
fn reopening_catalog_and_probe_preserves_new_reservations_during_old_cleanup() {
    for cancel in [false, true] {
        let (runtime, setting) = fixture();
        let profile = &setting.profile_id;
        let id = setting.setting_id;
        let refresh = || {
            runtime.begin_catalog_refresh(profile, id, CatalogQueryScope::public_reference(None))
        };
        let probe = || runtime.begin_probe(profile, id, ProbeKind::TestProtocol, None, None, false);
        let mut old_refresh = refresh().unwrap();
        let prefix = runtime
            .commit_catalog_refresh_page(&mut old_refresh, page(0, Some("more")), false)
            .unwrap();
        let continuation = UpstreamPageToken::new("more").unwrap();
        let old_page = runtime
            .prepare_catalog_page_attempt(&old_refresh, Some(&continuation))
            .unwrap();
        let old_probe = probe().unwrap();
        let old_probe_attempt = runtime.prepare_probe_attempt(&old_probe).unwrap();
        let old_probe_id = old_probe.probe_task_id();
        assert_eq!(runtime.catalog_active_operation_counts(profile), Ok((2, 2)));
        if cancel {
            old_refresh.cancel();
            old_probe.cancel();
        } else {
            drop(old_refresh);
            drop(old_probe);
        }
        assert_eq!(runtime.catalog_active_operation_counts(profile), Ok((0, 0)));
        assert!(old_page.is_cancelled());
        assert!(old_probe_attempt.is_cancelled());

        let mut new_refresh = refresh().unwrap();
        let new_probe = probe().unwrap();
        let new_probe_id = new_probe.probe_task_id();
        assert_ne!(new_refresh.task_id(), prefix.task_id);
        assert_ne!(new_probe_id, old_probe_id);
        assert_eq!(
            new_refresh.isolation_key().refresh_generation,
            prefix.isolation_key.refresh_generation + 1
        );
        assert_eq!(runtime.catalog_active_operation_counts(profile), Ok((2, 2)));
        old_page.cancel();
        old_page.finish();
        old_probe_attempt.cancel();
        assert_eq!(runtime.catalog_active_operation_counts(profile), Ok((2, 2)));

        let fresh_page = runtime
            .prepare_catalog_page_attempt(&new_refresh, None)
            .unwrap();
        let fresh_probe = runtime.prepare_probe_attempt(&new_probe).unwrap();
        let published = runtime
            .commit_catalog_refresh_page(&mut new_refresh, page(0, None), true)
            .unwrap();
        assert_eq!(published.task_id, new_refresh.task_id());
        assert_eq!(published.completeness, CatalogCompleteness::CompleteEmpty);
        assert_eq!(published.pages_fetched, 1);
        assert_eq!(runtime.catalog_snapshot(profile, id), Ok(Some(published)));
        let evidence = runtime
            .commit_probe_evidence(new_probe, ProbeResultCode::TransportFailed, 1)
            .unwrap();
        assert_eq!(evidence.probe_task_id, new_probe_id);
        assert_eq!(runtime.probe_evidences(profile, id).unwrap(), [evidence]);
        assert_eq!(runtime.catalog_active_operation_counts(profile), Ok((0, 0)));
        fresh_page.finish();
        fresh_probe.finish();
        drop(new_refresh);
        assert_eq!(
            runtime.stop(ShutdownDeadline::from_millis(1)),
            Err(NexusError::ShutdownTimeout)
        );
        old_probe_attempt.finish();
        runtime.stop(ShutdownDeadline::from_millis(1_000)).unwrap();
    }
}

/// <summary>公开目录和无钥探测允许空槽，但组织明确拒绝时不能再申请或准备。</summary>
#[test]
fn keyless_tasks_observe_policy_before_registration_and_page_preparation() {
    let (runtime, setting) = fixture();
    let admin = runtime.local_admin(setting.slot_id).unwrap();
    admin.block_and_disarm().unwrap();
    let begin = || {
        runtime.begin_catalog_refresh(
            &setting.profile_id,
            setting.setting_id,
            CatalogQueryScope::public_reference(None),
        )
    };
    let ticket = begin().unwrap();
    admin.set_organization_allows(false).unwrap();
    assert_eq!(
        runtime.prepare_catalog_page_attempt(&ticket, None).err(),
        Some(NexusError::Forbidden)
    );
    ticket.cancel();
    assert_eq!(begin().err(), Some(NexusError::Forbidden));
    assert_eq!(
        runtime
            .begin_probe(
                &setting.profile_id,
                setting.setting_id,
                ProbeKind::TestBaseUrl,
                None,
                None,
                false,
            )
            .err(),
        Some(NexusError::Forbidden)
    );
    assert_eq!(
        runtime.catalog_active_operation_counts(&setting.profile_id),
        Ok((0, 0))
    );
}

/// <summary>关闭组织策略后，旧证据只能作为历史，迟到结果不得替换它们。</summary>
#[test]
fn keyless_history_becomes_stale_and_rejects_late_results_on_policy_denial() {
    let (runtime, setting) = fixture();
    let profile = &setting.profile_id;
    let id = setting.setting_id;
    let begin_page = || {
        runtime
            .begin_catalog_refresh(profile, id, CatalogQueryScope::public_reference(None))
            .unwrap()
    };
    let begin_probe = || {
        runtime
            .begin_probe(profile, id, ProbeKind::TestBaseUrl, None, None, false)
            .unwrap()
    };
    let old = runtime
        .commit_catalog_refresh_page(&mut begin_page(), page(0, None), true)
        .unwrap();
    let first = runtime
        .commit_probe_evidence(begin_probe(), ProbeResultCode::Verified, 1)
        .unwrap();
    let mut pending = begin_page();
    let probe = begin_probe();
    runtime
        .local_admin(setting.slot_id)
        .unwrap()
        .set_organization_allows(false)
        .unwrap();
    assert_eq!(
        runtime.commit_catalog_refresh_page(&mut pending, page(0, None), true),
        Err(NexusError::Forbidden)
    );
    assert_eq!(
        runtime.commit_probe_evidence(probe, ProbeResultCode::Verified, 2),
        Err(NexusError::Forbidden)
    );
    pending.cancel();
    let cached = runtime.catalog_snapshot(profile, id).unwrap().unwrap();
    assert_eq!(cached.task_id, old.task_id);
    assert_eq!(cached.completeness, CatalogCompleteness::Stale);
    assert!(cached.is_stale);
    let history = runtime.probe_evidences(profile, id).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].probe_task_id, first.probe_task_id);
    assert!(history[0].is_stale);
    assert_eq!(runtime.catalog_active_operation_counts(profile), Ok((0, 0)));
}

/// <summary>测试入口可以缩小缓存，不能绕过宿主发布预算。</summary>
#[test]
fn test_cache_limit_cannot_increase_the_host_ceiling() {
    let (runtime, _) = fixture();
    let cap = keynexus_types::limits::MAX_HOST_REFERENCE_CATALOG_CACHE_BYTES;
    assert_eq!(
        runtime.set_catalog_cache_limit_for_test(cap + 1),
        Err(NexusError::LimitExceeded)
    );
    assert_eq!(runtime.set_catalog_cache_limit_for_test(cap), Ok(()));
}

/// <summary>缓存逐出不丢失在途前缀，缩容后只能发布仍然放得下的连续项目。</summary>
#[test]
fn evicted_prefix_can_resume_without_skipping_items_after_a_budget_change() {
    use keynexus_types::{CatalogModelItem, ProviderModelId};
    let (runtime, setting) = fixture();
    let item = |name: &str| {
        CatalogModelItem::new(
            ProviderModelId::new(name).unwrap(),
            None,
            AllowedOperations::single(OperationKind::OpenAiResponses),
        )
    };
    let first = item("a");
    let second = item("b");
    let third = item("c");
    for restore_limit in [false, true] {
        runtime.set_catalog_cache_limit_for_test(1024).unwrap();
        let mut ticket = runtime
            .begin_catalog_refresh(
                &setting.profile_id,
                setting.setting_id,
                CatalogQueryScope::public_reference(None),
            )
            .unwrap();
        let mut initial = page(0, Some("next"));
        initial.items = vec![first.clone(), second.clone()];
        let original = runtime
            .commit_catalog_refresh_page(&mut ticket, initial, false)
            .unwrap();
        runtime
            .set_catalog_cache_limit_for_test(first.minimum_bytes())
            .unwrap();
        assert_eq!(runtime.catalog_cached_bytes(), Ok(0));
        assert_eq!(
            runtime.catalog_snapshot(&setting.profile_id, setting.setting_id),
            Ok(None)
        );
        if restore_limit {
            runtime.set_catalog_cache_limit_for_test(1024).unwrap();
        }
        let mut last = page(1, None);
        last.items.push(third.clone());
        let result = runtime
            .commit_catalog_refresh_page(&mut ticket, last, true)
            .unwrap();
        if restore_limit {
            assert_eq!(result.completeness, CatalogCompleteness::CompleteNonEmpty);
            assert_eq!(result.items, [first.clone(), second.clone(), third.clone()]);
        } else {
            assert_eq!(result.completeness, CatalogCompleteness::PartialTruncated);
            assert_eq!(result.items.as_slice(), std::slice::from_ref(&first));
        }
        assert_eq!(original.items.len(), 2);
        assert_eq!(runtime.catalog_cached_bytes(), Ok(result.cached_bytes));
        assert_eq!(
            runtime
                .catalog_snapshot(&setting.profile_id, setting.setting_id)
                .unwrap(),
            Some(result)
        );
    }
}

/// <summary>删除时同时收回两类任务。保留的票据和尝试仍须单独排空，不能再发布结果。</summary>
#[test]
fn deleting_setting_retires_refresh_and_probe_before_handles_are_released() {
    let (runtime, setting) = fixture();
    let profile = &setting.profile_id;
    let id = setting.setting_id;
    let mut refresh = runtime
        .begin_catalog_refresh(profile, id, CatalogQueryScope::authenticated(None))
        .unwrap();
    let page_attempt = runtime
        .prepare_catalog_page_attempt(&refresh, None)
        .unwrap();
    let probe = runtime
        .begin_probe(profile, id, ProbeKind::TestProtocol, None, None, false)
        .unwrap();
    let probe_attempt = runtime.prepare_probe_attempt(&probe).unwrap();
    assert_eq!(runtime.catalog_active_operation_counts(profile), Ok((2, 2)));
    let build = runtime
        .begin_setting_projection_update(profile, id)
        .unwrap();
    let mut changes = runtime.subscribe().unwrap();
    runtime.delete_setting(profile, id).unwrap();
    assert_eq!(runtime.catalog_active_operation_counts(profile), Ok((0, 0)));
    assert!(page_attempt.is_cancelled());
    assert!(page_attempt.remaining_budget().is_zero());
    assert!(probe_attempt.is_cancelled());
    assert!(changes.wait_change(Duration::ZERO).unwrap().is_some());
    assert_eq!(
        runtime.publish_setting_projection(build),
        Err(NexusError::NotFound)
    );
    assert_eq!(
        runtime.commit_catalog_refresh_page(&mut refresh, page(0, None), true),
        Err(NexusError::Conflict)
    );
    assert_eq!(
        runtime.commit_probe_evidence(probe, ProbeResultCode::Verified, 1),
        Err(NexusError::Conflict)
    );
    assert_eq!(runtime.catalog_snapshot(profile, id), Ok(None));
    assert!(runtime.probe_evidences(profile, id).unwrap().is_empty());
    assert_eq!(changes.wait_change(Duration::ZERO), Ok(None));
    drop(changes);
    drop(refresh);
    assert_eq!(
        runtime.stop(ShutdownDeadline::from_millis(1)),
        Err(NexusError::ShutdownTimeout)
    );
    page_attempt.finish();
    probe_attempt.finish();
    runtime.stop(ShutdownDeadline::from_millis(1_000)).unwrap();
}

/// <summary>删除时清理已发布前缀和历史。即使缓存先被逐出，旧轮次也不能接回前缀。</summary>
#[test]
fn deleting_setting_forgets_cached_pages_and_evidence_even_after_eviction() {
    use keynexus_types::{CatalogModelItem, ProviderModelId};
    for evict in [false, true] {
        let (runtime, setting) = fixture();
        let profile = &setting.profile_id;
        let id = setting.setting_id;
        let probe = runtime
            .begin_probe(profile, id, ProbeKind::TestBaseUrl, None, None, false)
            .unwrap();
        runtime
            .commit_probe_evidence(probe, ProbeResultCode::Verified, 1)
            .unwrap();
        assert_eq!(runtime.probe_evidences(profile, id).unwrap().len(), 1);
        let mut refresh = runtime
            .begin_catalog_refresh(profile, id, CatalogQueryScope::public_reference(None))
            .unwrap();
        let mut first = page(0, Some("next"));
        first.items.push(CatalogModelItem::new(
            ProviderModelId::new("model").unwrap(),
            None,
            AllowedOperations::single(OperationKind::OpenAiResponses),
        ));
        let prefix = runtime
            .commit_catalog_refresh_page(&mut refresh, first, false)
            .unwrap();
        assert!(prefix.cached_bytes > 0);
        assert_eq!(runtime.catalog_cached_bytes(), Ok(prefix.cached_bytes));
        if evict {
            runtime.set_catalog_cache_limit_for_test(0).unwrap();
            assert_eq!(runtime.catalog_cached_bytes(), Ok(0));
        }
        runtime.delete_setting(profile, id).unwrap();
        assert_eq!(runtime.catalog_cached_bytes(), Ok(0));
        assert_eq!(runtime.catalog_snapshot(profile, id), Ok(None));
        assert!(runtime.probe_evidences(profile, id).unwrap().is_empty());
        assert_eq!(
            runtime.commit_catalog_refresh_page(&mut refresh, page(1, None), true),
            Err(NexusError::Conflict)
        );
        assert_eq!(runtime.catalog_active_operation_counts(profile), Ok((0, 0)));
        assert_eq!(prefix.items.len(), 1);
    }
}

/// <summary>构造一条与给定目的地匹配、经指定地址直连且池纪元一致的连接证据。</summary>
fn direct_evidence(
    destination: &CanonicalDestination,
    resolved_ip: IpAddr,
) -> DialedConnectionEvidence {
    DialedConnectionEvidence {
        dialed_destination: destination.clone(),
        resolved_ip,
        verified_tls_server_name: "catalog.example.test".to_string(),
        tls_chain_verified: true,
        tls_boundary: TlsBoundary::Direct,
        proxy_authority: None,
        followed_redirect: false,
        reused_from_pool: true,
        pool_policy_epoch: 3,
        current_policy_epoch: 3,
    }
}

/// <summary>生成九类与出网策略不符的连接证据，每一类都必须被带策略入口拒绝。</summary>
fn unsafe_evidences(base: &DialedConnectionEvidence) -> Vec<DialedConnectionEvidence> {
    let mut mapped_loopback = base.clone();
    mapped_loopback.resolved_ip = IpAddr::V6("::ffff:127.0.0.1".parse::<Ipv6Addr>().unwrap());
    let mut mapped_private = base.clone();
    mapped_private.resolved_ip = IpAddr::V6("::ffff:10.0.0.1".parse::<Ipv6Addr>().unwrap());
    let mut link_local = base.clone();
    link_local.resolved_ip = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));
    let mut redirect = base.clone();
    redirect.followed_redirect = true;
    let mut stale_pool = base.clone();
    stale_pool.pool_policy_epoch = 2;
    let mut unapproved_proxy = base.clone();
    unapproved_proxy.tls_boundary = TlsBoundary::ProxyTunnel;
    unapproved_proxy.proxy_authority = Some("proxy.corp.test:8443".to_string());
    let mut wrong_destination = base.clone();
    wrong_destination.dialed_destination =
        CanonicalDestination::parse_https("https://other.example.test/v1").unwrap();
    let mut wrong_server_name = base.clone();
    wrong_server_name.verified_tls_server_name = "other.example.test".to_string();
    let mut unverified_chain = base.clone();
    unverified_chain.tls_chain_verified = false;
    Vec::from([
        mapped_loopback,
        mapped_private,
        link_local,
        redirect,
        stale_pool,
        unapproved_proxy,
        wrong_destination,
        wrong_server_name,
        unverified_chain,
    ])
}

/// <summary>目录页连接须同时满足出网策略；逐项拒绝不符证据并核对修正后的恢复。</summary>
#[test]
fn catalog_page_egress_policy_rejects_unsafe_connection_evidence() {
    let (runtime, setting) = fixture();
    let ticket = runtime
        .begin_catalog_refresh(
            &setting.profile_id,
            setting.setting_id,
            CatalogQueryScope::authenticated(Some(OperationKind::OpenAiResponses)),
        )
        .unwrap();
    let attempt = runtime.prepare_catalog_page_attempt(&ticket, None).unwrap();
    let destination = ticket.destination().clone();
    let strict_policy = EgressNetworkPolicy::public_direct();
    let base_evidence = direct_evidence(&destination, IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)));

    // 合法公共直连证据通过，并可用于本页准入取 Key。
    let connection = VerifiedConnection::verify_catalog_page_with_egress_policy(
        &attempt,
        &base_evidence,
        &strict_policy,
    )
    .unwrap();
    let mut out = AuthBuffer::<64>::new();
    runtime
        .admit_catalog_page_auth_into(&attempt, &connection, &mut out)
        .unwrap();
    assert_eq!(out.as_bytes(), b"kf_synthetic_catalog");
    out.clear();

    // 九类不符证据全部拒绝，且不签发令牌。
    for evidence in unsafe_evidences(&base_evidence) {
        assert_eq!(
            VerifiedConnection::verify_catalog_page_with_egress_policy(
                &attempt,
                &evidence,
                &strict_policy
            ),
            Err(NexusError::DestinationMismatch)
        );
    }

    // 显式批准的代理隧道通过。
    let mut tunnel = base_evidence.clone();
    tunnel.tls_boundary = TlsBoundary::ProxyTunnel;
    tunnel.proxy_authority = Some("proxy.corp.test:8443".to_string());
    let tunnel_policy = EgressNetworkPolicy {
        tls_boundary: TlsBoundary::ProxyTunnel,
        approved_proxy_authority: Some("proxy.corp.test:8443".to_string()),
        ..EgressNetworkPolicy::public_direct()
    };
    assert!(
        VerifiedConnection::verify_catalog_page_with_egress_policy(
            &attempt,
            &tunnel,
            &tunnel_policy
        )
        .is_ok()
    );

    // 旧无策略入口对重定向与私网证据仍签发令牌（独立对照见 #332）；受管目录请求应改用带策略入口。
    let mut redirect = base_evidence.clone();
    redirect.followed_redirect = true;
    assert_eq!(
        VerifiedConnection::verify_catalog_page_with_egress_policy(
            &attempt,
            &redirect,
            &strict_policy
        ),
        Err(NexusError::DestinationMismatch)
    );
    // 修正唯一不符的字段后，原目的地和证书仍可用于本次尝试。
    redirect.followed_redirect = false;
    assert!(
        VerifiedConnection::verify_catalog_page_with_egress_policy(
            &attempt,
            &redirect,
            &strict_policy
        )
        .is_ok()
    );
    let mut private = base_evidence.clone();
    private.resolved_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    assert_eq!(
        VerifiedConnection::verify_catalog_page_with_egress_policy(
            &attempt,
            &private,
            &strict_policy
        ),
        Err(NexusError::DestinationMismatch)
    );
    // 修正唯一不符的字段后，原目的地和证书仍可用于本次尝试。
    private.resolved_ip = base_evidence.resolved_ip;
    assert!(
        VerifiedConnection::verify_catalog_page_with_egress_policy(
            &attempt,
            &private,
            &strict_policy
        )
        .is_ok()
    );

    attempt.finish();
    ticket.cancel();
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>探测连接须同时满足出网策略；逐项拒绝不符证据并核对修正后的恢复。</summary>
#[test]
fn probe_egress_policy_rejects_unsafe_connection_evidence() {
    let (runtime, setting) = fixture();
    let ticket = runtime
        .begin_probe(
            &setting.profile_id,
            setting.setting_id,
            ProbeKind::TestProtocol,
            None,
            None,
            false,
        )
        .unwrap();
    let attempt = runtime.prepare_probe_attempt(&ticket).unwrap();
    let destination = ticket.destination().clone();
    let strict_policy = EgressNetworkPolicy::public_direct();
    let base_evidence = direct_evidence(&destination, IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)));

    // 合法公共直连证据通过，并可用于探测准入取 Key。
    let connection = VerifiedConnection::verify_probe_with_egress_policy(
        &attempt,
        &base_evidence,
        &strict_policy,
    )
    .unwrap();
    let mut out = AuthBuffer::<64>::new();
    runtime
        .admit_probe_auth_into(&attempt, &connection, &mut out)
        .unwrap();
    assert_eq!(out.as_bytes(), b"kf_synthetic_catalog");
    out.clear();

    // 九类不符证据全部拒绝，且不签发令牌。
    for evidence in unsafe_evidences(&base_evidence) {
        assert_eq!(
            VerifiedConnection::verify_probe_with_egress_policy(
                &attempt,
                &evidence,
                &strict_policy
            ),
            Err(NexusError::DestinationMismatch)
        );
    }

    // 显式批准的代理隧道通过。
    let mut tunnel = base_evidence.clone();
    tunnel.tls_boundary = TlsBoundary::ProxyTunnel;
    tunnel.proxy_authority = Some("proxy.corp.test:8443".to_string());
    let tunnel_policy = EgressNetworkPolicy {
        tls_boundary: TlsBoundary::ProxyTunnel,
        approved_proxy_authority: Some("proxy.corp.test:8443".to_string()),
        ..EgressNetworkPolicy::public_direct()
    };
    assert!(
        VerifiedConnection::verify_probe_with_egress_policy(&attempt, &tunnel, &tunnel_policy)
            .is_ok()
    );

    // 旧无策略入口对重定向与私网证据仍签发令牌（独立对照见 #332）；受管探测请求应改用带策略入口。
    let mut redirect = base_evidence.clone();
    redirect.followed_redirect = true;
    assert_eq!(
        VerifiedConnection::verify_probe_with_egress_policy(&attempt, &redirect, &strict_policy),
        Err(NexusError::DestinationMismatch)
    );
    // 修正唯一不符的字段后，原目的地和证书仍可用于本次尝试。
    redirect.followed_redirect = false;
    assert!(
        VerifiedConnection::verify_probe_with_egress_policy(&attempt, &redirect, &strict_policy)
            .is_ok()
    );
    let mut private = base_evidence.clone();
    private.resolved_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    assert_eq!(
        VerifiedConnection::verify_probe_with_egress_policy(&attempt, &private, &strict_policy),
        Err(NexusError::DestinationMismatch)
    );
    // 修正唯一不符的字段后，原目的地和证书仍可用于本次尝试。
    private.resolved_ip = base_evidence.resolved_ip;
    assert!(
        VerifiedConnection::verify_probe_with_egress_policy(&attempt, &private, &strict_policy)
            .is_ok()
    );

    attempt.finish();
    ticket.cancel();
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}
