//! KF-20 production release latency benchmark for KeyNexus (`07-validation.md` §性能预算).
//!
//! Built WITHOUT any counting allocator so timing rounds measure real production
//! `SlotCore`, `LocalNexusRuntime`, G18 overloaded control, emergency `block_and_disarm`,
//! and 64-route x 64-member `route_compat` admission paths cleanly.
//!
//! Usage:
//!   cargo run --manifest-path KeyFabric/KeyNexus/Cargo.toml --locked --release \
//!     --example perf_nexus_latency -- [--quick]

use std::env;
use std::hint::black_box;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Instant;

use keynexus_core::{
    AuthBuffer, BoundedPool, ManualClock, RuntimeGate, SecretInput, SlotCore,
    VerifiedDestinationRef,
};
use keynexus_host::{
    BindingDisclosureSpec, ControlStartConfig, LocalSettingSpec, ModelSpec, NexusBuilder,
    SelectionSpec, VerifiedConnection, compile_route_projection,
};
use keynexus_types::limits::{
    MAX_API_KEY_LEN, MAX_GRANTS_PER_SLOT, MAX_MEMBERS_PER_ROUTE_GROUP, MAX_PREBIND_CONNECTIONS,
    MAX_ROUTES_PER_PROFILE,
};
use keynexus_types::{
    AcquireMode, AllowedOperations, ApplicationId, AuthMode, AuthScheme, BindingId,
    CanonicalDestination, CertFingerprint, DisplayLabel, EndpointId, GrantCapabilities, HostRunId,
    IntegrationLevel, OfferId, OperationKind, PairingOffer, ProfileId, ProviderBinding, ProviderId,
    ProviderModelId, RouteAdapterId, RouteAliasDef, RouteAliasTarget, RouteDraft, RouteGroupDef,
    RouteGroupId, RouteGroupMemberRef, RouteId, RouteLeafTarget, RouteMode, RoutePolicyKind,
    ShutdownDeadline, SlotAccessPolicy, SlotId, SlotSpec, SlotVisibility, TargetAddress,
    TlsBoundary, VerifiedPeerIdentity, VersionLabel,
};

#[derive(Clone, Copy, Debug)]
struct LatencySummary {
    samples: usize,
    p50_ns: u64,
    p95_ns: u64,
    p99_ns: u64,
    max_ns: u64,
}

fn summarize(samples: &mut [u64]) -> LatencySummary {
    samples.sort_unstable();
    let n = samples.len();
    let idx = |num: usize, den: usize| -> usize {
        ((n.saturating_mul(num)).div_ceil(den))
            .saturating_sub(1)
            .min(n - 1)
    };
    LatencySummary {
        samples: n,
        p50_ns: samples[idx(50, 100)],
        p95_ns: samples[idx(95, 100)],
        p99_ns: samples[idx(99, 100)],
        max_ns: samples[n - 1],
    }
}

fn elapsed_ns(start: Instant) -> u64 {
    let ns = start.elapsed().as_nanos();
    u64::try_from(ns).unwrap_or(u64::MAX)
}

fn fmt_us(ns: u64) -> String {
    format!("{:.2} us", (ns as f64) / 1_000.0)
}

fn report_rounds(name: &str, rounds: usize, mut run_round: impl FnMut() -> LatencySummary) -> u64 {
    let mut worst_p99 = 0u64;
    let mut worst_max = 0u64;
    for r in 1..=rounds {
        let s = run_round();
        worst_p99 = worst_p99.max(s.p99_ns);
        worst_max = worst_max.max(s.max_ns);
        println!(
            "| {name} | {r} | {} | {} | {} | {} | {} |",
            s.samples,
            fmt_us(s.p50_ns),
            fmt_us(s.p95_ns),
            fmt_us(s.p99_ns),
            fmt_us(s.max_ns),
        );
    }
    println!(
        "| **{name}（各轮最差）** | 最差 | — | — | — | **{}** | {} |",
        fmt_us(worst_p99),
        fmt_us(worst_max),
    );
    worst_p99
}

fn synthetic_key(len: usize) -> Vec<u8> {
    b"kf-prod-latency-bench-key-"
        .iter()
        .copied()
        .cycle()
        .take(len)
        .collect()
}

fn make_binding(seed: u8, url: &str) -> ProviderBinding {
    ProviderBinding {
        binding_id: BindingId::from_bytes([seed; 16]),
        provider_id: ProviderId::new("openai").unwrap(),
        endpoint_id: EndpointId::new("primary").unwrap(),
        destination: CanonicalDestination::parse_https(url).unwrap(),
        auth_mode: AuthMode::ApiKey,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiChatCompletions),
    }
}

fn make_slot_core(
    key_bytes: Option<&[u8]>,
) -> (Arc<RuntimeGate>, Arc<SlotCore>, VerifiedDestinationRef) {
    let gate = RuntimeGate::new(64);
    let write_pool = BoundedPool::new(8);
    let host_run_id = HostRunId::from_bytes([0x10; 16]);
    let slot_id = SlotId::from_bytes([0x20; 16]);
    let binding_id = BindingId::from_bytes([0x30; 16]);
    let slot = Arc::new(
        SlotCore::new(
            host_run_id,
            slot_id,
            SlotSpec {
                profile_id: ProfileId::new("bench").unwrap(),
                binding_id,
                provider_id: ProviderId::new("openai").unwrap(),
                endpoint_id: EndpointId::new("primary").unwrap(),
                slot_label: None,
                auth_mode: AuthMode::ApiKey,
                access_policy: SlotAccessPolicy::private(),
            },
            Arc::clone(&gate),
        )
        .unwrap(),
    );
    if let Some(bytes) = key_bytes {
        let reg = gate.register().unwrap();
        let prep = slot
            .prepare_local_set(0, SecretInput::from_bytes(bytes).unwrap(), &write_pool)
            .unwrap();
        slot.set_local(&reg, prep).unwrap();
    }
    let dest = VerifiedDestinationRef {
        host_run_id,
        slot_id,
        binding_id,
    };
    (gate, slot, dest)
}

fn bench_slot_single_thread(
    key_bytes: Option<&[u8]>,
    warmup: usize,
    samples: usize,
) -> LatencySummary {
    let (gate, slot, dest) = make_slot_core(key_bytes);
    let reg = gate.register().unwrap();
    let mut out = AuthBuffer::<MAX_API_KEY_LEN>::new();
    for _ in 0..warmup {
        let res = slot.admit_auth_into(&reg, dest, None, &mut out);
        black_box(out.as_bytes());
        black_box(&res);
        out.clear();
    }
    let mut buf = Vec::with_capacity(samples);
    for _ in 0..samples {
        let start = Instant::now();
        let res = slot.admit_auth_into(&reg, dest, None, &mut out);
        black_box(out.as_bytes());
        black_box(&res);
        out.clear();
        buf.push(elapsed_ns(start));
    }
    summarize(&mut buf)
}

fn bench_slot_8_thread_contention(
    key_bytes: &[u8],
    threads: usize,
    warmup: usize,
    per_thread: usize,
) -> LatencySummary {
    let (gate, slot, dest) = make_slot_core(Some(key_bytes));
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);
    for _ in 0..threads {
        let g = Arc::clone(&gate);
        let s = Arc::clone(&slot);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let reg = g.register().unwrap();
            let mut out = AuthBuffer::<MAX_API_KEY_LEN>::new();
            for _ in 0..warmup {
                let rec = s.admit_auth_into(&reg, dest, None, &mut out).unwrap();
                black_box(out.as_bytes());
                black_box(rec);
                out.clear();
            }
            let mut local_buf = Vec::with_capacity(per_thread);
            b.wait();
            for _ in 0..per_thread {
                let start = Instant::now();
                let rec = s.admit_auth_into(&reg, dest, None, &mut out).unwrap();
                black_box(out.as_bytes());
                black_box(rec);
                out.clear();
                local_buf.push(elapsed_ns(start));
            }
            local_buf
        }));
    }
    let mut merged = Vec::with_capacity(threads * per_thread);
    for h in handles {
        merged.extend(h.join().unwrap());
    }
    summarize(&mut merged)
}

fn bench_8_grants_simultaneous_expiry(samples: usize) -> LatencySummary {
    let key = synthetic_key(256);
    let mut buf = Vec::with_capacity(samples);
    for _ in 0..samples {
        let mut builder = NexusBuilder::new(ApplicationId::new("exp-bench").unwrap());
        let p = builder
            .register_profile(
                ProfileId::new("main").unwrap(),
                DisplayLabel::new("Main").unwrap(),
            )
            .unwrap();
        let binding = make_binding(0x11, "https://exp.bench.test/v1");
        let reg = builder
            .register_local_setting(
                &p,
                LocalSettingSpec {
                    label: DisplayLabel::new("Exp Slot").unwrap(),
                    slot_label: None,
                    binding: binding.clone(),
                    access_policy: SlotAccessPolicy {
                        visibility: SlotVisibility::Public,
                        discover: true,
                        pair: true,
                        inspect: true,
                        preview_config: false,
                        get_key: false,
                        write_credential: true,
                        write_config: false,
                    },
                    initial_models: vec![ModelSpec {
                        provider_model_id: ProviderModelId::new("m0").unwrap(),
                        label: DisplayLabel::new("M0").unwrap(),
                        operations: AllowedOperations::single(OperationKind::OpenAiChatCompletions),
                        enabled: true,
                    }],
                },
            )
            .unwrap();
        let runtime = builder.start_local().unwrap().runtime;
        let clock = ManualClock::new(1_000);
        let ctrl = runtime
            .start_control(ControlStartConfig {
                clock: clock.clone(),
                server_ca_der: vec![0x30, 0x82, 0x01, 0x05],
                server_leaf_sha256: CertFingerprint::from_bytes([0xd1; 32]),
                registry_label: None,
            })
            .unwrap();
        ctrl.mark_listener_ready(ctrl.control_runtime_id()).unwrap();
        let mut first_grant = None;
        let mut first_conn = 0u64;
        let target = TargetAddress {
            instance_id: ctrl.control_runtime_id().instance_id,
            epoch: ctrl.control_runtime_id().epoch,
            profile_id: p.clone(),
            slot_id: reg.slot_id,
        };
        for idx in 0..MAX_GRANTS_PER_SLOT {
            let seed = (idx as u8) + 1;
            let offer = PairingOffer {
                offer_id: OfferId::from_bytes([seed; 16]),
                instance_id: ctrl.control_runtime_id().instance_id,
                epoch: ctrl.control_runtime_id().epoch,
                client_ca_der: vec![0x30, 0x82, 0x01, seed],
                client_leaf_sha256: CertFingerprint::from_bytes([seed; 32]),
            };
            let pending = ctrl
                .import_pairing_offer(
                    &p,
                    reg.slot_id,
                    offer.clone(),
                    GrantCapabilities {
                        inspect: true,
                        write: true,
                        renew: false,
                        get_key: false,
                        preview_config: false,
                        edit_own_settings: false,
                    },
                    10_000,
                    Some(BindingDisclosureSpec {
                        audience: "exp.bench.test".to_string(),
                        dialect: ProviderId::new("openai").unwrap(),
                        api_version: Some(VersionLabel::new("v1").unwrap()),
                        auth_scheme: AuthScheme::Bearer,
                        scope: None,
                        tls_boundary: TlsBoundary::Direct,
                    }),
                )
                .unwrap();
            let (_r, mat) = ctrl.approve_grant(&pending).unwrap();
            if idx == 0 {
                let conn = ctrl.accept_connection().unwrap();
                ctrl.bind_target(
                    conn,
                    Some(VerifiedPeerIdentity {
                        instance_id: offer.instance_id,
                        epoch: offer.epoch,
                        client_leaf_sha256: offer.client_leaf_sha256,
                    }),
                    target.clone(),
                    mat.approval.grant_id,
                )
                .unwrap();
                first_grant = Some(mat.approval.grant_id);
                first_conn = conn;
            }
        }
        let admin = runtime.local_admin(reg.slot_id).unwrap();
        let r = admin.snapshot().unwrap().rev;
        let r = admin.allow_external(r).unwrap();
        ctrl.acquire(
            first_conn,
            &target,
            first_grant.unwrap(),
            1,
            r,
            AcquireMode::Unleased,
            10_000,
            SecretInput::from_bytes(&key).unwrap(),
            None,
        )
        .unwrap();
        let sel_rev = runtime.selection_snapshot(&p).unwrap().selection_rev;
        runtime
            .confirm_selection(
                sel_rev,
                SelectionSpec {
                    profile_id: p.clone(),
                    setting_id: reg.setting_id,
                    model_entry_id: Some(reg.model_entry_ids[0]),
                    operation: OperationKind::OpenAiChatCompletions,
                },
            )
            .unwrap();
        let attempt = runtime.prepare_selected_dispatch(&p).unwrap();
        let vconn = VerifiedConnection::verify(
            &attempt,
            binding.destination.clone(),
            "exp.bench.test",
            true,
        )
        .unwrap();
        // Advance clock so all 8 grants AND the active lease expire simultaneously.
        clock.set_exact(20_000);
        let mut out = AuthBuffer::<MAX_API_KEY_LEN>::new();
        let start = Instant::now();
        let err = runtime
            .admit_prepared_auth_into(&attempt, &vconn, &mut out)
            .unwrap_err();
        black_box(err);
        buf.push(elapsed_ns(start));
        drop(attempt);
        runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
    }
    summarize(&mut buf)
}

#[derive(Clone, Copy)]
enum ControlLoadMode {
    Disabled,
    Idle,
    Overloaded,
}

fn bench_host_selection_admission(
    mode: ControlLoadMode,
    warmup: usize,
    samples: usize,
) -> LatencySummary {
    let key = synthetic_key(256);
    let mut builder = NexusBuilder::new(ApplicationId::new("host-lat").unwrap());
    let p = builder
        .register_profile(
            ProfileId::new("main").unwrap(),
            DisplayLabel::new("Main").unwrap(),
        )
        .unwrap();
    let b_local = make_binding(0x11, "https://local.lat.test/v1");
    let b_ctrl = make_binding(0x22, "https://ctrl.lat.test/v1");
    let reg_local = builder
        .register_local_setting(
            &p,
            LocalSettingSpec {
                label: DisplayLabel::new("Local").unwrap(),
                slot_label: None,
                binding: b_local.clone(),
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("m-local").unwrap(),
                    label: DisplayLabel::new("ML").unwrap(),
                    operations: AllowedOperations::single(OperationKind::OpenAiChatCompletions),
                    enabled: true,
                }],
            },
        )
        .unwrap();
    let reg_ctrl = builder
        .register_local_setting(
            &p,
            LocalSettingSpec {
                label: DisplayLabel::new("Ctrl").unwrap(),
                slot_label: None,
                binding: b_ctrl,
                access_policy: SlotAccessPolicy {
                    visibility: SlotVisibility::Public,
                    discover: true,
                    pair: true,
                    inspect: true,
                    preview_config: false,
                    get_key: false,
                    write_credential: true,
                    write_config: false,
                },
                initial_models: vec![],
            },
        )
        .unwrap();

    let runtime = builder.start_local().unwrap().runtime;
    runtime
        .local_admin(reg_local.slot_id)
        .unwrap()
        .set_local(0, SecretInput::from_bytes(&key).unwrap())
        .unwrap();
    let sel_rev = runtime.selection_snapshot(&p).unwrap().selection_rev;
    runtime
        .confirm_selection(
            sel_rev,
            SelectionSpec {
                profile_id: p.clone(),
                setting_id: reg_local.setting_id,
                model_entry_id: Some(reg_local.model_entry_ids[0]),
                operation: OperationKind::OpenAiChatCompletions,
            },
        )
        .unwrap();

    let stop_flag = Arc::new(AtomicBool::new(false));
    let mut bg_workers = Vec::new();
    let mut prebinds = Vec::new();
    let mut ctrl_opt = None;

    if !matches!(mode, ControlLoadMode::Disabled) {
        let clock = ManualClock::new(10_000);
        let ctrl = runtime
            .start_control(ControlStartConfig {
                clock,
                server_ca_der: vec![0x30, 0x82, 0x01, 0x05],
                server_leaf_sha256: CertFingerprint::from_bytes([0xc1; 32]),
                registry_label: None,
            })
            .unwrap();
        ctrl.mark_listener_ready(ctrl.control_runtime_id()).unwrap();
        if matches!(mode, ControlLoadMode::Overloaded) {
            let offer = PairingOffer {
                offer_id: OfferId::from_bytes([0x09; 16]),
                instance_id: ctrl.control_runtime_id().instance_id,
                epoch: ctrl.control_runtime_id().epoch,
                client_ca_der: vec![0x30, 0x82, 0x01, 0x09],
                client_leaf_sha256: CertFingerprint::from_bytes([0x09; 32]),
            };
            let pending = ctrl
                .import_pairing_offer(
                    &p,
                    reg_ctrl.slot_id,
                    offer.clone(),
                    GrantCapabilities {
                        inspect: true,
                        write: false,
                        renew: false,
                        get_key: false,
                        preview_config: false,
                        edit_own_settings: false,
                    },
                    600_000,
                    None,
                )
                .unwrap();
            let (_r, mat) = ctrl.approve_grant(&pending).unwrap();
            let conn = ctrl.accept_connection().unwrap();
            let target = TargetAddress {
                instance_id: ctrl.control_runtime_id().instance_id,
                epoch: ctrl.control_runtime_id().epoch,
                profile_id: p.clone(),
                slot_id: reg_ctrl.slot_id,
            };
            ctrl.bind_target(
                conn,
                Some(VerifiedPeerIdentity {
                    instance_id: offer.instance_id,
                    epoch: offer.epoch,
                    client_leaf_sha256: offer.client_leaf_sha256,
                }),
                target.clone(),
                mat.approval.grant_id,
            )
            .unwrap();
            for _ in 0..MAX_PREBIND_CONNECTIONS {
                prebinds.push(ctrl.accept_connection().unwrap());
            }
            for _ in 0..2 {
                let c = ctrl.clone();
                let t = target.clone();
                let gid = mat.approval.grant_id;
                let sf = Arc::clone(&stop_flag);
                bg_workers.push(thread::spawn(move || {
                    while !sf.load(Ordering::Relaxed) {
                        let _ = c.accept_connection();
                        let _ = c.get_slot(conn, &t, gid);
                    }
                }));
            }
        }
        ctrl_opt = Some(ctrl);
    }

    let mut out = AuthBuffer::<MAX_API_KEY_LEN>::new();
    for _ in 0..warmup {
        let attempt = runtime.prepare_selected_dispatch(&p).unwrap();
        let vconn = VerifiedConnection::verify(
            &attempt,
            b_local.destination.clone(),
            "local.lat.test",
            true,
        )
        .unwrap();
        let adm = runtime
            .admit_prepared_auth_record_into(&attempt, &vconn, &mut out)
            .unwrap();
        black_box(out.as_bytes());
        black_box(adm);
        out.clear();
    }
    let mut buf = Vec::with_capacity(samples);
    for _ in 0..samples {
        let attempt = runtime.prepare_selected_dispatch(&p).unwrap();
        let vconn = VerifiedConnection::verify(
            &attempt,
            b_local.destination.clone(),
            "local.lat.test",
            true,
        )
        .unwrap();
        let start = Instant::now();
        let adm = runtime
            .admit_prepared_auth_record_into(&attempt, &vconn, &mut out)
            .unwrap();
        black_box(out.as_bytes());
        black_box(adm);
        out.clear();
        buf.push(elapsed_ns(start));
    }

    stop_flag.store(true, Ordering::Relaxed);
    for w in bg_workers {
        w.join().unwrap();
    }
    if let Some(ctrl) = ctrl_opt {
        for c in prebinds {
            ctrl.disconnect(c);
        }
    }
    runtime.stop(ShutdownDeadline::from_millis(2_000)).unwrap();
    summarize(&mut buf)
}

fn bench_disarm_under_g18_overload(samples: usize) -> LatencySummary {
    let key = synthetic_key(256);
    let mut builder = NexusBuilder::new(ApplicationId::new("disarm-lat").unwrap());
    let p = builder
        .register_profile(
            ProfileId::new("main").unwrap(),
            DisplayLabel::new("Main").unwrap(),
        )
        .unwrap();
    let reg = builder
        .register_local_setting(
            &p,
            LocalSettingSpec {
                label: DisplayLabel::new("Disarm Slot").unwrap(),
                slot_label: None,
                binding: make_binding(0x41, "https://disarm.lat.test/v1"),
                access_policy: SlotAccessPolicy {
                    visibility: SlotVisibility::Public,
                    discover: true,
                    pair: true,
                    inspect: true,
                    preview_config: false,
                    get_key: false,
                    write_credential: true,
                    write_config: false,
                },
                initial_models: vec![],
            },
        )
        .unwrap();
    let runtime = builder.start_local().unwrap().runtime;
    let clock = ManualClock::new(10_000);
    let ctrl = runtime
        .start_control(ControlStartConfig {
            clock,
            server_ca_der: vec![0x30, 0x82, 0x01, 0x05],
            server_leaf_sha256: CertFingerprint::from_bytes([0xb1; 32]),
            registry_label: None,
        })
        .unwrap();
    ctrl.mark_listener_ready(ctrl.control_runtime_id()).unwrap();
    let mut prebinds = Vec::new();
    for _ in 0..MAX_PREBIND_CONNECTIONS {
        prebinds.push(ctrl.accept_connection().unwrap());
    }
    let stop_flag = Arc::new(AtomicBool::new(false));
    let mut bg = Vec::new();
    for _ in 0..2 {
        let c = ctrl.clone();
        let sf = Arc::clone(&stop_flag);
        bg.push(thread::spawn(move || {
            while !sf.load(Ordering::Relaxed) {
                let _ = c.accept_connection();
            }
        }));
    }

    let admin = runtime.local_admin(reg.slot_id).unwrap();
    let mut buf = Vec::with_capacity(samples);
    for _ in 0..samples {
        let rev = admin.snapshot().unwrap().rev;
        admin
            .set_local(rev, SecretInput::from_bytes(&key).unwrap())
            .unwrap();
        let start = Instant::now();
        let new_rev = admin.block_and_disarm().unwrap();
        black_box(new_rev);
        buf.push(elapsed_ns(start));
    }

    stop_flag.store(true, Ordering::Relaxed);
    for w in bg {
        w.join().unwrap();
    }
    for c in prebinds {
        ctrl.disconnect(c);
    }
    runtime.stop(ShutdownDeadline::from_millis(2_000)).unwrap();
    summarize(&mut buf)
}

fn bench_route_admission(
    members_per_group: usize,
    warmup: usize,
    samples: usize,
) -> LatencySummary {
    let key = synthetic_key(256);
    let mut builder = NexusBuilder::new(ApplicationId::new("route-lat").unwrap());
    let p = builder
        .register_profile(
            ProfileId::new("main").unwrap(),
            DisplayLabel::new("Main").unwrap(),
        )
        .unwrap();
    let mut registered = Vec::with_capacity(members_per_group);
    let mut bindings = Vec::with_capacity(members_per_group);
    for idx in 0..members_per_group {
        let b = make_binding((idx as u8) + 1, &format!("https://r{idx}.lat.test/v1"));
        let r = builder
            .register_local_setting(
                &p,
                LocalSettingSpec {
                    label: DisplayLabel::new(format!("M {idx}")).unwrap(),
                    slot_label: None,
                    binding: b.clone(),
                    access_policy: SlotAccessPolicy::private(),
                    initial_models: vec![ModelSpec {
                        provider_model_id: ProviderModelId::new(format!("m-{idx}")).unwrap(),
                        label: DisplayLabel::new(format!("M {idx}")).unwrap(),
                        operations: AllowedOperations::single(OperationKind::OpenAiChatCompletions),
                        enabled: true,
                    }],
                },
            )
            .unwrap();
        bindings.push(b);
        registered.push(r);
    }
    let runtime = builder.start_local().unwrap().runtime;
    for r in &registered {
        runtime
            .local_admin(r.slot_id)
            .unwrap()
            .set_local(0, SecretInput::from_bytes(&key).unwrap())
            .unwrap();
    }

    let mut target_route = RouteId::from_bytes([1; 16]);
    for r_idx in 0..MAX_ROUTES_PER_PROFILE {
        let rid = RouteId::from_bytes([(r_idx as u8) + 1; 16]);
        if r_idx == MAX_ROUTES_PER_PROFILE - 1 {
            target_route = rid;
        }
        let gid = RouteGroupId::from_bytes([(r_idx as u8) + 1; 16]);
        let members = (0..members_per_group)
            .map(|m_idx| {
                RouteGroupMemberRef::Leaf(RouteLeafTarget {
                    setting_id: registered[m_idx].setting_id,
                    model_entry_id: registered[m_idx].model_entry_ids[0],
                    binding_id: bindings[m_idx].binding_id,
                    operation: OperationKind::OpenAiChatCompletions,
                    is_gateway_entry: false,
                    opaque_downstream_accepted: false,
                })
            })
            .collect();
        let draft = RouteDraft {
            route_id: rid,
            profile_id: p.clone(),
            adapter_id: RouteAdapterId::from_bytes([0xaa; 16]),
            source_version: VersionLabel::new("1.0.0").unwrap(),
            mode: RouteMode::Group,
            verification_level: IntegrationLevel::RouteEgress,
            allowed_operations: AllowedOperations::single(OperationKind::OpenAiChatCompletions),
            aliases: vec![RouteAliasDef {
                wire_model_id: ProviderModelId::new(format!("grp-{r_idx}")).unwrap(),
                target: RouteAliasTarget::Group(gid),
                is_explicit_default: false,
                enabled: true,
            }],
            groups: vec![RouteGroupDef {
                group_id: gid,
                public_alias: Some(ProviderModelId::new(format!("grp-{r_idx}")).unwrap()),
                enabled: true,
                policy_kind: RoutePolicyKind::Order,
                members,
            }],
            uninterpreted_semantics: Vec::new(),
            pure_preference_only: false,
            estimated_projection_bytes: 16 * 1024,
        };
        let ticket = runtime
            .approve_route_draft(draft.clone(), 0, 0, 100, 60_000)
            .unwrap();
        let compiled = compile_route_projection(&draft).unwrap();
        runtime
            .publish_route_projection(ticket, compiled, 110)
            .unwrap();
    }

    let last = members_per_group - 1;
    let leaf = RouteLeafTarget {
        setting_id: registered[last].setting_id,
        model_entry_id: registered[last].model_entry_ids[0],
        binding_id: bindings[last].binding_id,
        operation: OperationKind::OpenAiChatCompletions,
        is_gateway_entry: false,
        opaque_downstream_accepted: false,
    };
    let alias_63 = ProviderModelId::new("grp-63").unwrap();
    let host_name = format!("r{last}.lat.test");
    let mut out = AuthBuffer::<MAX_API_KEY_LEN>::new();
    for _ in 0..warmup {
        let attempt = runtime
            .prepare_route_attempt(&p, target_route, Some(&alias_63), leaf)
            .unwrap();
        let vconn = VerifiedConnection::verify_route_attempt(
            &attempt,
            bindings[last].destination.clone(),
            &host_name,
            true,
        )
        .unwrap();
        let rec = runtime
            .admit_route_attempt_record_into(&attempt, &vconn, &mut out)
            .unwrap();
        black_box(out.as_bytes());
        black_box(rec);
        out.clear();
    }
    let mut buf = Vec::with_capacity(samples);
    for _ in 0..samples {
        let attempt = runtime
            .prepare_route_attempt(&p, target_route, Some(&alias_63), leaf)
            .unwrap();
        let vconn = VerifiedConnection::verify_route_attempt(
            &attempt,
            bindings[last].destination.clone(),
            &host_name,
            true,
        )
        .unwrap();
        let start = Instant::now();
        let rec = runtime
            .admit_route_attempt_record_into(&attempt, &vconn, &mut out)
            .unwrap();
        black_box(out.as_bytes());
        black_box(rec);
        out.clear();
        buf.push(elapsed_ns(start));
    }
    runtime.stop(ShutdownDeadline::from_millis(2_000)).unwrap();
    summarize(&mut buf)
}

fn main() -> ExitCode {
    let quick = env::args().any(|a| a == "--quick");
    let rounds = if quick { 2 } else { 5 };
    let samples = if quick { 2_000 } else { 50_000 };
    let warmup = if quick { 200 } else { 5_000 };
    let per_thread = if quick { 500 } else { 10_000 };
    let expiry_samples = if quick { 20 } else { 100 };
    let disarm_samples = if quick { 100 } else { 1_000 };
    let threads = 8usize;

    let key256 = synthetic_key(256);
    let key4096 = synthetic_key(MAX_API_KEY_LEN);

    println!("# KeyNexus 生产准入分轮时延实测（KF-20）");
    println!(
        "- 模式: {} · 轮次: {} · 单线程样本: {} · 8 线程每线程样本: {} · OS/Arch: {}/{} · 可用并行度: {}",
        if quick { "quick" } else { "full" },
        rounds,
        samples,
        per_thread,
        env::consts::OS,
        env::consts::ARCH,
        thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(0)
    );
    println!(
        "- 说明：实测覆盖真实 `SlotCore`、`LocalNexusRuntime`、G18 过载及 64 路由 x 64 成员投影复核；不构成硬实时或全进程 0GC 承诺。"
    );
    println!();
    println!("| 场景 | 轮 | 样本 | p50 | p95 | p99 | 最大 |");
    println!("|---|---|---:|---:|---:|---:|---:|");

    let single_256_p99 = report_rounds("SlotCore 256 B 单线程成功", rounds, || {
        bench_slot_single_thread(Some(&key256), warmup, samples)
    });
    let _ = report_rounds("SlotCore 4096 B 单线程成功", rounds, || {
        bench_slot_single_thread(Some(&key4096), warmup, samples)
    });
    let _ = report_rounds("SlotCore 空槽拒绝", rounds, || {
        bench_slot_single_thread(None, warmup, samples)
    });
    let _ = report_rounds("SlotCore 8 线程同槽竞争 256 B", rounds, || {
        bench_slot_8_thread_contention(&key256, threads, warmup, per_thread)
    });
    let _ = report_rounds("SlotCore 8 Grant 同时到期结算", rounds, || {
        bench_8_grants_simultaneous_expiry(expiry_samples)
    });
    let host_samples = if quick { 500 } else { 5_000 };
    let host_warmup = if quick { 50 } else { 500 };
    let direct_host_p99 = report_rounds("宿主选择复核+准入（无控制）", rounds, || {
        bench_host_selection_admission(ControlLoadMode::Disabled, host_warmup, host_samples)
    });
    let _ = report_rounds(
        "宿主选择复核+准入（空闲控制）",
        rounds,
        || bench_host_selection_admission(ControlLoadMode::Idle, host_warmup, host_samples),
    );
    let _ = report_rounds(
        "宿主选择复核+准入（G18 控制过载）",
        rounds,
        || bench_host_selection_admission(ControlLoadMode::Overloaded, host_warmup, host_samples),
    );
    let _ = report_rounds("G18 过载下本地急停 BlockAndDisarm", rounds, || {
        bench_disarm_under_g18_overload(disarm_samples)
    });
    let route_1_p99 = report_rounds("Route 准入（64 路由 x 1 成员）", rounds, || {
        bench_route_admission(1, host_warmup, host_samples)
    });
    let route_64_p99 = report_rounds("Route 准入（64 路由 x 64 成员）", rounds, || {
        bench_route_admission(MAX_MEMBERS_PER_ROUTE_GROUP, host_warmup, host_samples)
    });

    let route_overhead_vs_direct_ns = route_64_p99.saturating_sub(direct_host_p99);
    let route_64_vs_1_ns = route_64_p99.saturating_sub(route_1_p99);
    println!();
    println!("## 关键门槛对照（取各轮最差 p99）");
    println!(
        "- SlotCore 256 B 单线程最差 p99: {}（候选门槛 ≤ 5.00 us）",
        fmt_us(single_256_p99)
    );
    println!(
        "- 64 路由 x 64 成员相对等价直连额外 p99: {}（候选门槛 ≤ 5.00 us）",
        fmt_us(route_overhead_vs_direct_ns)
    );
    println!(
        "- 64 路由 x 64 成员相对 64 路由 x 1 成员增量 p99: {}（O(log N) 预索引验证）",
        fmt_us(route_64_vs_1_ns)
    );

    ExitCode::SUCCESS
}
