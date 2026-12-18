//! KF-20 production release latency benchmark for KeyNexus (`07-validation.md` §性能预算).
//!
//! Built WITHOUT any counting allocator so timing rounds measure real production
//! `SlotCore`, `LocalNexusRuntime`, G18 overloaded control, emergency `block_and_disarm`,
//! and 64-route x 64-member `route_compat` admission paths cleanly.
//!
//! Usage:
//!   cargo run --manifest-path KeyFabric/KeyNexus/Cargo.toml --locked --release \
//!     --features control --example perf_nexus_latency -- \
//!     [--quick | --contention-order 0..3 | --contention-locks 0..3]

mod contention;

use std::env;
use std::ffi::OsString;
use std::hint::black_box;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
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
    format!("{:.3} us", (ns as f64) / 1_000.0)
}

fn report_rounds(name: &str, rounds: usize, mut run_round: impl FnMut() -> LatencySummary) -> u64 {
    let summaries: Vec<_> = (0..rounds).map(|_| run_round()).collect();
    print_rounds(name, &summaries)
}

/// <summary>独立打印每条路径的分轮分布；跨轮最大值不用于推算配对差值。</summary>
fn print_rounds(name: &str, summaries: &[LatencySummary]) -> u64 {
    let mut worst_p99 = 0u64;
    let mut worst_max = 0u64;
    for (index, summary) in summaries.iter().enumerate() {
        worst_p99 = worst_p99.max(summary.p99_ns);
        worst_max = worst_max.max(summary.max_ns);
        println!(
            "| {name} | {} | {} | {} | {} | {} | {} |",
            index + 1,
            summary.samples,
            fmt_us(summary.p50_ns),
            fmt_us(summary.p95_ns),
            fmt_us(summary.p99_ns),
            fmt_us(summary.max_ns),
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
    let samples = contention::collect(threads, |_| {
        let gate = Arc::clone(&gate);
        let slot = Arc::clone(&slot);
        move |round: &contention::Round| {
            let reg = gate.register().unwrap();
            let mut out = AuthBuffer::<MAX_API_KEY_LEN>::new();
            for _ in 0..warmup {
                let rec = slot.admit_auth_into(&reg, dest, None, &mut out).unwrap();
                black_box(out.as_bytes());
                black_box(rec);
                out.clear();
            }
            let mut local_buf = Vec::with_capacity(per_thread);
            round.wait()?;
            for _ in 0..per_thread {
                let start = Instant::now();
                let rec = slot.admit_auth_into(&reg, dest, None, &mut out).unwrap();
                black_box(out.as_bytes());
                black_box(rec);
                out.clear();
                local_buf.push(elapsed_ns(start));
            }
            Some(local_buf)
        }
    });
    let mut merged = Vec::with_capacity(threads * per_thread);
    for batch in samples {
        merged.extend(batch);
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

/// <summary>过载线程与当前量测同寿命，创建中断或主线程异常也必须停止并回收。</summary>
#[derive(Default)]
struct LoadWorkers {
    stop: Arc<AtomicBool>,
    handles: Vec<thread::JoinHandle<()>>,
}

impl LoadWorkers {
    /// <summary>每次负载操作前检查本轮停止标记，操作不持有量测协调锁。</summary>
    fn spawn(&mut self, mut operation: impl FnMut() + Send + 'static) {
        let stop = Arc::clone(&self.stop);
        self.handles.push(thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                operation();
            }
        }));
    }

    /// <summary>先通知全部线程，再逐个回收；保留第一个错误而不短路后续等待。</summary>
    fn stop(&mut self) -> thread::Result<()> {
        self.stop.store(true, Ordering::Relaxed);
        let mut result = Ok(());
        for handle in self.handles.drain(..) {
            result = result.and(handle.join());
        }
        result
    }
}

impl Drop for LoadWorkers {
    /// <summary>展开路径同样等到线程退出，不以负载错误覆盖原异常。</summary>
    fn drop(&mut self) {
        let _ = self.stop();
    }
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

    let mut prebinds = Vec::new();
    let mut ctrl_opt = None;
    let mut load = LoadWorkers::default();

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
                let control = ctrl.clone();
                let target = target.clone();
                let gid = mat.approval.grant_id;
                load.spawn(move || {
                    let _ = control.accept_connection();
                    let _ = control.get_slot(conn, &target, gid);
                });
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

    load.stop().unwrap();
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
    let mut load = LoadWorkers::default();
    for _ in 0..2 {
        let control = ctrl.clone();
        load.spawn(move || {
            let _ = control.accept_connection();
        });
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

    load.stop().unwrap();
    for c in prebinds {
        ctrl.disconnect(c);
    }
    runtime.stop(ShutdownDeadline::from_millis(2_000)).unwrap();
    summarize(&mut buf)
}

/// <summary>将同一宿主的直连选择与路由固定到同一叶子，逐对交换计时顺序。</summary>
fn bench_route_admission(
    members_per_group: usize,
    warmup: usize,
    samples: usize,
) -> (LatencySummary, LatencySummary) {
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
    let alias = ProviderModelId::new(format!("grp-{}", MAX_ROUTES_PER_PROFILE - 1)).unwrap();
    let host_name = format!("r{last}.lat.test");
    runtime
        .confirm_selection(
            runtime.selection_snapshot(&p).unwrap().selection_rev,
            SelectionSpec {
                profile_id: p.clone(),
                setting_id: leaf.setting_id,
                model_entry_id: Some(leaf.model_entry_id),
                operation: leaf.operation,
            },
        )
        .unwrap();
    let direct = |out: &mut AuthBuffer<MAX_API_KEY_LEN>| {
        let attempt = runtime.prepare_selected_dispatch(&p).unwrap();
        let connection = VerifiedConnection::verify(
            &attempt,
            bindings[last].destination.clone(),
            &host_name,
            true,
        )
        .unwrap();
        let start = Instant::now();
        let record = runtime
            .admit_prepared_auth_record_into(&attempt, &connection, out)
            .unwrap();
        black_box(out.as_bytes());
        black_box(record);
        out.clear();
        elapsed_ns(start)
    };
    let routed = |out: &mut AuthBuffer<MAX_API_KEY_LEN>| {
        let attempt = runtime
            .prepare_route_attempt(&p, target_route, Some(&alias), leaf)
            .unwrap();
        let connection = VerifiedConnection::verify_route_attempt(
            &attempt,
            bindings[last].destination.clone(),
            &host_name,
            true,
        )
        .unwrap();
        let start = Instant::now();
        let record = runtime
            .admit_route_attempt_record_into(&attempt, &connection, out)
            .unwrap();
        black_box(out.as_bytes());
        black_box(record);
        out.clear();
        elapsed_ns(start)
    };
    let mut out = AuthBuffer::<MAX_API_KEY_LEN>::new();
    let mut direct_samples = Vec::with_capacity(samples);
    let mut route_samples = Vec::with_capacity(samples);
    for index in 0..warmup + samples {
        let (direct_ns, route_ns) = if index % 2 == 0 {
            (direct(&mut out), routed(&mut out))
        } else {
            let route_ns = routed(&mut out);
            (direct(&mut out), route_ns)
        };
        if index >= warmup {
            direct_samples.push(direct_ns);
            route_samples.push(route_ns);
        }
    }
    runtime.stop(ShutdownDeadline::from_millis(2_000)).unwrap();
    (
        summarize(&mut direct_samples),
        summarize(&mut route_samples),
    )
}

/// <summary>逐轮采集同叶直连与路由的样本，分别报告两条路径的分布。</summary>
fn report_route_rounds(members: usize, rounds: usize, warmup: usize, samples: usize) -> i128 {
    let mut direct = Vec::with_capacity(rounds);
    let mut routed = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let (baseline, route) = bench_route_admission(members, warmup, samples);
        assert_eq!(baseline.samples, samples);
        assert_eq!(route.samples, samples);
        direct.push(baseline);
        routed.push(route);
    }
    let size = format!("{MAX_ROUTES_PER_PROFILE} 路由 x {members} 成员");
    print_rounds(&format!("同叶直连（{size}）"), &direct);
    print_rounds(&format!("Route 准入（{size}）"), &routed);
    max_paired_p99_delta(&direct, &routed)
}

/// <summary>先在同一轮内相减再取最大值，保留负差值，避免不同轮次互相抵消。</summary>
fn max_paired_p99_delta(direct: &[LatencySummary], routed: &[LatencySummary]) -> i128 {
    assert_eq!(direct.len(), routed.len(), "直连与路由轮次必须成对");
    direct
        .iter()
        .zip(routed)
        .map(|(baseline, route)| i128::from(route.p99_ns) - i128::from(baseline.p99_ns))
        .max()
        .expect("至少需要一轮路由对照")
}

/// <summary>按 #134 的原始编号固定每线程的预热次数和采样次数。</summary>
const CONTENTION_CASES: [(usize, usize); 4] =
    [(200, 500), (200, 10_000), (5_000, 500), (5_000, 10_000)];

/// <summary>四次独立启动中每场各占一次首位，每种不同场景的有向相邻组合恰好出现一次。</summary>
const CONTENTION_ORDERS: [[usize; 4]; 4] = [[0, 1, 3, 2], [1, 2, 0, 3], [2, 3, 1, 0], [3, 0, 2, 1]];

#[derive(Debug, PartialEq)]
enum BenchmarkMode {
    Full,
    Quick,
    Contention(usize),
    ContentionLocks(usize),
}

/// <summary>一次进程只运行一种模式；拒绝模糊输入，避免误把全量或快速结果记为交叉实验。</summary>
fn parse_mode(args: &[OsString]) -> Option<BenchmarkMode> {
    match args {
        [] => Some(BenchmarkMode::Full),
        [flag] if flag == "--quick" => Some(BenchmarkMode::Quick),
        [flag, order] if flag == "--contention-order" && order.len() == 1 => {
            let index = order.to_str()?.parse::<usize>().ok()?;
            (index < CONTENTION_ORDERS.len()).then_some(BenchmarkMode::Contention(index))
        }
        [flag, order] if flag == "--contention-locks" && order.len() == 1 => {
            let index = order.to_str()?.parse::<usize>().ok()?;
            (index < CONTENTION_ORDERS.len()).then_some(BenchmarkMode::ContentionLocks(index))
        }
        _ => None,
    }
}

/// <summary>每线程每阶段只保存一个屏障返回时刻，不把首项耗时算作起步偏移。</summary>
struct ContentionPhase {
    warmup_started: Instant,
    warmed: Instant,
    started: Instant,
    finished: Instant,
    samples: Vec<u64>,
    #[cfg(test)]
    worker: thread::ThreadId,
    #[cfg(test)]
    slot: Arc<SlotCore>,
}

/// <summary>先分配样本空间和预热，再会合；每项只计操作本身，不计写入样本的时间。</summary>
fn measure_phase(
    slot: &Arc<SlotCore>,
    round: &contention::Round,
    warmup: usize,
    per_thread: usize,
    mut operation: impl FnMut(&SlotCore),
) -> Option<ContentionPhase> {
    let mut samples = Vec::with_capacity(per_thread);
    let warmup_started = Instant::now();
    for _ in 0..warmup {
        operation(slot);
    }
    let warmed = Instant::now();
    round.wait()?;
    let started = Instant::now();
    for _ in 0..per_thread {
        let entered = Instant::now();
        operation(slot);
        samples.push(elapsed_ns(entered));
    }
    Some(ContentionPhase {
        warmup_started,
        warmed,
        started,
        finished: Instant::now(),
        samples,
        #[cfg(test)]
        worker: thread::current().id(),
        #[cfg(test)]
        slot: Arc::clone(slot),
    })
}

/// <summary>同一阶段内所有线程的实际起步时刻减去本阶段最早值，保留线程顺序。</summary>
fn phase_offsets(phases: &[ContentionPhase]) -> Vec<u64> {
    let earliest = phases.iter().map(|phase| phase.started).min().unwrap();
    assert!(phases.iter().all(|phase| phase.warmed <= earliest));
    phases
        .iter()
        .map(|phase| u64::try_from(phase.started.duration_since(earliest).as_nanos()).unwrap())
        .collect()
}

/// <summary>同一批线程、同一个槽实例依序完成准入与快照，两组起步时刻各自归零。</summary>
fn bench_slot_8_thread_contention_phases(
    key_bytes: &[u8],
    threads: usize,
    warmup: usize,
    per_thread: usize,
) -> (Vec<ContentionPhase>, Vec<ContentionPhase>) {
    let (gate, slot, dest) = make_slot_core(Some(key_bytes));
    let phases = contention::collect(threads, |_| {
        let gate = Arc::clone(&gate);
        let slot = Arc::clone(&slot);
        move |round: &contention::Round| {
            let reg = gate.register().unwrap();
            let mut out = AuthBuffer::<MAX_API_KEY_LEN>::new();
            let admission = measure_phase(&slot, round, warmup, per_thread, |slot| {
                let record = slot.admit_auth_into(&reg, dest, None, &mut out).unwrap();
                black_box(out.as_bytes());
                black_box(record);
                out.clear();
            })?;
            // 所有准入样本都已收齐才允许快照预热，避免快线程改变慢线程的竞争负载。
            round.wait()?;
            let lock_probe = measure_phase(&slot, round, warmup, per_thread, |slot| {
                black_box(slot.snapshot().unwrap());
            })?;
            Some((admission, lock_probe))
        }
    });
    let (admission, lock_probe): (Vec<_>, Vec<_>) = phases.into_iter().unzip();
    let last_admission = admission.iter().map(|phase| phase.finished).max().unwrap();
    assert!(
        lock_probe
            .iter()
            .all(|phase| phase.warmup_started >= last_admission)
    );
    (admission, lock_probe)
}

/// <summary>每场分别按线程分列准入与快照起步，两阶段不合池推断差值。</summary>
fn report_contention_locks(order: usize) {
    const THREADS: usize = 8;
    let key = synthetic_key(256);
    println!("# 256 B 八线程同槽准入阶段探针 · 次序 {order}（ns，不判定发行）");
    println!(
        "| 场次 | 每线程预热 | 每线程采样 | 线程 | 准入起步 | 探测起步 | 同槽快照 p50/p95/p99/最大 | 整项准入 p50/p95/p99/最大 |"
    );
    println!("|---|---:|---:|---:|---:|---:|---|---|");
    for (position, index) in CONTENTION_ORDERS[order].into_iter().enumerate() {
        let (warmup, samples_per_thread) = CONTENTION_CASES[index];
        let (mut admission, mut probes) =
            bench_slot_8_thread_contention_phases(&key, THREADS, warmup, samples_per_thread);
        let admission_starts = phase_offsets(&admission);
        let probe_starts = phase_offsets(&probes);
        for thread in 0..THREADS {
            let item = summarize(&mut admission[thread].samples);
            let interval = summarize(&mut probes[thread].samples);
            assert_eq!(item.samples, samples_per_thread);
            assert_eq!(interval.samples, samples_per_thread);
            println!(
                "| {} | {warmup} | {samples_per_thread} | {} | {} | {} | {}/{}/{}/{} | {}/{}/{}/{} |",
                position + 1,
                thread + 1,
                admission_starts[thread],
                probe_starts[thread],
                interval.p50_ns,
                interval.p95_ns,
                interval.p99_ns,
                interval.max_ns,
                item.p50_ns,
                item.p95_ns,
                item.p99_ns,
                item.max_ns,
            );
        }
    }
}

/// <summary>先独立量测空计时，再按选定次序逐场重建槽和线程；保留原始分位数，不扣减或合池。</summary>
fn report_contention_order(order: usize) {
    const THREADS: usize = 8;
    let key = synthetic_key(256);
    let mut clock_samples = Vec::with_capacity(80_000);
    for _ in 0..80_000 {
        let started = Instant::now();
        clock_samples.push(elapsed_ns(started));
    }
    let clock = summarize(&mut clock_samples);
    println!("# 256 B 八线程同槽竞争 · 次序 {order}（时延单位 ns，不判定发行）");
    println!("| 场次 | 每线程预热 | 每线程采样 | 总样本 | p50 | p95 | p99 | 最大 |");
    println!("|---|---:|---:|---:|---:|---:|---:|---:|");
    println!(
        "| 单线程空计时 | — | — | {} | {} | {} | {} | {} |",
        clock.samples, clock.p50_ns, clock.p95_ns, clock.p99_ns, clock.max_ns
    );
    for (position, index) in CONTENTION_ORDERS[order].into_iter().enumerate() {
        let (warmup, samples) = CONTENTION_CASES[index];
        let timing = bench_slot_8_thread_contention(&key, THREADS, warmup, samples);
        assert_eq!(timing.samples, THREADS * samples);
        println!(
            "| {} | {warmup} | {samples} | {} | {} | {} | {} | {} |",
            position + 1,
            timing.samples,
            timing.p50_ns,
            timing.p95_ns,
            timing.p99_ns,
            timing.max_ns,
        );
    }
}

fn main() -> ExitCode {
    let quick = match parse_mode(&env::args_os().skip(1).collect::<Vec<_>>()) {
        Some(BenchmarkMode::Full) => false,
        Some(BenchmarkMode::Quick) => true,
        Some(BenchmarkMode::Contention(order)) => {
            report_contention_order(order);
            return ExitCode::SUCCESS;
        }
        Some(BenchmarkMode::ContentionLocks(order)) => {
            report_contention_locks(order);
            return ExitCode::SUCCESS;
        }
        None => {
            eprintln!(
                "用法：perf_nexus_latency [--quick | --contention-order 0..3 | --contention-locks 0..3]"
            );
            return ExitCode::FAILURE;
        }
    };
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
    let contention_p99 = report_rounds("SlotCore 8 线程同槽竞争 256 B", rounds, || {
        bench_slot_8_thread_contention(&key256, threads, warmup, per_thread)
    });
    let _ = report_rounds("SlotCore 8 Grant 同时到期结算", rounds, || {
        bench_8_grants_simultaneous_expiry(expiry_samples)
    });
    let host_samples = if quick { 500 } else { 5_000 };
    let host_warmup = if quick { 50 } else { 500 };
    let _ = report_rounds("宿主选择复核+准入（无控制）", rounds, || {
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
    let one_member = report_route_rounds(1, rounds, host_warmup, host_samples);
    let full_group = report_route_rounds(
        MAX_MEMBERS_PER_ROUTE_GROUP,
        rounds,
        host_warmup,
        host_samples,
    );
    println!();
    println!("## 候选门槛对照（取各轮最差 p99 或同轮差值的最大值，不判定发行）");
    println!(
        "- SlotCore 256 B 单线程最差 p99: {}（候选门槛 ≤ 5.00 us）",
        fmt_us(single_256_p99)
    );
    println!(
        "- SlotCore 256 B 8 线程同槽竞争最差 p99: {}（候选门槛 ≤ 30.00 us）",
        fmt_us(contention_p99)
    );
    for (members, delta_ns) in [(1, one_member), (MAX_MEMBERS_PER_ROUTE_GROUP, full_group)] {
        println!(
            "- {MAX_ROUTES_PER_PROFILE} 路由 x {members} 成员，同轮路由 p99 减同叶直连 p99 的最大值: {delta_ns:+} ns（候选门槛 ≤ 5000 ns）"
        );
    }

    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::{
        BenchmarkMode, CONTENTION_CASES, CONTENTION_ORDERS, OsString,
        bench_slot_8_thread_contention_phases, max_paired_p99_delta, parse_mode, summarize,
    };
    use std::sync::Arc;

    /// <summary>主量测展开时，即使没有执行显式停止，也必须等所有负载归还持有的资源。</summary>
    #[test]
    fn load_workers_are_joined_on_unwind() {
        let owners = Arc::new(());
        let result = std::panic::catch_unwind(|| {
            let mut load = super::LoadWorkers::default();
            for _ in 0..2 {
                let owner = Arc::clone(&owners);
                load.spawn(move || {
                    std::hint::black_box(&owner);
                });
            }
            panic!("measurement");
        });
        assert!(result.is_err());
        assert_eq!(Arc::strong_count(&owners), 1);
    }

    /// <summary>第一条负载线程失败不能截断回收；第二次停止不得再次返回旧错误。</summary>
    #[test]
    fn failed_load_still_joins_remaining_workers() {
        let mut load = super::LoadWorkers::default();
        let owners = Arc::new(());
        let owner = Arc::clone(&owners);
        let (started, ready) = std::sync::mpsc::sync_channel(0);
        load.spawn(move || {
            started.send(()).unwrap();
            panic!("overload");
        });
        load.spawn(move || {
            std::hint::black_box(&owner);
        });
        ready.recv().unwrap();
        assert!(load.stop().is_err());
        assert_eq!(Arc::strong_count(&owners), 1);
        assert!(load.stop().is_ok());
    }

    /// <summary>保留全量和快速入口，交叉实验必须明确选定唯一有效次序。</summary>
    #[test]
    fn benchmark_modes_are_exclusive() {
        let parse =
            |args: &[&str]| parse_mode(&args.iter().map(OsString::from).collect::<Vec<_>>());
        assert_eq!(parse(&[]), Some(BenchmarkMode::Full));
        assert_eq!(parse(&["--quick"]), Some(BenchmarkMode::Quick));
        for order in 0..4 {
            assert_eq!(
                parse(&["--contention-order", &order.to_string()]),
                Some(BenchmarkMode::Contention(order))
            );
            assert_eq!(
                parse(&["--contention-locks", &order.to_string()]),
                Some(BenchmarkMode::ContentionLocks(order))
            );
        }
        for invalid in ["", "-1", "4", "00", "x", "--quick"] {
            assert_eq!(parse(&["--contention-order", invalid]), None);
            assert_eq!(parse(&["--contention-locks", invalid]), None);
        }
        assert_eq!(parse(&["--contention-locks", "0", "--quick"]), None);
        assert_eq!(
            parse(&["--contention-order", "0", "--contention-locks", "1"]),
            None
        );
        assert_eq!(parse(&["--contention-order"]), None);
        assert_eq!(parse(&["--contention-locks"]), None);
        assert_eq!(parse(&["--quick", "--contention-order", "0"]), None);
        assert_eq!(parse(&["--contention-order", "0", "1"]), None);
        assert_eq!(parse(&["--unknown"]), None);
    }

    /// <summary>核对四组正交输入、每场位置和有向相邻次数，防止首场或前一场偏向某个窗口。</summary>
    #[test]
    fn contention_orders_balance_positions_and_predecessors() {
        let mut positions = [[0; 4]; 4];
        let mut adjacent = [[0; 4]; 4];
        for order in CONTENTION_ORDERS {
            let mut cases = order.map(|index| CONTENTION_CASES[index]);
            cases.sort_unstable();
            assert_eq!(
                cases,
                [(200, 500), (200, 10_000), (5_000, 500), (5_000, 10_000)]
            );
            for (position, index) in order.into_iter().enumerate() {
                positions[position][index] += 1;
            }
            for pair in order.windows(2) {
                adjacent[pair[0]][pair[1]] += 1;
            }
        }
        assert_eq!(positions, [[1; 4]; 4]);
        for (previous, row) in adjacent.iter().enumerate() {
            for (next, count) in row.iter().enumerate() {
                assert_eq!(*count, usize::from(previous != next));
            }
        }
    }

    /// <summary>同一阶段的八个采样组必须来自同一批线程和同一个槽；快照阶段不另建槽。</summary>
    #[test]
    fn contention_phases_reuse_threads_and_slot() {
        let key = super::synthetic_key(256);
        let (admission, lock_probe) = bench_slot_8_thread_contention_phases(&key, 8, 2, 3);
        assert_eq!(admission.len(), 8);
        assert_eq!(lock_probe.len(), 8);
        let mut workers = std::collections::HashSet::new();
        for (item, probe) in admission.iter().zip(&lock_probe) {
            assert!(workers.insert(item.worker));
            assert_eq!(item.worker, probe.worker);
            assert!(super::Arc::ptr_eq(&item.slot, &admission[0].slot));
            assert!(super::Arc::ptr_eq(&probe.slot, &item.slot));
            assert_eq!((item.samples.len(), probe.samples.len()), (3, 3));
            assert!(
                admission
                    .iter()
                    .all(|other| other.finished <= probe.warmup_started)
            );
        }
        for phases in [&admission, &lock_probe] {
            let first = phases.iter().map(|phase| phase.started).min().unwrap();
            let offsets = super::phase_offsets(phases);
            for (phase, offset) in phases.iter().zip(offsets) {
                assert!(phase.warmup_started <= phase.warmed && phase.warmed <= first);
                assert!(phase.started <= phase.finished);
                assert_eq!(
                    phase.started,
                    first + std::time::Duration::from_nanos(offset)
                );
            }
        }
    }

    /// <summary>最早返回屏障的线程不必排在首行；两阶段各自归零且允许并列起步。</summary>
    #[test]
    fn phase_offsets_use_independent_origins() {
        use std::time::{Duration, Instant};

        let key = super::synthetic_key(256);
        let (mut admission, mut probes) = bench_slot_8_thread_contention_phases(&key, 3, 0, 1);
        let base = Instant::now();
        for (phase, delay) in admission.iter_mut().zip([30, 10, 20]) {
            phase.started = base + Duration::from_micros(delay);
        }
        for (phase, delay) in probes.iter_mut().zip([100, 140, 100]) {
            phase.started = base + Duration::from_micros(delay);
        }
        assert_eq!(super::phase_offsets(&admission), [20_000, 0, 10_000]);
        assert_eq!(super::phase_offsets(&probes), [0, 40_000, 0]);
    }

    /// <summary>两组最差轮不同时不能直接相减，所有差值为负时也不能截为零。</summary>
    #[test]
    fn route_overhead_keeps_round_pairing_and_sign() {
        let direct = [summarize(&mut [500]), summarize(&mut [100])];
        let routed = [summarize(&mut [400]), summarize(&mut [300])];
        assert_eq!(max_paired_p99_delta(&direct, &routed), 200);
        let faster = [summarize(&mut [300]), summarize(&mut [99])];
        assert_eq!(max_paired_p99_delta(&direct, &faster), -1);
    }
}
