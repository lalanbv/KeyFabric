//! KF-20 production release latency benchmark for KeyNexus (`07-validation.md` §性能预算).
//!
//! Built WITHOUT any counting allocator so timing rounds measure real production
//! `SlotCore`, `LocalNexusRuntime`, G18 overloaded control, emergency `block_and_disarm`,
//! and 64-route x 64-member `route_compat` admission paths cleanly.
//!
//! Usage:
//!   cargo run --manifest-path KeyFabric/KeyNexus/Cargo.toml --locked --release \
//!     --features control --example perf_nexus_latency -- \
//!     [--quick | --contention-order 0..3 | --contention-locks 0..3 | --contention-writes | --contention-writes-window | --control-spikes]

#[path = "contention/admission.rs"]
mod admission;
#[path = "../../../Tests/support/contention.rs"]
mod contention;
#[path = "contention/load.rs"]
mod load;
#[path = "contention/spikes.rs"]
mod spikes;
#[path = "contention/tails.rs"]
mod tails;
#[path = "contention/window.rs"]
mod window;
// 会合模块还供分配基准使用。写竞争仅在时延示例编译。
#[path = "contention/writes.rs"]
mod writes;

use std::env;
use std::ffi::OsString;
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, sync_channel};
use std::thread;
use std::time::{Duration, Instant};

use keynexus_core::{
    AuthBuffer, BoundedPool, ManualClock, RuntimeGate, SecretInput, SlotCore,
    VerifiedDestinationRef,
};
use keynexus_host::{
    BindingDisclosureSpec, ControlStartConfig, DialedConnectionEvidence, LocalSettingSpec,
    ModelSpec, NexusBuilder, SelectionSpec, VerifiedConnection, compile_route_projection,
};
use keynexus_types::limits::{
    MAX_API_KEY_LEN, MAX_GRANTS_PER_SLOT, MAX_MEMBERS_PER_ROUTE_GROUP, MAX_PREBIND_CONNECTIONS,
    MAX_ROUTES_PER_PROFILE,
};
use keynexus_types::{
    AcquireMode, AllowedOperations, ApplicationId, AuthMode, AuthScheme, BindingId,
    CanonicalDestination, CertFingerprint, DisplayLabel, EgressNetworkPolicy, EndpointId,
    GrantCapabilities, HostRunId, IntegrationLevel, NexusError, OfferId, OperationKind,
    PairingOffer, ProfileId, ProviderBinding, ProviderId, ProviderModelId, RouteAdapterId,
    RouteAliasDef, RouteAliasTarget, RouteDraft, RouteGroupDef, RouteGroupId, RouteGroupMemberRef,
    RouteId, RouteLeafTarget, RouteMode, RoutePolicyKind, ShutdownDeadline, SlotAccessPolicy,
    SlotId, SlotSpec, SlotStateKind, SlotVisibility, TargetAddress, TlsBoundary,
    VerifiedPeerIdentity, VersionLabel,
};

const LOAD_WORKER_LIMIT: usize = 2;
const LOAD_START_TIMEOUT: Duration = Duration::from_secs(5);
const LOAD_WARMING: u8 = 0;
const LOAD_SAMPLING: u8 = 1;
const LOAD_STOPPED: u8 = LOAD_SAMPLING + load::SEGMENTS as u8;

#[derive(Clone, Copy, Debug)]
struct LoadWindowProgress {
    window_ns: u128,
    witness_offsets_ns: [(u128, u128); LOAD_WORKER_LIMIT],
    coverage: load::Coverage,
}

#[derive(Clone, Copy, Debug)]
struct LatencySummary {
    samples: usize,
    p50_ns: u64,
    p95_ns: u64,
    p99_ns: u64,
    max_ns: u64,
    load_progress: Option<LoadWindowProgress>,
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
        load_progress: None,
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

/// <summary>整场所有轮次均有效才报告分位数；快速冒烟保留各轮的负载诊断。</summary>
fn report_checked_rounds(
    name: &str,
    rounds: usize,
    quick: bool,
    mut emit: impl FnMut(std::fmt::Arguments<'_>),
    mut run_round: impl FnMut() -> Result<LatencySummary, BenchmarkError>,
) -> Result<(), BenchmarkError> {
    let mut results = Vec::with_capacity(rounds);
    for index in 1..=rounds {
        match run_round() {
            Ok(summary) => results.push(Ok(summary)),
            Err(BenchmarkError::LoadWorker(LoadWorkerError::MissingWitness { worker }))
                if quick =>
            {
                results.push(Err(worker));
            }
            Err(error) => {
                eprintln!("{name} 第 {index} 轮无效：{error}");
                return Err(error);
            }
        }
    }
    if results.iter().all(Result::is_ok) {
        emit_rounds(name, results.into_iter().flatten(), emit);
        return Ok(());
    }
    for (index, result) in results.into_iter().enumerate() {
        let round = index + 1;
        match result {
            Ok(summary) => emit_load_witness(name, round, summary.load_progress, &mut emit),
            Err(worker) => emit(format_args!(
                "| {name} | {round} | — | — | — | — | 冒烟无效：线程 {worker} 缺少窗内见证 |"
            )),
        }
    }
    emit(format_args!("| {name} | — | — | — | — | — | 无有效汇总 |"));
    Ok(())
}

/// <summary>独立打印每条路径的分轮分布；跨轮最大值不用于推算配对差值。</summary>
fn print_rounds(name: &str, summaries: &[LatencySummary]) -> u64 {
    emit_rounds(name, summaries.iter().copied(), print_report_row)
}

/// <summary>打印一个已格式化的数据或诊断表格行。</summary>
fn print_report_row(row: std::fmt::Arguments<'_>) {
    println!("{row}");
}

/// <summary>按原始轮次打印负载诊断，不包含时延分位数。</summary>
fn emit_load_witness(
    name: &str,
    round: usize,
    progress: Option<LoadWindowProgress>,
    emit: &mut impl FnMut(std::fmt::Arguments<'_>),
) {
    if let Some(progress) = progress {
        emit(format_args!(
            "| {name} 负载见证 | {round} | — | — | — | — | 窗 {} ns；线程1 {}..{} ns；线程2 {}..{} ns |",
            progress.window_ns,
            progress.witness_offsets_ns[0].0,
            progress.witness_offsets_ns[0].1,
            progress.witness_offsets_ns[1].0,
            progress.witness_offsets_ns[1].1,
        ));
    }
}

/// <summary>共用分轮与最差值格式，使回归能检查实际发布的每一行。</summary>
fn emit_rounds(
    name: &str,
    summaries: impl IntoIterator<Item = LatencySummary>,
    mut emit: impl FnMut(std::fmt::Arguments<'_>),
) -> u64 {
    let mut worst_p99 = 0u64;
    let mut worst_max = 0u64;
    for (index, summary) in summaries.into_iter().enumerate() {
        emit_load_witness(name, index + 1, summary.load_progress, &mut emit);
        // 只为整组有效的数据报告峰值段。缺证组保留原始见证，不输出时延诊断。
        if let Some(progress) = summary.load_progress {
            eprintln!(
                "控制分段 场景={name} 轮={} {}",
                index + 1,
                progress.coverage
            );
            eprintln!(
                "控制尾部（ns） 场景={name} 轮={} {}",
                index + 1,
                progress.coverage.tails
            );
        }
        worst_p99 = worst_p99.max(summary.p99_ns);
        worst_max = worst_max.max(summary.max_ns);
        emit(format_args!(
            "| {name} | {} | {} | {} | {} | {} | {} |",
            index + 1,
            summary.samples,
            fmt_us(summary.p50_ns),
            fmt_us(summary.p95_ns),
            fmt_us(summary.p99_ns),
            fmt_us(summary.max_ns),
        ));
    }
    emit(format_args!(
        "| **{name}（各轮最差）** | 最差 | — | — | — | **{}** | {} |",
        fmt_us(worst_p99),
        fmt_us(worst_max),
    ));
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

/// <summary>构造直连公网地址、证书链已核验的连接证据，配合 `EgressNetworkPolicy::public_direct` 使用。</summary>
fn direct_evidence(
    destination: &CanonicalDestination,
    server_name: &str,
) -> DialedConnectionEvidence {
    DialedConnectionEvidence {
        dialed_destination: destination.clone(),
        resolved_ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        verified_tls_server_name: server_name.to_owned(),
        tls_chain_verified: true,
        tls_boundary: TlsBoundary::Direct,
        proxy_authority: None,
        followed_redirect: false,
        reused_from_pool: false,
        pool_policy_epoch: 0,
        current_policy_epoch: 0,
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

/// <summary>预热与计时均核对实际准入，计时保留输出清理，判定在计时结束后执行。</summary>
fn bench_slot_single_thread(
    key_bytes: Option<&[u8]>,
    warmup: usize,
    samples: usize,
) -> LatencySummary {
    let (gate, slot, dest) = make_slot_core(key_bytes);
    let expected = key_bytes.map_or(Err(NexusError::NoCurrentValue), |key| {
        Ok(admission::expected(
            dest.host_run_id,
            dest.slot_id,
            1,
            key.len(),
        ))
    });
    let reg = gate.register().unwrap();
    let mut out = AuthBuffer::<MAX_API_KEY_LEN>::new();
    for _ in 0..warmup {
        let res = slot.admit_auth_into(&reg, dest, None, &mut out);
        let written = black_box(out.as_bytes()).len();
        black_box(&res);
        admission::check(res, written, expected);
        assert!(
            out.as_bytes() == key_bytes.unwrap_or_default(),
            "预热输出不符"
        );
        out.clear();
    }
    let mut buf = Vec::with_capacity(samples);
    for _ in 0..samples {
        let start = Instant::now();
        let res = slot.admit_auth_into(&reg, dest, None, &mut out);
        let written = black_box(out.as_bytes()).len();
        black_box(&res);
        out.clear();
        let elapsed = elapsed_ns(start);
        admission::check(res, written, expected);
        buf.push(elapsed);
    }
    summarize(&mut buf)
}

/// <summary>每个读者独立核对版本、目标和输出长度，一项不符即作废整轮。</summary>
fn bench_slot_8_thread_contention(
    key_bytes: &[u8],
    round_index: usize,
    warmup: usize,
    per_thread: usize,
) -> (LatencySummary, bool) {
    let (summary, progress, tails) = sample_readers(key_bytes, warmup, per_thread, 1);
    // 诊断与原有标准输出分流，避免改变四次序和分轮报告的表格格式。
    eprintln!(
        "同槽采样（ns） 场次={round_index} 每线程预热={warmup} 每线程采样={per_thread} {progress}"
    );
    report_reader_tails("原始", round_index, tails);
    progress.report_windows("原始", round_index);
    (summary, tails.is_some())
}

/// <summary>对照与原始场次分别报告。未证实时不从计数非零的部分读者计算分位数。</summary>
fn report_reader_tails(mode: &str, index: usize, tails: Option<tails::Split>) {
    if let Some(tails) = tails {
        eprintln!("同槽尾部（ns） 模式={mode} 场次={index} {tails}");
    } else {
        eprintln!("同槽尾部（ns） 模式={mode} 场次={index} 八方未证实，不报告分组");
    }
}

/// <summary>每段开始前会合。连续场仅在起步时等待，不在单项计时中查段号或读取额外时钟。</summary>
fn sample_readers(
    key_bytes: &[u8],
    warmup: usize,
    per_thread: usize,
    segments: usize,
) -> (LatencySummary, window::Progress, Option<tails::Split>) {
    sample_reader_round(key_bytes, warmup, per_thread, segments, |_, _| {})
}

const SHORT_SAMPLES: usize = 500;
const YIELD_INTERVAL: usize = 5;

/// <summary>只在起步会合一次。上一组完整结束且还有下一项时才请求让行，不以对方进度为条件。</summary>
fn sample_yielding_readers(
    key_bytes: &[u8],
    warmup: usize,
    request: impl Fn(usize, usize) + Sync,
) -> (LatencySummary, window::Progress, Option<tails::Split>) {
    sample_reader_round(key_bytes, warmup, SHORT_SAMPLES, 1, |id, done| {
        if done != 0 && done % YIELD_INTERVAL == 0 {
            request(id, done);
        }
    })
}

/// <summary>所有对照复用同一准入与清理顺序。普通场使用空操作，按静态类型分别编译。</summary>
fn sample_reader_round(
    key_bytes: &[u8],
    warmup: usize,
    per_thread: usize,
    segments: usize,
    before_sample: impl Fn(usize, usize) + Sync,
) -> (LatencySummary, window::Progress, Option<tails::Split>) {
    assert!(per_thread > 0 && segments > 0 && per_thread % segments == 0);
    let batch = per_thread / segments;
    let (gate, slot, dest) = make_slot_core(Some(key_bytes));
    let expected = admission::expected(dest.host_run_id, dest.slot_id, 1, key_bytes.len());
    let before_sample = &before_sample;
    let samples = contention::collect(window::READERS, |id| {
        let gate = Arc::clone(&gate);
        let slot = Arc::clone(&slot);
        move |round: &contention::Round| {
            let reg = gate.register().unwrap();
            let mut out = AuthBuffer::<MAX_API_KEY_LEN>::new();
            for _ in 0..warmup {
                let rec = slot.admit_auth_into(&reg, dest, None, &mut out).unwrap();
                let written = black_box(out.as_bytes()).len();
                black_box(rec);
                admission::check(Ok(rec), written, Ok(expected));
                assert!(out.as_bytes() == key_bytes, "预热输出不符");
                out.clear();
            }
            let mut local_buf = Vec::with_capacity(per_thread);
            for _ in 0..segments {
                round.wait()?;
                for _ in 0..batch {
                    // 已存项都经过结果核对。此处不持槽锁或短许可，让行耗时只进入项间空档。
                    before_sample(id, local_buf.len());
                    let start = Instant::now();
                    let rec = slot.admit_auth_into(&reg, dest, None, &mut out).unwrap();
                    let written = black_box(out.as_bytes()).len();
                    black_box(rec);
                    out.clear();
                    // 保留既有两次读钟，回收所有读者后再换算时延与交集。
                    let end = Instant::now();
                    admission::check(Ok(rec), written, Ok(expected));
                    local_buf.push((start, end));
                }
            }
            Some(local_buf)
        }
    });
    // 所有读者已回收。不得等待或重试来掩盖登记、提交许可或最终封闭的泄漏。
    assert_eq!(gate.active_registrations(), 0);
    assert_eq!(gate.active_permits(), 0);
    gate.request_stop();
    assert!(gate.is_drained());
    let (mut merged, progress) = window::analyze(samples, per_thread);
    let tails = progress.tails(&mut merged);
    (summarize(&mut merged), progress, tails)
}

/// <summary>原表结束后固定执行。分段场验证交错，连续场独立观察自然进展，均不回填原轮。</summary>
fn report_reader_controls(key: &[u8], rounds: usize, warmup: usize) {
    // 四处理器的托管机曾在 100,000 项后仍未调度到全部读者。各平台固定用相同的延长量。
    for (mode, count, segments) in [("分段短场", SHORT_SAMPLES, 4), ("连续长场", 800_000, 1)]
    {
        for index in 1..=rounds {
            let (s, progress, tails) = sample_readers(key, warmup, count, segments);
            eprintln!(
                "同槽对照（ns） 模式={mode} 场次={index} 每线程预热={warmup} 每线程采样={count} 分段={segments} 合计={} p50={} p95={} p99={} 最大={} {progress}",
                s.samples, s.p50_ns, s.p95_ns, s.p99_ns, s.max_ns,
            );
            report_reader_tails(mode, index, tails);
            progress.report_windows(mode, index);
        }
    }
    // 旧场次已全部输出。另用独立行名，避免与原表、分段会合或连续长场配错。
    for index in 1..=rounds {
        let (s, progress, tails) = sample_yielding_readers(key, warmup, |_, _| thread::yield_now());
        let requests = (SHORT_SAMPLES - 1) / YIELD_INTERVAL;
        let report = |tail: &dyn std::fmt::Display| {
            eprintln!(
                "同槽让行（ns） 场次={index} 每线程预热={warmup} 每线程采样={SHORT_SAMPLES} 每组={YIELD_INTERVAL} 每线程请求={requests} 合计={} p50={} p95={} p99={} 最大={} {progress} {tail}",
                s.samples, s.p50_ns, s.p95_ns, s.p99_ns, s.max_ns,
            );
        };
        match tails {
            Some(tail) => report(&tail),
            None => report(&"八方未证实，不报告分组"),
        }
        progress.report_windows("让行短场", index);
    }
}

/// <summary>确认采样前确有租约，采样后因到期拒绝且不保留输出。</summary>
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
        let egress_policy = EgressNetworkPolicy::public_direct();
        let evidence = direct_evidence(&binding.destination, "exp.bench.test");
        let vconn =
            VerifiedConnection::verify_with_egress_policy(&attempt, &evidence, &egress_policy)
                .unwrap();
        let before = admin.snapshot().unwrap();
        assert_eq!(before.state, SlotStateKind::Leased);
        assert!(before.credential_rev.is_some());
        assert_eq!(
            ctrl.resource_watermarks().unwrap().grants.in_use,
            MAX_GRANTS_PER_SLOT
        );
        // Advance clock so all 8 grants AND the active lease expire simultaneously.
        clock.set_exact(20_000);
        let mut out = AuthBuffer::<MAX_API_KEY_LEN>::new();
        let start = Instant::now();
        let err = runtime
            .admit_prepared_auth_into(&attempt, &vconn, &mut out)
            .err();
        black_box(err);
        let elapsed = elapsed_ns(start);
        // 在任何可能触发再次结算的快照或停机之前取样，避免掩盖残余授权。
        let remaining = ctrl.resource_watermarks().unwrap().grants.in_use;
        let after = admin.snapshot().unwrap();
        drop(attempt);
        runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
        admission::rejected(err, out.as_bytes().len(), NexusError::NoCurrentValue);
        assert_eq!(after.state, SlotStateKind::Blocked);
        assert!(after.credential_rev.is_none());
        assert_eq!(remaining, 0);
        assert_eq!(after.rev, before.rev + 1);
        buf.push(elapsed);
    }
    summarize(&mut buf)
}

#[derive(Clone, Copy)]
enum ControlLoadMode {
    Disabled,
    Idle,
    Overloaded,
}

#[derive(Debug)]
enum LoadWorkerError {
    SpawnFailed(std::io::ErrorKind),
    StartupTimeout,
    WorkerFailed,
    WorkerPanicked,
    MissingWitness { worker: usize },
}

#[derive(Clone, Copy)]
struct LoadWitness {
    started: Instant,
    finished: Instant,
}

impl LoadWitness {
    /// <summary>只接受操作的起止时刻都严格位于采样区间中的见证。</summary>
    fn is_within(self, window_start: Instant, window_finish: Instant) -> bool {
        window_start <= self.started
            && self.started <= self.finished
            && self.finished < window_finish
    }
}

struct LoadWorker {
    ready: Receiver<Instant>,
    handle: thread::JoinHandle<Result<Option<load::Trace>, LoadWorkerError>>,
}

/// <summary>过载测量只观察两个固定工作线程的启动及结果，不在操作循环中分配。</summary>
struct LoadWorkers {
    phase: Arc<AtomicU8>,
    cuts: load::Cuts,
    workers: [Option<LoadWorker>; LOAD_WORKER_LIMIT],
}

impl Default for LoadWorkers {
    fn default() -> Self {
        Self {
            phase: Arc::new(AtomicU8::new(LOAD_WARMING)),
            cuts: [None; load::SEGMENTS - 1],
            workers: std::array::from_fn(|_| None),
        }
    }
}

impl LoadWorkers {
    /// <summary>启动两条相同负载的线程，实际操作成功后才允许主线程预热或采样。</summary>
    fn start(
        &mut self,
        operation: impl FnMut() -> bool + Clone + Send + 'static,
    ) -> Result<(), LoadWorkerError> {
        for _ in 0..LOAD_WORKER_LIMIT {
            self.spawn(operation.clone())?;
        }
        self.wait_until_ready(LOAD_START_TIMEOUT)
    }

    /// <summary>每线程先正确完成一次实际操作才报告就绪，采样期每个新阶段额外记录一项操作的时戳。</summary>
    fn spawn(
        &mut self,
        operation: impl FnMut() -> bool + Send + 'static,
    ) -> Result<(), LoadWorkerError> {
        self.spawn_inner(|| {}, || {}, operation)
    }

    /// <summary>受控测试延迟线程的首项操作，验证启动超时后线程仍可回收。</summary>
    #[cfg(test)]
    fn spawn_after_startup(
        &mut self,
        before_ready: impl FnOnce() + Send + 'static,
        operation: impl FnMut() -> bool + Send + 'static,
    ) -> Result<(), LoadWorkerError> {
        self.spawn_inner(before_ready, || {}, operation)
    }

    /// <summary>受控测试可暂停就绪线程，验证空采样窗不能被启动或预热操作冒充。</summary>
    #[cfg(test)]
    fn spawn_with_gates(
        &mut self,
        before_ready: impl FnOnce() + Send + 'static,
        after_ready: impl FnOnce() + Send + 'static,
        operation: impl FnMut() -> bool + Send + 'static,
    ) -> Result<(), LoadWorkerError> {
        self.spawn_inner(before_ready, after_ready, operation)
    }

    /// <summary>阶段单向推进。就绪通知、各段操作结果和停止回收分别验证，不等待主线程消费见证。</summary>
    fn spawn_inner(
        &mut self,
        before_ready: impl FnOnce() + Send + 'static,
        after_ready: impl FnOnce() + Send + 'static,
        mut operation: impl FnMut() -> bool + Send + 'static,
    ) -> Result<(), LoadWorkerError> {
        let worker_index = self
            .workers
            .iter()
            .position(Option::is_none)
            .ok_or(LoadWorkerError::WorkerFailed)?;
        let phase = Arc::clone(&self.phase);
        let (ready_sender, ready) = sync_channel(1);
        let handle = thread::Builder::new()
            .spawn(move || {
                before_ready();
                if phase.load(Ordering::Acquire) == LOAD_STOPPED {
                    return Ok(None);
                }
                if !operation() {
                    return Err(LoadWorkerError::WorkerFailed);
                }
                if ready_sender.send(Instant::now()).is_err() {
                    return Ok(None);
                }
                drop(ready_sender);
                after_ready();
                let mut trace = [None; load::SEGMENTS];
                let mut seen = LOAD_WARMING;
                loop {
                    match phase.load(Ordering::Acquire) {
                        LOAD_STOPPED => return Ok(Some(trace)),
                        current if current != seen => {
                            // 不追补跳过的阶段。只在实际通过操作检查后记录一次。
                            let started = Instant::now();
                            if !operation() {
                                return Err(LoadWorkerError::WorkerFailed);
                            }
                            trace[usize::from(current - LOAD_SAMPLING)] = Some(LoadWitness {
                                started,
                                finished: Instant::now(),
                            });
                            seen = current;
                        }
                        _ => {
                            if !operation() {
                                return Err(LoadWorkerError::WorkerFailed);
                            }
                        }
                    }
                }
            })
            .map_err(|error| LoadWorkerError::SpawnFailed(error.kind()))?;
        self.workers[worker_index] = Some(LoadWorker { ready, handle });
        Ok(())
    }

    /// <summary>以一个共同截止时刻等待所有工作线程完成启动操作。</summary>
    fn wait_until_ready(&self, timeout: Duration) -> Result<(), LoadWorkerError> {
        self.wait_for_ready_by(Instant::now() + timeout)
    }

    /// <summary>按线程完成时刻而非主线程收信时刻核对截止，拒绝已排队的迟到通知。</summary>
    fn wait_for_ready_by(&self, deadline: Instant) -> Result<(), LoadWorkerError> {
        for worker in &self.workers {
            let worker = worker.as_ref().ok_or(LoadWorkerError::WorkerFailed)?;
            match worker
                .ready
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            {
                Ok(ready_at) if ready_at < deadline => {}
                Ok(_) | Err(RecvTimeoutError::Timeout) => {
                    return Err(LoadWorkerError::StartupTimeout);
                }
                Err(RecvTimeoutError::Disconnected) => return Err(LoadWorkerError::WorkerFailed),
            }
        }
        Ok(())
    }

    /// <summary>先记录窗口起点再发布采样阶段，线程观察阶段后才会启动见证操作。</summary>
    fn begin_sampling(&self) -> Instant {
        let started = Instant::now();
        self.phase.store(LOAD_SAMPLING, Ordering::Release);
        started
    }

    /// <summary>仅宿主线程在单项计时外推进阶段。工作线程不等待，回收后按真实边界复核。</summary>
    fn enter_segment(&mut self, segment: usize) {
        if segment > 0 {
            self.cuts[segment - 1] = Some(Instant::now());
            self.phase
                .store(LOAD_SAMPLING + segment as u8, Ordering::Release);
        }
    }

    /// <summary>先关闭采样窗口再逐个 join，并验证每线程的完整操作严格位于窗口内。</summary>
    fn finish_sampling(&mut self, started: Instant) -> Result<LoadWindowProgress, LoadWorkerError> {
        let finished = self.close_sampling();
        self.join(Some((started, finished)))
    }

    /// <summary>先取整窗右边界，再通知最后阶段的工作线程停止。</summary>
    fn close_sampling(&self) -> Instant {
        let finished = Instant::now();
        self.phase.store(LOAD_STOPPED, Ordering::Release);
        finished
    }

    /// <summary>非采样与展开路径也先通知停止，再等待全部工作线程退出。</summary>
    fn stop(&mut self) -> Result<(), LoadWorkerError> {
        self.phase.store(LOAD_STOPPED, Ordering::Release);
        self.join(None).map(|_| ())
    }

    /// <summary>检查每个已回收线程的实际操作，完整回收后优先上报异常或操作失败。</summary>
    fn join(
        &mut self,
        window: Option<(Instant, Instant)>,
    ) -> Result<LoadWindowProgress, LoadWorkerError> {
        let mut progress = LoadWindowProgress {
            window_ns: window.map_or(0, |(started, finished)| {
                finished.duration_since(started).as_nanos()
            }),
            witness_offsets_ns: [(0, 0); LOAD_WORKER_LIMIT],
            coverage: load::Coverage::default(),
        };
        let mut worker_error = None;
        let mut panicked = false;
        let mut missing_witness = None;
        for (index, worker) in self.workers.iter_mut().enumerate() {
            if let Some(worker) = worker.take() {
                match worker.handle.join() {
                    Ok(Ok(witness)) => {
                        if let Some((started, finished)) = window {
                            match witness.and_then(|trace| {
                                load::inspect(trace, &self.cuts, started, finished)
                            }) {
                                Some((witness, mask)) => {
                                    progress.coverage.masks[index] = mask;
                                    progress.witness_offsets_ns[index] = (
                                        witness.started.duration_since(started).as_nanos(),
                                        witness.finished.duration_since(started).as_nanos(),
                                    );
                                }
                                None => {
                                    missing_witness.get_or_insert(index + 1);
                                }
                            }
                        }
                    }
                    Ok(Err(error)) => {
                        worker_error.get_or_insert(error);
                    }
                    Err(_) => panicked = true,
                }
            } else if window.is_some() {
                missing_witness.get_or_insert(index + 1);
            }
        }
        if panicked {
            return Err(LoadWorkerError::WorkerPanicked);
        }
        if let Some(error) = worker_error {
            return Err(error);
        }
        if let Some(worker) = missing_witness {
            return Err(LoadWorkerError::MissingWitness { worker });
        }
        Ok(progress)
    }
}

impl Drop for LoadWorkers {
    /// <summary>展开路径同样通知停止并等待全部工作线程返回。</summary>
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[derive(Debug)]
enum BenchmarkError {
    LoadWorker(LoadWorkerError),
    ControlOperation,
    IncompleteRound,
    Observation(&'static str),
}

impl From<LoadWorkerError> for BenchmarkError {
    fn from(error: LoadWorkerError) -> Self {
        Self::LoadWorker(error)
    }
}

impl std::fmt::Display for LoadWorkerError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SpawnFailed(error) => write!(formatter, "worker spawn failed: {error}"),
            Self::StartupTimeout => formatter.write_str("worker startup timed out"),
            Self::WorkerFailed => formatter.write_str("worker operation returned an error"),
            Self::WorkerPanicked => formatter.write_str("a load worker panicked"),
            Self::MissingWitness { worker } => {
                write!(
                    formatter,
                    "worker {worker} had no complete operation inside the sample window"
                )
            }
        }
    }
}

impl std::fmt::Display for BenchmarkError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LoadWorker(error) => write!(formatter, "load worker failed: {error}"),
            Self::Observation(reason) => formatter.write_str(reason),
            Self::IncompleteRound => {
                formatter.write_str("control sample count or load evidence does not match the plan")
            }
            Self::ControlOperation => {
                formatter.write_str("control operation returned an unexpected result")
            }
        }
    }
}

/// <summary>宿主选择的三个对照与本地急停使用相同的固定工作量。</summary>
#[derive(Clone, Copy)]
enum ControlScenario {
    Selection(ControlLoadMode),
    Disarm,
}

impl ControlScenario {
    /// <summary>开窗前确定整轮样本数。短窗口可能在控制线程再次调度前就结束。</summary>
    fn measure(self, quick: bool, warmup: usize) -> Result<LatencySummary, BenchmarkError> {
        self.measure_with(quick, warmup, &mut ())
    }

    /// <summary>静态选择观测方式。原场使用空实现，只有显式诊断记录逐笔边界。</summary>
    fn measure_with(
        self,
        quick: bool,
        warmup: usize,
        probe: &mut impl spikes::Observe,
    ) -> Result<LatencySummary, BenchmarkError> {
        // 用连续的真实操作覆盖更长区间，不根据见证是否出现来等待、追加或挑选样本。
        let samples = if quick { 16_384 } else { 50_000 };
        let summary = match self {
            Self::Selection(mode) => bench_host_selection_admission(mode, warmup, samples, probe)?,
            Self::Disarm => bench_disarm_under_g18_overload(samples, probe)?,
        };
        self.check_round(summary, samples)
    }

    /// <summary>在回收后核对结果与计划。缺少整份记录不能被当作普通的调度缺见证。</summary>
    fn check_round(
        self,
        summary: LatencySummary,
        samples: usize,
    ) -> Result<LatencySummary, BenchmarkError> {
        let overloaded = matches!(
            self,
            Self::Selection(ControlLoadMode::Overloaded) | Self::Disarm
        );
        if summary.samples != samples
            || summary.load_progress.is_some() != overloaded
            || summary
                .load_progress
                .is_some_and(|p| !p.coverage.matches(samples, summary.max_ns))
        {
            return Err(BenchmarkError::IncompleteRound);
        }
        Ok(summary)
    }
}

/// <summary>以相同的预热、预绑定及输出校验运行宿主选择场。回收后才核对额外观测。</summary>
fn bench_host_selection_admission(
    mode: ControlLoadMode,
    warmup: usize,
    samples: usize,
    probe: &mut impl spikes::Observe,
) -> Result<LatencySummary, BenchmarkError> {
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

    let mut connections = Vec::new();
    let mut ctrl_opt = None;
    let mut load = LoadWorkers::default();
    let mut startup = Ok(());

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
            let capabilities = GrantCapabilities {
                inspect: true,
                ..GrantCapabilities::empty()
            };
            let pending = ctrl
                .import_pairing_offer(
                    &p,
                    reg_ctrl.slot_id,
                    offer.clone(),
                    capabilities,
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
            connections.push(conn);
            for _ in 0..MAX_PREBIND_CONNECTIONS {
                connections.push(ctrl.accept_connection().unwrap());
            }
            let control = ctrl.clone();
            let gid = mat.approval.grant_id;
            startup = probe.start(&mut load, move || {
                let pool_full = match control.accept_connection() {
                    Err(NexusError::ConnectionClosed) => true,
                    Ok(connection) => {
                        control.disconnect(connection);
                        false
                    }
                    Err(_) => false,
                };
                pool_full
                    && control.get_slot(conn, &target, gid).is_ok_and(|snapshot| {
                        snapshot.instance_id == target.instance_id
                            && snapshot.epoch == target.epoch
                            && snapshot.profile_id == target.profile_id
                            && snapshot.slot_id == target.slot_id
                            && snapshot.state == SlotStateKind::Blocked
                            && snapshot.credential_rev.is_none()
                            && snapshot.lease.is_none()
                            && snapshot.capabilities == capabilities
                    })
            });
        }
        ctrl_opt = Some(ctrl);
    }

    let sample_result = (|| {
        startup?;
        let expected = admission::expected(runtime.host_run_id(), reg_local.slot_id, 1, key.len());
        let egress_policy = EgressNetworkPolicy::public_direct();
        let evidence = direct_evidence(&b_local.destination, "local.lat.test");
        let mut out = AuthBuffer::<MAX_API_KEY_LEN>::new();
        for _ in 0..warmup {
            let attempt = runtime.prepare_selected_dispatch(&p).unwrap();
            let vconn =
                VerifiedConnection::verify_with_egress_policy(&attempt, &evidence, &egress_policy)
                    .unwrap();
            let adm = runtime
                .admit_prepared_auth_record_into(&attempt, &vconn, &mut out)
                .unwrap();
            let written = black_box(out.as_bytes()).len();
            black_box(adm);
            admission::check(Ok(adm), written, Ok(expected));
            assert!(out.as_bytes() == key, "宿主预热输出不符");
            out.clear();
        }
        let mut buf = Vec::with_capacity(samples);
        let sample_window_start =
            matches!(mode, ControlLoadMode::Overloaded).then(|| load.begin_sampling());
        for segment in 0..load::SEGMENTS {
            if sample_window_start.is_some() {
                load.enter_segment(segment);
            }
            for _ in load::range(segment, samples) {
                let attempt = runtime.prepare_selected_dispatch(&p).unwrap();
                let vconn = VerifiedConnection::verify_with_egress_policy(
                    &attempt,
                    &evidence,
                    &egress_policy,
                )
                .unwrap();
                let start = Instant::now();
                let adm = runtime
                    .admit_prepared_auth_record_into(&attempt, &vconn, &mut out)
                    .unwrap();
                let written = black_box(out.as_bytes()).len();
                black_box(adm);
                out.clear();
                let elapsed = probe.elapsed(start, buf.len())?;
                admission::check(Ok(adm), written, Ok(expected));
                buf.push(elapsed);
            }
        }
        let mut load_progress = sample_window_start
            .map(|started| load.finish_sampling(started))
            .transpose()?;
        if let Some(progress) = &mut load_progress {
            probe.check(&buf)?;
            progress.coverage.locate(&mut buf);
        }
        let mut summary = summarize(&mut buf);
        summary.load_progress = load_progress;
        Ok(summary)
    })();

    let stop_result = load.stop();
    if let Some(ctrl) = ctrl_opt {
        for connection in connections {
            ctrl.disconnect(connection);
        }
    }
    runtime.stop(ShutdownDeadline::from_millis(2_000)).unwrap();
    stop_result?;
    sample_result
}

/// <summary>保留急停的整项计时与状态复核。附加记录错误同样经过停止和回收。</summary>
fn bench_disarm_under_g18_overload(
    samples: usize,
    probe: &mut impl spikes::Observe,
) -> Result<LatencySummary, BenchmarkError> {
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
    let sample_result = (|| {
        let control = ctrl.clone();
        probe.start(&mut load, move || match control.accept_connection() {
            Err(NexusError::ConnectionClosed) => true,
            Ok(connection) => {
                control.disconnect(connection);
                false
            }
            Err(_) => false,
        })?;

        let admin = runtime.local_admin(reg.slot_id).unwrap();
        let mut buf = Vec::with_capacity(samples);
        let sample_window_start = load.begin_sampling();
        for segment in 0..load::SEGMENTS {
            load.enter_segment(segment);
            for _ in load::range(segment, samples) {
                let rev = admin.snapshot().unwrap().rev;
                admin
                    .set_local(rev, SecretInput::from_bytes(&key).unwrap())
                    .unwrap();
                let armed_rev = admin.snapshot().unwrap().rev;
                let start = Instant::now();
                let disarmed_rev = admin
                    .block_and_disarm()
                    .map_err(|_| BenchmarkError::ControlOperation)?;
                black_box(disarmed_rev);
                let sample_ns = probe.elapsed(start, buf.len())?;
                let snapshot = admin.snapshot().unwrap();
                if disarmed_rev <= armed_rev
                    || snapshot.rev != disarmed_rev
                    || snapshot.state != SlotStateKind::Blocked
                {
                    return Err(BenchmarkError::ControlOperation);
                }
                buf.push(sample_ns);
            }
        }
        let mut load_progress = load.finish_sampling(sample_window_start)?;
        probe.check(&buf)?;
        load_progress.coverage.locate(&mut buf);
        let mut summary = summarize(&mut buf);
        summary.load_progress = Some(load_progress);
        Ok(summary)
    })();

    let stop_result = load.stop();
    for connection in prebinds {
        ctrl.disconnect(connection);
    }
    runtime.stop(ShutdownDeadline::from_millis(2_000)).unwrap();
    stop_result?;
    sample_result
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
    let expected = admission::expected(
        runtime.host_run_id(),
        registered[last].slot_id,
        1,
        key.len(),
    );
    let egress_policy = EgressNetworkPolicy::public_direct();
    let evidence = direct_evidence(&bindings[last].destination, &host_name);
    let direct = |out: &mut AuthBuffer<MAX_API_KEY_LEN>| {
        let attempt = runtime.prepare_selected_dispatch(&p).unwrap();
        let connection =
            VerifiedConnection::verify_with_egress_policy(&attempt, &evidence, &egress_policy)
                .unwrap();
        let start = Instant::now();
        let record = runtime
            .admit_prepared_auth_record_into(&attempt, &connection, out)
            .unwrap();
        let written = black_box(out.as_bytes()).len();
        black_box(record);
        out.clear();
        let elapsed = elapsed_ns(start);
        admission::check(Ok(record), written, Ok(expected));
        elapsed
    };
    let routed = |out: &mut AuthBuffer<MAX_API_KEY_LEN>| {
        let attempt = runtime
            .prepare_route_attempt(&p, target_route, Some(&alias), leaf)
            .unwrap();
        let connection = VerifiedConnection::verify_route_with_egress_policy(
            &attempt,
            &evidence,
            &egress_policy,
        )
        .unwrap();
        let start = Instant::now();
        let record = runtime
            .admit_route_attempt_record_into(&attempt, &connection, out)
            .unwrap();
        let written = black_box(out.as_bytes()).len();
        black_box(record);
        out.clear();
        let elapsed = elapsed_ns(start);
        admission::check(Ok(record), written, Ok(expected));
        elapsed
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
    ContentionWrites,
    ContentionWritesWindow,
    ControlSpikes,
}

/// <summary>一次进程只运行一种模式；拒绝模糊输入，避免误把全量或快速结果记为交叉实验。</summary>
fn parse_mode(args: &[OsString]) -> Option<BenchmarkMode> {
    match args {
        [] => Some(BenchmarkMode::Full),
        [flag] if flag == "--quick" => Some(BenchmarkMode::Quick),
        [flag] if flag == "--control-spikes" => Some(BenchmarkMode::ControlSpikes),
        [flag] if flag == "--contention-writes" => Some(BenchmarkMode::ContentionWrites),
        [flag] if flag == "--contention-writes-window" => {
            Some(BenchmarkMode::ContentionWritesWindow)
        }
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
fn measure_phase<T>(
    slot: &Arc<SlotCore>,
    round: &contention::Round,
    warmup: usize,
    per_thread: usize,
    mut operation: impl FnMut(&SlotCore) -> T,
    check: impl Fn(T),
) -> Option<ContentionPhase> {
    let mut samples = Vec::with_capacity(per_thread);
    let warmup_started = Instant::now();
    for _ in 0..warmup {
        check(operation(slot));
    }
    let warmed = Instant::now();
    round.wait()?;
    let started = Instant::now();
    for _ in 0..per_thread {
        let entered = Instant::now();
        let result = operation(slot);
        let elapsed = elapsed_ns(entered);
        check(result);
        samples.push(elapsed);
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
    let expected = admission::expected(dest.host_run_id, dest.slot_id, 1, key_bytes.len());
    let phases = contention::collect(threads, |_| {
        let gate = Arc::clone(&gate);
        let slot = Arc::clone(&slot);
        move |round: &contention::Round| {
            let reg = gate.register().unwrap();
            let mut out = AuthBuffer::<MAX_API_KEY_LEN>::new();
            let admission = measure_phase(
                &slot,
                round,
                warmup,
                per_thread,
                |slot| {
                    let record = slot.admit_auth_into(&reg, dest, None, &mut out).unwrap();
                    let written = black_box(out.as_bytes()).len();
                    black_box(record);
                    out.clear();
                    (record, written)
                },
                |(record, written)| {
                    admission::check(Ok(record), written, Ok(expected));
                },
            )?;
            // 所有准入样本都已收齐才允许快照预热，避免快线程改变慢线程的竞争负载。
            round.wait()?;
            let lock_probe = measure_phase(
                &slot,
                round,
                warmup,
                per_thread,
                |slot| {
                    let snapshot = black_box(slot.snapshot().unwrap());
                    (
                        snapshot.host_run_id,
                        snapshot.slot_id,
                        snapshot.credential_rev,
                    )
                },
                |observed| {
                    assert_eq!(
                        observed,
                        (
                            expected.host_run_id,
                            expected.slot_id,
                            Some(expected.credential_rev)
                        )
                    );
                },
            )?;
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
    const THREADS: usize = window::READERS;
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
    const THREADS: usize = window::READERS;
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
        let (timing, _) = bench_slot_8_thread_contention(&key, position + 1, warmup, samples);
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
        Some(BenchmarkMode::ControlSpikes) => return spikes::report(),
        Some(BenchmarkMode::Contention(order)) => {
            report_contention_order(order);
            return ExitCode::SUCCESS;
        }
        Some(BenchmarkMode::ContentionLocks(order)) => {
            report_contention_locks(order);
            return ExitCode::SUCCESS;
        }
        Some(BenchmarkMode::ContentionWrites) => return writes::report(),
        Some(BenchmarkMode::ContentionWritesWindow) => return writes::report_window(),
        None => {
            eprintln!(
                "用法：perf_nexus_latency [--quick | --contention-order 0..3 | --contention-locks 0..3 | --contention-writes | --contention-writes-window | --control-spikes]"
            );
            return ExitCode::FAILURE;
        }
    };
    let rounds = if quick { 2 } else { 5 };
    let samples = if quick { 2_000 } else { 50_000 };
    let warmup = if quick { 200 } else { 5_000 };
    let per_thread = if quick { SHORT_SAMPLES } else { 10_000 };
    let expiry_samples = if quick { 20 } else { 100 };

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
    let mut complete = 0;
    let mut contention = Vec::with_capacity(rounds);
    for index in 1..=rounds {
        let (summary, observed) =
            bench_slot_8_thread_contention(&key256, index, warmup, per_thread);
        contention.push(summary);
        complete += usize::from(observed);
    }
    let contention_p99 = print_rounds("SlotCore 8 线程同槽竞争 256 B", &contention);
    let _ = report_rounds("SlotCore 8 Grant 同时到期结算", rounds, || {
        bench_8_grants_simultaneous_expiry(expiry_samples)
    });
    let host_warmup = if quick { 50 } else { 500 };
    for (name, scenario) in [
        (
            "宿主选择复核+准入（无控制）",
            ControlScenario::Selection(ControlLoadMode::Disabled),
        ),
        (
            "宿主选择复核+准入（空闲控制）",
            ControlScenario::Selection(ControlLoadMode::Idle),
        ),
        (
            "宿主选择复核+准入（G18 控制过载）",
            ControlScenario::Selection(ControlLoadMode::Overloaded),
        ),
        ("G18 过载下本地急停 BlockAndDisarm", ControlScenario::Disarm),
    ] {
        if let Err(error) = report_checked_rounds(name, rounds, quick, print_report_row, || {
            scenario.measure(quick, host_warmup)
        }) {
            eprintln!("量测轮次无效：{error}");
            return ExitCode::FAILURE;
        }
    }
    // 路由配对比较沿用原样本数，独立于上面的控制负载窗口。
    let host_samples = if quick { 500 } else { 5_000 };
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
    println!(
        "- 原始同槽八方共同进展 {complete}/{rounds} 轮。最差 p99 保留所有轮，缺证轮不能用于认定持续竞争达标。"
    );
    for (members, delta_ns) in [(1, one_member), (MAX_MEMBERS_PER_ROUTE_GROUP, full_group)] {
        println!(
            "- {MAX_ROUTES_PER_PROFILE} 路由 x {members} 成员，同轮路由 p99 减同叶直连 p99 的最大值: {delta_ns:+} ns（候选门槛 ≤ 5000 ns）"
        );
    }

    if quick {
        report_reader_controls(&key256, rounds, warmup);
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::{
        BenchmarkMode, CONTENTION_CASES, CONTENTION_ORDERS, LOAD_WORKER_LIMIT, LoadWorkerError,
        LoadWorkers, OsString, bench_slot_8_thread_contention_phases, max_paired_p99_delta,
        parse_mode, summarize,
    };
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc::sync_channel;
    use std::thread;
    use std::time::{Duration, Instant};

    /// <summary>分段与连续保持约定样本总数。无法等分时应在启动前拒绝，不截尾。</summary>
    #[test]
    fn reader_controls_do_not_truncate_or_extend_rounds() {
        let key = super::synthetic_key(256);
        for segments in [1, 4] {
            let (summary, _, _) = super::sample_readers(&key, 2, 500, segments);
            assert_eq!(summary.samples, 4_000);
        }
        for (count, segments) in [(0, 4), (500, 0), (501, 4)] {
            assert!(
                std::panic::catch_unwind(|| super::sample_readers(&key, 2, count, segments))
                    .is_err()
            );
        }
    }

    /// <summary>根据已经入表的真实样本逐一检查请求。预热、第一项之前和末项之后都不得请求。</summary>
    #[test]
    fn yielding_readers_request_only_between_complete_groups() {
        let calls = [const { AtomicUsize::new(0) }; 8];
        let key = super::synthetic_key(256);
        let (summary, _, _) = super::sample_yielding_readers(&key, 13, |id, done| {
            let count = calls[id].fetch_add(1, Ordering::Relaxed) + 1;
            assert_eq!(done, 5 * count);
        });
        assert_eq!(summary.samples, 4_000);
        for count in calls {
            assert_eq!(count.into_inner(), 99);
        }
    }

    /// <summary>一名读者异常时不发布部分结果。其余读者无需等它完成下一段，全部回收后才返回。</summary>
    #[test]
    fn yielding_reader_failure_joins_peers_without_another_barrier() {
        let finished = AtomicUsize::new(0);
        let result = std::panic::catch_unwind(|| {
            super::sample_yielding_readers(&super::synthetic_key(256), 2, |id, done| {
                if id == 0 && done == 5 {
                    panic!("中止让行对照");
                }
                if done == 495 {
                    finished.fetch_add(1, Ordering::Relaxed);
                }
            })
        });
        assert!(result.is_err());
        assert_eq!(finished.into_inner(), 7);
    }

    /// <summary>快速冒烟只能忽略缺见证，不能忽略后续真实操作失败；全量模式拒绝缺见证。</summary>
    #[test]
    fn missing_witness_does_not_mask_later_worker_failure() {
        for quick in [false, true] {
            let mut rounds = 0;
            let mut rows = Vec::new();
            let result = super::report_checked_rounds(
                "test",
                3,
                quick,
                |row| rows.push(row.to_string()),
                || {
                    rounds += 1;
                    match rounds {
                        1 => Ok(summarize(&mut [1])),
                        2 => Err(LoadWorkerError::MissingWitness { worker: 1 }.into()),
                        _ => Err(LoadWorkerError::WorkerFailed.into()),
                    }
                },
            );
            assert!(rows.is_empty());
            if quick {
                assert_eq!(rounds, 3);
                assert!(matches!(
                    result,
                    Err(super::BenchmarkError::LoadWorker(
                        LoadWorkerError::WorkerFailed
                    ))
                ));
            } else {
                assert_eq!(rounds, 2);
                assert!(matches!(
                    result,
                    Err(super::BenchmarkError::LoadWorker(
                        LoadWorkerError::MissingWitness { .. }
                    ))
                ));
            }
        }
    }

    /// <summary>部分有效只保留原轮次的负载见证；完整有效才发布分位数与最差轮值。</summary>
    #[test]
    fn reports_percentiles_only_when_all_rounds_have_witnesses() {
        let with_witness = |latency| {
            let mut summary = summarize(&mut [latency]);
            summary.load_progress = Some(super::LoadWindowProgress {
                window_ns: 12,
                witness_offsets_ns: [(1, 4), (5, 11)],
                coverage: super::load::Coverage::default(),
            });
            Ok(summary)
        };
        for quick in [false, true] {
            let mut rows = Vec::new();
            let mut results = [
                with_witness(1_000),
                Err(LoadWorkerError::MissingWitness { worker: 2 }.into()),
                with_witness(3_000),
            ]
            .into_iter();
            let result = super::report_checked_rounds(
                "test",
                3,
                quick,
                |row| rows.push(row.to_string()),
                || results.next().unwrap(),
            );
            if quick {
                assert!(result.is_ok());
                assert!(results.next().is_none());
                assert_eq!(
                    rows,
                    [
                        "| test 负载见证 | 1 | — | — | — | — | 窗 12 ns；线程1 1..4 ns；线程2 5..11 ns |",
                        "| test | 2 | — | — | — | — | 冒烟无效：线程 2 缺少窗内见证 |",
                        "| test 负载见证 | 3 | — | — | — | — | 窗 12 ns；线程1 1..4 ns；线程2 5..11 ns |",
                        "| test | — | — | — | — | — | 无有效汇总 |",
                    ]
                );
            } else {
                assert!(matches!(
                    result,
                    Err(super::BenchmarkError::LoadWorker(
                        LoadWorkerError::MissingWitness { worker: 2 }
                    ))
                ));
                assert!(results.next().is_some());
                assert!(rows.is_empty());
            }

            rows.clear();
            let mut latencies = [1_000, 3_000].into_iter();
            super::report_checked_rounds(
                "test",
                2,
                quick,
                |row| rows.push(row.to_string()),
                || with_witness(latencies.next().unwrap()),
            )
            .unwrap();
            assert_eq!(
                rows,
                [
                    "| test 负载见证 | 1 | — | — | — | — | 窗 12 ns；线程1 1..4 ns；线程2 5..11 ns |",
                    "| test | 1 | 1 | 1.000 us | 1.000 us | 1.000 us | 1.000 us |",
                    "| test 负载见证 | 2 | — | — | — | — | 窗 12 ns；线程1 1..4 ns；线程2 5..11 ns |",
                    "| test | 2 | 1 | 3.000 us | 3.000 us | 3.000 us | 3.000 us |",
                    "| **test（各轮最差）** | 最差 | — | — | — | **3.000 us** | 3.000 us |",
                ]
            );
        }
    }

    /// <summary>限时就绪失败后仍回收延迟启动的线程及其资源。</summary>
    #[test]
    fn delayed_start_fails_and_joins_worker() {
        let owners = Arc::new(());
        let owner = Arc::clone(&owners);
        let mut load = LoadWorkers::default();
        let (release, gate) = sync_channel::<()>(1);
        load.spawn_after_startup(
            move || {
                let _ = gate.recv_timeout(Duration::from_secs(5));
            },
            move || {
                std::hint::black_box(&owner);
                true
            },
        )
        .unwrap();
        let readiness = load.wait_until_ready(Duration::ZERO);
        drop(release);
        assert!(matches!(readiness, Err(LoadWorkerError::StartupTimeout)));
        assert!(load.stop().is_ok());
        assert_eq!(Arc::strong_count(&owners), 1);
    }

    /// <summary>主线程跨过截止后才取走通知时，仍须区分及时与迟到的启动操作。</summary>
    #[test]
    fn queued_readiness_must_have_completed_before_deadline() {
        let before = Instant::now();
        let deadline = before + Duration::from_nanos(1);
        let after = deadline + Duration::from_nanos(1);
        for (second_ready, expected) in [(before, true), (deadline, false), (after, false)] {
            let mut load = LoadWorkers::default();
            for (slot, ready_at) in load.workers.iter_mut().zip([before, second_ready]) {
                let (sender, ready) = sync_channel(1);
                sender.send(ready_at).unwrap();
                *slot = Some(super::LoadWorker {
                    ready,
                    handle: thread::spawn(|| Ok(None)),
                });
            }
            let result = load.wait_for_ready_by(deadline);
            if expected {
                assert!(result.is_ok());
            } else {
                assert!(matches!(result, Err(LoadWorkerError::StartupTimeout)));
            }
            assert!(load.stop().is_ok());
        }
    }

    /// <summary>已就绪线程在采样窗内被门控暂停时，预热操作不能冒充窗内见证。</summary>
    #[test]
    fn ready_worker_without_complete_window_operation_is_rejected() {
        let mut load = LoadWorkers::default();
        let mut gates = Vec::with_capacity(LOAD_WORKER_LIMIT);
        for _ in 0..LOAD_WORKER_LIMIT {
            let (release, gate) = sync_channel::<()>(1);
            gates.push(release);
            load.spawn_with_gates(
                || {},
                move || {
                    let _ = gate.recv();
                },
                || true,
            )
            .unwrap();
        }
        load.wait_until_ready(Duration::from_secs(1)).unwrap();
        let started = load.begin_sampling();
        let finished = load.close_sampling();
        drop(gates);
        assert!(matches!(
            load.join(Some((started, finished))),
            Err(LoadWorkerError::MissingWitness { worker: 1 })
        ));
    }

    /// <summary>两个固定工作线程均在窗口内完成正确操作时接受并报告各自见证。</summary>
    #[test]
    fn successful_worker_operations_are_witnessed_inside_window() {
        let mut load = LoadWorkers::default();
        let mut gates = Vec::with_capacity(LOAD_WORKER_LIMIT);
        let mut operation_counts = Vec::with_capacity(LOAD_WORKER_LIMIT);
        for _ in 0..LOAD_WORKER_LIMIT {
            let (release, gate) = sync_channel::<()>(1);
            gates.push(release);
            let operation_count = Arc::new(AtomicUsize::new(0));
            let worker_count = Arc::clone(&operation_count);
            operation_counts.push(operation_count);
            load.spawn_with_gates(
                || {},
                move || {
                    let _ = gate.recv();
                },
                move || {
                    worker_count.fetch_add(1, Ordering::Relaxed);
                    true
                },
            )
            .unwrap();
        }
        load.wait_until_ready(Duration::from_secs(1)).unwrap();
        let started = load.begin_sampling();
        drop(gates);
        let deadline = Instant::now() + Duration::from_secs(1);
        while operation_counts
            .iter()
            .any(|count| count.load(Ordering::Relaxed) < 3)
        {
            assert!(
                Instant::now() < deadline,
                "workers did not complete sample operations"
            );
            thread::yield_now();
        }
        let progress = load.finish_sampling(started).unwrap();
        for (begin, end) in progress.witness_offsets_ns {
            assert!(begin <= end && end < progress.window_ns);
        }
    }

    /// <summary>操作虽在采样窗内开始但在关窗后结束时，不能作为完整负载见证。</summary>
    #[test]
    fn operation_finishing_after_window_is_rejected() {
        let mut load = LoadWorkers::default();
        let (release_worker, worker_gate) = sync_channel::<()>(1);
        let (release_operation, operation_gate) = sync_channel::<()>(1);
        let (started_sender, started_receiver) = sync_channel(1);
        let mut first = true;
        load.spawn_with_gates(
            || {},
            move || {
                let _ = worker_gate.recv();
            },
            move || {
                if first {
                    first = false;
                    return true;
                }
                started_sender.send(()).unwrap();
                let _ = operation_gate.recv();
                true
            },
        )
        .unwrap();
        load.spawn(|| true).unwrap();
        load.wait_until_ready(Duration::from_secs(1)).unwrap();
        let started = load.begin_sampling();
        drop(release_worker);
        started_receiver
            .recv_timeout(Duration::from_secs(1))
            .unwrap();
        let finished = load.close_sampling();
        drop(release_operation);
        assert!(matches!(
            load.join(Some((started, finished))),
            Err(LoadWorkerError::MissingWitness { worker: 1 })
        ));
    }

    /// <summary>第一条线程的有效见证不能替代第二条，且失败后仍回收两个线程。</summary>
    #[test]
    fn sampling_requires_a_complete_witness_per_worker() {
        let base = Instant::now();
        let tick = |offset| base + Duration::from_nanos(offset);
        let witness = |start, finish| super::LoadWitness {
            started: tick(start),
            finished: tick(finish),
        };
        for (second, expected) in [
            (Some(witness(10, 19)), true),
            (None, false),
            (Some(witness(8, 9)), false),
            (Some(witness(9, 11)), false),
            (Some(witness(11, 20)), false),
            (Some(witness(19, 21)), false),
            (Some(witness(21, 22)), false),
        ] {
            let mut load = LoadWorkers::default();
            for (slot, observed) in load.workers.iter_mut().zip([Some(witness(11, 18)), second]) {
                let (_sender, ready) = sync_channel(1);
                *slot = Some(super::LoadWorker {
                    ready,
                    handle: thread::spawn(move || {
                        let mut trace = [None; super::load::SEGMENTS];
                        trace[0] = observed;
                        Ok(Some(trace))
                    }),
                });
            }
            let progress = load.join(Some((tick(10), tick(20))));
            if expected {
                let progress = progress.unwrap();
                assert_eq!(progress.window_ns, 10);
                assert_eq!(progress.witness_offsets_ns, [(1, 8), (0, 9)]);
            } else {
                assert!(matches!(
                    progress,
                    Err(LoadWorkerError::MissingWitness { worker: 2 })
                ));
            }
            assert!(load.workers.iter().all(Option::is_none));
        }
    }

    /// <summary>完整首项不能替另一段补证，两个工作线程的记录必须按创建顺序独立核对。</summary>
    #[test]
    fn joined_workers_keep_distinct_segments_and_first_witnesses() {
        let mut load = LoadWorkers::default();
        let start = Instant::now();
        let tick = |n| start + Duration::from_nanos(n);
        load.cuts = std::array::from_fn(|i| Some(tick((i as u64 + 1) * 10)));
        for (index, slot) in load.workers.iter_mut().enumerate() {
            let (_sender, ready) = sync_channel(1);
            let mut trace = [None; super::load::SEGMENTS];
            trace[index] = Some(super::LoadWitness {
                started: tick(index as u64 * 10),
                finished: tick(index as u64 * 10 + 8),
            });
            trace[7] = Some(super::LoadWitness {
                started: tick(70),
                finished: tick(79 + index as u64),
            });
            *slot = Some(super::LoadWorker {
                ready,
                handle: thread::spawn(move || Ok(Some(trace))),
            });
        }
        let progress = load.join(Some((start, tick(80)))).unwrap();
        assert_eq!(progress.witness_offsets_ns, [(0, 8), (10, 18)]);
        assert_eq!(progress.coverage.masks, [0b10000001, 0b00000010]);
        assert!(load.workers.iter().all(Option::is_none));
    }

    /// <summary>同一轮缺见证不能遮蔽另一条线程的操作错误或异常退出。</summary>
    #[test]
    fn worker_failure_precedes_missing_witness_in_same_round() {
        for panics in [false, true] {
            let mut load = LoadWorkers::default();
            for (index, slot) in load.workers.iter_mut().enumerate() {
                let (_sender, ready) = sync_channel(1);
                let handle = thread::spawn(move || match (index, panics) {
                    (0, _) => Ok(None),
                    (_, true) => panic!("synthetic worker failure"),
                    (_, false) => Err(LoadWorkerError::WorkerFailed),
                });
                *slot = Some(super::LoadWorker { ready, handle });
            }
            let result = load.finish_sampling(Instant::now());
            assert!(matches!(
                (panics, result),
                (false, Err(LoadWorkerError::WorkerFailed))
                    | (true, Err(LoadWorkerError::WorkerPanicked))
            ));
            assert!(load.workers.iter().all(Option::is_none));
        }
    }

    /// <summary>拒绝少采、多采和负载记录错配。快速模式也不能忽略坏结果。</summary>
    #[test]
    fn control_window_requires_exact_samples_and_matching_evidence() {
        use super::{BenchmarkError, ControlLoadMode, ControlScenario, LoadWindowProgress};

        let unloaded = summarize(&mut [10, 20]);
        let mut coverage = super::load::Coverage::default();
        coverage.locate(&mut [10, 20]);
        let loaded = super::LatencySummary {
            load_progress: Some(LoadWindowProgress {
                window_ns: 20,
                witness_offsets_ns: [(1, 4), (6, 19)],
                coverage,
            }),
            ..unloaded
        };
        let mut missing = loaded;
        missing.load_progress.as_mut().unwrap().coverage = super::load::Coverage::default();
        let mut mismatched = loaded;
        mismatched.load_progress.as_mut().unwrap().coverage.masks = [u8::MAX; 2];
        for bad in [
            missing,
            mismatched,
            super::LatencySummary {
                max_ns: 21,
                ..loaded
            },
        ] {
            assert!(matches!(
                ControlScenario::Disarm.check_round(bad, 2),
                Err(BenchmarkError::IncompleteRound)
            ));
        }
        for (scenario, expected, wrong) in [
            (
                ControlScenario::Selection(ControlLoadMode::Disabled),
                unloaded,
                loaded,
            ),
            (
                ControlScenario::Selection(ControlLoadMode::Idle),
                unloaded,
                loaded,
            ),
            (
                ControlScenario::Selection(ControlLoadMode::Overloaded),
                loaded,
                unloaded,
            ),
            (ControlScenario::Disarm, loaded, unloaded),
        ] {
            assert!(scenario.check_round(expected, 2).is_ok());
            for (summary, count) in [(expected, 1), (expected, 3), (wrong, 2)] {
                let result = super::report_checked_rounds(
                    "test",
                    1,
                    true,
                    |_| panic!("不完整的轮次不能输出"),
                    || scenario.check_round(summary, count),
                );
                assert!(matches!(result, Err(BenchmarkError::IncompleteRound)));
            }
        }
    }

    /// <summary>实宿主过载场景不把平台调度影响误判为操作结果错误；有效轮必须包含完整样本。</summary>
    #[test]
    fn overloaded_benchmarks_validate_control_results_and_overlap() {
        let admission = super::bench_host_selection_admission(
            super::ControlLoadMode::Overloaded,
            0,
            500,
            &mut (),
        );
        let disarm = super::bench_disarm_under_g18_overload(500, &mut ());
        for result in [admission, disarm] {
            match result {
                Ok(summary) => {
                    assert_eq!(summary.samples, 500);
                    let progress = summary.load_progress.unwrap();
                    for (begin, end) in progress.witness_offsets_ns {
                        assert!(begin <= end && end < progress.window_ns);
                    }
                }
                Err(super::BenchmarkError::LoadWorker(LoadWorkerError::MissingWitness {
                    ..
                })) => {}
                Err(error) => panic!("unexpected benchmark error: {error}"),
            }
        }
    }

    /// <summary>负载操作结果错误后仍回收所有线程并释放其持有资源。</summary>
    #[test]
    fn failed_operation_joins_every_worker_before_reporting_error() {
        let owners = Arc::new(());
        let owner = Arc::clone(&owners);
        let mut load = LoadWorkers::default();
        load.spawn(|| false).unwrap();
        load.spawn(move || {
            std::hint::black_box(&owner);
            true
        })
        .unwrap();
        assert!(matches!(
            load.wait_until_ready(Duration::from_secs(1)),
            Err(LoadWorkerError::WorkerFailed)
        ));
        assert!(load.stop().is_err());
        assert_eq!(Arc::strong_count(&owners), 1);
    }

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
                    true
                })
                .unwrap();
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
        load.spawn(move || {
            panic!("overload");
        })
        .unwrap();
        load.spawn(move || {
            std::hint::black_box(&owner);
            true
        })
        .unwrap();
        assert!(matches!(
            load.wait_until_ready(Duration::from_secs(1)),
            Err(LoadWorkerError::WorkerFailed)
        ));
        assert!(matches!(load.stop(), Err(LoadWorkerError::WorkerPanicked)));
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
        assert_eq!(
            parse(&["--contention-writes"]),
            Some(BenchmarkMode::ContentionWrites)
        );
        assert_eq!(
            parse(&["--contention-writes-window"]),
            Some(BenchmarkMode::ContentionWritesWindow)
        );
        assert_eq!(
            parse(&["--control-spikes"]),
            Some(BenchmarkMode::ControlSpikes)
        );
        for extra in [
            "--control-spikes",
            "0",
            "--quick",
            "--contention-writes-window",
            "--contention-writes",
            "--contention-locks",
            "--contention-order",
        ] {
            assert_eq!(parse(&["--control-spikes", extra]), None);
            assert_eq!(parse(&[extra, "--control-spikes"]), None);
            assert_eq!(parse(&["--contention-writes", extra]), None);
            assert_eq!(parse(&[extra, "--contention-writes"]), None);
            assert_eq!(parse(&["--contention-writes-window", extra]), None);
            assert_eq!(parse(&[extra, "--contention-writes-window"]), None);
        }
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

/// <summary>使用独立构造的错误样本，确保优化构建也拒绝错路径、残留、错误目标与过期记录。</summary>
#[test]
fn admission_mismatches_invalidate_the_round() {
    use std::panic::catch_unwind;

    let expected = admission::expected(
        HostRunId::from_bytes([1; 16]),
        SlotId::from_bytes([2; 16]),
        1,
        256,
    );
    let empty = Err(NexusError::NoCurrentValue);
    admission::check(Ok(expected), 256, Ok(expected));
    admission::check(empty, 0, empty);
    for (result, written, required) in [
        (empty, 0, Ok(expected)),
        (Ok(expected), 256, empty),
        (Err(NexusError::Conflict), 0, empty),
        (empty, 1, empty),
        (Ok(expected), 255, Ok(expected)),
    ] {
        assert!(catch_unwind(|| admission::check(result, written, required)).is_err());
    }
    for invalid in [
        keynexus_types::AdmissionRecord {
            host_run_id: HostRunId::from_bytes([3; 16]),
            ..expected
        },
        keynexus_types::AdmissionRecord {
            slot_id: SlotId::from_bytes([4; 16]),
            ..expected
        },
        keynexus_types::AdmissionRecord {
            credential_rev: 2,
            ..expected
        },
        keynexus_types::AdmissionRecord {
            len: 255,
            ..expected
        },
    ] {
        assert!(catch_unwind(|| admission::check(Ok(invalid), 256, Ok(expected))).is_err());
    }
}
