//! KF-20 production release allocation benchmark for KeyNexus (`07-validation.md` §性能预算).
//!
//! Replaces the I0 `StandInSlot` stand-in with real `SlotCore`, `RequestAdmitter`,
//! `LocalNexusRuntime`, and 64-route x 64-member `route_compat` admission paths.
//!
//! Usage:
//!   cargo run --manifest-path KeyFabric/KeyNexus/Cargo.toml --locked --release \
//!     --features control --example perf_nexus_alloc -- [--quick]

#[path = "contention/admission.rs"]
mod admission;
mod contention;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::env;
use std::hint::black_box;
use std::process::ExitCode;
use std::sync::Arc;

use keynexus_core::{
    AuthBuffer, BoundedPool, ManualClock, RuntimeGate, SecretInput, SlotCore,
    VerifiedDestinationRef,
};
use keynexus_host::{
    BindingDisclosureSpec, ControlStartConfig, FrameReadAccumulator, LocalSettingSpec, ModelSpec,
    NexusBuilder, SecretWireFrameBuffer, SelectionSpec, VerifiedConnection, WireDispatchAction,
    WireMethodRequest, WireRequest, compile_route_projection, encode_frame_bytes,
};
use keynexus_types::limits::{
    MAX_API_KEY_LEN, MAX_HOST_AUDIT_EVENTS, MAX_KEY_READ_AUDIT_EVENTS, MAX_MEMBERS_PER_ROUTE_GROUP,
    MAX_ROUTES_PER_PROFILE,
};
use keynexus_types::{
    AcquireMode, AllowedOperations, ApplicationId, AuthMode, AuthScheme, BindingId,
    CanonicalDestination, CertFingerprint, DisplayLabel, EndpointId, GrantCapabilities,
    HostAuditAction, HostAuditActor, HostAuditEvent, HostAuditOutcome, IntegrationLevel,
    NexusError, OfferId, OperationKind, PairingOffer, ProfileId, ProviderBinding, ProviderId,
    ProviderModelId, RouteAdapterId, RouteAliasDef, RouteAliasTarget, RouteDraft, RouteGroupDef,
    RouteGroupId, RouteGroupMemberRef, RouteId, RouteLeafTarget, RouteMode, RoutePolicyKind,
    ShutdownDeadline, SlotAccessPolicy, SlotId, SlotLabel, SlotSpec, SlotVisibility, TargetAddress,
    TlsBoundary, VerifiedPeerIdentity, VersionLabel,
};

struct CountingAlloc;

#[derive(Clone, Copy, Default, Debug, Eq, PartialEq)]
struct AllocCounts {
    alloc: u64,
    alloc_zeroed: u64,
    realloc: u64,
}

impl AllocCounts {
    const fn total(self) -> u64 {
        self.alloc + self.alloc_zeroed + self.realloc
    }
}

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static ALLOCS: Cell<u64> = const { Cell::new(0) };
    static ZEROED: Cell<u64> = const { Cell::new(0) };
    static REALLOCS: Cell<u64> = const { Cell::new(0) };
}

// SAFETY: Delegates directly to `std::alloc::System` while counting allocations on threads
// that explicitly opt into a measurement window.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        COUNTING.with(|active| {
            if active.get() {
                ALLOCS.with(|c| c.set(c.get() + 1));
            }
        });
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        COUNTING.with(|active| {
            if active.get() {
                ZEROED.with(|c| c.set(c.get() + 1));
            }
        });
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        COUNTING.with(|active| {
            if active.get() {
                REALLOCS.with(|c| c.set(c.get() + 1));
            }
        });
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

/// <summary>只负责当前调用线程的计数开关，异常展开时也恢复关闭。</summary>
struct CountingWindow;

impl Drop for CountingWindow {
    /// <summary>先关窗再读取计数，避免后续诊断或回收污染下一轮。</summary>
    fn drop(&mut self) {
        COUNTING.with(|active| active.set(false));
    }
}

/// <summary>禁止嵌套重置外层计数，每个窗口独占当前线程的三个计数器。</summary>
fn count_window<R>(f: impl FnOnce() -> R) -> (R, AllocCounts) {
    assert!(!COUNTING.with(Cell::get), "禁止嵌套分配计数");
    ALLOCS.with(|c| c.set(0));
    ZEROED.with(|c| c.set(0));
    REALLOCS.with(|c| c.set(0));
    COUNTING.with(|active| active.set(true));
    let window = CountingWindow;
    let out = f();
    drop(window);
    let counts = AllocCounts {
        alloc: ALLOCS.with(Cell::get),
        alloc_zeroed: ZEROED.with(Cell::get),
        realloc: REALLOCS.with(Cell::get),
    };
    (out, counts)
}

/// <summary>计数期间逐项核对完整合成值，断言只给固定消息，避免打印缓冲内容。</summary>
fn check_copy(
    actual: keynexus_types::AdmissionRecord,
    expected: keynexus_types::AdmissionRecord,
    output: &[u8],
    input: &[u8],
) {
    let output = black_box(output);
    admission::check(Ok(black_box(actual)), output.len(), Ok(expected));
    assert!(output == input, "合成值复制不完整");
}

fn synthetic_key(len: usize) -> Vec<u8> {
    b"kf-prod-alloc-bench-key-"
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

fn record_row(name: &str, ops: u64, counts: AllocCounts, expect_zero: bool, failures: &mut usize) {
    let status = if expect_zero {
        if counts.total() == 0 {
            "PASS (0 alloc)"
        } else {
            *failures += 1;
            "FAIL (non-zero)"
        }
    } else if counts.total() == ops {
        "PASS (control detected)"
    } else {
        *failures += 1;
        "FAIL (control missed)"
    };
    println!(
        "| {name} | {ops} | {} | {} | {} | {status} |",
        counts.alloc, counts.alloc_zeroed, counts.realloc
    );
}

/// <summary>只在计数窗口外核对实际急停事件，避免空操作或其他槽的事件被计为成功。</summary>
fn check_emergency_event(event: &HostAuditEvent, slot: SlotId, rev: u64) {
    assert_eq!(event.slot_id, Some(slot));
    assert_eq!(event.actor, HostAuditActor::Local);
    assert_eq!(event.action, HostAuditAction::BlockAndDisarm);
    assert_eq!(event.outcome, HostAuditOutcome::Ok);
    assert_eq!(event.rev, Some(rev));
}

fn main() -> ExitCode {
    let quick = env::args().any(|a| a == "--quick");
    let single_ops: u64 = if quick { 2_000 } else { 50_000 };
    let contended_per_thread: u64 = if quick { 1_000 } else { 10_000 };
    let warmup: u64 = if quick { 200 } else { 2_000 };
    let threads: usize = 8;

    println!("# KeyNexus 生产准入零分配实测（KF-20）");
    println!(
        "- 模式: {} · 单线程样本: {} · 8 线程每线程样本: {} · OS/Arch: {}/{}",
        if quick { "quick" } else { "full" },
        single_ops,
        contended_per_thread,
        env::consts::OS,
        env::consts::ARCH
    );
    println!();
    println!("| 生产路径场景 | 操作次数 | alloc | alloc_zeroed | realloc | 结果 |");
    println!("|---|---:|---:|---:|---:|---|");

    let mut failures = 0usize;

    // 0. Control sentinel: intentional 1 allocation per op must be 100% detected.
    let (_, ctrl_counts) = count_window(|| {
        for _ in 0..100 {
            let v = black_box(vec![1u8; 64]);
            black_box(v.len());
        }
    });
    record_row(
        "对照：故意每操作分配 1 次",
        100,
        ctrl_counts,
        false,
        &mut failures,
    );

    // 先分配连接和接收缓冲。计数窗口覆盖拆包、合包、两次取帧及清零。
    let frame = encode_frame_bytes(br#"{"sample":1}"#).unwrap();
    let mut reader = FrameReadAccumulator::new();
    let mut received = SecretWireFrameBuffer::new();
    let (_, counts) = count_window(|| {
        for _ in 0..single_ops {
            reader.push_bytes(&frame[..3]).unwrap();
            assert_eq!(reader.try_pop_frame_into(&mut received).unwrap(), None);
            reader.push_bytes(&frame[3..]).unwrap();
            reader.push_bytes(&frame).unwrap();
            for _ in 0..2 {
                assert_eq!(
                    reader.try_pop_frame_into(&mut received).unwrap(),
                    Some(frame.len())
                );
                assert_eq!(black_box(received.as_bytes()), frame);
            }
            received.clear();
        }
    });
    record_row(
        "FrameReadAccumulator（拆包、合包与清零）",
        single_ops * 2,
        counts,
        true,
        &mut failures,
    );

    // 1. SlotCore::admit_auth_into (256 B, 4096 B, empty, wrong binding, rev conflict, short buffer).
    let gate = RuntimeGate::new(64);
    let write_pool = BoundedPool::new(8);
    let reg = gate.register().unwrap();
    let host_run_id = keynexus_types::HostRunId::from_bytes([0x10; 16]);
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
    let dest = VerifiedDestinationRef {
        host_run_id,
        slot_id,
        binding_id,
    };
    let wrong_dest = VerifiedDestinationRef {
        host_run_id,
        slot_id,
        binding_id: BindingId::from_bytes([0x99; 16]),
    };

    // Empty slot failure path
    let mut out = AuthBuffer::<MAX_API_KEY_LEN>::new();
    for _ in 0..warmup {
        let result = slot.admit_auth_into(&reg, dest, None, &mut out);
        admission::check(
            result,
            out.as_bytes().len(),
            Err(NexusError::NoCurrentValue),
        );
    }
    let (_, c) = count_window(|| {
        for _ in 0..single_ops {
            let err = slot.admit_auth_into(&reg, dest, None, &mut out).err();
            admission::rejected(
                black_box(err),
                out.as_bytes().len(),
                NexusError::NoCurrentValue,
            );
        }
    });
    record_row(
        "SlotCore::admit_auth_into（空槽失败）",
        single_ops,
        c,
        true,
        &mut failures,
    );

    // 256 B success
    let key256 = synthetic_key(256);
    let prep = slot
        .prepare_local_set(0, SecretInput::from_bytes(&key256).unwrap(), &write_pool)
        .unwrap();
    let rev = slot.set_local(&reg, prep).unwrap();
    let expected256 = admission::expected(host_run_id, slot_id, 1, key256.len());
    for _ in 0..warmup {
        let rec = slot.admit_auth_into(&reg, dest, None, &mut out).unwrap();
        check_copy(rec, expected256, out.as_bytes(), &key256);
        out.clear();
    }
    let (_, c) = count_window(|| {
        for _ in 0..single_ops {
            let rec = slot.admit_auth_into(&reg, dest, None, &mut out).unwrap();
            check_copy(rec, expected256, out.as_bytes(), &key256);
            out.clear();
        }
    });
    record_row(
        "SlotCore::admit_auth_into（256 B 成功）",
        single_ops,
        c,
        true,
        &mut failures,
    );

    // Wrong binding, rev conflict, short buffer failures
    // 让错绑定、版本冲突的第一项接手上一次成功的非空输出，不能依赖调用方预清理。
    let seed = slot.admit_auth_into(&reg, dest, None, &mut out).unwrap();
    check_copy(seed, expected256, out.as_bytes(), &key256);
    let (_, c) = count_window(|| {
        for _ in 0..single_ops {
            let err = slot.admit_auth_into(&reg, wrong_dest, None, &mut out).err();
            admission::rejected(
                black_box(err),
                out.as_bytes().len(),
                NexusError::DestinationMismatch,
            );
        }
    });
    record_row(
        "SlotCore::admit_auth_into（错绑定拒绝）",
        single_ops,
        c,
        true,
        &mut failures,
    );

    let seed = slot.admit_auth_into(&reg, dest, None, &mut out).unwrap();
    check_copy(seed, expected256, out.as_bytes(), &key256);
    let (_, c) = count_window(|| {
        for _ in 0..single_ops {
            let err = slot
                .admit_auth_into(&reg, dest, Some(999_999), &mut out)
                .err();
            admission::rejected(black_box(err), out.as_bytes().len(), NexusError::Conflict);
        }
    });
    record_row(
        "SlotCore::admit_auth_into（版本冲突拒绝）",
        single_ops,
        c,
        true,
        &mut failures,
    );

    let mut short_out = AuthBuffer::<32>::new();
    let (_, c) = count_window(|| {
        for _ in 0..single_ops {
            let err = slot.admit_auth_into(&reg, dest, None, &mut short_out).err();
            admission::rejected(
                black_box(err),
                short_out.as_bytes().len(),
                NexusError::BufferTooSmall,
            );
        }
    });
    record_row(
        "SlotCore::admit_auth_into（短缓冲拒绝）",
        single_ops,
        c,
        true,
        &mut failures,
    );

    // 4096 B success
    let key4096 = synthetic_key(MAX_API_KEY_LEN);
    let prep4096 = slot
        .prepare_local_set(rev, SecretInput::from_bytes(&key4096).unwrap(), &write_pool)
        .unwrap();
    slot.set_local(&reg, prep4096).unwrap();
    let expected4096 = admission::expected(host_run_id, slot_id, 2, key4096.len());
    let (_, c) = count_window(|| {
        for _ in 0..single_ops {
            let rec = slot.admit_auth_into(&reg, dest, None, &mut out).unwrap();
            check_copy(rec, expected4096, out.as_bytes(), &key4096);
            out.clear();
        }
    });
    record_row(
        "SlotCore::admit_auth_into（4096 B 成功）",
        single_ops,
        c,
        true,
        &mut failures,
    );

    // 8-thread same-slot contention (256 B)
    let cur_rev = slot.snapshot().unwrap().rev;
    let prep256 = slot
        .prepare_local_set(
            cur_rev,
            SecretInput::from_bytes(&key256).unwrap(),
            &write_pool,
        )
        .unwrap();
    slot.set_local(&reg, prep256).unwrap();
    let bytes = key256.as_slice();
    let contended = admission::expected(host_run_id, slot_id, 3, bytes.len());
    let counts = contention::collect(threads, |_| {
        let slot = Arc::clone(&slot);
        let gate = Arc::clone(&gate);
        move |round: &contention::Round| {
            let registration = gate.register().unwrap();
            let mut local_out = AuthBuffer::<MAX_API_KEY_LEN>::new();
            for _ in 0..warmup {
                let rec = slot
                    .admit_auth_into(&registration, dest, None, &mut local_out)
                    .unwrap();
                check_copy(rec, contended, local_out.as_bytes(), bytes);
                local_out.clear();
            }
            round.wait()?;
            let (_, counts) = count_window(|| {
                for _ in 0..contended_per_thread {
                    let rec = slot
                        .admit_auth_into(&registration, dest, None, &mut local_out)
                        .unwrap();
                    check_copy(rec, contended, local_out.as_bytes(), bytes);
                    local_out.clear();
                }
            });
            Some(counts)
        }
    });
    let mut total_contended = AllocCounts::default();
    for count in counts {
        total_contended.alloc += count.alloc;
        total_contended.alloc_zeroed += count.alloc_zeroed;
        total_contended.realloc += count.realloc;
    }
    record_row(
        "SlotCore::admit_auth_into（8 线程同槽竞争 256 B）",
        (threads as u64) * contended_per_thread,
        total_contended,
        true,
        &mut failures,
    );
    drop(reg);

    // 2. Host RequestAdmitter, LocalNexusRuntime::admit_prepared_auth_into, and 64x64 route admission.
    let mut builder = NexusBuilder::new(ApplicationId::new("kf20-alloc-host").unwrap());
    let profile_id = builder
        .register_profile(
            ProfileId::new("main").unwrap(),
            DisplayLabel::new("Main").unwrap(),
        )
        .unwrap();
    let mut registered = Vec::with_capacity(MAX_MEMBERS_PER_ROUTE_GROUP);
    let mut bindings = Vec::with_capacity(MAX_MEMBERS_PER_ROUTE_GROUP);
    for idx in 0..MAX_MEMBERS_PER_ROUTE_GROUP {
        let b = make_binding((idx as u8) + 1, &format!("https://m{idx}.alloc.test/v1"));
        let reg_s = builder
            .register_local_setting(
                &profile_id,
                LocalSettingSpec {
                    label: DisplayLabel::new(format!("Member {idx}")).unwrap(),
                    slot_label: Some(SlotLabel::new(format!("slot-{idx}")).unwrap()),
                    binding: b.clone(),
                    access_policy: if idx == 0 {
                        SlotAccessPolicy {
                            visibility: SlotVisibility::Public,
                            discover: true,
                            pair: true,
                            inspect: true,
                            preview_config: true,
                            get_key: true,
                            write_credential: true,
                            write_config: false,
                        }
                    } else {
                        SlotAccessPolicy::private()
                    },
                    initial_models: vec![ModelSpec {
                        provider_model_id: ProviderModelId::new(format!("model-{idx}")).unwrap(),
                        label: DisplayLabel::new(format!("Model {idx}")).unwrap(),
                        operations: AllowedOperations::single(OperationKind::OpenAiChatCompletions),
                        enabled: true,
                    }],
                },
            )
            .unwrap();
        bindings.push(b);
        registered.push(reg_s);
    }

    let runtime = builder.start_local().unwrap().runtime;
    for r in &registered {
        runtime
            .local_admin(r.slot_id)
            .unwrap()
            .set_local(0, SecretInput::from_bytes(&key256).unwrap())
            .unwrap();
    }

    let selected = admission::expected(
        runtime.host_run_id(),
        registered[1].slot_id,
        1,
        key256.len(),
    );
    let routed = admission::expected(
        runtime.host_run_id(),
        registered[63].slot_id,
        1,
        key256.len(),
    );

    // RequestAdmitter success & failure
    let admitter = runtime.request_admitter(registered[1].slot_id).unwrap();
    let adm_dest = VerifiedDestinationRef {
        host_run_id: runtime.host_run_id(),
        slot_id: registered[1].slot_id,
        binding_id: admitter.binding_id(),
    };
    for _ in 0..warmup {
        let rec = admitter.admit_auth_into(adm_dest, &mut out).unwrap();
        check_copy(rec, selected, out.as_bytes(), &key256);
        out.clear();
    }
    let (_, c) = count_window(|| {
        for _ in 0..single_ops {
            let rec = admitter.admit_auth_into(adm_dest, &mut out).unwrap();
            check_copy(rec, selected, out.as_bytes(), &key256);
            out.clear();
        }
    });
    record_row(
        "RequestAdmitter::admit_auth_into（256 B 成功）",
        single_ops,
        c,
        true,
        &mut failures,
    );

    // LocalNexusRuntime::admit_prepared_auth_into (Leased expired failure + Baseline success)
    let clock = ManualClock::new(10_000);
    let ctrl = runtime
        .start_control(ControlStartConfig {
            clock: clock.clone(),
            server_ca_der: vec![0x30, 0x82, 0x01, 0x05],
            server_leaf_sha256: CertFingerprint::from_bytes([0xe1; 32]),
            registry_label: None,
        })
        .unwrap();
    ctrl.mark_listener_ready(ctrl.control_runtime_id()).unwrap();
    let offer = PairingOffer {
        offer_id: OfferId::from_bytes([0x01; 16]),
        instance_id: ctrl.control_runtime_id().instance_id,
        epoch: ctrl.control_runtime_id().epoch,
        client_ca_der: vec![0x30, 0x82, 0x01, 0x01],
        client_leaf_sha256: CertFingerprint::from_bytes([0x01; 32]),
    };
    let pending = ctrl
        .import_pairing_offer(
            &profile_id,
            registered[0].slot_id,
            offer.clone(),
            GrantCapabilities {
                inspect: true,
                write: true,
                renew: true,
                get_key: true,
                preview_config: false,
                edit_own_settings: false,
            },
            600_000,
            Some(BindingDisclosureSpec {
                audience: "m0.alloc.test".to_string(),
                dialect: ProviderId::new("openai").unwrap(),
                api_version: Some(VersionLabel::new("v1").unwrap()),
                auth_scheme: AuthScheme::Bearer,
                scope: None,
                tls_boundary: TlsBoundary::Direct,
            }),
        )
        .unwrap();
    let (_r, mat) = ctrl.approve_grant(&pending).unwrap();
    let conn = ctrl.accept_connection().unwrap();
    let target = TargetAddress {
        instance_id: ctrl.control_runtime_id().instance_id,
        epoch: ctrl.control_runtime_id().epoch,
        profile_id: profile_id.clone(),
        slot_id: registered[0].slot_id,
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
    let admin0 = runtime.local_admin(registered[0].slot_id).unwrap();
    let r0 = admin0.snapshot().unwrap().rev;
    let r0 = admin0.allow_external(r0).unwrap();
    ctrl.acquire(
        conn,
        &target,
        mat.approval.grant_id,
        1,
        r0,
        AcquireMode::Unleased,
        60_000,
        SecretInput::from_bytes(&key256).unwrap(),
        Some(50_000),
    )
    .unwrap();

    // 每次单独批准并派发。计数从发送复核开始，覆盖编码、清零和名额归还。
    let snap = admin0.snapshot().unwrap();
    let mut frame = SecretWireFrameBuffer::new();
    let mut handoff_counts = AllocCounts::default();
    let grant_id = mat.approval.grant_id;
    for id in 1..=MAX_KEY_READ_AUDIT_EVENTS as u64 {
        let token = ctrl
            .approve_key_read(
                &profile_id,
                target.slot_id,
                grant_id,
                snap.policy_rev,
                snap.credential_rev.unwrap(),
            )
            .unwrap();
        let guard = ctrl
            .begin_bound_request(conn, target.clone(), grant_id, None)
            .unwrap();
        let req = WireRequest {
            id,
            target: target.clone(),
            grant_id,
            method: WireMethodRequest::GetKey {
                read_id: token.read_id,
                expected_credential_rev: token.expected_credential_rev,
            },
        };
        let WireDispatchAction::PreparedGetKey { mut prepared, .. } =
            ctrl.dispatch_wire_request_with_guard(&guard, req)
        else {
            panic!("取钥准备失败");
        };
        guard.finish();
        let (_, counts) = count_window(|| {
            ctrl.handoff_get_key_wire_frame(id, &target, &mut prepared, &mut frame)
                .unwrap();
            black_box(frame.as_bytes());
            frame.clear();
            drop(prepared);
        });
        handoff_counts.alloc += counts.alloc;
        handoff_counts.alloc_zeroed += counts.alloc_zeroed;
        handoff_counts.realloc += counts.realloc;
    }
    assert_eq!(ctrl.in_flight_bound_request_count(), 0);
    // 用同一个小缓冲分批排出满队列，计数覆盖移交、归还额度和复用时的清理。
    let mut batch = Vec::with_capacity(8);
    let (drained, counts) = count_window(|| {
        let mut drained = 0;
        loop {
            let n = ctrl.drain_key_read_audit_events_into(&mut batch).unwrap();
            if n == 0 {
                break;
            }
            assert_eq!(n, batch.len());
            black_box(&batch);
            drained += n;
            batch.clear();
        }
        drained
    });
    assert_eq!(drained, MAX_KEY_READ_AUDIT_EVENTS);
    assert_eq!(
        ctrl.resource_watermarks()
            .unwrap()
            .key_read_audit_events
            .in_use,
        0
    );
    record_row(
        "GetKey 审计分批排出与额度归还",
        drained as u64,
        counts,
        true,
        &mut failures,
    );
    record_row(
        "GetKey 发送复核、编码与清理",
        MAX_KEY_READ_AUDIT_EVENTS as u64,
        handoff_counts,
        true,
        &mut failures,
    );

    // 类型化取钥无需装箱，另测从消费批准到取消、审计排出及全部额度归还。
    let mut typed_counts = AllocCounts::default();
    for _ in 0..MAX_KEY_READ_AUDIT_EVENTS {
        let token = ctrl
            .approve_key_read(
                &profile_id,
                target.slot_id,
                grant_id,
                snap.policy_rev,
                snap.credential_rev.unwrap(),
            )
            .unwrap();
        let (_, counts) = count_window(|| {
            let mut read = ctrl
                .commit_get_key(
                    conn,
                    &target,
                    grant_id,
                    token.read_id,
                    token.expected_credential_rev,
                )
                .unwrap();
            read.cancel_and_clear();
            drop(read);
            assert_eq!(
                ctrl.drain_key_read_audit_events_into(&mut batch).unwrap(),
                1
            );
            black_box(&batch);
            batch.clear();
        });
        typed_counts.alloc += counts.alloc;
        typed_counts.alloc_zeroed += counts.alloc_zeroed;
        typed_counts.realloc += counts.realloc;
    }
    assert_eq!(ctrl.in_flight_bound_request_count(), 0);
    record_row(
        "GetKey 类型化提交、取消与审计排出",
        MAX_KEY_READ_AUDIT_EVENTS as u64,
        typed_counts,
        true,
        &mut failures,
    );

    // Install 64 routes where each route has a 64-member group (per 07-validation.md perf budget).
    let mut installed_route_id = RouteId::from_bytes([1; 16]);
    for r_idx in 0..MAX_ROUTES_PER_PROFILE {
        let rid = RouteId::from_bytes([(r_idx as u8) + 1; 16]);
        if r_idx == MAX_ROUTES_PER_PROFILE - 1 {
            installed_route_id = rid;
        }
        let gid = RouteGroupId::from_bytes([(r_idx as u8) + 1; 16]);
        let members = (0..MAX_MEMBERS_PER_ROUTE_GROUP)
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
            profile_id: profile_id.clone(),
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

    let route_ops = if quick { 1_000 } else { 5_000 };
    let alias_63 = ProviderModelId::new("grp-63").unwrap();
    let leaf_last = RouteLeafTarget {
        setting_id: registered[63].setting_id,
        model_entry_id: registered[63].model_entry_ids[0],
        binding_id: bindings[63].binding_id,
        operation: OperationKind::OpenAiChatCompletions,
        is_gateway_entry: false,
        opaque_downstream_accepted: false,
    };
    for _ in 0..20 {
        let attempt = runtime
            .prepare_route_attempt(&profile_id, installed_route_id, Some(&alias_63), leaf_last)
            .unwrap();
        let vconn = VerifiedConnection::verify_route_attempt(
            &attempt,
            bindings[63].destination.clone(),
            "m63.alloc.test",
            true,
        )
        .unwrap();
        let rec = runtime
            .admit_route_attempt_record_into(&attempt, &vconn, &mut out)
            .unwrap();
        check_copy(rec, routed, out.as_bytes(), &key256);
        out.clear();
    }
    let mut route_ok_counts = AllocCounts::default();
    for _ in 0..route_ops {
        let attempt = runtime
            .prepare_route_attempt(&profile_id, installed_route_id, Some(&alias_63), leaf_last)
            .unwrap();
        let vconn = VerifiedConnection::verify_route_attempt(
            &attempt,
            bindings[63].destination.clone(),
            "m63.alloc.test",
            true,
        )
        .unwrap();
        let (_, c) = count_window(|| {
            let rec = runtime
                .admit_route_attempt_record_into(&attempt, &vconn, &mut out)
                .unwrap();
            check_copy(rec, routed, out.as_bytes(), &key256);
            out.clear();
        });
        route_ok_counts.alloc += c.alloc;
        route_ok_counts.alloc_zeroed += c.alloc_zeroed;
        route_ok_counts.realloc += c.realloc;
    }
    record_row(
        "Route 准入（64 路由 x 64 成员组成功）",
        route_ops,
        route_ok_counts,
        true,
        &mut failures,
    );

    let emergency_slot = registered[63].slot_id;
    let emergency_admin = runtime.local_admin(emergency_slot).unwrap();
    let warm_rev = black_box(emergency_admin.block_and_disarm().unwrap());
    runtime.drain_host_audit_events().unwrap();
    let dropped_before = runtime.resource_watermarks().unwrap().audit_dropped_events;
    let mut events = Vec::with_capacity(MAX_HOST_AUDIT_EVENTS);

    let mut emergency_enqueue_counts = AllocCounts::default();
    for offset in 1..=single_ops {
        let (rev, counts) = count_window(|| black_box(emergency_admin.block_and_disarm().unwrap()));
        assert_eq!(rev, warm_rev + offset);
        assert_eq!(runtime.drain_host_audit_events_into(&mut events), Ok(1));
        check_emergency_event(&events[0], emergency_slot, rev);
        events.clear();
        emergency_enqueue_counts.alloc += counts.alloc;
        emergency_enqueue_counts.alloc_zeroed += counts.alloc_zeroed;
        emergency_enqueue_counts.realloc += counts.realloc;
    }
    assert_eq!(
        runtime.resource_watermarks().unwrap().audit_dropped_events,
        dropped_before
    );
    record_row(
        "LocalSlotAdmin::block_and_disarm（事件入环）",
        single_ops,
        emergency_enqueue_counts,
        true,
        &mut failures,
    );

    for _ in 0..MAX_HOST_AUDIT_EVENTS {
        black_box(emergency_admin.block_and_disarm().unwrap());
    }
    let filled_rev = warm_rev + single_ops + MAX_HOST_AUDIT_EVENTS as u64;
    assert_eq!(emergency_admin.snapshot().unwrap().rev, filled_rev);
    assert_eq!(
        runtime.resource_watermarks().unwrap().audit_dropped_events,
        dropped_before
    );
    let (_, emergency_overflow_counts) = count_window(|| {
        for _ in 0..single_ops {
            black_box(emergency_admin.block_and_disarm().unwrap());
        }
    });
    let last_rev = filled_rev + single_ops;
    assert_eq!(emergency_admin.snapshot().unwrap().rev, last_rev);
    assert_eq!(
        runtime.resource_watermarks().unwrap().audit_dropped_events,
        dropped_before + single_ops
    );
    assert_eq!(
        runtime.drain_host_audit_events_into(&mut events),
        Ok(MAX_HOST_AUDIT_EVENTS)
    );
    for (offset, event) in events.iter().rev().enumerate() {
        check_emergency_event(event, emergency_slot, last_rev - offset as u64);
    }
    drop(events);
    record_row(
        "LocalSlotAdmin::block_and_disarm（满环覆盖）",
        single_ops,
        emergency_overflow_counts,
        true,
        &mut failures,
    );

    // Emergency disarm leaf 63 -> failure path MUST also be zero-allocation!
    // 审计满环用例已经阻断此叶子。先恢复并用独立尝试证明同一路由能正常准入。
    let armed_rev = emergency_admin
        .set_local(last_rev, SecretInput::from_bytes(&key256).unwrap())
        .unwrap();
    {
        let ready = emergency_admin.snapshot().unwrap();
        assert_eq!(ready.rev, armed_rev);
        assert_eq!(ready.state, keynexus_types::SlotStateKind::Baseline);
        let rev = ready.credential_rev.unwrap();
        let probe = runtime
            .prepare_route_attempt(&profile_id, installed_route_id, Some(&alias_63), leaf_last)
            .unwrap();
        let connection = VerifiedConnection::verify_route_attempt(
            &probe,
            bindings[63].destination.clone(),
            "m63.alloc.test",
            true,
        )
        .unwrap();
        let record = runtime
            .admit_route_attempt_record_into(&probe, &connection, &mut out)
            .unwrap();
        check_copy(
            record,
            admission::expected(runtime.host_run_id(), emergency_slot, rev, key256.len()),
            out.as_bytes(),
            &key256,
        );
        // 有意保留探针的输出，第一次拒绝必须清空。
    }
    let disarmed_attempt = runtime
        .prepare_route_attempt(&profile_id, installed_route_id, Some(&alias_63), leaf_last)
        .unwrap();
    let disarmed_vconn = VerifiedConnection::verify_route_attempt(
        &disarmed_attempt,
        bindings[63].destination.clone(),
        "m63.alloc.test",
        true,
    )
    .unwrap();
    let blocked_rev = emergency_admin.block_and_disarm().unwrap();
    let blocked = emergency_admin.snapshot().unwrap();
    assert_eq!(blocked_rev, armed_rev + 1);
    assert_eq!(blocked.rev, blocked_rev);
    assert_eq!(blocked.state, keynexus_types::SlotStateKind::Blocked);
    assert!(blocked.credential_rev.is_none());
    let (_, c) = count_window(|| {
        for _ in 0..single_ops {
            let err = runtime
                .admit_route_attempt_record_into(&disarmed_attempt, &disarmed_vconn, &mut out)
                .err();
            admission::rejected(
                black_box(err),
                out.as_bytes().len(),
                NexusError::NoCurrentValue,
            );
        }
    });
    record_row(
        "Route 准入（64 路由 x 64 成员组急停拒绝）",
        single_ops,
        c,
        true,
        &mut failures,
    );
    drop(disarmed_attempt);

    // LocalNexusRuntime::admit_prepared_auth_record_into (Baseline success) -> strictly 0 alloc!
    let sel_rev = runtime
        .selection_snapshot(&profile_id)
        .unwrap()
        .selection_rev;
    runtime
        .confirm_selection(
            sel_rev,
            SelectionSpec {
                profile_id: profile_id.clone(),
                setting_id: registered[1].setting_id,
                model_entry_id: Some(registered[1].model_entry_ids[0]),
                operation: OperationKind::OpenAiChatCompletions,
            },
        )
        .unwrap();
    let mut host_sel_counts = AllocCounts::default();
    for _ in 0..route_ops {
        let attempt = runtime.prepare_selected_dispatch(&profile_id).unwrap();
        let vconn = VerifiedConnection::verify(
            &attempt,
            bindings[1].destination.clone(),
            "m1.alloc.test",
            true,
        )
        .unwrap();
        let (_, c) = count_window(|| {
            let rec = runtime
                .admit_prepared_auth_record_into(&attempt, &vconn, &mut out)
                .unwrap();
            check_copy(rec, selected, out.as_bytes(), &key256);
            out.clear();
        });
        host_sel_counts.alloc += c.alloc;
        host_sel_counts.alloc_zeroed += c.alloc_zeroed;
        host_sel_counts.realloc += c.realloc;
    }
    record_row(
        "LocalNexusRuntime::admit_prepared_auth_record_into（宿主选择成功）",
        route_ops,
        host_sel_counts,
        true,
        &mut failures,
    );

    // Leased slot expiry failure path on LocalNexusRuntime::admit_prepared_auth_into
    let sel_rev = runtime
        .selection_snapshot(&profile_id)
        .unwrap()
        .selection_rev;
    runtime
        .confirm_selection(
            sel_rev,
            SelectionSpec {
                profile_id: profile_id.clone(),
                setting_id: registered[0].setting_id,
                model_entry_id: Some(registered[0].model_entry_ids[0]),
                operation: OperationKind::OpenAiChatCompletions,
            },
        )
        .unwrap();
    let leased_attempt = runtime.prepare_selected_dispatch(&profile_id).unwrap();
    let leased_vconn = VerifiedConnection::verify(
        &leased_attempt,
        bindings[0].destination.clone(),
        "m0.alloc.test",
        true,
    )
    .unwrap();
    let before = admin0.snapshot().unwrap();
    assert_eq!(before.state, keynexus_types::SlotStateKind::Leased);
    assert!(before.credential_rev.is_some());
    // 在另一槽的成功输出仍在缓冲中时触发到期，验证拒绝会清除旧值。
    let seed = admitter.admit_auth_into(adm_dest, &mut out).unwrap();
    check_copy(seed, selected, out.as_bytes(), &key256);
    // Advance clock past lease deadline (70_000 ms).
    clock.set_exact(80_000);
    let (_, c) = count_window(|| {
        for _ in 0..single_ops {
            let err = runtime
                .admit_prepared_auth_into(&leased_attempt, &leased_vconn, &mut out)
                .err();
            admission::rejected(
                black_box(err),
                out.as_bytes().len(),
                NexusError::NoCurrentValue,
            );
        }
    });
    let after = admin0.snapshot().unwrap();
    assert_eq!(after.state, keynexus_types::SlotStateKind::Blocked);
    assert!(after.rev > before.rev && after.credential_rev.is_none());
    record_row(
        "LocalNexusRuntime::admit_prepared_auth_into（租约到期拒绝）",
        single_ops,
        c,
        true,
        &mut failures,
    );
    drop(leased_attempt);

    runtime.stop(ShutdownDeadline::from_millis(2_000)).unwrap();

    if failures == 0 {
        println!("\n全部生产准入路径零分配验证通过（0 失败）。");
        ExitCode::SUCCESS
    } else {
        eprintln!("\n生产准入零分配验证失败：{failures} 项未达标。");
        ExitCode::FAILURE
    }
}

/// <summary>异常和嵌套均不得遗留活动窗口，嵌套失败也不能把外层已记录的分配抹掉。</summary>
#[test]
fn counting_recovers_without_resetting_an_active_window() {
    use std::panic::catch_unwind;

    assert!(catch_unwind(|| count_window(|| panic!("中断计数"))).is_err());
    assert!(!COUNTING.with(Cell::get));
    let (_, counts) = count_window(|| {
        black_box(vec![1u8; 64]);
        assert!(ALLOCS.with(Cell::get) > 0);
        // 独立标记避免异常展开自身的分配恰好补上被错误重置的计数。
        ZEROED.with(|n| n.set(1_000_000));
        assert!(catch_unwind(|| count_window(|| {})).is_err());
        assert!(COUNTING.with(Cell::get));
        assert!(ZEROED.with(Cell::get) >= 1_000_000);
    });
    assert!(counts.total() > 0);
    assert!(!COUNTING.with(Cell::get));
    assert_eq!(count_window(|| ()).1.total(), 0);
}

/// <summary>用同长度但内容不同的合成值证明零分配不能替代输出核对。</summary>
#[test]
fn allocation_evidence_requires_the_expected_content() {
    let expected = admission::expected(
        keynexus_types::HostRunId::from_bytes([1; 16]),
        SlotId::from_bytes([2; 16]),
        1,
        3,
    );
    let (_, counts) = count_window(|| check_copy(expected, expected, b"abc", b"abc"));
    assert_eq!(counts.total(), 0);
    assert!(std::panic::catch_unwind(|| check_copy(expected, expected, b"abd", b"abc")).is_err());
}
