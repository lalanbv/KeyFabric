//! KeyScout `TargetSession` 的未知写恢复对 KeyNexus 真实控制运行期（KF-11 第四部分）。
//!
//! 每个场景用一个 grant 和一个会话。会话编码的请求帧交 `ControlRuntime::dispatch_wire_frame`
//! 处理，应答帧再交回会话；“丢失”由测试丢弃应答或不投递请求并断开连接来模拟。核对的
//! 规则来自 `write-recovery.md`（`write-recovery-2`）与 `04-protocol.md` §5：
//!
//! - 应答丢失而宿主已提交：新连接绑定后查询原 `seq`，得原回执并结算；
//! - 宿主未收到：查询得 `notSeen`，同一连接上原样重发一次（同 `seq`、同参数、新 `id`）；
//! - 重发的应答丢失：在剩余额度内再查询，得重发的回执；
//! - 重发被拒不能排除原写；查询独立于临时外写门控；
//! - 宿主结果已过期：`outcomeExpired` 占用原序号，须重读快照并确认新意图；
//! - 每个窗口最多三次查询尝试，绑定后断线也占额度；
//! - 窗口按控制方自己的时钟从原写首次可能发出时起算，到期后不再查询，写保持阻断。
//!
//! 只用合成 key；不打印帧。

#[path = "support/nexus_host.rs"]
mod nexus_host;
#[path = "support/scout_controller.rs"]
mod scout_controller;

use keynexus_runtime_check::alloc_count::{CountingAllocator, count_per_op, counter_installed};
use keyscout_core::{
    ApiKeyRef, MAX_RECOVERY_QUERIES, Outcome, RECOVERY_WINDOW_MS, Reply, SessionError, WriteIntent,
    WriteState,
};
use keyscout_types::{AcquireMode, ErrorCode, Id16, LeaseTtl, Rev, SettingLabel};
use nexus_host::{approve_grant, start_host};
use scout_controller::{Controller, seq};

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

/// 合成 API key，只出现在请求帧里，从不打印。
const SYNTHETIC_KEY: &[u8] = b"kf-recovery-synthetic-key";
const SYNTHETIC_KEY_ROTATED: &[u8] = b"kf-recovery-synthetic-key-rotated";

/// 宿主保留结果的时长（`04-protocol.md` §5 第 4 条）。
const RETENTION_MS: u64 = 60_000;

fn create(if_rev: u64, label: &SettingLabel) -> WriteIntent<'_> {
    WriteIntent::CreateSetting {
        if_rev: Rev(if_rev),
        label,
    }
}

fn created(reply: &Reply, want: u64) -> Id16 {
    match reply {
        Reply::Settled {
            seq: s,
            outcome: Outcome::SettingCreated { setting_id },
        } if *s == seq(want) => *setting_id,
        other => panic!("应为 seq {want} 的设置创建回执，实得 {other:?}"),
    }
}

/// <summary>在控制器线程分别计量有效轮询、最后一次断线清理和关窗后的轮询。</summary>
/// <remarks>只测已初始化的会话；批准、连接、帧编码以及宿主处理都在计量窗口外。</remarks>
#[test]
fn recovery_poll_and_final_disconnect_do_not_allocate() {
    assert!(counter_installed());
    let host = start_host();
    let (grant, peer) = approve_grant(&host, 0x65);
    let mut controller = Controller::new("budget", &host, grant, peer);
    controller.connect();
    let revision = controller.slot().rev;
    controller.encode_write(WriteIntent::Acquire {
        if_rev: Rev(revision),
        mode: AcquireMode::Unleased,
        ttl: LeaseTtl::from_millis(60_000).unwrap(),
        api_key: ApiKeyRef::new(SYNTHETIC_KEY).unwrap(),
    });
    controller.lose();
    for _ in 1..MAX_RECOVERY_QUERIES {
        controller.connect();
        controller.lose();
    }
    controller.connect();
    let conn = controller.conn();
    let session = &mut controller.session;
    let active = count_per_op(1, 1024, || {
        let status = session.recovery().unwrap();
        assert!(status.window_open && status.input_retained);
    });
    let cleanup = count_per_op(0, 1, || session.connection_lost(conn));
    let closed = count_per_op(0, 1024, || {
        let status = session.recovery().unwrap();
        assert!(!status.window_open && !status.input_retained);
    });
    for counts in [active, cleanup, closed] {
        assert!(counts.passes(), "{counts:?}");
    }
    controller.lose();
}

#[test]
fn target_session_recovery_against_the_keynexus_control_runtime() {
    let mut host = start_host();
    let (grant_a, peer_a) = approve_grant(&host, 0x61);
    let (grant_b, peer_b) = approve_grant(&host, 0x62);
    let (grant_c, peer_c) = approve_grant(&host, 0x63);
    let (grant_d, peer_d) = approve_grant(&host, 0x64);
    // 每次批准使 slot `rev` 加一，四次批准后为 4（`04-protocol.md` §3）。
    let admin = host.runtime.local_admin(host.slot_id).unwrap();
    host.rev_after_allow = admin.allow_external(4).unwrap();
    let host = host;
    let mut a = Controller::new("a", &host, grant_a, peer_a);
    assert_eq!(a.connect(), (1, Reply::Bound));
    let mut steps = Vec::new();

    // 应答丢失而宿主已提交：查询得原回执。
    let r0 = a.slot().rev;
    assert_eq!(r0, host.rev_after_allow);
    let key = ApiKeyRef::new(SYNTHETIC_KEY).unwrap();
    a.encode_write(WriteIntent::Acquire {
        if_rev: Rev(r0),
        mode: AcquireMode::Unleased,
        ttl: LeaseTtl::from_millis(60_000).unwrap(),
        api_key: key,
    });
    let _committed = a.deliver();
    a.lose();
    assert_eq!(a.session.write_state(), WriteState::Unknown { seq: seq(1) });
    assert_eq!(a.connect(), (1, Reply::Bound));
    assert_eq!(a.session.recovery().unwrap().queries_left, 2);
    let Reply::Settled {
        seq: s,
        outcome: Outcome::Acquired { rev: r1, lease_id },
    } = a.query()
    else {
        panic!("a: 原 Acquire 应已提交");
    };
    assert_eq!(s, seq(1));
    assert_eq!(a.session.write_state(), WriteState::Ready { next: seq(2) });
    assert_eq!(a.slot().rev, r1);
    steps.push("应答丢失：新连接绑定后查询原 seq，得原回执并结算");

    // 宿主未收到：notSeen 后在同一连接上原样重发一次。
    let first = SettingLabel::new("Recovered Draft").unwrap();
    assert_eq!(a.encode_write(create(r1, &first)), seq(2));
    let original = a.body_without_id();
    a.lose();
    a.connect();
    assert_eq!(
        a.query(),
        Reply::NotSeen {
            seq: seq(2),
            resend: true
        }
    );
    a.encode_resend();
    assert!(a.body_without_id() == original, "重发须与原写同序号同参数");
    assert_eq!(a.last_id, 3, "同一连接上用新的请求 id");
    let first_id = created(&a.exchange(), 2);
    assert_eq!(a.session.write_state(), WriteState::Ready { next: seq(3) });
    steps.push("未送达：查询得 notSeen，同一连接上原样重发一次，宿主受理");

    // 重发的应答丢失：再次尝试查询，得重发的回执。
    let second = SettingLabel::new("Second Draft").unwrap();
    assert_eq!(a.encode_write(create(r1, &second)), seq(3));
    a.lose();
    a.connect();
    assert!(matches!(a.query(), Reply::NotSeen { resend: true, .. }));
    a.encode_resend();
    let _committed = a.deliver();
    a.lose();
    let status = a.session.recovery().unwrap();
    assert_eq!((status.queries_left, status.input_retained), (2, false));
    a.connect();
    let second_id = created(&a.query(), 3);
    assert_ne!(second_id, first_id);
    assert_eq!(a.session.write_state(), WriteState::Ready { next: seq(4) });
    steps.push("重发应答丢失：在剩余额度内再查询，得重发的回执");

    // 重发被拒不能排除原写：暂停外写时查询照常，凭证重发得 UNAVAILABLE。
    let r = a.slot().rev;
    let rotated = ApiKeyRef::new(SYNTHETIC_KEY_ROTATED).unwrap();
    assert_eq!(
        a.encode_write(WriteIntent::Rotate {
            if_rev: Rev(r),
            lease_id,
            api_key: rotated,
        }),
        seq(4)
    );
    a.lose();
    let paused = admin.pause_external(r).unwrap();
    a.connect();
    assert_eq!(
        a.query(),
        Reply::NotSeen {
            seq: seq(4),
            resend: true
        },
        "GetOperation 不受临时外写门控限制"
    );
    a.encode_resend();
    assert_eq!(
        a.exchange(),
        Reply::ResendRefused {
            seq: seq(4),
            code: ErrorCode::Unavailable
        }
    );
    assert_eq!(a.session.write_state(), WriteState::Unknown { seq: seq(4) });
    a.lose();
    a.connect();
    assert_eq!(
        a.query(),
        Reply::NotSeen {
            seq: seq(4),
            resend: false
        }
    );
    assert_eq!(
        a.session.write(a.conn(), create(r, &first), &mut a.out),
        Err(SessionError::WriteBlocked(WriteState::Unknown {
            seq: seq(4)
        }))
    );
    admin.allow_external(paused).unwrap();
    steps.push("重发被拒不排除原写；输入已交出，查询仍 notSeen 时会话保持阻断");

    // 宿主结果过期：outcomeExpired 占用原序号，重读快照并确认新意图后才用下一序号。
    let mut b = Controller::new("b", &host, grant_b, peer_b);
    b.connect();
    let rb = b.slot().rev;
    let expiring = SettingLabel::new("Expiring Draft").unwrap();
    assert_eq!(b.encode_write(create(rb, &expiring)), seq(1));
    let _committed = b.deliver();
    b.lose();
    host.clock.advance(RETENTION_MS + 1_000);
    b.connect();
    assert_eq!(b.query(), Reply::OutcomeExpired { seq: seq(1) });
    assert_eq!(
        b.session.write_state(),
        WriteState::RefreshNeeded { seq: seq(1) }
    );
    let fresh = b.slot().rev;
    assert_eq!(
        b.session.write_state(),
        WriteState::ConfirmNeeded { seq: seq(1) }
    );
    assert!(b.session.confirm_new_intent());
    let next = SettingLabel::new("Confirmed Draft").unwrap();
    created(&b.write(create(fresh, &next)), 2);
    steps.push("宿主结果过期：outcomeExpired 后重读快照、确认新意图，再用下一序号");

    // 每个窗口最多三次查询尝试；绑定后断线也占额度。
    let mut c = Controller::new("c", &host, grant_c, peer_c);
    c.connect();
    let rc = c.slot().rev;
    let budget = SettingLabel::new("Budget Draft").unwrap();
    c.encode_write(create(rc, &budget));
    let _committed = c.deliver();
    c.lose();
    for left in [2, 1, 0] {
        assert_eq!(c.connect(), (1, Reply::Bound));
        let active = c.session.recovery().unwrap();
        assert_eq!(active.queries_left, left);
        assert!(active.window_open);
        c.lose();
        assert_eq!(c.session.recovery().unwrap().window_open, left != 0);
    }
    c.connect();
    assert_eq!(
        c.session.query(c.conn(), &mut c.out),
        Err(SessionError::RecoveryClosed)
    );
    let spent = c.session.recovery().unwrap();
    assert!(!spent.window_open && !spent.input_retained);
    assert_eq!(c.session.write_state(), WriteState::Unknown { seq: seq(1) });
    steps.push("三次尝试用尽后重连不补额度，不能再查询，写保持阻断");

    // 窗口按控制方时钟从原写首次可能发出时起算。
    let mut d = Controller::new("d", &host, grant_d, peer_d);
    d.connect();
    let rd = d.slot().rev;
    let late = SettingLabel::new("Late Draft").unwrap();
    d.encode_write(create(rd, &late));
    let _committed = d.deliver();
    d.lose();
    d.clock.advance(RECOVERY_WINDOW_MS);
    d.connect();
    let closed = d.session.recovery().unwrap();
    assert_eq!((closed.window_open, closed.queries_left), (false, 3));
    assert_eq!(
        d.session.query(d.conn(), &mut d.out),
        Err(SessionError::RecoveryClosed)
    );
    assert_eq!(d.session.write_state(), WriteState::Unknown { seq: seq(1) });
    steps.push("窗口到期后绑定不算尝试、不能查询，写保持阻断");

    for step in &steps {
        println!("ok  {step}");
    }
    println!(
        "KeyScout TargetSession recovery vs KeyNexus control runtime: {}/{} steps",
        steps.len(),
        steps.len()
    );
}
