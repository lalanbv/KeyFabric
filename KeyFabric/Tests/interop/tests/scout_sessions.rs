//! KeyScout `TargetSession` 对 KeyNexus 真实控制运行期的会话对照（KF-11 第三部分）。
//!
//! 两个 grant 落在同一 slot，各由一个 `TargetSession` 驱动。请求帧由会话编码，交
//! `ControlRuntime::dispatch_wire_frame` 处理，应答帧再交回会话。核对的规则来自
//! `04-protocol.md` §2、§5 与 `write-recovery.md`：
//!
//! - 序号从 1 起，只在宿主决定（含业务 `CONFLICT`）后推进；未受理的写不占序号；
//! - 凭证写与设置写共用一个序号；
//! - 每连接请求 `id` 从 1 起，重连只重置 `id`，不重置序号；
//! - 结果未知的写保持新写阻断，重连和新快照都不能解除；它可能已提交，也可能宿主从未收到；
//! - 两个会话不共享序号、阻断与快照，两种应答顺序结果相同；
//! - 关闭会话不撤销宿主上的 grant 与 lease。
//!
//! 只用合成 key；不打印帧。

#[path = "support/nexus_host.rs"]
mod nexus_host;

use keynexus_host::WireDispatchAction;
use keynexus_types::{GrantId, VerifiedPeerIdentity};
use keyscout_core::{
    ApiKeyRef, Connection, FrameBuffer, LeaseView, Outcome, Pending, ReadIntent, Reply, Request,
    Response, ResponseDecoder, RevealBuffer, SessionError, SlotSnapshot, TargetSession,
    WriteIntent, WriteState, WriteStatus, encode_request,
};
use keyscout_types::{
    AcquireMode, Id16, LeaseTtl, ProfileId, RequestId, Rev, Seq, SettingLabel, SettingRev, Target,
};
use nexus_host::{Host, approve_grant, start_host};

/// 合成 API key，只出现在请求帧里，从不打印。
const SYNTHETIC_KEY_ONE: &[u8] = b"kf-session-synthetic-key-one";
const SYNTHETIC_KEY_TWO: &[u8] = b"kf-session-synthetic-key-two";

fn seq(n: u64) -> Seq {
    Seq::new(n).unwrap()
}

fn ttl() -> LeaseTtl {
    LeaseTtl::from_millis(60_000).unwrap()
}

fn scout_target(host: &Host, grant: GrantId) -> Target {
    let t = &host.target;
    Target {
        instance_id: Id16::from_bytes(*t.instance_id.as_bytes()),
        epoch: Id16::from_bytes(*t.epoch.as_bytes()),
        profile_id: ProfileId::new(t.profile_id.as_str()).unwrap(),
        slot_id: Id16::from_bytes(*t.slot_id.as_bytes()),
        grant_id: Id16::from_bytes(*grant.as_bytes()),
    }
}

fn reply_bytes(action: WireDispatchAction) -> Vec<u8> {
    match action {
        WireDispatchAction::SendFrame(bytes) | WireDispatchAction::SendFrameAndClose(bytes) => {
            bytes
        }
        _ => panic!("宿主未发应答帧"),
    }
}

/// 一个控制方：一个 `TargetSession`，加上把它的帧交给宿主的那一段“传输”。
struct Controller<'h> {
    name: &'static str,
    host: &'h Host,
    peer: VerifiedPeerIdentity,
    session: TargetSession,
    out: FrameBuffer,
    /// 会话的连接句柄与宿主侧的连接号。
    link: Option<(Connection, u64)>,
    /// 当前连接上最近一次请求的 `id`。
    last_id: u64,
}

impl<'h> Controller<'h> {
    fn new(name: &'static str, host: &'h Host, grant: GrantId, peer: VerifiedPeerIdentity) -> Self {
        Self {
            name,
            host,
            peer,
            session: TargetSession::new(scout_target(host, grant)),
            out: FrameBuffer::new(),
            link: None,
            last_id: 0,
        }
    }

    fn conn(&self) -> Connection {
        self.link.expect("未连接").0
    }

    /// 新连接并绑定；返回 `BindTarget` 的请求 `id` 与应答。
    fn connect(&mut self) -> (u64, Reply) {
        let conn = self.session.connect().unwrap();
        let host_conn = self.host.control.accept_connection().unwrap();
        self.link = Some((conn, host_conn));
        let id = self.session.bind(conn, &mut self.out).unwrap().get();
        self.last_id = id;
        let reply = self.exchange();
        (id, reply)
    }

    /// 把缓冲里的帧交宿主，返回应答帧（不交回会话）。
    fn deliver(&mut self) -> Vec<u8> {
        let (_, host_conn) = self.link.expect("未连接");
        reply_bytes(self.host.control.dispatch_wire_frame(
            host_conn,
            Some(self.peer),
            self.out.as_bytes(),
        ))
    }

    fn receive(&mut self, frame: &[u8]) -> Reply {
        self.session.receive(self.conn(), frame).unwrap()
    }

    fn exchange(&mut self) -> Reply {
        let frame = self.deliver();
        self.receive(&frame)
    }

    fn slot(&mut self) -> Box<SlotSnapshot> {
        self.last_id = self
            .session
            .read(self.conn(), ReadIntent::GetSlot, &mut self.out)
            .unwrap()
            .get();
        match self.exchange() {
            Reply::Slot(slot) => slot,
            other => panic!("{}: GetSlot 应得快照，实得 {other:?}", self.name),
        }
    }

    /// 只编码，不发送；返回会话分配的序号。
    fn encode_write(&mut self, intent: WriteIntent<'_>) -> Seq {
        let seq = self
            .session
            .write(self.conn(), intent, &mut self.out)
            .unwrap();
        assert_eq!(
            self.session.write_state(),
            WriteState::InFlight { seq },
            "{}",
            self.name
        );
        seq
    }

    fn write(&mut self, intent: WriteIntent<'_>) -> Reply {
        self.encode_write(intent);
        self.exchange()
    }

    /// 传输断开：会话与宿主两侧都丢掉这条连接。
    fn lose(&mut self) {
        let (conn, host_conn) = self.link.take().expect("未连接");
        self.session.connection_lost(conn);
        self.host.control.disconnect(host_conn);
    }

    /// 会话之外另开一条连接，按原写查询 `GetOperation`（恢复流程属于下一部分）。
    fn query(&self, original: &Request<'_>) -> Response {
        let target = self.session.target();
        let host_conn = self.host.control.accept_connection().unwrap();
        let mut decoder = ResponseDecoder::new();
        let mut reveal = RevealBuffer::new();
        let mut out = FrameBuffer::new();
        let mut call = |id: u64, request: &Request<'_>, pending: Pending| {
            let id = RequestId::new(id).unwrap();
            encode_request(id, target, request, &mut out).unwrap();
            let frame = reply_bytes(self.host.control.dispatch_wire_frame(
                host_conn,
                Some(self.peer),
                out.as_bytes(),
            ));
            decoder.decode(&frame, &pending, &mut reveal).unwrap()
        };
        let bind = Pending::new(RequestId::new(1).unwrap(), target, &Request::BindTarget).unwrap();
        assert_eq!(call(1, &Request::BindTarget, bind), Response::Bound);
        let seq = original.seq().unwrap();
        let pending = Pending::for_query(RequestId::new(2).unwrap(), original).unwrap();
        let got = call(2, &Request::GetOperation { seq }, pending);
        self.host.control.disconnect(host_conn);
        got
    }
}

fn acquire(if_rev: u64, key: &[u8]) -> WriteIntent<'_> {
    WriteIntent::Acquire {
        if_rev: Rev(if_rev),
        mode: AcquireMode::Unleased,
        ttl: ttl(),
        api_key: ApiKeyRef::new(key).unwrap(),
    }
}

fn renew(if_rev: u64, lease_id: Id16) -> WriteIntent<'static> {
    WriteIntent::Renew {
        if_rev: Rev(if_rev),
        lease_id,
        ttl: ttl(),
    }
}

fn settled_rev(reply: &Reply, want_seq: Seq) -> u64 {
    match reply {
        Reply::Settled {
            seq,
            outcome: Outcome::Revised { rev } | Outcome::Acquired { rev, .. },
        } if *seq == want_seq => *rev,
        other => panic!("应为 seq {} 的凭证回执，实得 {other:?}", want_seq.get()),
    }
}

#[test]
fn two_target_sessions_against_the_keynexus_control_runtime() {
    let mut host = start_host();
    let (grant_one, peer_one) = approve_grant(&host, 0x60);
    let (grant_two, peer_two) = approve_grant(&host, 0x70);
    let admin = host.runtime.local_admin(host.slot_id).unwrap();
    host.rev_after_allow = admin.allow_external(2).unwrap();
    let host = host;
    let mut steps = Vec::new();

    let mut one = Controller::new("one", &host, grant_one, peer_one);
    let mut two = Controller::new("two", &host, grant_two, peer_two);
    assert_eq!(one.connect(), (1, Reply::Bound));
    assert_eq!(two.connect(), (1, Reply::Bound));
    let r0 = one.slot().rev;
    assert_eq!(r0, host.rev_after_allow);
    assert_eq!(two.slot().rev, r0);
    steps.push("两个会话各自绑定并读取同一 rev");

    // 顺序一：one 的写先到宿主，two 的应答先交回。
    assert_eq!(one.encode_write(acquire(r0, SYNTHETIC_KEY_ONE)), seq(1));
    let reply_one = one.deliver();
    assert_eq!(two.encode_write(acquire(r0, SYNTHETIC_KEY_TWO)), seq(1));
    let reply_two = two.deliver();
    assert_eq!(
        two.receive(&reply_two),
        Reply::Settled {
            seq: seq(1),
            outcome: Outcome::Conflict
        },
        "two 的 ifRev 已过时：受理后 CAS 冲突，消耗序号"
    );
    let acquired = one.receive(&reply_one);
    let r1 = settled_rev(&acquired, seq(1));
    let Reply::Settled {
        outcome: Outcome::Acquired { lease_id, .. },
        ..
    } = acquired
    else {
        unreachable!()
    };
    assert!(one.session.snapshot().is_none(), "自己的写受理后丢弃旧快照");
    assert_eq!(
        one.session.write_state(),
        WriteState::Ready { next: seq(2) }
    );
    assert_eq!(
        two.session.write_state(),
        WriteState::Ready { next: seq(2) }
    );
    let mine = one.slot();
    assert_eq!(mine.rev, r1);
    assert!(matches!(mine.lease, Some(LeaseView::Own { lease_id: l, .. }) if l == lease_id));
    let theirs = two.slot();
    assert_eq!(theirs.rev, r1);
    assert!(matches!(theirs.lease, Some(LeaseView::Other { .. })));
    steps.push("顺序一：先到者受理，后到者 CONFLICT，两边各自推进到 seq 2");

    // 顺序二：two 的设置写先到宿主，one 的应答先交回；设置写与凭证写共用序号。
    let label = SettingLabel::new("Session Draft").unwrap();
    assert_eq!(
        two.encode_write(WriteIntent::CreateSetting {
            if_rev: Rev(r1),
            label: &label,
        }),
        seq(2)
    );
    let reply_two = two.deliver();
    // Renew 的新截止须晚于当前截止（04 §3）：每次续期前让宿主时钟前进。
    host.clock.advance(1_000);
    assert_eq!(one.encode_write(renew(r1, lease_id)), seq(2));
    let reply_one = one.deliver();
    let r2 = settled_rev(&one.receive(&reply_one), seq(2));
    let Reply::Settled {
        seq: created_seq,
        outcome: Outcome::SettingCreated { setting_id },
    } = two.receive(&reply_two)
    else {
        panic!("two: CreateSetting 应受理");
    };
    assert_eq!(created_seq, seq(2));
    assert_eq!(one.slot().rev, r2);
    steps.push("顺序二：设置写与凭证写交错，两边都在 seq 2 结算");

    // 未受理的写不占序号：外写暂停时 UNAVAILABLE，恢复后同一序号被受理。
    let paused = admin.pause_external(r2).unwrap();
    assert_eq!(one.slot().rev, paused);
    assert_eq!(
        one.write(renew(paused, lease_id)),
        Reply::WriteRefused {
            seq: seq(3),
            code: keyscout_types::ErrorCode::Unavailable
        }
    );
    assert_eq!(
        one.session.write_state(),
        WriteState::Ready { next: seq(3) }
    );
    let reopened = admin.allow_external(paused).unwrap();
    assert_eq!(one.slot().rev, reopened);
    host.clock.advance(1_000);
    let r3 = settled_rev(&one.write(renew(reopened, lease_id)), seq(3));
    steps.push("未受理的写不占序号，宿主随后按同一序号受理");

    // 已发出但应答丢失：结果未知，新写阻断；宿主其实已提交。
    host.clock.advance(1_000);
    assert_eq!(one.encode_write(renew(r3, lease_id)), seq(4));
    let _lost = one.deliver();
    one.lose();
    let unknown = WriteState::Unknown { seq: seq(4) };
    assert_eq!(one.session.write_state(), unknown);
    let original = Request::Renew {
        seq: seq(4),
        if_rev: Rev(r3),
        lease_id,
        ttl: ttl(),
    };
    let Response::Write(WriteStatus::Complete(Outcome::Revised { rev: r4 })) = one.query(&original)
    else {
        panic!("one: 原写应已提交");
    };
    assert_eq!(one.connect(), (1, Reply::Bound), "重连后请求 id 从 1 起");
    assert_eq!(
        one.session
            .write(one.conn(), renew(r4, lease_id), &mut one.out),
        Err(SessionError::WriteBlocked(unknown))
    );
    assert_eq!(one.slot().rev, r4);
    assert_eq!(one.last_id, 2);
    assert_eq!(one.session.write_state(), unknown, "新快照不结算未知写");
    steps.push("应答丢失的写保持未知并阻断新写，重连只重置请求 id");

    // two 不受 one 的阻断影响。
    let rename = SettingLabel::new("Session Draft Renamed").unwrap();
    let renamed = two.write(WriteIntent::UpdateOwnSetting {
        if_rev: Rev(r4),
        setting_id,
        if_setting_rev: SettingRev::new(0).unwrap(),
        change: keyscout_core::SettingChange::Rename { label: &rename },
    });
    assert!(
        matches!(renamed, Reply::Settled { seq: s, outcome: Outcome::UpdatedSetting { .. } } if s == seq(3)),
        "two: {renamed:?}"
    );
    steps.push("另一会话不受阻断，继续在自己的 seq 3 写入");

    // 从未送达的写同样是未知：宿主答 notSeen，会话无法区分，仍阻断。
    let draft = SettingLabel::new("Never Sent").unwrap();
    let never = WriteIntent::CreateSetting {
        if_rev: Rev(r4),
        label: &draft,
    };
    assert_eq!(two.encode_write(never), seq(4));
    two.lose();
    assert_eq!(
        two.session.write_state(),
        WriteState::Unknown { seq: seq(4) }
    );
    let original = Request::CreateSetting {
        seq: seq(4),
        if_rev: Rev(r4),
        label: &draft,
    };
    assert_eq!(two.query(&original), Response::Write(WriteStatus::NotSeen));
    assert_eq!(two.connect(), (1, Reply::Bound));
    assert_eq!(
        two.session.write(two.conn(), never, &mut two.out),
        Err(SessionError::WriteBlocked(WriteState::Unknown {
            seq: seq(4)
        }))
    );
    steps.push("未送达的写也按未知处理，宿主答 notSeen");

    // 关闭会话不撤销宿主上的 grant 与 lease。
    one.lose();
    one.session.close();
    assert_eq!(one.session.connect(), Err(SessionError::Closed));
    let still = Request::Renew {
        seq: seq(4),
        if_rev: Rev(r3),
        lease_id,
        ttl: ttl(),
    };
    assert!(matches!(
        one.query(&still),
        Response::Write(WriteStatus::Complete(_))
    ));
    let theirs = two.slot();
    assert!(matches!(theirs.lease, Some(LeaseView::Other { .. })));
    assert_eq!(theirs.rev, r4);
    steps.push("关闭会话后 grant 仍可绑定查询，lease 仍在");

    for step in &steps {
        println!("ok  {step}");
    }
    println!(
        "KeyScout TargetSession vs KeyNexus control runtime: {}/{} steps",
        steps.len(),
        steps.len()
    );
}
