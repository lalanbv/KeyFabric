//! 共用的 KeyScout 控制方夹具：一个 `TargetSession`，加上把它的帧交给 KeyNexus 控制运行期
//! 的那一段“传输”，以及由测试拨动的恢复时钟。只用合成 key；不打印帧。

#![allow(dead_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use keynexus_host::WireDispatchAction;
use keynexus_types::{GrantId, VerifiedPeerIdentity};
use keyscout_core::{
    Connection, FrameBuffer, ReadIntent, RecoveryClock, Reply, SlotSnapshot, TargetSession,
    WriteIntent, WriteState,
};
use keyscout_types::{Id16, ProfileId, Seq, Target};

use crate::nexus_host::Host;

/// 控制方自己的单调时钟（毫秒），与宿主时钟互不相关。
pub struct ScoutClock(AtomicU64);

impl ScoutClock {
    pub fn at(ms: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(ms)))
    }

    pub fn advance(&self, ms: u64) {
        self.0.fetch_add(ms, Ordering::SeqCst);
    }
}

impl RecoveryClock for ScoutClock {
    fn now_ms(&self) -> Option<u64> {
        Some(self.0.load(Ordering::SeqCst))
    }
}

pub fn seq(n: u64) -> Seq {
    Seq::new(n).unwrap()
}

pub fn scout_target(host: &Host, grant: GrantId) -> Target {
    let t = &host.target;
    Target {
        instance_id: Id16::from_bytes(*t.instance_id.as_bytes()),
        epoch: Id16::from_bytes(*t.epoch.as_bytes()),
        profile_id: ProfileId::new(t.profile_id.as_str()).unwrap(),
        slot_id: Id16::from_bytes(*t.slot_id.as_bytes()),
        grant_id: Id16::from_bytes(*grant.as_bytes()),
    }
}

pub fn reply_bytes(action: WireDispatchAction) -> Vec<u8> {
    match action {
        WireDispatchAction::SendFrame(bytes) | WireDispatchAction::SendFrameAndClose(bytes) => {
            bytes
        }
        _ => panic!("宿主未发应答帧"),
    }
}

/// 一个控制方：一个 `TargetSession`，加上把它的帧交给宿主的那一段“传输”。
pub struct Controller<'h> {
    pub name: &'static str,
    pub host: &'h Host,
    pub peer: VerifiedPeerIdentity,
    pub session: TargetSession,
    pub clock: Arc<ScoutClock>,
    pub out: FrameBuffer,
    /// 会话的连接句柄与宿主侧的连接号。
    pub link: Option<(Connection, u64)>,
    /// 当前连接上最近一次请求的 `id`。
    pub last_id: u64,
}

impl<'h> Controller<'h> {
    pub fn new(
        name: &'static str,
        host: &'h Host,
        grant: GrantId,
        peer: VerifiedPeerIdentity,
    ) -> Self {
        Self::with_target(name, host, scout_target(host, grant), peer)
    }

    /// 用给定目标（例如配对导入得到的目标）建控制方。
    pub fn with_target(
        name: &'static str,
        host: &'h Host,
        target: Target,
        peer: VerifiedPeerIdentity,
    ) -> Self {
        let clock = ScoutClock::at(100_000);
        Self {
            name,
            host,
            peer,
            session: TargetSession::new(target, clock.clone()),
            clock,
            out: FrameBuffer::new(),
            link: None,
            last_id: 0,
        }
    }

    pub fn conn(&self) -> Connection {
        self.link.expect("未连接").0
    }

    /// 新连接并绑定；返回 `BindTarget` 的请求 `id` 与应答。
    pub fn connect(&mut self) -> (u64, Reply) {
        let conn = self.session.connect().unwrap();
        let host_conn = self.host.control.accept_connection().unwrap();
        self.link = Some((conn, host_conn));
        let id = self.session.bind(conn, &mut self.out).unwrap().get();
        self.last_id = id;
        let reply = self.exchange();
        (id, reply)
    }

    /// 把缓冲里的帧交宿主，返回应答帧（不交回会话）。
    pub fn deliver(&mut self) -> Vec<u8> {
        let (_, host_conn) = self.link.expect("未连接");
        reply_bytes(self.host.control.dispatch_wire_frame(
            host_conn,
            Some(self.peer),
            self.out.as_bytes(),
        ))
    }

    pub fn receive(&mut self, frame: &[u8]) -> Reply {
        self.session.receive(self.conn(), frame).unwrap()
    }

    pub fn exchange(&mut self) -> Reply {
        let frame = self.deliver();
        self.receive(&frame)
    }

    pub fn slot(&mut self) -> Box<SlotSnapshot> {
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
    pub fn encode_write(&mut self, intent: WriteIntent<'_>) -> Seq {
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

    pub fn write(&mut self, intent: WriteIntent<'_>) -> Reply {
        self.encode_write(intent);
        self.exchange()
    }

    /// 在当前（作为恢复尝试绑定的）连接上查询待决写。
    pub fn query(&mut self) -> Reply {
        self.last_id = self
            .session
            .query(self.conn(), &mut self.out)
            .unwrap()
            .get();
        self.exchange()
    }

    /// 只编码原样重发，不发送。
    pub fn encode_resend(&mut self) {
        self.last_id = self
            .session
            .resend(self.conn(), &mut self.out)
            .unwrap()
            .get();
    }

    /// 缓冲中请求体去掉 `id` 成员后的文本，用来比较原样重发与原写；只在断言中比较，不打印。
    pub fn body_without_id(&self) -> String {
        let body = std::str::from_utf8(&self.out.as_bytes()[4..]).unwrap();
        let start = body.find("\"id\":\"").unwrap();
        let end = start + 6 + body[start + 6..].find('"').unwrap() + 1;
        let end = if body[end..].starts_with(',') {
            end + 1
        } else {
            end
        };
        format!("{}{}", &body[..start], &body[end..])
    }

    /// 传输断开：会话与宿主两侧都丢掉这条连接。
    pub fn lose(&mut self) {
        let (conn, host_conn) = self.link.take().expect("未连接");
        self.session.connection_lost(conn);
        self.host.control.disconnect(host_conn);
    }
}
