//! KeyScout 收发帧与 KeyNexus 分帧、控制运行期的对照（KF-12 第一部分，不含 IPC 与 TLS）。
//!
//! 控制方用 `FrameConnection` 收发，宿主用自己的 `FrameReadAccumulator` 收帧并受理。中间是一段
//! 内存字节流，每次只搬运固定的几个字节，两侧都会遇到拆包。核对的规则来自 `04-protocol.md` §2
//! 与 `pairing.md`“拒绝与分帧”：
//!
//! - 同一串帧按任意大小拆开，结果不变；
//! - 应答中途断线或超时，连接关闭，写入转为“结果未知”，重连后按原序号查询并结算，不另发新写。
//!
//! 只用合成 key；不打印帧。

#[path = "support/nexus_host.rs"]
mod nexus_host;
#[path = "support/scout_controller.rs"]
mod scout_controller;

use std::cell::Cell;
use std::collections::VecDeque;
use std::io;
use std::num::NonZeroU32;
use std::rc::Rc;
use std::time::Duration;

use keynexus_host::{FrameReadAccumulator, SecretWireFrameBuffer, WireDispatchAction};
use keynexus_types::VerifiedPeerIdentity;
use keyscout_core::{
    ApiKeyRef, Connection, FrameBuffer, KeyReadApproval, KeyReply, Outcome, ReadIntent, Reply,
    RevealBuffer, TargetSession, WriteIntent, WriteState,
};
use keyscout_transport::{ExchangeError, FrameConnection, TimedStream};
use keyscout_types::{AcquireMode, CredentialRev, Id16, LeaseTtl, Rev};
use nexus_host::{Host, approve_grant, start_host};
use scout_controller::{ScoutClock, scout_target, seq};

const KEY: &[u8] = br#"kf-transport-"synthetic\key"#;
const LIMIT: Duration = Duration::from_secs(30);

/// 断开点：再交付多少应答字节之后断开，以及控制方看到的错误。
#[derive(Clone, Copy)]
struct Cut {
    after: usize,
    kind: io::ErrorKind,
}

/// 到宿主的一段内存字节流，每次最多搬运 `chunk` 字节。
struct HostLink<'h> {
    host: &'h Host,
    peer: VerifiedPeerIdentity,
    conn: u64,
    incoming: FrameReadAccumulator,
    outgoing: VecDeque<u8>,
    chunk: usize,
    cut: Rc<Cell<Option<Cut>>>,
}

impl HostLink<'_> {
    fn answer(&mut self, frame: &[u8]) {
        let control = &self.host.control;
        match control.dispatch_wire_frame(self.conn, Some(self.peer), frame) {
            WireDispatchAction::SendFrame(bytes) | WireDispatchAction::SendFrameAndClose(bytes) => {
                self.outgoing.extend(bytes);
            }
            WireDispatchAction::PreparedGetKey {
                request_id,
                target,
                mut prepared,
                ..
            } => {
                let mut buffer = SecretWireFrameBuffer::new();
                control
                    .handoff_get_key_wire_frame(request_id, &target, &mut prepared, &mut buffer)
                    .unwrap();
                self.outgoing.extend(buffer.as_bytes());
            }
            _ => panic!("宿主未发应答"),
        }
    }
}

impl TimedStream for HostLink<'_> {
    fn write_within(&mut self, buf: &[u8], _: Duration) -> io::Result<usize> {
        let n = buf.len().min(self.chunk);
        self.incoming.push_bytes(&buf[..n]).unwrap();
        while let Some(frame) = self.incoming.try_pop_frame().unwrap() {
            self.answer(&frame);
        }
        Ok(n)
    }

    fn flush_within(&mut self, _: Duration) -> io::Result<()> {
        assert_eq!(self.incoming.buffered_len(), 0, "宿主没有收到完整请求");
        Ok(())
    }

    fn read_within(&mut self, buf: &mut [u8], _: Duration) -> io::Result<usize> {
        let mut n = buf.len().min(self.chunk).min(self.outgoing.len());
        if let Some(Cut { after, kind }) = self.cut.get() {
            if after == 0 {
                return Err(kind.into());
            }
            n = n.min(after);
            self.cut.set(Some(Cut {
                after: after - n,
                kind,
            }));
        }
        for (slot, byte) in buf.iter_mut().zip(self.outgoing.drain(..n)) {
            *slot = byte;
        }
        Ok(n)
    }
}

impl Drop for HostLink<'_> {
    fn drop(&mut self) {
        self.host.control.disconnect(self.conn);
    }
}

struct Scout<'h> {
    host: &'h Host,
    peer: VerifiedPeerIdentity,
    chunk: usize,
    session: TargetSession,
    out: FrameBuffer,
    cut: Rc<Cell<Option<Cut>>>,
    link: Option<(Connection, FrameConnection<HostLink<'h>>)>,
}

impl<'h> Scout<'h> {
    fn dial(&mut self) -> Connection {
        self.cut = Rc::default();
        let conn = self.session.connect().unwrap();
        let link = HostLink {
            host: self.host,
            peer: self.peer,
            conn: self.host.control.accept_connection().unwrap(),
            incoming: FrameReadAccumulator::new(),
            outgoing: VecDeque::new(),
            chunk: self.chunk,
            cut: Rc::clone(&self.cut),
        };
        self.link = Some((conn, FrameConnection::new(link)));
        conn
    }

    /// 发送缓冲中的帧并把应答交回会话；传输失败时报告连接已断。
    fn exchange(&mut self) -> Result<Reply, ExchangeError> {
        let (conn, stream) = self.link.as_mut().unwrap();
        let error = match stream.exchange(self.out.as_bytes(), LIMIT) {
            Ok(frame) => return Ok(self.session.receive(*conn, &frame).unwrap()),
            Err(error) => error,
        };
        assert!(!stream.is_open());
        self.session.connection_lost(*conn);
        self.link = None;
        Err(error)
    }

    fn bind(&mut self) {
        let conn = self.dial();
        self.session.bind(conn, &mut self.out).unwrap();
        assert!(matches!(self.exchange(), Ok(Reply::Bound)));
    }

    fn rev(&mut self) -> (Rev, Option<CredentialRev>) {
        let conn = self.link.as_ref().unwrap().0;
        self.session
            .read(conn, ReadIntent::GetSlot, &mut self.out)
            .unwrap();
        match self.exchange() {
            Ok(Reply::Slot(slot)) => (Rev(slot.rev), slot.credential_rev),
            _ => panic!("GetSlot 应得快照"),
        }
    }
}

fn acquire(if_rev: Rev) -> WriteIntent<'static> {
    WriteIntent::Acquire {
        if_rev,
        mode: AcquireMode::Unleased,
        ttl: LeaseTtl::from_millis(60_000).unwrap(),
        api_key: ApiKeyRef::new(KEY).unwrap(),
    }
}

fn with_scout(chunk: usize, test: impl FnOnce(&mut Scout<'_>, keynexus_types::GrantId)) {
    let host = start_host();
    let (grant, peer) = approve_grant(&host, 1);
    // 批准把 rev 推进到 1；开启外部写入再推进一次。
    let admin = host.runtime.local_admin(host.slot_id).unwrap();
    admin.allow_external(1).unwrap();
    let session = TargetSession::new(scout_target(&host, grant), ScoutClock::at(100_000));
    let mut scout = Scout {
        host: &host,
        peer,
        chunk,
        session,
        out: FrameBuffer::new(),
        cut: Rc::default(),
        link: None,
    };
    test(&mut scout, grant);
}

#[test]
fn any_split_gives_the_same_session() {
    for chunk in [1, 3, 1_000, usize::MAX] {
        with_scout(chunk, |scout, grant| {
            scout.bind();
            let (rev, none) = scout.rev();
            assert_eq!(none, None);
            let conn = scout.link.as_ref().unwrap().0;
            scout
                .session
                .write(conn, acquire(rev), &mut scout.out)
                .unwrap();
            assert!(matches!(scout.exchange(), Ok(Reply::Settled { .. })));
            assert_eq!(
                scout.session.write_state(),
                WriteState::Ready { next: seq(2) }
            );
            let credential_rev = scout.rev().1.unwrap();

            let host = scout.host;
            let token = host
                .control
                .approve_key_read(
                    &host.profile_id,
                    host.slot_id,
                    grant,
                    0,
                    credential_rev.get(),
                )
                .unwrap();
            let approval = KeyReadApproval {
                read_id: Id16::from_bytes(*token.read_id.as_bytes()),
                expected_credential_rev: credential_rev,
            };
            let mut reveal = RevealBuffer::new();
            let view_ms = NonZeroU32::new(5_000).unwrap();
            scout
                .session
                .get_key(conn, approval, view_ms, &mut reveal, &mut scout.out)
                .unwrap();
            let stream = &mut scout.link.as_mut().unwrap().1;
            let mut frame = stream.exchange(scout.out.as_bytes(), LIMIT).unwrap();
            let reply = scout.session.receive_key(conn, &mut frame, &mut reveal);
            assert!(matches!(reply, Ok(KeyReply::Delivered { .. })));
            assert!(reveal.as_bytes() == KEY, "交付的 key 与写入不符");
        });
    }
}

#[test]
fn a_reply_cut_short_leaves_the_write_unknown_until_queried() {
    // 前缀之前、前缀中间、正文中间；断线与超时。
    for (after, kind, expected) in [
        (0, io::ErrorKind::ConnectionReset, ExchangeError::Lost),
        (2, io::ErrorKind::TimedOut, ExchangeError::TimedOut),
        (20, io::ErrorKind::BrokenPipe, ExchangeError::Lost),
    ] {
        with_scout(7, |scout, _| {
            scout.bind();
            let (rev, _) = scout.rev();
            let conn = scout.link.as_ref().unwrap().0;
            scout
                .session
                .write(conn, acquire(rev), &mut scout.out)
                .unwrap();
            scout.cut.set(Some(Cut { after, kind }));
            assert_eq!(scout.exchange().err(), Some(expected));
            assert_eq!(
                scout.session.write_state(),
                WriteState::Unknown { seq: seq(1) }
            );

            scout.bind();
            let conn = scout.link.as_ref().unwrap().0;
            scout.session.query(conn, &mut scout.out).unwrap();
            let Ok(Reply::Settled {
                seq: settled,
                outcome: Outcome::Acquired { rev: written, .. },
            }) = scout.exchange()
            else {
                panic!("原写已由宿主受理，查询应得回执");
            };
            assert_eq!(settled, seq(1));
            assert_eq!(
                scout.session.write_state(),
                WriteState::Ready { next: seq(2) }
            );
            assert_eq!(scout.rev().0, Rev(written));
        });
    }
}
